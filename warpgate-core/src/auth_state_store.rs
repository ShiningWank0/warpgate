use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use sea_orm::DatabaseConnection;
use tokio::sync::{Mutex, broadcast};
use tokio::time::Instant;
use tracing::error;
use warpgate_common::auth::{AuthResult, AuthState, CredentialKind, CredentialPolicy};
use warpgate_common::helpers::ipnet::WarpgateIpNet;
use warpgate_common::helpers::net::PreAuth;
use warpgate_common::helpers::username::username_eq_ci;
use warpgate_common::{Protocol, User, UserSessionId, WarpgateError};

use crate::cluster::{Cluster, ClusterNotification};
use crate::login_protection::LoginProtectionService;
use crate::{ConfigProvider, ConfigProviderEnum};

#[allow(clippy::unwrap_used)]
pub static TIMEOUT: LazyLock<Duration> = LazyLock::new(|| Duration::from_mins(10));

/// If the address is an IPv4-mapped IPv6 address (e.g. `::ffff:192.168.1.1`),
/// extract the inner IPv4 address. Otherwise return as-is.
pub(crate) const fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        IpAddr::V4(_) => ip,
    }
}

/// Whether `remote_ip` is permitted by the user's `allowed_ip_ranges`.
///
/// An unset or empty range list, or an unknown remote IP, counts as
/// unrestricted. Both the interactive auth path and the ticket path decide IP
/// access through this, so the two can't drift.
pub fn ip_allowed(
    allowed_ip_ranges: Option<&Vec<WarpgateIpNet>>,
    remote_ip: Option<IpAddr>,
) -> bool {
    let Some(ranges) = allowed_ip_ranges else {
        return true;
    };
    if ranges.is_empty() {
        return true;
    }
    let Some(raw_ip) = remote_ip else {
        return true;
    };
    let ip = normalize_ip(raw_ip);
    ranges.iter().any(|network| network.contains(&ip))
}

/// Checks whether the given IP is allowed by the user's `allowed_ip_ranges` setting.
/// Returns `Ok(())` if access is allowed, or an appropriate `WarpgateError` if denied.
pub fn check_ip_allowed(
    allowed_ip_ranges: Option<&Vec<WarpgateIpNet>>,
    remote_ip: Option<IpAddr>,
    username: &str,
) -> Result<(), WarpgateError> {
    if ip_allowed(allowed_ip_ranges, remote_ip) {
        return Ok(());
    }
    // `ip_allowed` only denies when a remote IP is present and outside the ranges.
    let ip_str = remote_ip.map_or_else(String::new, |ip| normalize_ip(ip).to_string());
    tracing::warn!(
        "Access denied for IP '{ip_str}' (not in any allowed range for user '{username}')"
    );
    Err(WarpgateError::IpAddrNotAllowed(ip_str, username.into()))
}

/// Vets a user resolved from a non-interactive credential — a ticket, an API
/// token, a Kubernetes transport credential — against the account-status checks
/// an interactive login goes through: account lockout and the user's IP
/// allow-list. Callers check the source IP against login protection ahead of
/// their credential lookup, so that a blocked caller can't use it as an
/// existence oracle.
///
/// `Ok(false)` means denied; callers report that as an invalid credential, so a
/// denial is indistinguishable from a bad credential.
pub async fn vet_credential_bearer(
    login_protection: &LoginProtectionService,
    user: &User,
    remote_ip: Option<IpAddr>,
) -> Result<bool, WarpgateError> {
    if login_protection
        .check_user_locked(&user.username)
        .await?
        .is_some()
    {
        tracing::warn!("Credential presented for a locked user: {}", user.username);
        return Ok(false);
    }
    Ok(check_ip_allowed(user.allowed_ip_ranges.as_ref(), remote_ip, &user.username).is_ok())
}

/// Whether `protocol` is closed to `user`: by their credential policy, or
/// because an administrator disabled the whole account. A refusal is written
/// to the audit log, which tells the two apart; `via` says how the user came
/// ("login", "ticket", ...).
pub fn refused_at_entry_point(
    user: &User,
    protocol: Protocol,
    via: &'static str,
    remote_ip: Option<IpAddr>,
) -> bool {
    let per_entry = user.credential_policy.as_ref().map_or_else(
        Default::default,
        warpgate_common::UserRequireCredentialsPolicy::disabled_entry_points,
    );
    refused_by(per_entry, user, protocol, via, remote_ip)
}

/// Whether `user`'s whole account is disabled, for a way in that the
/// per-entry-point settings do not cover (the agent API). A refusal is
/// written to the audit log as [`refused_at_entry_point`] writes it.
pub fn refused_for_disabled_account(
    user: &User,
    protocol: Protocol,
    via: &'static str,
    remote_ip: Option<IpAddr>,
) -> bool {
    refused_by(
        warpgate_common::auth::DisabledEntryPoints::NONE,
        user,
        protocol,
        via,
        remote_ip,
    )
}

fn refused_by(
    per_entry: warpgate_common::auth::DisabledEntryPoints,
    user: &User,
    protocol: Protocol,
    via: &'static str,
    remote_ip: Option<IpAddr>,
) -> bool {
    let refused = warpgate_common::auth::entry_point_gate(
        warpgate_common::auth::DisabledEntryPoints::for_account(user.disabled, per_entry),
        warpgate_common::auth::entry_point(protocol),
        || false,
        true,
    );
    if refused {
        crate::logging::AuditEvent::EntryPointRefused {
            user_id: user.id,
            username: user.username.clone(),
            protocol,
            via,
            account_disabled: user.disabled,
            client_ip: remote_ip,
        }
        .emit();
    }
    refused
}

/// Record a failed attempt for an unknown username so that username
/// enumeration counts toward IP blocking, just like a wrong password would.
///
/// `credential_type` is `None` for contexts that must not be penalised —
/// notably SSH public-key offers, which legitimately fail as clients try
/// each agent key in turn — in which case nothing is recorded.
async fn record_unknown_user_attempt(
    login_protection: &LoginProtectionService,
    username: &str,
    protocol: Protocol,
    remote_ip: Option<IpAddr>,
    credential_type: Option<&str>,
) {
    let (Some(remote_ip), Some(credential_type)) = (remote_ip, credential_type) else {
        return;
    };
    login_protection
        .note_failed_login(remote_ip, username, protocol, credential_type)
        .await;
}

/// Waits until the auth state reaches a terminal result (accepted or
/// rejected), or [`TIMEOUT`] elapses (treated as rejection).
///
/// Subscribing and checking happen under a single state lock, and state
/// changes are only broadcast while that same lock is held — so a transition
/// cannot slip between the check and the subscription.
pub async fn wait_for_auth_completion(state_arc: &Arc<Mutex<AuthState>>) -> AuthResult {
    wait_for_auth_completion_within(state_arc, *TIMEOUT).await
}

async fn wait_for_auth_completion_within(
    state_arc: &Arc<Mutex<AuthState>>,
    timeout: Duration,
) -> AuthResult {
    let mut rx = {
        let state = state_arc.lock().await;
        match state.verify() {
            result @ (AuthResult::Accepted { .. } | AuthResult::Rejected) => return result,
            AuthResult::Need(_) => state.subscribe(),
        }
    };
    tokio::time::timeout(timeout, async {
        loop {
            match rx.recv().await {
                Ok(result @ (AuthResult::Accepted { .. } | AuthResult::Rejected)) => return result,
                Ok(AuthResult::Need(_)) => (),
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let result = state_arc.lock().await.verify();
                    if !matches!(result, AuthResult::Need(_)) {
                        return result;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return AuthResult::Rejected,
            }
        }
    })
    .await
    .unwrap_or(AuthResult::Rejected)
}

#[derive(Clone)]
pub struct ApprovalRequestSink {
    pub db: DatabaseConnection,
    pub cluster: Arc<Cluster>,
}

pub struct AuthStateStore {
    store: HashMap<UserSessionId, (Arc<Mutex<AuthState>>, Instant)>,
    request_sink: Option<ApprovalRequestSink>,
}

impl AuthStateStore {
    pub fn new(request_sink: ApprovalRequestSink) -> Self {
        Self {
            store: HashMap::new(),
            request_sink: Some(request_sink),
        }
    }

    #[cfg(test)]
    pub(crate) fn without_request_recording() -> Self {
        Self {
            store: HashMap::new(),
            request_sink: None,
        }
    }

    /// Whether the session has an auth state. One past [`TIMEOUT`] counts as
    /// absent, as in [`AuthStateStore::get`].
    pub fn contains_key(&self, id: &UserSessionId) -> bool {
        self.live(id).is_some()
    }

    /// The session's auth state. One past [`TIMEOUT`] is treated as absent
    /// when read, whether or not it has been deleted yet.
    pub fn get(&self, id: &UserSessionId) -> Option<Arc<Mutex<AuthState>>> {
        self.live(id).cloned()
    }

    /// Whether `state` is the session's auth state, read as in
    /// [`AuthStateStore::get`]: a handle to an entry past [`TIMEOUT`] is not.
    pub fn is_current(&self, id: &UserSessionId, state: &Arc<Mutex<AuthState>>) -> bool {
        self.live(id)
            .is_some_and(|current| Arc::ptr_eq(current, state))
    }

    /// Every read of an entry goes through here.
    fn live(&self, id: &UserSessionId) -> Option<&Arc<Mutex<AuthState>>> {
        self.store
            .get(id)
            .filter(|(_, started_at)| !entry_expired(*started_at))
            .map(|(state, _)| state)
    }

    /// Resolves the user record and credential policy for an authentication
    /// attempt.
    ///
    /// This performs the config-provider database lookups (`list_users`,
    /// `get_credential_policy`) and the IP-range check **without** holding the
    /// [`AuthStateStore`] lock. Callers must run this before locking the store
    /// and pass the result to [`AuthStateStore::create`], so that concurrent
    /// logins don't serialise on the store lock while doing database I/O.
    pub(crate) async fn resolve_user_and_policy(
        config_provider: &Arc<ConfigProviderEnum>,
        login_protection: &LoginProtectionService,
        username: &str,
        protocol: Protocol,
        supported_credential_types: &[CredentialKind],
        remote_ip: Option<IpAddr>,
        rate_limit_credential_type: Option<&str>,
    ) -> Result<(User, Box<dyn CredentialPolicy + Sync + Send>), WarpgateError> {
        // Runs before the lookup. A refused caller must learn nothing about the
        // account
        login_protection
            .ensure_login_allowed(remote_ip, username)
            .await?;

        let users = config_provider.list_users().await?;
        // The exact name first; otherwise the one name that matches ignoring
        // case or normalisation. A spelling that matches more than one is
        // treated as unknown, as it is not clear which user is meant.
        let Some(user) = users
            .iter()
            .find(|u| u.username == username)
            .or_else(|| {
                let mut matching = users
                    .iter()
                    .filter(|u| username_eq_ci(&u.username, username));
                matching.next().filter(|_| matching.next().is_none())
            })
            .cloned()
        else {
            record_unknown_user_attempt(
                login_protection,
                username,
                protocol,
                remote_ip,
                rate_limit_credential_type,
            )
            .await;
            return Err(WarpgateError::UserNotFound(username.into()));
        };

        check_ip_allowed(user.allowed_ip_ranges.as_ref(), remote_ip, username)?;

        // The policy of the row chosen above, by its stored name, so that the
        // row, its policy and its credentials are the same user
        let policy = config_provider
            .get_credential_policy(&user.username, supported_credential_types)
            .await?;
        let Some(policy) = policy else {
            record_unknown_user_attempt(
                login_protection,
                username,
                protocol,
                remote_ip,
                rate_limit_credential_type,
            )
            .await;
            return Err(WarpgateError::UserNotFound(username.into()));
        };

        Ok((user, policy))
    }

    /// Creates and stores a new [`AuthState`] from an already-resolved user and
    /// credential policy (see [`AuthStateStore::resolve_user_and_policy`]).
    ///
    /// This is deliberately synchronous and does no database I/O, so the store
    /// lock is only held for the in-memory insert.
    ///
    /// A session holds at most one auth state, keyed by its session id, so a new
    /// attempt on the same session (a different username or target) supersedes
    /// the previous one. Anything already waiting on the old state holds its
    /// `Arc` and still observes its outcome; it just stops being reachable by
    /// session id.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create(
        &mut self,
        session_id: &UserSessionId,
        user: &User,
        protocol: Protocol,
        target_name: &str,
        policy: Box<dyn CredentialPolicy + Sync + Send>,
        remote_ip: Option<IpAddr>,
        pre_auth: Option<PreAuth>,
    ) -> Arc<Mutex<AuthState>> {
        // The auth state is identified by its session id, so a cross-node web
        // approval can resolve the owning node straight from the `user_sessions`
        // table (which records `node_id`).
        let id = *session_id;

        // Small backlog so subscribers that briefly fall behind still see the
        // terminal transition
        let (state_change_tx, mut state_change_rx) = broadcast::channel(8);

        let state = AuthState::new(
            id,
            remote_ip,
            user.into(),
            protocol,
            target_name.to_string(),
            policy,
            state_change_tx,
            pre_auth,
        );
        let state_arc = Arc::new(Mutex::new(state));
        // Expired entries go here as well as in `vacuum`, so what the store
        // holds does not depend on the cleanup loop running
        self.vacuum();
        let stored_at = Instant::now();
        self.store.insert(id, (state_arc.clone(), stored_at));

        let request_sink = self.request_sink.clone();
        let user_id = user.id;

        // avoid keeping the state alive
        let watched = Arc::downgrade(&state_arc);

        tokio::spawn(async move {
            while let Ok(AuthResult::Need(result)) = state_change_rx.recv().await {
                if !result.contains(&CredentialKind::WebUserApproval) {
                    continue;
                }
                let Some(watched) = watched.upgrade() else {
                    break;
                };

                let Some(sink) = &request_sink else {
                    continue;
                };

                // bypass before advertising, and only while the entry is not
                // past its timeout (as `Services::try_web_approval_bypass`)
                if !entry_expired(stored_at) {
                    match crate::approvals::try_web_approval_bypass(
                        &sink.db,
                        &sink.cluster,
                        &watched,
                    )
                    .await
                    {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(error) => {
                            error!(%error, "Failed to check for a remembered web approval");
                        }
                    }
                }

                match crate::approvals::advertise_user_request(
                    &sink.db,
                    sink.cluster.node_id,
                    &watched,
                )
                .await
                {
                    Ok(true) => sink
                        .cluster
                        .notify_global(ClusterNotification::WebAuthRequested {
                            session_id: id,
                            user_id,
                        }),
                    Ok(false) => {}
                    Err(error) => error!(%error, "Failed to record a session approval request"),
                }
            }
        });

        state_arc
    }

    /// Drops a session's auth state, so a cancelled login stops being reachable
    /// by session id.
    pub fn remove(&mut self, session_id: &UserSessionId) {
        self.store.remove(session_id);
    }

    /// Every auth state held, with its session.
    pub(crate) fn all(&self) -> Vec<(UserSessionId, Arc<Mutex<AuthState>>)> {
        self.store
            .iter()
            .map(|(id, (state, _))| (*id, state.clone()))
            .collect()
    }

    /// Drops a session's auth state only if it is still `state`: a concurrent
    /// attempt may have superseded it, and the newer attempt must not be torn
    /// down by the older one's cleanup.
    ///
    /// An entry past [`TIMEOUT`] that is still `state` is dropped as well: the
    /// comparison is on the entry itself, and nothing is read out of it.
    pub fn remove_if_same(&mut self, session_id: &UserSessionId, state: &Arc<Mutex<AuthState>>) {
        if self
            .store
            .get(session_id)
            .is_some_and(|(current, _)| Arc::ptr_eq(current, state))
        {
            self.store.remove(session_id);
        }
    }

    /// Drops every entry older than [`TIMEOUT`]. Runs from the cleanup loop and
    /// on every [`AuthStateStore::create`].
    pub fn vacuum(&mut self) {
        self.store
            .retain(|_, (_, started_at)| !entry_expired(*started_at));
    }
}

/// Whether an entry stored at `started_at` is past [`TIMEOUT`].
fn entry_expired(started_at: Instant) -> bool {
    started_at.elapsed() >= *TIMEOUT
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::str::FromStr;

    use ipnet::IpNet;
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common::auth::{AuthStateUserInfo, CredentialPolicyResponse};

    use super::*;

    struct RequireWebApproval;

    impl CredentialPolicy for RequireWebApproval {
        fn is_sufficient(
            &self,
            _protocol: Protocol,
            valid_credentials: &HashSet<CredentialKind>,
        ) -> CredentialPolicyResponse {
            if valid_credentials.contains(&CredentialKind::WebUserApproval) {
                CredentialPolicyResponse::Ok
            } else {
                CredentialPolicyResponse::Need(
                    [CredentialKind::WebUserApproval].into_iter().collect(),
                )
            }
        }
    }

    fn interactive_state() -> Arc<Mutex<AuthState>> {
        Arc::new(Mutex::new(AuthState::new(
            UserSessionId(Uuid::new_v4()),
            None,
            AuthStateUserInfo {
                id: UserId(Uuid::new_v4()),
                username: "alice".into(),
            },
            Protocol::Ssh,
            "target".into(),
            Box::new(RequireWebApproval),
            broadcast::channel(8).0,
            None,
        )))
    }

    fn test_user() -> User {
        User {
            id: UserId(Uuid::new_v4()),
            username: "alice".into(),
            description: String::new(),
            credential_policy: None,
            rate_limit_bytes_per_second: None,
            ldap_server_id: None,
            allowed_ip_ranges: None,
            is_agent: false,
            disabled: false,
        }
    }

    fn create_for(
        store: &mut AuthStateStore,
        user: &User,
        session_id: &UserSessionId,
    ) -> Arc<Mutex<AuthState>> {
        store.create(
            session_id,
            user,
            Protocol::Ssh,
            "target",
            Box::new(RequireWebApproval),
            None,
            None,
        )
    }

    // Cross-node web-approval routing keys on this: an auth state is identified
    // by its session id, so the owning node resolves from `user_sessions`.
    #[tokio::test]
    async fn a_new_attempt_supersedes_the_session_s_previous_state() {
        let mut store = AuthStateStore::without_request_recording();
        let user = test_user();
        let session_id = UserSessionId(Uuid::new_v4());

        let first = create_for(&mut store, &user, &session_id);
        let second = create_for(&mut store, &user, &session_id);

        assert!(!Arc::ptr_eq(&second, &first));
        assert!(Arc::ptr_eq(&store.get(&session_id).unwrap(), &second));

        // The superseded attempt's cleanup must not tear down the newer one.
        store.remove_if_same(&session_id, &first);
        assert!(store.contains_key(&session_id));

        store.remove_if_same(&session_id, &second);
        assert!(!store.contains_key(&session_id));
    }

    // The cleanup loop never runs in these: a new attempt alone drops the
    // expired entries.
    #[tokio::test(start_paused = true)]
    async fn a_new_attempt_drops_expired_entries_and_keeps_live_ones() {
        let mut store = AuthStateStore::without_request_recording();
        let user = test_user();
        let old_id = UserSessionId(Uuid::new_v4());
        let live_id = UserSessionId(Uuid::new_v4());
        let new_id = UserSessionId(Uuid::new_v4());

        let _old = create_for(&mut store, &user, &old_id);
        tokio::time::advance(*TIMEOUT - Duration::from_secs(30)).await;
        let _live = create_for(&mut store, &user, &live_id);
        // Still before the old entry's timeout: nothing goes
        let _probe = create_for(&mut store, &user, &new_id);
        assert!(store.contains_key(&old_id));

        tokio::time::advance(Duration::from_secs(31)).await;
        let new = create_for(&mut store, &user, &new_id);

        assert!(!store.contains_key(&old_id));
        assert!(store.contains_key(&live_id));
        assert!(Arc::ptr_eq(&store.get(&new_id).unwrap(), &new));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_entry_s_holder_still_sees_its_outcome() {
        let mut store = AuthStateStore::without_request_recording();
        let user = test_user();
        let session_id = UserSessionId(Uuid::new_v4());

        let state = create_for(&mut store, &user, &session_id);
        tokio::time::advance(*TIMEOUT - Duration::from_secs(60)).await;
        let waiter = {
            let state = state.clone();
            tokio::spawn(async move { wait_for_auth_completion(&state).await })
        };
        tokio::task::yield_now().await;

        tokio::time::advance(Duration::from_secs(61)).await;
        let _other = create_for(&mut store, &user, &UserSessionId(Uuid::new_v4()));
        assert!(!store.contains_key(&session_id));

        state.lock().await.reject();
        assert!(matches!(waiter.await.unwrap(), AuthResult::Rejected));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_entry_s_state_is_freed_with_its_last_holder() {
        let mut store = AuthStateStore::without_request_recording();
        let user = test_user();
        let session_id = UserSessionId(Uuid::new_v4());

        let state = create_for(&mut store, &user, &session_id);
        let watched = Arc::downgrade(&state);
        tokio::time::advance(*TIMEOUT).await;
        let _other = create_for(&mut store, &user, &UserSessionId(Uuid::new_v4()));
        assert!(!store.contains_key(&session_id));

        // The store no longer keeps the state alive: it goes with the last
        // handle outside it
        assert!(watched.upgrade().is_some());
        drop(state);
        assert!(watched.upgrade().is_none());
    }

    // Neither the cleanup loop nor `create` runs between the two reads: the
    // entry is still stored, and only its age decides
    #[tokio::test(start_paused = true)]
    async fn an_entry_past_its_timeout_reads_as_absent() {
        let mut store = AuthStateStore::without_request_recording();
        let user = test_user();
        let session_id = UserSessionId(Uuid::new_v4());

        let state = create_for(&mut store, &user, &session_id);

        tokio::time::advance(*TIMEOUT - Duration::from_secs(1)).await;
        assert!(Arc::ptr_eq(&store.get(&session_id).unwrap(), &state));
        assert!(store.contains_key(&session_id));

        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(store.get(&session_id).is_none());
        assert!(!store.contains_key(&session_id));
        assert_eq!(store.store.len(), 1, "the read must not depend on deletion");
    }

    #[tokio::test(start_paused = true)]
    async fn the_deletion_paths_still_drop_entries() {
        let mut store = AuthStateStore::without_request_recording();
        let user = test_user();
        let expired_same = UserSessionId(Uuid::new_v4());
        let vacuumed = UserSessionId(Uuid::new_v4());
        let removed = UserSessionId(Uuid::new_v4());
        let live_same = UserSessionId(Uuid::new_v4());

        let expired_state = create_for(&mut store, &user, &expired_same);
        let _ = create_for(&mut store, &user, &vacuumed);
        tokio::time::advance(*TIMEOUT - Duration::from_secs(1)).await;
        let _ = create_for(&mut store, &user, &removed);
        let live_state = create_for(&mut store, &user, &live_same);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(store.store.len(), 4);

        store.remove(&removed);
        store.remove_if_same(&live_same, &live_state);
        // Read as absent, but still deleted when it is the same state
        store.remove_if_same(&expired_same, &expired_state);
        assert_eq!(store.store.len(), 1);

        store.vacuum();
        assert!(store.store.is_empty());
    }

    #[tokio::test]
    async fn wait_returns_immediately_when_already_terminal() {
        let state = interactive_state();
        state.lock().await.reject();
        assert!(matches!(
            wait_for_auth_completion(&state).await,
            AuthResult::Rejected
        ));
    }

    #[tokio::test]
    async fn wait_resolves_on_approval() {
        let state = interactive_state();
        let waiter = {
            let state = state.clone();
            tokio::spawn(async move { wait_for_auth_completion(&state).await })
        };
        tokio::task::yield_now().await;
        let _ = state.lock().await.add_web_user_approval();
        assert!(matches!(waiter.await.unwrap(), AuthResult::Accepted { .. }));
    }

    #[tokio::test]
    async fn wait_resolves_on_rejection() {
        let state = interactive_state();
        let waiter = {
            let state = state.clone();
            tokio::spawn(async move { wait_for_auth_completion(&state).await })
        };
        tokio::task::yield_now().await;
        state.lock().await.reject();
        assert!(matches!(waiter.await.unwrap(), AuthResult::Rejected));
    }

    #[tokio::test]
    async fn wait_times_out_to_rejected() {
        let state = interactive_state();
        assert!(matches!(
            wait_for_auth_completion_within(&state, Duration::from_millis(50)).await,
            AuthResult::Rejected
        ));
    }

    #[test]
    fn ip_allowed_no_restriction() {
        let ip: IpAddr = "10.0.0.5".parse().unwrap();
        assert!(check_ip_allowed(None, Some(ip), "user").is_ok());
    }

    #[test]
    fn ip_allowed_no_remote_ip() {
        let range = Some(vec![IpNet::from_str("10.0.0.0/8").unwrap().into()]);
        assert!(check_ip_allowed(range.as_ref(), None, "user").is_ok());
    }

    #[test]
    fn ip_allowed_within_range() {
        let range = Some(vec![IpNet::from_str("192.168.1.0/24").unwrap().into()]);
        let ip: IpAddr = "192.168.1.42".parse().unwrap();
        assert!(check_ip_allowed(range.as_ref(), Some(ip), "user").is_ok());
    }

    #[test]
    fn ip_denied_outside_range() {
        let range = Some(vec![IpNet::from_str("192.168.1.0/24").unwrap().into()]);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let err = check_ip_allowed(range.as_ref(), Some(ip), "testuser").unwrap_err();
        assert!(
            matches!(err, WarpgateError::IpAddrNotAllowed(addr, user) if addr == "10.0.0.1" && user == "testuser")
        );
    }

    #[test]
    fn ip_allowed_empty_ranges_treated_as_no_restriction() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(check_ip_allowed(Some(&vec![]), Some(ip), "user").is_ok());
    }

    #[test]
    fn ipv4_mapped_ipv6_matches_ipv4_range() {
        let range = Some(vec![IpNet::from_str("192.168.1.0/24").unwrap().into()]);
        // ::ffff:192.168.1.42 is the IPv4-mapped IPv6 form of 192.168.1.42
        let ip: IpAddr = "::ffff:192.168.1.42".parse().unwrap();
        assert!(check_ip_allowed(range.as_ref(), Some(ip), "user").is_ok());
    }

    #[test]
    fn ipv4_mapped_ipv6_denied_outside_ipv4_range() {
        let range = Some(vec![IpNet::from_str("192.168.1.0/24").unwrap().into()]);
        let ip: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert!(check_ip_allowed(range.as_ref(), Some(ip), "user").is_err());
    }
}
