use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, EntityTrait, JoinType, PaginatorTrait, QueryFilter,
    QuerySelect, RelationTrait,
};
use time::OffsetDateTime;
use tokio::sync::{Mutex, broadcast};
use tracing::warn;
use uuid::Uuid;
use warpgate_common::auth::{AuthResult, AuthState, CredentialKind};
use warpgate_common::helpers::net::PreAuth;
use warpgate_common::{
    GlobalParams, PostQuantumPolicy, PostQuantumService, Protocol, Secret, TargetId, UserId,
    UserSessionId, WarpgateConfig, WarpgateError,
};
use warpgate_db_entities::Parameters::MfaEnforcement;
use warpgate_db_entities::{
    OtpCredential, Parameters, SsoCredential, TargetSession, Ticket, TicketRequest, UserSession,
    begin_write,
};
use warpgate_tls::{HandshakeFuture, TlsCryptoLevel};

use crate::auth_state_store::ApprovalRequestSink;
use crate::cluster::{Cluster, ClusterNotification, REAP_INTERVAL};
use crate::command_access::AnyCommandUse;
use crate::db::connect_to_db_and_migrate;
use crate::helpers::i64_seconds_to_duration;
use crate::login_protection::LoginProtectionService;
use crate::rate_limiting::RateLimiterRegistry;
use crate::recordings::SessionRecordings;
use crate::resources::AdmittedSessions;
use crate::{
    AuthStateStore, CachedParameter, ConfigProvider, ConfigProviderEnum, DatabaseConfigProvider,
    ListenerStatusRegistry, SecretBackendRegistry, SessionsFilter, State, background_tasks,
};

#[derive(Clone)]
pub struct Services {
    pub db: DatabaseConnection,
    pub recordings: Arc<SessionRecordings>,
    pub config: Arc<Mutex<WarpgateConfig>>,
    pub cluster: Arc<Cluster>,
    pub state: Arc<Mutex<State>>,
    pub config_provider: Arc<ConfigProviderEnum>,
    pub auth_state_store: Arc<Mutex<AuthStateStore>>,
    pub admin_token: Arc<Option<Secret<String>>>,
    pub rate_limiter_registry: Arc<Mutex<RateLimiterRegistry>>,
    pub login_protection: Arc<LoginProtectionService>,
    pub global_params: Arc<GlobalParams>,
    pub listener_status: ListenerStatusRegistry,
    pub secret_backends: Arc<SecretBackendRegistry>,
    pub(crate) post_quantum_policy: Arc<CachedParameter<PostQuantumPolicy>>,
}

/// How often a node picks up self approvals decided elsewhere. One query per
/// node, so the interval is set by how long a user should wait after clicking.
const APPROVAL_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Session changes arrive in bursts (a scan opening connections, a mass
/// close); everything within this window becomes one cluster notification.
const SESSION_CHANGE_COALESCE_WINDOW: Duration = Duration::from_millis(100);

const TICKET_EXPIRY_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// At most this long passes between a request reaching the pending limit
/// and its automatic denial
const REQUEST_EXPIRY_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

impl Services {
    pub async fn close_sessions(&self, scope: SessionsFilter) -> Result<(), WarpgateError> {
        scope.revoke(&self.db).await?;
        self.close_everywhere(&scope).await;
        Ok(())
    }

    /// Closes the live handles of already-ended sessions on every node.
    async fn close_everywhere(&self, scope: &SessionsFilter) {
        State::close_local_sessions(&self.state, scope).await;
        self.cluster.close_sessions_on_peers(scope).await;
    }

    /// Joins the cluster and starts the reaper.
    pub async fn start_cluster(&self) -> Result<(), WarpgateError> {
        self.cluster.start().await?;
        let services = self.clone();
        tokio::spawn(async move {
            background_tasks::keep(background_tasks::NODE_REAPER, "node reaper", || {
                let services = services.clone();
                async move {
                    let mut interval = tokio::time::interval(REAP_INTERVAL);
                    loop {
                        interval.tick().await;
                        match crate::cluster::reap(&services.db).await {
                            Ok(ids) if !ids.is_empty() => {
                                services
                                    .close_everywhere(&SessionsFilter::Sessions { ids })
                                    .await;
                            }
                            Ok(_) => {}
                            Err(error) => warn!(%error, "Node reaper failed"),
                        }
                    }
                }
            })
            .await;
        });
        Ok(())
    }

    /// Closes the user's open sessions that came in through one of
    /// `protocols`, on every node: used when they become disabled for them.
    pub async fn close_user_sessions_through(
        &self,
        user_id: UserId,
        protocols: &[Protocol],
    ) -> Result<(), WarpgateError> {
        let ids = crate::user_sessions::open_ids_through(&self.db, user_id, protocols).await?;
        if ids.is_empty() {
            return Ok(());
        }
        self.close_sessions(SessionsFilter::Sessions { ids }).await
    }

    pub async fn close_admitted_sessions(
        &self,
        sessions: AdmittedSessions,
    ) -> Result<(), WarpgateError> {
        if sessions.0.is_empty() {
            return Ok(());
        }
        self.close_sessions(SessionsFilter::Sessions { ids: sessions.0 })
            .await
    }

    pub async fn delete_ticket_closing_sessions(
        &self,
        ticket_id: Uuid,
    ) -> Result<(), WarpgateError> {
        let admitted = TargetSession::open_user_sessions_admitted_by_tickets(
            &self.db,
            Ticket::Column::Id.eq(ticket_id),
        )
        .await?;

        let txn = begin_write(&self.db).await?;
        TicketRequest::Entity::delete_many()
            .filter(TicketRequest::Column::TicketId.eq(Some(ticket_id)))
            .exec(&txn)
            .await?;
        Ticket::Entity::delete_by_id(ticket_id).exec(&txn).await?;
        txn.commit().await?;

        self.close_admitted_sessions(AdmittedSessions(admitted))
            .await
    }

    pub async fn close_sessions_of_expired_tickets(&self) -> Result<(), WarpgateError> {
        let ids = TargetSession::open_user_sessions_admitted_by_tickets(
            &self.db,
            Ticket::Column::Expiry.lt(OffsetDateTime::now_utc()),
        )
        .await?;
        self.close_admitted_sessions(AdmittedSessions(ids)).await
    }

    /// Close sessions whose role-based access has ended: their user no longer
    /// holds an active role assignment (not expired, not revoked) that grants
    /// the target. Includes sessions admitted by tickets that require role
    /// access; other ticket sessions are left to the ticket sweep.
    pub async fn close_sessions_without_role_access(&self) -> Result<(), WarpgateError> {
        self.close_sessions_without_role_access_of(None).await
    }

    /// [`Self::close_sessions_without_role_access`], for the sessions of one
    /// user only when `user` is given
    pub async fn close_sessions_without_role_access_of(
        &self,
        user: Option<UserId>,
    ) -> Result<(), WarpgateError> {
        let mut open = TargetSession::Entity::find()
            .join(
                JoinType::InnerJoin,
                TargetSession::Relation::UserSession.def(),
            )
            .join(JoinType::LeftJoin, TargetSession::Relation::Ticket.def())
            .filter(TargetSession::Column::Ended.is_null());
        if let Some(user) = user {
            open = open.filter(UserSession::Column::UserId.eq(user));
        }
        let open: Vec<(UserSessionId, TargetId, Option<UserId>)> = open
            .filter(
                Condition::any()
                    .add(TargetSession::Column::TicketId.is_null())
                    .add(Ticket::Column::Origin.eq(Ticket::TicketOrigin::RoleAccess)),
            )
            .select_only()
            .column(TargetSession::Column::UserSessionId)
            .column(TargetSession::Column::TargetId)
            .column(UserSession::Column::UserId)
            .into_tuple()
            .all(&self.db)
            .await?;
        let mut allowed: HashMap<UserId, HashSet<TargetId>> = HashMap::new();
        let mut lost: HashSet<UserSessionId> = HashSet::new();
        for (session, target, user) in open {
            // Sessions without a user (e.g. the admin token) are not role-admitted.
            let Some(user) = user else { continue };
            if lost.contains(&session) {
                continue;
            }
            let targets = match allowed.entry(user) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    entry.insert(self.config_provider.authorized_target_ids(user).await?)
                }
            };
            if !targets.contains(&target) {
                lost.insert(session);
            }
        }
        self.close_admitted_sessions(AdmittedSessions(lost.into_iter().collect()))
            .await
    }

    /// Closes the sessions on this node that used "any command" on a target
    /// where their user's roles no longer give it. A session that only ran
    /// registered commands is not affected: its requests are checked one by
    /// one.
    pub async fn close_sessions_without_any_command(&self) -> Result<(), WarpgateError> {
        let sessions: Vec<_> = self
            .state
            .lock()
            .await
            .user_sessions
            .iter()
            .map(|(id, state)| (*id, state.clone()))
            .collect();
        let mut held: HashMap<AnyCommandUse, bool> = HashMap::new();
        let mut lost = vec![];
        for (id, state) in sessions {
            let Some(used) = state.lock().await.any_command_use else {
                continue;
            };
            let still_held = match held.entry(used) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => *entry.insert(used.still_held(&self.db).await?),
            };
            if !still_held {
                lost.push(id);
            }
        }
        self.close_admitted_sessions(AdmittedSessions(lost)).await
    }

    pub async fn new(
        config: WarpgateConfig,
        admin_token: Option<String>,
        params: GlobalParams,
    ) -> Result<Self> {
        let db = connect_to_db_and_migrate(&config, &params).await?;
        let cluster = Arc::new(Cluster::new(db.clone(), config.store.http.listen.port()).await?);
        let recordings = Arc::new(SessionRecordings::new(db.clone(), &params, cluster.node_id));

        let config = Arc::new(Mutex::new(config));

        let post_quantum_policy = Arc::new(CachedParameter::new(db.clone(), |db| {
            Box::pin(Parameters::Entity::post_quantum_policy(db))
        }));
        let config_provider =
            Arc::new(DatabaseConfigProvider::new(&db, post_quantum_policy.clone()).into());

        let login_protection = Arc::new(LoginProtectionService::new(db.clone()).await?);

        let auth_state_store = Arc::new(Mutex::new(AuthStateStore::new(ApprovalRequestSink {
            db: db.clone(),
            cluster: cluster.clone(),
        })));

        tokio::spawn({
            let auth_state_store = auth_state_store.clone();
            let db = db.clone();
            async move {
                background_tasks::keep(
                    background_tasks::AUTH_CLEANUP,
                    "login state cleanup",
                    || {
                        let auth_state_store = auth_state_store.clone();
                        let db = db.clone();
                        async move {
                            loop {
                                auth_state_store.lock().await.vacuum();
                                // Approval requests are normally deleted by their
                                // resolver or their waiter; rows whose owning node
                                // died are aged out here.
                                if let Err(error) = crate::approvals::reap_stale(&db).await {
                                    warn!(
                                        "Failed to reap stale session approval requests: {error}"
                                    );
                                }
                                tokio::time::sleep(Duration::from_secs(60)).await;
                            }
                        }
                    },
                )
                .await;
            }
        });

        let rate_limiter_registry = RateLimiterRegistry::new(db.clone());
        rate_limiter_registry.refresh().await?;
        let rate_limiter_registry = Arc::new(Mutex::new(rate_limiter_registry));

        // Background cleanup task — always started; cleanup_expired() skips
        // work (and logs its own summary) when there is something to do, and
        // re-reads the enabled flag from the DB on each run.
        {
            let login_protection = login_protection.clone();
            tokio::spawn(async move {
                background_tasks::keep(
                    background_tasks::LOGIN_PROTECTION,
                    "login protection cleanup",
                    || {
                        let login_protection = login_protection.clone();
                        async move {
                            let mut interval = tokio::time::interval(Duration::from_secs(3600));
                            loop {
                                interval.tick().await;
                                if let Err(e) = login_protection.cleanup_expired().await {
                                    warn!("Login protection cleanup failed: {e}");
                                }
                            }
                        }
                    },
                )
                .await;
            });
        }

        let secret_backends = Arc::new(SecretBackendRegistry::new(db.clone()));

        // Before any session starts: its output is masked from the first byte
        crate::secret_masking::reload(&db).await?;
        crate::secret_masking::spawn_reloader(db.clone());

        let services = Self {
            db: db.clone(),
            recordings,
            config: config.clone(),
            state: State::new(
                &db,
                &rate_limiter_registry,
                cluster.node_id,
                post_quantum_policy.clone(),
            ),
            cluster,
            rate_limiter_registry,
            config_provider,
            auth_state_store,
            admin_token: Arc::new(admin_token.map(Secret::new)),
            login_protection,
            global_params: Arc::new(params),
            listener_status: Arc::default(),
            secret_backends,
            post_quantum_policy,
        };

        {
            // Subscribed before the first run starts; a run started again by
            // an administrator subscribes anew
            let first = std::sync::Mutex::new(Some(services.state.lock().await.subscribe()));
            // Weak, so this task does not keep the session state alive
            let state = Arc::downgrade(&services.state);
            let cluster = services.cluster.clone();
            tokio::spawn(async move {
                background_tasks::keep(
                    background_tasks::SESSION_CHANGES,
                    "session change notices",
                    || {
                        let first = first.lock().ok().and_then(|mut first| first.take());
                        let state = state.clone();
                        let cluster = cluster.clone();
                        async move {
                            let mut rx = match first {
                                Some(rx) => rx,
                                None => match state.upgrade() {
                                    Some(state) => state.lock().await.subscribe(),
                                    None => return background_tasks::End::Done,
                                },
                            };
                            // A missed burst still means "changed" - one
                            // notification covers it
                            while let Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) =
                                rx.recv().await
                            {
                                tokio::time::sleep(SESSION_CHANGE_COALESCE_WINDOW).await;
                                while !matches!(
                                    rx.try_recv(),
                                    Err(broadcast::error::TryRecvError::Empty
                                        | broadcast::error::TryRecvError::Closed)
                                ) {}
                                cluster.notify_global(ClusterNotification::SessionsChanged);
                            }
                            // The session state is gone: it ends, as it did
                            // before it was kept
                            background_tasks::End::Done
                        }
                    },
                )
                .await;
            });
        }

        {
            let services = services.clone();
            tokio::spawn(async move {
                background_tasks::keep(
                    background_tasks::TICKET_EXPIRY,
                    "closing expired access",
                    || {
                        let services = services.clone();
                        async move {
                            let mut interval = tokio::time::interval(TICKET_EXPIRY_SWEEP_INTERVAL);
                            loop {
                                interval.tick().await;
                                if let Err(error) =
                                    services.close_sessions_of_expired_tickets().await
                                {
                                    warn!("Failed to close sessions of expired tickets: {error}");
                                }
                                if let Err(error) =
                                    services.close_sessions_without_role_access().await
                                {
                                    warn!("Failed to close sessions without role access: {error}");
                                }
                                if let Err(error) =
                                    services.close_sessions_without_any_command().await
                                {
                                    warn!("Failed to close sessions without any command: {error}");
                                }
                            }
                        }
                    },
                )
                .await;
            });
        }

        // Ticket requests left pending longer than the limit in force
        {
            let db = services.db.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(REQUEST_EXPIRY_SWEEP_INTERVAL);
                loop {
                    interval.tick().await;
                    if let Err(error) =
                        crate::ticket_requests::deny_expired_ticket_requests(&db).await
                    {
                        warn!("Failed to deny expired ticket requests: {error}");
                    }
                }
            });
        }

        // Asynchronously detect user approvals received by other nodes
        // and apply them to our AuthStates
        {
            let services = services.clone();
            tokio::spawn(async move {
                background_tasks::keep(
                    background_tasks::APPROVALS,
                    "approvals from other nodes",
                    || {
                        let services = services.clone();
                        async move {
                            let mut interval = tokio::time::interval(APPROVAL_SWEEP_INTERVAL);
                            loop {
                                interval.tick().await;
                                if let Err(error) = services.apply_decided_user_approvals().await {
                                    warn!("Failed to apply resolved session approvals: {error}");
                                }
                            }
                        }
                    },
                )
                .await;
            });
        }

        Ok(services)
    }

    /// The policy in force on this node. It is re-read from the database
    /// every few seconds, which applies a change on every node without a
    /// restart
    pub async fn post_quantum_policy(&self) -> Result<PostQuantumPolicy, WarpgateError> {
        self.post_quantum_policy.get().await
    }

    pub async fn service_crypto_level(
        &self,
        service: PostQuantumService,
    ) -> Result<TlsCryptoLevel, WarpgateError> {
        Ok(self.post_quantum_policy().await?.service_level(service))
    }

    /// A predicate for `protocol`'s listener. It is true while clients
    /// without a post-quantum key exchange must be refused, and an error
    /// while the policy is unknown. The listener evaluates it per connection
    pub fn post_quantum_required_for_clients(
        &self,
        protocol: Protocol,
    ) -> impl Fn() -> HandshakeFuture<bool> + Send + Sync + 'static {
        let policy = self.post_quantum_policy.clone();
        move || {
            let policy = policy.clone();
            Box::pin(async move {
                let policy = policy.get().await.map_err(std::io::Error::other)?;
                Ok(policy.clients.contains(protocol))
            })
        }
    }

    pub async fn admin_approval_timeout(&self) -> Result<Duration, WarpgateError> {
        crate::approvals::admin_approval_timeout(&self.db).await
    }

    pub async fn admin_approval_grace_period(&self) -> Result<Option<Duration>, WarpgateError> {
        Ok(Parameters::Entity::get(&self.db)
            .await?
            .admin_approval_grace_period_seconds
            .and_then(i64_seconds_to_duration))
    }

    /// Resolves the user/policy (without the store lock) and inserts a new
    /// [`AuthState`] under a brief store lock. This is the only sanctioned way
    /// to create an auth state, so the "no DB I/O while holding the store lock"
    /// invariant is enforced structurally rather than by convention.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_auth_state(
        &self,
        session_id: &UserSessionId,
        username: &str,
        protocol: Protocol,
        target_name: &str,
        supported_credential_types: &[CredentialKind],
        remote_ip: Option<IpAddr>,
        rate_limit_credential_type: Option<&str>,
    ) -> Result<Arc<Mutex<AuthState>>, WarpgateError> {
        let (user, policy) = AuthStateStore::resolve_user_and_policy(
            &self.config_provider,
            &self.login_protection,
            username,
            protocol,
            supported_credential_types,
            remote_ip,
            rate_limit_credential_type,
        )
        .await?;

        // The credential policy refuses such a login whatever is presented;
        // this records the attempt
        crate::auth_state_store::refused_at_entry_point(&user, protocol, "login", remote_ip);

        // Link user session to this node which is gonna hold the auth state
        UserSession::Entity::update_many()
            .col_expr(
                UserSession::Column::AuthStateNodeId,
                Expr::value(self.cluster.node_id),
            )
            .filter(UserSession::Column::Id.eq(*session_id))
            .exec(&self.db)
            .await?;

        let pre_auth = self.pre_auth(session_id).await;

        Ok(self.auth_state_store.lock().await.create(
            session_id,
            &user,
            protocol,
            target_name,
            policy,
            remote_ip,
            pre_auth,
        ))
    }

    /// The unauthenticated phase of a local connection-bound session
    pub(crate) async fn pre_auth(&self, session_id: &UserSessionId) -> Option<PreAuth> {
        let session = self
            .state
            .lock()
            .await
            .user_sessions
            .get(session_id)
            .cloned()?;
        session.lock().await.pre_auth().cloned()
    }

    async fn user_has_sso_credential(&self, user_id: UserId) -> Result<bool, WarpgateError> {
        Ok(SsoCredential::Entity::find()
            .filter(SsoCredential::Column::UserId.eq(user_id))
            .count(&self.db)
            .await?
            > 0)
    }

    async fn user_has_otp_credential(&self, user_id: UserId) -> Result<bool, WarpgateError> {
        Ok(OtpCredential::Entity::find()
            .filter(OtpCredential::Column::UserId.eq(user_id))
            .count(&self.db)
            .await?
            > 0)
    }

    /// User's SSO credential can override MFA enforcement if configured
    pub async fn effective_mfa_enforcement(
        &self,
        parameters: &Parameters::Model,
        user_id: UserId,
    ) -> Result<MfaEnforcement, WarpgateError> {
        let has_sso = self.user_has_sso_credential(user_id).await?;
        Ok(parameters.effective_mfa_enforcement_for_user(has_sso))
    }

    pub async fn mfa_required_factor(
        &self,
        parameters: &Parameters::Model,
        user_id: UserId,
        protocol: Protocol,
    ) -> Result<Option<CredentialKind>, WarpgateError> {
        if parameters.mfa_enforcement == MfaEnforcement::Off {
            // quick exit without querying for creds
            return Ok(None);
        }
        let has_sso = self.user_has_sso_credential(user_id).await?;
        let has_totp = self.user_has_otp_credential(user_id).await?;
        Ok(parameters.mfa_required_factor(protocol, has_sso, has_totp))
    }

    pub async fn mfa_setup_required(
        &self,
        parameters: &Parameters::Model,
        user_id: UserId,
    ) -> Result<bool, WarpgateError> {
        if self.effective_mfa_enforcement(parameters, user_id).await? == MfaEnforcement::Off {
            return Ok(false);
        }
        Ok(!self.user_has_otp_credential(user_id).await?)
    }

    /// Refuses a login whose auth state a connection still holds but which is
    /// no longer the session's current one in the store: past
    /// [`crate::TIMEOUT`], or already deleted. Returns whether it was refused.
    ///
    /// The state is rejected, so anything waiting on it sees the outcome, and
    /// the refusal is recorded with the authentication-failed event once per
    /// state: a state already rejected is not recorded again.
    ///
    /// Call it before a credential is evaluated on the held state and before
    /// the state is taken as accepted.
    pub async fn refuse_timed_out_login(&self, state_arc: &Arc<Mutex<AuthState>>) -> bool {
        let session_id = *state_arc.lock().await.session_id();
        if self
            .auth_state_store
            .lock()
            .await
            .is_current(&session_id, state_arc)
        {
            return false;
        }
        let mut state = state_arc.lock().await;
        if !matches!(state.verify(), AuthResult::Rejected) {
            state.reject();
            state.emit_authentication_failed_event(None, "login timed out");
        }
        true
    }

    /// Refuses the user's logins held on this node, for an account that was
    /// just disabled. Each state is rejected, so anything waiting on it sees
    /// the outcome, and dropped. One still in progress is recorded with the
    /// authentication-failed event. A login that another node holds is refused
    /// when it completes (see [`crate::WarpgateServerHandle::set_user_info`]).
    pub async fn refuse_logins_of_disabled_account(&self, user_id: UserId) {
        let held = self.auth_state_store.lock().await.all();
        for (session_id, state_arc) in held {
            {
                let mut state = state_arc.lock().await;
                if state.user_info().id != user_id {
                    continue;
                }
                match state.verify() {
                    AuthResult::Need(_) => {
                        state.reject();
                        state.emit_authentication_failed_event(None, "account disabled");
                    }
                    AuthResult::Accepted { .. } => state.reject(),
                    AuthResult::Rejected => {}
                }
            }
            self.auth_state_store
                .lock()
                .await
                .remove_if_same(&session_id, &state_arc);
        }
    }

    /// Configured web-approval caching window, or `None` if caching is disabled.
    pub async fn web_approval_grace_period(&self) -> Result<Option<Duration>, WarpgateError> {
        crate::approvals::web_approval_grace_period(&self.db).await
    }

    /// If a matching web approval is still within the grace period, satisfies the
    /// pending `WebUserApproval` requirement and logs an audit event.
    ///
    /// Only for the session's current auth state: a state past its timeout is
    /// refused instead (see [`Services::refuse_timed_out_login`]).
    pub async fn try_web_approval_bypass(
        &self,
        state_arc: &Arc<Mutex<AuthState>>,
    ) -> Result<bool, WarpgateError> {
        if self.refuse_timed_out_login(state_arc).await {
            return Ok(false);
        }
        crate::approvals::try_web_approval_bypass(&self.db, &self.cluster, state_arc).await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use sea_orm::ActiveModelTrait;
    use sea_orm::ActiveValue::Set;
    use warpgate_common::auth::{AuthStateUserInfo, CredentialPolicy, CredentialPolicyResponse};
    use warpgate_common::{LoginRefusal, User};
    use warpgate_db_entities as e;

    use super::*;
    use crate::{SessionHandle, UserSessionStateInit, WarpgateServerHandle};

    struct NoHandle;

    impl SessionHandle for NoHandle {
        fn close(&mut self) {}
    }

    struct NeedsPassword;

    impl CredentialPolicy for NeedsPassword {
        fn is_sufficient(
            &self,
            _protocol: Protocol,
            _valid_credentials: &HashSet<CredentialKind>,
        ) -> CredentialPolicyResponse {
            CredentialPolicyResponse::Need([CredentialKind::Password].into_iter().collect())
        }
    }

    async fn user(db: &DatabaseConnection, username: &str) -> User {
        e::User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(username.into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap()
        .try_into()
        .unwrap()
    }

    async fn set_disabled(db: &DatabaseConnection, user: &User) {
        e::User::ActiveModel {
            id: Set(user.id),
            disabled: Set(true),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
    }

    async fn session(services: &Services) -> Arc<Mutex<WarpgateServerHandle>> {
        State::register_node_local_user_session(
            &services.state,
            Protocol::Ssh,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(NoHandle),
            },
        )
        .await
        .unwrap()
    }

    async fn is_open(services: &Services, id: UserSessionId) -> bool {
        UserSession::Entity::find_by_id(id)
            .one(&services.db)
            .await
            .unwrap()
            .unwrap()
            .ended
            .is_none()
    }

    #[tokio::test]
    async fn a_login_completing_for_a_disabled_account_is_refused() {
        let db = crate::resources::tests::db().await;
        let services = crate::approvals::tests::delivery::test_services(&db).await;
        let alice = user(&db, "alice").await;
        let info = AuthStateUserInfo::from(&alice);
        let earlier = session(&services).await;
        let earlier = earlier.lock().await;
        earlier.set_user_info(info.clone()).await.unwrap();

        set_disabled(&db, &alice).await;

        // A new session, and one the user already had
        let new = session(&services).await;
        let new = new.lock().await;
        for handle in [&*new, &*earlier] {
            assert!(matches!(
                handle.set_user_info(info.clone()).await,
                Err(WarpgateError::LoginRefused(LoginRefusal::AccountDisabled))
            ));
            assert!(!is_open(&services, handle.user_session_id()).await);
        }
        assert!(new.user_session_state().lock().await.user_info.is_none());

        // Other accounts are let in
        let bob = user(&db, "bob").await;
        let bobs = session(&services).await;
        let bobs = bobs.lock().await;
        bobs.set_user_info((&bob).into()).await.unwrap();
        assert!(is_open(&services, bobs.user_session_id()).await);
    }

    #[tokio::test]
    async fn logins_in_progress_of_a_disabled_account_are_dropped() {
        let db = crate::resources::tests::db().await;
        let services = crate::approvals::tests::delivery::test_services(&db).await;
        let alice = user(&db, "alice").await;
        let bob = user(&db, "bob").await;
        let start = async |user: &User| {
            let id = UserSessionId(Uuid::new_v4());
            let state = services.auth_state_store.lock().await.create(
                &id,
                user,
                Protocol::Ssh,
                "target",
                Box::new(NeedsPassword),
                None,
                None,
            );
            (id, state)
        };
        let (alices_id, alices) = start(&alice).await;
        let (bobs_id, bobs) = start(&bob).await;

        services.refuse_logins_of_disabled_account(alice.id).await;

        assert!(matches!(alices.lock().await.verify(), AuthResult::Rejected));
        assert!(matches!(bobs.lock().await.verify(), AuthResult::Need(_)));
        let store = services.auth_state_store.lock().await;
        assert!(!store.contains_key(&alices_id));
        assert!(store.contains_key(&bobs_id));
    }
}
