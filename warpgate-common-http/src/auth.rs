use std::ops::Deref;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use poem::Request;
use poem::http::uri::{Authority, Scheme};
use poem::session::Session;
use serde::{Deserialize, Serialize};
use tokio::sync::OnceCell;
use uuid::Uuid;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::{Protocol, TargetId, UserId, WarpgateError};
use warpgate_core::AuthorizedIdentity;
use warpgate_db_entities::Parameters;

use crate::logging::raw_remote_ip;
use crate::request::{trusted_client_ip, trusted_host_header, trusted_proto};

/// Used to enforce the re-authentication policy (web_auth_max_age_seconds)
const AUTH_TIME_SESSION_KEY: &str = "auth_time";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn stamp_session_auth_time(session: &Session) {
    session.set(AUTH_TIME_SESSION_KEY, now_unix());
}

/// Checks web_auth_max_age_seconds policy
/// For sensitive endpoints (Web SSH start, ticket creation)
pub async fn web_reauth_required(
    ctx: &AuthenticatedRequestContext,
    session: &Session,
) -> Result<bool, WarpgateError> {
    let Some(max_age) = ctx.parameters().await?.web_auth_max_age_seconds else {
        return Ok(false);
    };

    Ok(login_too_old(
        &ctx.auth,
        session.get::<u64>(AUTH_TIME_SESSION_KEY),
        now_unix(),
        max_age.cast_unsigned(),
    ))
}

fn login_too_old(
    auth: &RequestAuthorization,
    auth_time: Option<u64>,
    now: u64,
    max_age: u64,
) -> bool {
    match auth {
        RequestAuthorization::Session(SessionAuthorization::User { .. }) => {
            auth_time.is_none_or(|auth_time| now.saturating_sub(auth_time) >= max_age)
        }
        // token has no session age and always fails
        RequestAuthorization::UserToken { .. } | RequestAuthorization::AgentToken { .. } => true,
        RequestAuthorization::Session(SessionAuthorization::Ticket { .. })
        | RequestAuthorization::AdminToken
        | RequestAuthorization::ClusterPeer => false,
    }
}

/// Bounds of `web_approval_login_max_age_seconds`, also enforced by the admin
/// API; a stored value outside them is clamped
pub const APPROVAL_LOGIN_MAX_AGE_RANGE: std::ops::RangeInclusive<u64> = 60..=86_400;

/// Whether the caller's web login is too old to approve one of their own
/// logins (`web_approval_login_max_age_seconds`). Only deciding is gated, and
/// only approving: rejecting stays possible with any login.
pub async fn web_approval_reauth_required(
    ctx: &AuthenticatedRequestContext,
    session: &Session,
) -> Result<bool, WarpgateError> {
    let max_age = ctx
        .parameters()
        .await?
        .web_approval_login_max_age_seconds
        .cast_unsigned();

    Ok(approval_login_too_old(
        &ctx.auth,
        session.get::<u64>(AUTH_TIME_SESSION_KEY),
        now_unix(),
        max_age,
    ))
}

/// Unlike [`login_too_old`], only a user's own cookie session can be recent
/// enough: a token, a ticket, the admin token and a cluster peer never are.
fn approval_login_too_old(
    auth: &RequestAuthorization,
    auth_time: Option<u64>,
    now: u64,
    max_age: u64,
) -> bool {
    let max_age = max_age.clamp(
        *APPROVAL_LOGIN_MAX_AGE_RANGE.start(),
        *APPROVAL_LOGIN_MAX_AGE_RANGE.end(),
    );
    match auth {
        RequestAuthorization::Session(SessionAuthorization::User { .. }) => {
            auth_time.is_none_or(|auth_time| now.saturating_sub(auth_time) >= max_age)
        }
        RequestAuthorization::Session(SessionAuthorization::Ticket { .. })
        | RequestAuthorization::UserToken { .. }
        | RequestAuthorization::AgentToken { .. }
        | RequestAuthorization::AdminToken
        | RequestAuthorization::ClusterPeer => true,
    }
}

/// Represents the source of authentication of a session
#[derive(Clone, Serialize, Deserialize, Debug)]
pub enum SessionAuthorization {
    User {
        user_id: UserId,
        username: String,
    },
    Ticket {
        user_id: UserId,
        username: String,
        /// The row the ticket was issued for. Pinned by id so a rename — or a
        /// new target claiming the old name — can't redirect the session.
        target_id: TargetId,
        #[serde(default)]
        ticket_id: Option<Uuid>,
    },
}

impl SessionAuthorization {
    pub const fn username(&self) -> &String {
        match self {
            Self::User { username, .. } | Self::Ticket { username, .. } => username,
        }
    }

    pub const fn user_id(&self) -> UserId {
        match self {
            Self::User { user_id, .. } | Self::Ticket { user_id, .. } => *user_id,
        }
    }
}

/// Represents the source of authentication in a request
#[derive(Clone, Serialize, Deserialize, Debug)]
pub enum RequestAuthorization {
    Session(SessionAuthorization),
    UserToken {
        user_id: UserId,
        username: String,
    },
    AdminToken,
    /// Auth between cluster peers
    ClusterPeer,
    /// An agent credential. Never a full user: it reaches only the endpoints
    /// in `warpgate_common::agent_policy::agent_endpoint`.
    AgentToken {
        user_id: UserId,
        username: String,
        credential_id: Uuid,
    },
}

#[derive(Clone)]
pub struct UnauthenticatedRequestContext {
    services: warpgate_core::Services,
    should_trust_x_forwarded: bool,
    /// Request-scoped cache of the global parameters row, loaded at most once
    /// per request on first access. The base context injected at startup is
    /// shared across requests, so [`Self::for_request`] gives each request its
    /// own empty cell to keep the snapshot request-scoped.
    parameters: Arc<OnceCell<Parameters::Model>>,
}

/// Provided to API handlers as Data<>
impl UnauthenticatedRequestContext {
    pub async fn new(services: warpgate_core::Services) -> Self {
        let should_trust_x_forwarded = services
            .config
            .lock()
            .await
            .store
            .http
            .trust_x_forwarded_headers;
        Self {
            services,
            should_trust_x_forwarded,
            parameters: Arc::new(OnceCell::new()),
        }
    }

    /// A copy for a single request, with a fresh empty parameter cache.
    #[must_use]
    pub fn for_request(&self) -> Self {
        Self {
            services: self.services.clone(),
            should_trust_x_forwarded: self.should_trust_x_forwarded,
            parameters: Arc::new(OnceCell::new()),
        }
    }

    pub const fn services(&self) -> &warpgate_core::Services {
        &self.services
    }

    /// The global parameters, cached for the duration of the request. Prefer
    /// this over `Parameters::Entity::get` in request handlers so a request
    /// reads the row at most once.
    pub async fn parameters(&self) -> Result<&Parameters::Model, WarpgateError> {
        self.parameters
            .get_or_try_init(|| async {
                Parameters::Entity::get(&self.services.db)
                    .await
                    .map_err(WarpgateError::from)
            })
            .await
    }

    pub fn to_authenticated(&self, auth: RequestAuthorization) -> AuthenticatedRequestContext {
        AuthenticatedRequestContext {
            auth,
            inner: self.clone(),
        }
    }

    /// Returns the trusted full Host header value (including port if present),
    /// preferring X-Forwarded-Host if trust_x_forwarded_headers is enabled in config.
    fn parse_host_authority(host_header: &str) -> Option<Authority> {
        host_header.parse::<Authority>().ok()
    }

    pub fn trusted_host_header(&self, req: &Request) -> Option<String> {
        trusted_host_header(self.should_trust_x_forwarded, req)
    }

    pub fn trusted_client_ip(&self, req: &Request) -> Option<String> {
        trusted_client_ip(req, raw_remote_ip(req), self.should_trust_x_forwarded)
    }

    /// Returns the trusted hostname only (port stripped),
    /// preferring X-Forwarded-Host if trust_x_forwarded_headers is enabled in config.
    pub fn trusted_hostname(&self, req: &Request) -> Option<String> {
        let host_header = self.trusted_host_header(req)?;
        Self::parse_host_authority(&host_header).map(|authority| authority.host().to_string())
    }

    /// Returns the trusted port only,
    /// preferring X-Forwarded-Host if trust_x_forwarded_headers is enabled in config.
    pub fn trusted_port(&self, req: &Request) -> Option<u16> {
        let host_header = self.trusted_host_header(req)?;
        Self::parse_host_authority(&host_header).and_then(|authority| authority.port_u16())
    }

    /// Returns the trusted protocol scheme for the request, preferring X-Forwarded-Proto
    /// if trust_x_forwarded_headers is enabled in config.
    pub fn trusted_proto(&self, req: &Request) -> Scheme {
        trusted_proto(self.should_trust_x_forwarded, req)
    }
}

#[derive(Clone)]
/// Provided to API handlers as Data<> when a request is authenticated
pub struct AuthenticatedRequestContext {
    pub auth: RequestAuthorization,
    inner: UnauthenticatedRequestContext,
}

impl Deref for AuthenticatedRequestContext {
    type Target = UnauthenticatedRequestContext;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

/// Proof that the caller is acting as a full user and not a ticket
/// Created only by RequestAuthorization::as_full_user
/// (compile time enforcement)
#[derive(Debug, Clone)]
pub struct FullUserAuthorization(AuthStateUserInfo);

impl FullUserAuthorization {
    pub const fn user_id(&self) -> UserId {
        self.0.id
    }

    pub fn username(&self) -> &str {
        &self.0.username
    }

    pub fn identity(&self, protocol: Protocol) -> AuthorizedIdentity {
        AuthorizedIdentity::for_authenticated_session(self.0.clone(), protocol)
    }
}

impl RequestAuthorization {
    pub const fn is_cluster_peer(&self) -> bool {
        matches!(self, Self::ClusterPeer)
    }

    pub const fn is_session(&self) -> bool {
        matches!(self, Self::Session(_))
    }

    /// Returns a username if one is present (admin token has none)
    pub const fn username(&self) -> Option<&String> {
        match self {
            Self::Session(auth) => Some(auth.username()),
            Self::UserToken { username, .. } | Self::AgentToken { username, .. } => Some(username),
            Self::AdminToken | Self::ClusterPeer => None,
        }
    }

    /// Returns a user ID if present in the authorization context or nil UUID
    pub const fn user_id(&self) -> UserId {
        match self {
            Self::Session(auth) => auth.user_id(),
            Self::UserToken { user_id, .. } | Self::AgentToken { user_id, .. } => *user_id,
            Self::AdminToken | Self::ClusterPeer => UserId(Uuid::nil()),
        }
    }

    /// Ticket requests cannot grant access to user-scoped functions such as cred management.
    /// Type safety chokepoint - only this produces [FullUserAuthorization]
    pub fn as_full_user(&self) -> Option<FullUserAuthorization> {
        match self {
            Self::Session(SessionAuthorization::User { user_id, username })
            | Self::UserToken { user_id, username } => {
                Some(FullUserAuthorization(AuthStateUserInfo {
                    id: *user_id,
                    username: username.clone(),
                }))
            }
            Self::Session(SessionAuthorization::Ticket { .. })
            | Self::AdminToken
            | Self::ClusterPeer
            | Self::AgentToken { .. } => None,
        }
    }

    pub const fn is_agent(&self) -> bool {
        matches!(self, Self::AgentToken { .. })
    }
}

/// Whether `host` is `localhost` or a loopback IP literal (for development/testing
/// scenarios). Parsed rather than prefix-matched: `127.example.org` is a DNS name
/// anyone can register.
pub fn is_localhost_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    #[test]
    fn localhost_hosts_are_loopback_only() {
        use super::is_localhost_host;
        for host in [
            "localhost",
            "LocalHost",
            "127.0.0.1",
            "127.1.2.3",
            "[::1]",
            "::1",
        ] {
            assert!(is_localhost_host(host), "{host}");
        }
        for host in [
            "127.example.org",
            "127.0.0.1.nip.io",
            "localhost.example.org",
            "10.0.0.1",
            "[::2]",
        ] {
            assert!(!is_localhost_host(host), "{host}");
        }
    }

    use uuid::Uuid;
    use warpgate_common::{TargetId, UserId};

    use super::{
        RequestAuthorization, SessionAuthorization, approval_login_too_old, login_too_old,
    };

    fn ticket() -> RequestAuthorization {
        RequestAuthorization::Session(SessionAuthorization::Ticket {
            user_id: UserId(Uuid::nil()),
            username: "alice".into(),
            target_id: TargetId(Uuid::nil()),
            ticket_id: None,
        })
    }

    fn user_session() -> RequestAuthorization {
        RequestAuthorization::Session(SessionAuthorization::User {
            user_id: UserId(Uuid::nil()),
            username: "alice".into(),
        })
    }

    fn user_token() -> RequestAuthorization {
        RequestAuthorization::UserToken {
            user_id: UserId(Uuid::nil()),
            username: "alice".into(),
        }
    }

    fn agent_token() -> RequestAuthorization {
        RequestAuthorization::AgentToken {
            user_id: UserId(Uuid::nil()),
            username: "agent-ci".into(),
            credential_id: Uuid::nil(),
        }
    }

    #[test]
    fn an_agent_credential_is_never_a_full_user() {
        // Every user-scoped and admin endpoint resolves its caller through
        // `as_full_user`; an agent must never pass it.
        assert!(agent_token().as_full_user().is_none());
        assert!(!agent_token().is_session());
        assert!(agent_token().is_agent());
        assert!(!user_token().is_agent());
        assert!(!user_session().is_agent());
        assert!(login_too_old(&agent_token(), Some(100), 100, 3600));
    }

    #[test]
    fn only_full_accounts_are_full_users() {
        // A ticket is scoped to a single target: it must never resolve to a
        // full account, or credential/token/admin endpoints would be reachable
        // with it.
        assert!(ticket().as_full_user().is_none());

        assert!(user_session().as_full_user().is_some());
        assert!(user_token().as_full_user().is_some());

        // Machine tokens carry no user identity.
        assert!(RequestAuthorization::AdminToken.as_full_user().is_none());
        assert!(RequestAuthorization::ClusterPeer.as_full_user().is_none());
    }

    #[test]
    fn only_cookie_sessions_are_sessions() {
        assert!(user_session().is_session());
        assert!(ticket().is_session());
        assert!(!user_token().is_session());
        assert!(!RequestAuthorization::AdminToken.is_session());
        assert!(!RequestAuthorization::ClusterPeer.is_session());
    }

    #[test]
    fn login_age_policy() {
        assert!(!login_too_old(&user_session(), Some(100), 200, 3600));
        assert!(login_too_old(&user_session(), Some(100), 3700, 3600));
        assert!(login_too_old(&user_session(), None, 100, 3600));

        // A token has no login time, so it can never satisfy the policy.
        assert!(login_too_old(&user_token(), Some(100), 100, 3600));

        // A ticket is exempt.
        assert!(!login_too_old(&ticket(), None, 100, 3600));
        assert!(!login_too_old(
            &RequestAuthorization::AdminToken,
            None,
            100,
            3600
        ));
        assert!(!login_too_old(
            &RequestAuthorization::ClusterPeer,
            None,
            100,
            3600
        ));
    }

    #[test]
    fn approval_needs_a_recent_login_of_the_user_themselves() {
        // Within the window, and from the moment it runs out
        assert!(!approval_login_too_old(
            &user_session(),
            Some(1000),
            1299,
            300
        ));
        assert!(approval_login_too_old(
            &user_session(),
            Some(1000),
            1300,
            300
        ));
        // A session that never recorded its login time
        assert!(approval_login_too_old(&user_session(), None, 1000, 300));
        // A login time in the future (clock moved back) counts as fresh
        assert!(!approval_login_too_old(
            &user_session(),
            Some(2000),
            1000,
            300
        ));

        // Nothing but the user's own login is ever recent enough
        for auth in [
            user_token(),
            agent_token(),
            ticket(),
            RequestAuthorization::AdminToken,
            RequestAuthorization::ClusterPeer,
        ] {
            assert!(
                approval_login_too_old(&auth, Some(1000), 1000, 86_400),
                "{auth:?}"
            );
            assert!(
                approval_login_too_old(&auth, None, 1000, 86_400),
                "{auth:?}"
            );
        }
    }

    #[test]
    fn approval_login_age_is_clamped_to_its_range() {
        // Below the minimum: one minute still counts
        assert!(!approval_login_too_old(
            &user_session(),
            Some(1000),
            1059,
            0
        ));
        assert!(approval_login_too_old(&user_session(), Some(1000), 1060, 0));
        // Above the maximum: a day is the longest
        assert!(!approval_login_too_old(
            &user_session(),
            Some(0),
            86_399,
            u64::MAX
        ));
        assert!(approval_login_too_old(
            &user_session(),
            Some(0),
            86_400,
            u64::MAX
        ));
    }
}
