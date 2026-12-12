//! Agent accounts: non-human identities that hold one kind of credential (an
//! agent credential, see [`AGENT_TOKEN_PREFIX`]) usable only on the agent API,
//! and reach targets only through tickets.

use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseConnection, EntityTrait, PaginatorTrait,
    QueryFilter, QuerySelect, Set,
};
use time::{Duration, OffsetDateTime};
use tracing::{error, warn};
use uuid::Uuid;
use warpgate_common::agent_policy::{
    AGENT_TOKEN_PREFIX, ExpiryRejection, MAX_LIVE_CREDENTIALS_PER_AGENT, check_credential_expiry,
};
use warpgate_common::helpers::hash::{generate_ticket_secret, hash_secret};
use warpgate_common::{Protocol, Secret, User, UserId, WarpgateError};
use warpgate_db_entities::{AgentCredential, User as UserEntity, begin_write};

use crate::auth_state_store::{normalize_ip, refused_for_disabled_account, vet_credential_bearer};
use crate::logging::AuditEvent;
use crate::login_protection::LoginProtectionService;

/// Last-use bookkeeping is written at most this often per credential (and on
/// every change of source address), so polling does not write on each call.
const LAST_USED_RESOLUTION: Duration = Duration::seconds(60);

const MAX_LABEL_CHARS: usize = 255;

/// An agent that presented a valid credential from an allowed address.
#[derive(Clone, Debug)]
pub struct AuthenticatedAgent {
    pub user: User,
    pub credential_id: Uuid,
    pub credential_label: String,
    /// `None`: the credential does not expire.
    pub credential_expiry: Option<OffsetDateTime>,
}

/// Whether the account is an agent. A missing account is not one.
pub async fn is_agent(db: &DatabaseConnection, user_id: UserId) -> Result<bool, WarpgateError> {
    Ok(UserEntity::Entity::find_by_id(user_id)
        .one(db)
        .await?
        .is_some_and(|user| user.is_agent))
}

/// Refuses an operation on an agent account with a 400 that says why.
pub async fn refuse_for_agent(
    db: &DatabaseConnection,
    user_id: UserId,
    what: &str,
) -> Result<(), WarpgateError> {
    if is_agent(db, user_id).await? {
        return Err(WarpgateError::InvalidRequest(format!(
            "{what} is not available for agent accounts"
        )));
    }
    Ok(())
}

/// Parses and normalises a source allow-list. `None` = unrestricted.
pub fn parse_source_ranges(ranges: Option<&[String]>) -> Result<Option<Vec<IpNet>>, String> {
    let Some(ranges) = ranges else {
        return Ok(None);
    };
    if ranges.is_empty() {
        return Err("allowed_source_ranges must be omitted or list at least one network".into());
    }
    ranges
        .iter()
        .map(|range| {
            IpNet::from_str(range.trim())
                .map(|net| net.trunc())
                .map_err(|_| format!("not a valid IP network: {range}"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// Whether `ip` may use a credential restricted to `ranges`. Fails closed: an
/// unknown source address never matches a restriction.
pub fn source_allowed(ranges: Option<&[IpNet]>, ip: Option<IpAddr>) -> bool {
    match (ranges, ip) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(ranges), Some(ip)) => {
            let ip = normalize_ip(ip);
            ranges.iter().any(|net| net.contains(&ip))
        }
    }
}

fn stored_ranges(model: &AgentCredential::Model) -> Result<Option<Vec<IpNet>>, WarpgateError> {
    let Some(json) = &model.allowed_source_ranges else {
        return Ok(None);
    };
    let ranges: Vec<String> = serde_json::from_str(json)?;
    parse_source_ranges(Some(&ranges)).map_err(WarpgateError::InvalidRequest)
}

pub fn credential_source_ranges(
    model: &AgentCredential::Model,
) -> Result<Option<Vec<String>>, WarpgateError> {
    Ok(stored_ranges(model)?.map(|ranges| ranges.iter().map(ToString::to_string).collect()))
}

/// Resolves an agent credential. `None` for anything that must not
/// authenticate: an unknown secret, an expired credential, a disallowed source
/// address, a locked agent or one outside its own `allowed_ip_ranges`. The
/// caller cannot tell these apart, by design; the audit log can.
pub async fn authenticate_agent_token(
    db: &DatabaseConnection,
    login_protection: &LoginProtectionService,
    token: &str,
    client_ip: Option<IpAddr>,
) -> Result<Option<AuthenticatedAgent>, WarpgateError> {
    if !token.starts_with(AGENT_TOKEN_PREFIX) {
        return Ok(None);
    }

    // Checked ahead of the lookup so a blocked caller can't use this as a
    // credential-existence oracle.
    if let Some(ip) = client_ip
        && login_protection.check_ip_blocked(&ip).await?.is_some()
    {
        warn!("Agent credential presented from a blocked IP: {ip}");
        return Ok(None);
    }

    let Some(credential) = AgentCredential::Entity::find()
        .filter(AgentCredential::Column::SecretHash.eq(hash_secret(token)))
        .one(db)
        .await?
    else {
        return Ok(None);
    };

    let Some(user_model) = UserEntity::Entity::find_by_id(credential.user_id)
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    if !user_model.is_agent {
        error!(
            credential_id = %credential.id,
            "Agent credential belongs to an account that is not an agent; refusing"
        );
        return Ok(None);
    }
    let user = User::try_from(user_model)?;

    let now = OffsetDateTime::now_utc();
    if !credential.is_current(now) {
        AuditEvent::AgentCredentialExpired {
            credential_id: credential.id,
            user_id: user.id,
            username: user.username.clone(),
            client_ip,
        }
        .emit();
        return Ok(None);
    }

    if !source_allowed(stored_ranges(&credential)?.as_deref(), client_ip) {
        AuditEvent::AgentCredentialSourceRejected {
            credential_id: credential.id,
            user_id: user.id,
            username: user.username.clone(),
            client_ip,
        }
        .emit();
        return Ok(None);
    }

    // Account lockout and the agent's own allowed_ip_ranges, as for every
    // non-interactive credential.
    if !vet_credential_bearer(login_protection, &user, client_ip).await? {
        return Ok(None);
    }

    // A disabled account reaches no part of the agent API (report submission
    // included). Its per-entry-point settings are not read here.
    if refused_for_disabled_account(&user, Protocol::Http, "agent credential", client_ip) {
        return Ok(None);
    }

    let ip_string = client_ip.map(|ip| normalize_ip(ip).to_string());
    let stale = credential
        .last_used_at
        .is_none_or(|last| now - last >= LAST_USED_RESOLUTION)
        || credential.last_used_ip != ip_string;
    let result = AuthenticatedAgent {
        user,
        credential_id: credential.id,
        credential_label: credential.label.clone(),
        credential_expiry: credential.expiry,
    };
    if stale {
        let mut model: AgentCredential::ActiveModel = credential.into();
        model.last_used_at = Set(Some(now));
        model.last_used_ip = Set(ip_string);
        if let Err(error) = model.update(db).await {
            // Bookkeeping only; the credential itself was valid.
            warn!(?error, "Failed to record agent credential use");
        }
    }
    Ok(Some(result))
}

#[derive(Debug, thiserror::Error)]
pub enum CreateAgentCredentialError {
    #[error("{0}")]
    InvalidInput(String),
    #[error(transparent)]
    Internal(#[from] WarpgateError),
}

impl From<sea_orm::DbErr> for CreateAgentCredentialError {
    fn from(e: sea_orm::DbErr) -> Self {
        Self::Internal(e.into())
    }
}

pub struct NewAgentCredential {
    pub label: String,
    /// `None`: the credential does not expire. Refused when `max_lifetime`
    /// is set.
    pub expiry: Option<OffsetDateTime>,
    pub allowed_source_ranges: Option<Vec<String>>,
}

/// Creates a credential for an agent. The secret is returned once and only
/// its hash is stored. `max_lifetime` is `agents.credential_max_lifetime`:
/// unset, an expiry is optional and uncapped.
pub async fn create_agent_credential(
    db: &DatabaseConnection,
    agent_id: UserId,
    request: NewAgentCredential,
    max_lifetime: Option<std::time::Duration>,
    actor_user_id: Option<UserId>,
) -> Result<(AgentCredential::Model, Secret<String>), CreateAgentCredentialError> {
    let Some(agent) = UserEntity::Entity::find_by_id(agent_id).one(db).await? else {
        return Err(CreateAgentCredentialError::InvalidInput(
            "Agent not found".into(),
        ));
    };
    if !agent.is_agent {
        return Err(CreateAgentCredentialError::InvalidInput(
            "Agent credentials can only be created for agent accounts".into(),
        ));
    }

    let label = request.label.trim().to_string();
    if label.is_empty() || label.chars().count() > MAX_LABEL_CHARS {
        return Err(CreateAgentCredentialError::InvalidInput(format!(
            "label must be 1-{MAX_LABEL_CHARS} characters"
        )));
    }

    let now = OffsetDateTime::now_utc();
    match check_credential_expiry(
        now.unix_timestamp(),
        request.expiry.map(OffsetDateTime::unix_timestamp),
        max_lifetime.map(|max| max.as_secs()),
    ) {
        Ok(()) => {}
        Err(ExpiryRejection::Required) => {
            return Err(CreateAgentCredentialError::InvalidInput(
                "expiry is required while agents.credential_max_lifetime is set".into(),
            ));
        }
        Err(ExpiryRejection::NotInFuture) => {
            return Err(CreateAgentCredentialError::InvalidInput(
                "expiry must be in the future".into(),
            ));
        }
        Err(ExpiryRejection::BeyondMaximum) => {
            return Err(CreateAgentCredentialError::InvalidInput(format!(
                "expiry exceeds agents.credential_max_lifetime ({} seconds)",
                max_lifetime.map_or(0, |max| max.as_secs())
            )));
        }
    }

    let ranges = parse_source_ranges(request.allowed_source_ranges.as_deref())
        .map_err(CreateAgentCredentialError::InvalidInput)?;

    // The count and the insert form one write transaction, serialised per
    // agent: the agent's own row is locked first (FOR UPDATE on PostgreSQL
    // and MySQL; SQLite's write transaction already excludes other writers),
    // so two concurrent calls cannot both see room for one more.
    let txn = begin_write(db).await?;
    UserEntity::Entity::find_by_id(agent.id)
        .lock_exclusive()
        .one(&txn)
        .await?;
    let live = AgentCredential::Entity::find()
        .filter(AgentCredential::Column::UserId.eq(agent.id))
        // Usable credentials: those that do not expire count too
        .filter(
            Condition::any()
                .add(AgentCredential::Column::Expiry.is_null())
                .add(AgentCredential::Column::Expiry.gt(now)),
        )
        .count(&txn)
        .await?;
    if usize::try_from(live).unwrap_or(usize::MAX) >= MAX_LIVE_CREDENTIALS_PER_AGENT {
        return Err(CreateAgentCredentialError::InvalidInput(format!(
            "An agent can hold at most {MAX_LIVE_CREDENTIALS_PER_AGENT} usable credentials; revoke one first"
        )));
    }

    let secret = Secret::new(format!(
        "{AGENT_TOKEN_PREFIX}{}",
        generate_ticket_secret().expose_secret()
    ));
    let model = AgentCredential::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(agent.id),
        label: Set(label),
        secret_hash: Set(hash_secret(secret.expose_secret())),
        created: Set(now),
        expiry: Set(request.expiry),
        created_by_user_id: Set(actor_user_id),
        allowed_source_ranges: Set(ranges
            .as_ref()
            .map(|ranges| {
                serde_json::to_string(&ranges.iter().map(ToString::to_string).collect::<Vec<_>>())
            })
            .transpose()
            .map_err(WarpgateError::from)?),
        last_used_at: Set(None),
        last_used_ip: Set(None),
    }
    .insert(&txn)
    .await?;
    txn.commit().await?;

    AuditEvent::AgentCredentialCreated {
        credential_id: model.id,
        label: model.label.clone(),
        user_id: agent.id,
        username: agent.username.clone(),
        expires_at: model.expiry,
        source_restricted: ranges.is_some(),
        // The admin token acts without an account
        actor_user_id: actor_user_id.unwrap_or(UserId(Uuid::nil())),
    }
    .emit();

    Ok((model, secret))
}

/// Deletes a credential of the given agent. `false` if there was none.
pub async fn revoke_agent_credential(
    db: &DatabaseConnection,
    agent_id: UserId,
    credential_id: Uuid,
    actor_user_id: UserId,
) -> Result<bool, WarpgateError> {
    let Some(agent) = UserEntity::Entity::find_by_id(agent_id).one(db).await? else {
        return Ok(false);
    };
    let Some(credential) = AgentCredential::Entity::find_by_id(credential_id)
        .filter(AgentCredential::Column::UserId.eq(agent.id))
        .one(db)
        .await?
    else {
        return Ok(false);
    };
    let label = credential.label.clone();
    AgentCredential::Entity::delete_by_id(credential.id)
        .exec(db)
        .await?;
    AuditEvent::AgentCredentialRevoked {
        credential_id,
        label,
        user_id: agent.id,
        username: agent.username,
        actor_user_id,
    }
    .emit();
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{parse_source_ranges, source_allowed};

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn source_ranges_fail_closed() {
        let ranges = parse_source_ranges(Some(&["100.64.0.0/10".into(), "fd7a::/48".into()]))
            .unwrap()
            .unwrap();
        assert!(source_allowed(Some(&ranges), ip("100.100.1.2")));
        assert!(source_allowed(Some(&ranges), ip("::ffff:100.100.1.2")));
        assert!(source_allowed(Some(&ranges), ip("fd7a::1")));
        assert!(!source_allowed(Some(&ranges), ip("192.0.2.1")));
        assert!(!source_allowed(Some(&ranges), None));
        assert!(source_allowed(None, None));
        assert!(source_allowed(None, ip("192.0.2.1")));
    }

    #[test]
    fn source_range_parsing() {
        assert_eq!(parse_source_ranges(None), Ok(None));
        assert!(parse_source_ranges(Some(&[])).is_err());
        assert!(parse_source_ranges(Some(&["nonsense".into()])).is_err());
        assert!(parse_source_ranges(Some(&["10.0.0.1".into()])).is_err());
        // Host bits are dropped, so the stored form is canonical.
        assert_eq!(
            parse_source_ranges(Some(&["10.1.2.3/8".into()]))
                .unwrap()
                .unwrap()[0]
                .to_string(),
            "10.0.0.0/8"
        );
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod db_tests {
    use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, IntoActiveModel, Set};
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common::agent_policy::AGENT_TOKEN_PREFIX;
    use warpgate_db_entities::{AgentCredential, User};

    use super::*;
    use crate::resources::tests::db;

    /// `agents.credential_max_lifetime` set by the operator
    const DAY: Option<std::time::Duration> = Some(std::time::Duration::from_secs(86_400));
    /// `agents.credential_max_lifetime` unset (the default)
    const NO_CAP: Option<std::time::Duration> = None;

    async fn account(db: &DatabaseConnection, username: &str, is_agent: bool) -> UserId {
        let id = UserId(Uuid::new_v4());
        User::ActiveModel {
            id: Set(id),
            username: Set(username.into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::Value::Null),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            provider: Set(None),
            is_agent: Set(is_agent),
            disabled: Set(false),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    fn new(
        expiry: impl Into<Option<OffsetDateTime>>,
        ranges: Option<Vec<String>>,
    ) -> NewAgentCredential {
        NewAgentCredential {
            label: "ci".into(),
            expiry: expiry.into(),
            allowed_source_ranges: ranges,
        }
    }

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[tokio::test]
    async fn security_invariant_agent_credentials_are_bounded_and_scoped() {
        let db = db().await;
        let lp = std::sync::Arc::new(LoginProtectionService::new(db.clone()).await.unwrap());
        let bot = account(&db, "agent-bot", true).await;
        let human = account(&db, "alice", false).await;
        let now = OffsetDateTime::now_utc();

        // Humans never get one; with a maximum set, expiry is mandatory and capped.
        assert!(
            create_agent_credential(&db, human, new(now + Duration::hours(1), None), DAY, None)
                .await
                .is_err()
        );
        for expiry in [
            Some(now - Duration::seconds(1)),
            Some(now + Duration::days(2)),
            None,
        ] {
            assert!(
                create_agent_credential(&db, bot, new(expiry, None), DAY, None)
                    .await
                    .is_err()
            );
        }

        let (first, secret) =
            create_agent_credential(&db, bot, new(now + Duration::hours(1), None), DAY, None)
                .await
                .unwrap();
        assert!(secret.expose_secret().starts_with(AGENT_TOKEN_PREFIX));
        assert_ne!(first.secret_hash, *secret.expose_secret());
        let (_, restricted) = create_agent_credential(
            &db,
            bot,
            new(now + Duration::hours(1), Some(vec!["100.64.0.0/10".into()])),
            DAY,
            None,
        )
        .await
        .unwrap();
        // Two live credentials at most: enough to rotate.
        assert!(
            create_agent_credential(&db, bot, new(now + Duration::hours(1), None), DAY, None)
                .await
                .is_err()
        );

        let auth = |token: String, from: Option<IpAddr>| {
            let db = db.clone();
            let lp = lp.clone();
            async move {
                authenticate_agent_token(&db, &lp, &token, from)
                    .await
                    .unwrap()
            }
        };
        let agent = auth(secret.expose_secret().clone(), ip("192.0.2.1"))
            .await
            .unwrap();
        assert_eq!(agent.user.id, bot);
        assert!(agent.user.is_agent);
        let used = AgentCredential::Entity::find_by_id(first.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(used.last_used_at.is_some());
        assert_eq!(used.last_used_ip.as_deref(), Some("192.0.2.1"));

        assert!(
            auth(format!("{AGENT_TOKEN_PREFIX}nope"), None)
                .await
                .is_none()
        );
        assert!(auth("not-an-agent-token".into(), None).await.is_none());
        assert!(
            auth(restricted.expose_secret().clone(), ip("100.100.1.1"))
                .await
                .is_some()
        );
        assert!(
            auth(restricted.expose_secret().clone(), ip("192.0.2.1"))
                .await
                .is_none()
        );
        assert!(
            auth(restricted.expose_secret().clone(), None)
                .await
                .is_none()
        );

        // Expired: refused
        let mut model = used.into_active_model();
        model.expiry = Set(Some(now - Duration::seconds(1)));
        model.update(&db).await.unwrap();
        assert!(auth(secret.expose_secret().clone(), None).await.is_none());

        // Revoked: refused
        let restricted_id = AgentCredential::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.allowed_source_ranges.is_some())
            .unwrap()
            .id;
        assert!(
            revoke_agent_credential(&db, bot, restricted_id, human)
                .await
                .unwrap()
        );
        assert!(
            auth(restricted.expose_secret().clone(), ip("100.100.1.1"))
                .await
                .is_none()
        );

        // A credential row pointing at a non-agent never authenticates.
        let mut stray = AgentCredential::Entity::find_by_id(first.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        stray.user_id = Set(human);
        stray.expiry = Set(Some(now + Duration::hours(1)));
        stray.update(&db).await.unwrap();
        assert!(auth(secret.expose_secret().clone(), None).await.is_none());
    }

    #[tokio::test]
    async fn security_invariant_concurrent_issuance_respects_the_live_credential_cap() {
        for (expiry, cap) in [
            (Some(OffsetDateTime::now_utc() + Duration::hours(1)), DAY),
            (None, NO_CAP),
        ] {
            let db = db().await;
            let bot = account(&db, "agent-bot", true).await;
            let results = futures::future::join_all(
                (0..4).map(|_| create_agent_credential(&db, bot, new(expiry, None), cap, None)),
            )
            .await;
            assert_eq!(
                results.iter().filter(|r| r.is_ok()).count(),
                MAX_LIVE_CREDENTIALS_PER_AGENT
            );
            assert_eq!(
                AgentCredential::Entity::find()
                    .all(&db)
                    .await
                    .unwrap()
                    .len(),
                MAX_LIVE_CREDENTIALS_PER_AGENT
            );
        }
    }

    /// With `agents.credential_max_lifetime` unset (the default) a credential
    /// may be issued without an expiry. It works until revoked, counts toward
    /// the limit on usable credentials, and keeps its source restriction.
    #[tokio::test]
    async fn security_invariant_credentials_without_expiry_last_until_revoked() {
        let db = db().await;
        let lp = std::sync::Arc::new(LoginProtectionService::new(db.clone()).await.unwrap());
        let bot = account(&db, "agent-bot", true).await;
        let human = account(&db, "alice", false).await;
        let now = OffsetDateTime::now_utc();

        // Humans still never get one, and a given expiry must be in the future.
        assert!(
            create_agent_credential(&db, human, new(None, None), NO_CAP, None)
                .await
                .is_err()
        );
        assert!(
            create_agent_credential(
                &db,
                bot,
                new(now - Duration::seconds(1), None),
                NO_CAP,
                None
            )
            .await
            .is_err()
        );

        let (forever, secret) = create_agent_credential(&db, bot, new(None, None), NO_CAP, None)
            .await
            .unwrap();
        assert_eq!(forever.expiry, None);
        assert_ne!(forever.secret_hash, *secret.expose_secret());
        // Without a cap, a far expiry is accepted as given
        let (dated, _) = create_agent_credential(
            &db,
            bot,
            new(
                now + Duration::days(3650),
                Some(vec!["100.64.0.0/10".into()]),
            ),
            NO_CAP,
            None,
        )
        .await
        .unwrap();
        // The limit counts credentials that never expire
        assert!(
            create_agent_credential(&db, bot, new(None, None), NO_CAP, None)
                .await
                .is_err()
        );

        let agent = authenticate_agent_token(&db, &lp, secret.expose_secret(), ip("192.0.2.1"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(agent.user.id, bot);
        assert_eq!(agent.credential_expiry, None);

        // Revoked: refused, and room for another
        assert!(
            revoke_agent_credential(&db, bot, forever.id, human)
                .await
                .unwrap()
        );
        assert!(
            authenticate_agent_token(&db, &lp, secret.expose_secret(), ip("192.0.2.1"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            create_agent_credential(&db, bot, new(None, None), NO_CAP, None)
                .await
                .is_ok()
        );
        assert!(dated.expiry.is_some());
    }

    #[tokio::test]
    async fn security_invariant_agents_have_no_standing_login() {
        use warpgate_common::auth::{AuthCredential, CredentialKind};

        use crate::{ConfigProvider, DatabaseConfigProvider};

        let db = db().await;
        let bot = account(&db, "agent-bot", true).await;
        // Even a password row that slipped past the admin API is useless.
        let password = Uuid::new_v4().to_string();
        warpgate_db_entities::PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(bot),
            argon_hash: Set(warpgate_common::helpers::hash::hash_password(&password)),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        let provider = DatabaseConfigProvider::without_policy(&db);
        assert!(
            provider
                .validate_credential(
                    "agent-bot",
                    &AuthCredential::Password(warpgate_common::Secret::new(password.clone()))
                )
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            provider
                .get_credential_policy("agent-bot", &[CredentialKind::Password])
                .await
                .unwrap()
                .is_none()
        );
    }

    /// An agent logs in on SSH with a registered public key, like a person,
    /// and with nothing else: not on the web interface, not with a password
    /// or OTP that slipped past the admin API, and not by in-browser approval.
    #[tokio::test]
    async fn security_invariant_agents_log_in_with_a_public_key_only() {
        use std::collections::HashSet;

        use data_encoding::BASE64;
        use warpgate_common::auth::{AuthCredential, CredentialKind, CredentialPolicyResponse};
        use warpgate_common::{Protocol, UserPublicKeyCredential};

        use crate::{ConfigProvider, DatabaseConfigProvider};

        let db = db().await;
        let bot = account(&db, "agent-bot", true).await;
        let key = format!("ssh-ed25519 {}", BASE64.encode(&[7u8; 51]));
        warpgate_db_entities::PublicKeyCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(bot),
            date_added: Set(Some(OffsetDateTime::now_utc())),
            last_used: Set(None),
            label: Set("ci".into()),
            ..warpgate_db_entities::PublicKeyCredential::ActiveModel::from(
                UserPublicKeyCredential {
                    key: key.clone().into(),
                },
            )
        }
        .insert(&db)
        .await
        .unwrap();
        let password = Uuid::new_v4().to_string();
        warpgate_db_entities::PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(bot),
            argon_hash: Set(warpgate_common::helpers::hash::hash_password(&password)),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();

        let provider = DatabaseConfigProvider::without_policy(&db);
        let (kind, base64) = key.split_once(' ').unwrap();
        let offered = AuthCredential::PublicKey {
            kind: kind.parse().unwrap(),
            public_key_bytes: BASE64.decode(base64.as_bytes()).unwrap().into(),
        };
        assert!(
            provider
                .validate_credential("agent-bot", &offered)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            provider
                .validate_public_key_offer(
                    "agent-bot",
                    &kind.parse().unwrap(),
                    &BASE64.decode(base64.as_bytes()).unwrap()
                )
                .await
                .unwrap()
        );
        assert!(
            provider
                .validate_credential(
                    "agent-bot",
                    &AuthCredential::Password(warpgate_common::Secret::new(password))
                )
                .await
                .unwrap()
                .is_none()
        );

        // On SSH the only way in is the key
        let ssh = [
            CredentialKind::Password,
            CredentialKind::PublicKey,
            CredentialKind::Totp,
            CredentialKind::WebUserApproval,
        ];
        let policy = provider
            .get_credential_policy("agent-bot", &ssh)
            .await
            .unwrap()
            .unwrap();
        let with = |kinds: &[CredentialKind]| {
            policy.is_sufficient(
                Protocol::Ssh,
                &kinds.iter().copied().collect::<HashSet<_>>(),
            )
        };
        assert!(matches!(
            with(&[CredentialKind::PublicKey]),
            CredentialPolicyResponse::Ok
        ));
        // Nothing else is offered: no password or OTP prompt, no in-browser
        // approval (other kinds are refused by `validate_credential` above)
        let CredentialPolicyResponse::Need(offered) = with(&[]) else {
            panic!("a login without a credential is not sufficient")
        };
        assert_eq!(offered, HashSet::from([CredentialKind::PublicKey]));

        // Where keys are not accepted (the web interface), no login at all
        assert!(
            provider
                .get_credential_policy(
                    "agent-bot",
                    &[
                        CredentialKind::Password,
                        CredentialKind::Totp,
                        CredentialKind::Sso,
                        CredentialKind::WebUserApproval,
                    ]
                )
                .await
                .unwrap()
                .is_none()
        );
    }

    // Second factor: where a person needs one and an agent does not.

    const SSH_KINDS: [warpgate_common::auth::CredentialKind; 4] = [
        warpgate_common::auth::CredentialKind::Password,
        warpgate_common::auth::CredentialKind::PublicKey,
        warpgate_common::auth::CredentialKind::Totp,
        warpgate_common::auth::CredentialKind::WebUserApproval,
    ];

    /// Every login credential an account could hold, written straight to the
    /// database (past the admin API), with a policy asking for a key and a
    /// one-time code on SSH; MFA is required everywhere. Returns the key as
    /// the client offers it and the password.
    async fn second_factor_setup(
        db: &DatabaseConnection,
        username: &str,
        is_agent: bool,
    ) -> (warpgate_common::auth::AuthCredential, String) {
        use data_encoding::BASE64;
        use warpgate_common::UserPublicKeyCredential;
        use warpgate_common::auth::AuthCredential;

        let mut parameters = warpgate_db_entities::Parameters::Entity::get(db)
            .await
            .unwrap()
            .into_active_model();
        parameters.mfa_enforcement = Set(warpgate_db_entities::Parameters::MfaEnforcement::Require);
        parameters.update(db).await.unwrap();

        let id = account(db, username, is_agent).await;
        let mut user = User::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        user.credential_policy = Set(serde_json::json!({"ssh": ["publickey", "otp"]}));
        user.update(db).await.unwrap();

        let seed = u8::from(is_agent) + 1;
        let key = format!("ssh-ed25519 {}", BASE64.encode(&[seed; 51]));
        warpgate_db_entities::PublicKeyCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(id),
            date_added: Set(Some(OffsetDateTime::now_utc())),
            last_used: Set(None),
            label: Set("key".into()),
            ..warpgate_db_entities::PublicKeyCredential::ActiveModel::from(
                UserPublicKeyCredential {
                    key: key.clone().into(),
                },
            )
        }
        .insert(db)
        .await
        .unwrap();
        let password = Uuid::new_v4().to_string();
        warpgate_db_entities::PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(id),
            argon_hash: Set(warpgate_common::helpers::hash::hash_password(&password)),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        warpgate_db_entities::OtpCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(id),
            secret_key: Set(vec![1; 20]),
        }
        .insert(db)
        .await
        .unwrap();

        let (kind, base64) = key.split_once(' ').unwrap();
        let offered = AuthCredential::PublicKey {
            kind: kind.parse().unwrap(),
            public_key_bytes: BASE64.decode(base64.as_bytes()).unwrap().into(),
        };
        (offered, password)
    }

    fn kinds(
        kinds: &[warpgate_common::auth::CredentialKind],
    ) -> std::collections::HashSet<warpgate_common::auth::CredentialKind> {
        kinds.iter().copied().collect()
    }

    /// Where a person's SSH login needs a key and a one-time code (by their
    /// policy and by required MFA), an agent's registered key alone logs it in.
    #[tokio::test]
    async fn security_invariant_an_agent_logs_in_with_its_key_alone_where_people_need_a_second_factor()
     {
        use warpgate_common::Protocol;
        use warpgate_common::auth::{CredentialKind, CredentialPolicyResponse};

        use crate::{ConfigProvider, DatabaseConfigProvider};

        let db = db().await;
        let (key, _) = second_factor_setup(&db, "agent-bot", true).await;
        let provider = DatabaseConfigProvider::without_policy(&db);

        assert!(
            provider
                .validate_credential("agent-bot", &key)
                .await
                .unwrap()
                .is_some()
        );
        let policy = provider
            .get_credential_policy("agent-bot", &SSH_KINDS)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            policy.is_sufficient(Protocol::Ssh, &kinds(&[CredentialKind::PublicKey])),
            CredentialPolicyResponse::Ok
        ));
        // Asked for nothing but the key
        let CredentialPolicyResponse::Need(needed) =
            policy.is_sufficient(Protocol::Ssh, &kinds(&[]))
        else {
            panic!("no credential is not enough");
        };
        assert_eq!(needed, kinds(&[CredentialKind::PublicKey]));
    }

    /// A person under the same policy and required MFA still needs the second
    /// factor: the key alone is not enough.
    #[tokio::test]
    async fn security_invariant_a_persons_login_still_needs_the_second_factor() {
        use warpgate_common::Protocol;
        use warpgate_common::auth::{CredentialKind, CredentialPolicyResponse};

        use crate::{ConfigProvider, DatabaseConfigProvider};

        let db = db().await;
        let (key, _) = second_factor_setup(&db, "person", false).await;
        let provider = DatabaseConfigProvider::without_policy(&db);

        assert!(
            provider
                .validate_credential("person", &key)
                .await
                .unwrap()
                .is_some()
        );
        let policy = provider
            .get_credential_policy("person", &SSH_KINDS)
            .await
            .unwrap()
            .unwrap();
        let CredentialPolicyResponse::Need(needed) =
            policy.is_sufficient(Protocol::Ssh, &kinds(&[CredentialKind::PublicKey]))
        else {
            panic!("a person's key alone must not be enough");
        };
        assert!(needed.contains(&CredentialKind::Totp), "{needed:?}");
        assert!(matches!(
            policy.is_sufficient(
                Protocol::Ssh,
                &kinds(&[CredentialKind::PublicKey, CredentialKind::Totp])
            ),
            CredentialPolicyResponse::Ok
        ));
    }

    /// On SSH a password, a one-time code or an in-browser approval never logs
    /// an agent in, even when the account holds such credentials.
    #[tokio::test]
    async fn security_invariant_an_agent_is_refused_with_a_password_on_ssh() {
        use warpgate_common::auth::{AuthCredential, CredentialKind, CredentialPolicyResponse};
        use warpgate_common::{Protocol, Secret};

        use crate::{ConfigProvider, DatabaseConfigProvider};

        let db = db().await;
        let (_, password) = second_factor_setup(&db, "agent-bot", true).await;
        let provider = DatabaseConfigProvider::without_policy(&db);

        for credential in [
            AuthCredential::Password(Secret::new(password)),
            AuthCredential::Otp(Secret::new("000000".into())),
        ] {
            assert!(
                provider
                    .validate_credential("agent-bot", &credential)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        let policy = provider
            .get_credential_policy("agent-bot", &SSH_KINDS)
            .await
            .unwrap()
            .unwrap();
        for valid in [
            kinds(&[CredentialKind::Password]),
            kinds(&[CredentialKind::Totp]),
            kinds(&[CredentialKind::WebUserApproval]),
            kinds(&[
                CredentialKind::Password,
                CredentialKind::Totp,
                CredentialKind::WebUserApproval,
                CredentialKind::Sso,
                CredentialKind::Certificate,
            ]),
        ] {
            assert!(
                !matches!(
                    policy.is_sufficient(Protocol::Ssh, &valid),
                    CredentialPolicyResponse::Ok
                ),
                "{valid:?}"
            );
        }
    }

    /// No web login for an agent: no policy at all for the web's credential
    /// kinds, and the agent's policy refuses every protocol but SSH, even
    /// with a valid key.
    #[tokio::test]
    async fn security_invariant_an_agent_is_refused_on_the_web() {
        use warpgate_common::Protocol;
        use warpgate_common::auth::{CredentialKind, CredentialPolicyResponse};

        use crate::{ConfigProvider, DatabaseConfigProvider};

        let db = db().await;
        second_factor_setup(&db, "agent-bot", true).await;
        let provider = DatabaseConfigProvider::without_policy(&db);

        // The kinds the web login passes
        assert!(
            provider
                .get_credential_policy(
                    "agent-bot",
                    &[
                        CredentialKind::Password,
                        CredentialKind::Sso,
                        CredentialKind::Totp,
                    ]
                )
                .await
                .unwrap()
                .is_none()
        );
        let policy = provider
            .get_credential_policy("agent-bot", &SSH_KINDS)
            .await
            .unwrap()
            .unwrap();
        let everything = kinds(&[
            CredentialKind::Password,
            CredentialKind::PublicKey,
            CredentialKind::Certificate,
            CredentialKind::Totp,
            CredentialKind::Sso,
            CredentialKind::WebUserApproval,
        ]);
        for protocol in Protocol::all().filter(|p| *p != Protocol::Ssh) {
            assert!(
                matches!(
                    policy.is_sufficient(protocol, &everything),
                    CredentialPolicyResponse::Refused
                ),
                "{protocol:?}"
            );
        }
    }

    /// Where public keys are not offered (an SSH listener without them, or any
    /// other listener), an agent cannot log in at all.
    #[tokio::test]
    async fn security_invariant_an_agent_is_refused_where_public_keys_are_not_offered() {
        use warpgate_common::auth::CredentialKind;

        use crate::{ConfigProvider, DatabaseConfigProvider};

        let db = db().await;
        second_factor_setup(&db, "agent-bot", true).await;
        let provider = DatabaseConfigProvider::without_policy(&db);

        for supported in [
            &[][..],
            &[CredentialKind::Password][..],
            &[CredentialKind::Password, CredentialKind::Totp][..],
            &[
                CredentialKind::Password,
                CredentialKind::Totp,
                CredentialKind::WebUserApproval,
            ][..],
            &[CredentialKind::Certificate][..],
        ] {
            assert!(
                provider
                    .get_credential_policy("agent-bot", supported)
                    .await
                    .unwrap()
                    .is_none(),
                "{supported:?}"
            );
        }
    }

    /// An agent whose SSH entry point is disabled is refused on SSH even with
    /// its valid key, and the login path records the refusal as for a person.
    #[tokio::test]
    async fn security_invariant_a_disabled_entry_point_refuses_an_agent() {
        use warpgate_common::Protocol;
        use warpgate_common::auth::{CredentialKind, CredentialPolicyResponse};

        use crate::{ConfigProvider, DatabaseConfigProvider};

        let db = db().await;
        let (key, _) = second_factor_setup(&db, "agent-bot", true).await;
        let model = crate::fork_user_names::find_user(&db, "agent-bot")
            .await
            .unwrap()
            .unwrap();
        let mut active = model.clone().into_active_model();
        active.credential_policy = Set(serde_json::json!({"disabled": ["ssh"]}));
        active.update(&db).await.unwrap();
        let provider = DatabaseConfigProvider::without_policy(&db);

        // The key itself is still the agent's
        assert!(
            provider
                .validate_credential("agent-bot", &key)
                .await
                .unwrap()
                .is_some()
        );
        let policy = provider
            .get_credential_policy("agent-bot", &SSH_KINDS)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            policy.is_sufficient(Protocol::Ssh, &kinds(&[CredentialKind::PublicKey])),
            CredentialPolicyResponse::Refused
        ));

        // What `create_auth_state` calls for every login, SSH included: it
        // reads the account's own policy, agent or not, and audits the refusal
        let user: warpgate_common::User = crate::fork_user_names::find_user(&db, "agent-bot")
            .await
            .unwrap()
            .unwrap()
            .try_into()
            .unwrap();
        assert!(crate::auth_state_store::refused_at_entry_point(
            &user,
            Protocol::Ssh,
            "login",
            None
        ));
    }
    // A disabled account (`users.disabled`), a person's or an agent's.

    async fn set_account_disabled(db: &DatabaseConnection, user: UserId, disabled: bool) {
        let mut model = User::Entity::find_by_id(user)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        model.disabled = Set(disabled);
        model.update(db).await.unwrap();
    }

    /// The `EntryPointRefused1` events recorded for `username` by `via`.
    fn refusals(username: &str, via: &str) -> Vec<std::collections::HashMap<&'static str, String>> {
        crate::approvals::tests::audit_events()
            .lock()
            .unwrap()
            .iter()
            .filter(|values| {
                values.get("_type").map(String::as_str) == Some("EntryPointRefused1")
                    && values.get("username").map(String::as_str) == Some(username)
                    && values.get("via").map(String::as_str) == Some(via)
            })
            .cloned()
            .collect()
    }

    /// A disabled person is refused at every entry point with every
    /// credential they hold, and the audit log says the account is disabled.
    /// Enabled again, the account is exactly as before: its per-entry
    /// settings still refuse where they did, and its credentials work.
    #[tokio::test]
    async fn security_invariant_a_disabled_person_is_refused_everywhere_until_enabled() {
        use warpgate_common::auth::{CredentialKind, CredentialPolicyResponse};

        use crate::{ConfigProvider, DatabaseConfigProvider};

        let db = db().await;
        crate::approvals::tests::audit_events();
        let (key, _) = second_factor_setup(&db, "disabled-person", false).await;
        let id = crate::fork_user_names::find_user(&db, "disabled-person")
            .await
            .unwrap()
            .unwrap()
            .id;
        let mut model = User::Entity::find_by_id(id)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        let policy = serde_json::json!({"ssh": ["publickey", "otp"], "disabled": ["mysql"]});
        model.credential_policy = Set(policy.clone());
        model.update(&db).await.unwrap();
        let provider = DatabaseConfigProvider::without_policy(&db);
        let everything = kinds(&[
            CredentialKind::Password,
            CredentialKind::PublicKey,
            CredentialKind::Totp,
            CredentialKind::Sso,
            CredentialKind::WebUserApproval,
            CredentialKind::Certificate,
        ]);
        let user = || async {
            warpgate_common::User::try_from(
                User::Entity::find_by_id(id)
                    .one(&db)
                    .await
                    .unwrap()
                    .unwrap(),
            )
            .unwrap()
        };

        set_account_disabled(&db, id, true).await;
        // The credentials themselves are kept
        assert!(
            provider
                .validate_credential("disabled-person", &key)
                .await
                .unwrap()
                .is_some()
        );
        let gate = provider
            .get_credential_policy("disabled-person", &SSH_KINDS)
            .await
            .unwrap()
            .unwrap();
        let disabled = user().await;
        assert!(disabled.disabled);
        for protocol in Protocol::all() {
            assert!(
                matches!(
                    gate.is_sufficient(protocol, &everything),
                    CredentialPolicyResponse::Refused
                ),
                "{protocol:?}"
            );
            for via in ["login", "ticket", "API token", "Kubernetes credential"] {
                assert!(crate::auth_state_store::refused_at_entry_point(
                    &disabled, protocol, via, None
                ));
            }
        }
        let logged = refusals("disabled-person", "login");
        assert_eq!(logged.len(), Protocol::all().count());
        assert!(
            logged
                .iter()
                .all(|v| v.get("account_disabled").map(String::as_str) == Some("true"))
        );

        set_account_disabled(&db, id, false).await;
        let enabled = user().await;
        assert_eq!(
            serde_json::to_value(&enabled.credential_policy).unwrap(),
            policy,
            "the per-entry settings are as they were"
        );
        let gate = provider
            .get_credential_policy("disabled-person", &SSH_KINDS)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            gate.is_sufficient(
                Protocol::Ssh,
                &kinds(&[CredentialKind::PublicKey, CredentialKind::Totp])
            ),
            CredentialPolicyResponse::Ok
        ));
        assert!(matches!(
            gate.is_sufficient(Protocol::MySql, &everything),
            CredentialPolicyResponse::Refused
        ));
        assert!(!crate::auth_state_store::refused_at_entry_point(
            &enabled,
            Protocol::Ssh,
            "per-entry check",
            None
        ));
        assert!(crate::auth_state_store::refused_at_entry_point(
            &enabled,
            Protocol::MySql,
            "per-entry check",
            None
        ));
        let per_entry = refusals("disabled-person", "per-entry check");
        assert_eq!(per_entry.len(), 1);
        assert_eq!(
            per_entry[0].get("account_disabled").map(String::as_str),
            Some("false")
        );
    }

    /// A disabled agent's credentials reach no part of the agent API (report
    /// submission included), and its key does not log it in on SSH. Enabled
    /// again, the same credential works.
    #[tokio::test]
    async fn security_invariant_a_disabled_agent_is_refused_by_the_agent_api_and_on_ssh() {
        use warpgate_common::auth::{CredentialKind, CredentialPolicyResponse};

        use crate::{ConfigProvider, DatabaseConfigProvider};

        let db = db().await;
        crate::approvals::tests::audit_events();
        let lp = LoginProtectionService::new(db.clone()).await.unwrap();
        let (_, _) = second_factor_setup(&db, "agent-off", true).await;
        let bot = crate::fork_user_names::find_user(&db, "agent-off")
            .await
            .unwrap()
            .unwrap()
            .id;
        let (_, secret) = create_agent_credential(&db, bot, new(None, None), NO_CAP, None)
            .await
            .unwrap();
        let provider = DatabaseConfigProvider::without_policy(&db);

        set_account_disabled(&db, bot, true).await;
        assert!(
            authenticate_agent_token(&db, &lp, secret.expose_secret(), ip("192.0.2.1"))
                .await
                .unwrap()
                .is_none()
        );
        let logged = refusals("agent-off", "agent credential");
        assert_eq!(logged.len(), 1);
        assert_eq!(
            logged[0].get("account_disabled").map(String::as_str),
            Some("true")
        );
        let gate = provider
            .get_credential_policy("agent-off", &SSH_KINDS)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            gate.is_sufficient(Protocol::Ssh, &kinds(&[CredentialKind::PublicKey])),
            CredentialPolicyResponse::Refused
        ));

        set_account_disabled(&db, bot, false).await;
        let agent = authenticate_agent_token(&db, &lp, secret.expose_secret(), ip("192.0.2.1"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(agent.user.id, bot);
        let gate = provider
            .get_credential_policy("agent-off", &SSH_KINDS)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            gate.is_sufficient(Protocol::Ssh, &kinds(&[CredentialKind::PublicKey])),
            CredentialPolicyResponse::Ok
        ));
    }

    /// The agent API does not read an agent's per-entry settings: only a
    /// disabled account closes it.
    #[tokio::test]
    async fn a_disabled_http_entry_point_does_not_close_the_agent_api() {
        let db = db().await;
        let lp = LoginProtectionService::new(db.clone()).await.unwrap();
        let bot = account(&db, "agent-http-off", true).await;
        let mut model = User::Entity::find_by_id(bot)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        model.credential_policy = Set(serde_json::json!({"disabled": ["http"]}));
        model.update(&db).await.unwrap();
        let (_, secret) = create_agent_credential(&db, bot, new(None, None), NO_CAP, None)
            .await
            .unwrap();
        assert!(
            authenticate_agent_token(&db, &lp, secret.expose_secret(), None)
                .await
                .unwrap()
                .is_some()
        );
    }
}
