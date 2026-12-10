//! Administration of agent accounts and their credentials.
//!
//! An agent is a row in `users` with `is_agent` set. It is created here (never
//! through `/users`), holds no standing login credential and no admin role, and
//! authenticates with agent credentials that only reach the agent API.
//! Target access comes from ordinary role assignments (`/users/:id/roles`).

use poem::session::Session;
use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, ModelTrait, QueryFilter, QueryOrder, Set,
};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::agent_policy::{AGENT_USERNAME_PREFIX, is_valid_agent_username};
use warpgate_common::{AdminPermission, UserId, WarpgateError};
use warpgate_common_http::auth::web_reauth_required;
use warpgate_common_http::errors::invalid_field;
use warpgate_core::SessionsFilter;
use warpgate_core::agents::{
    CreateAgentCredentialError, NewAgentCredential, create_agent_credential,
    credential_source_ranges, revoke_agent_credential,
};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{AgentCredential, User};

use super::account_deletion::{AccountKind, delete_account};
use super::account_disable::{self, AccountDisabledRequest};
use super::admin_self_guard::{
    acting_user, deleting_user_removes_last_full_admin, refuse_own_user,
};
use super::{AdminContext, guard_user_mutation};

#[derive(Object)]
struct AgentModel {
    id: UserId,
    username: String,
    description: String,
    /// Source networks the agent may connect from (API and tickets); null = any.
    allowed_ip_ranges: Option<Vec<String>>,
    /// Usable credentials: those without an expiry and those not yet expired.
    live_credentials: u32,
    last_used_at: Option<OffsetDateTime>,
    /// An administrator disabled the account: nothing lets it in
    disabled: bool,
}

#[derive(Object)]
struct AgentDataRequest {
    /// Must start with `agent-`, then lowercase letters, digits and hyphens.
    username: String,
    description: Option<String>,
    allowed_ip_ranges: Option<Vec<String>>,
}

#[derive(Object)]
struct AgentCredentialModel {
    id: Uuid,
    label: String,
    created: OffsetDateTime,
    /// Null: the credential does not expire; it is usable until revoked.
    expiry: Option<OffsetDateTime>,
    expired: bool,
    created_by_user_id: Option<UserId>,
    allowed_source_ranges: Option<Vec<String>>,
    last_used_at: Option<OffsetDateTime>,
    last_used_ip: Option<String>,
}

#[derive(Object)]
struct NewAgentCredentialRequest {
    label: String,
    /// Optional: omit it for a credential that does not expire (usable until
    /// revoked). Required, and at most `agents.credential_max_lifetime` from
    /// now, when the operator set that maximum.
    expiry: Option<OffsetDateTime>,
    /// Optional CIDR allow-list for this credential (for example the tailnet).
    allowed_source_ranges: Option<Vec<String>>,
}

#[derive(Object)]
struct AgentCredentialAndSecret {
    credential: AgentCredentialModel,
    /// Shown once. Hand it to the agent through a secret store; it is not
    /// recoverable.
    secret: String,
}

#[derive(ApiResponse)]
enum GetAgentsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<AgentModel>>),
}

#[derive(ApiResponse)]
enum AgentResponse {
    #[oai(status = 200)]
    Ok(Json<AgentModel>),
    #[oai(status = 201)]
    Created(Json<AgentModel>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteAgentResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum GetAgentCredentialsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<AgentCredentialModel>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum CreateAgentCredentialResponse {
    #[oai(status = 201)]
    Created(Json<AgentCredentialAndSecret>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    ReauthRequired,
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteAgentCredentialResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

fn credential_model(model: AgentCredential::Model) -> Result<AgentCredentialModel, WarpgateError> {
    Ok(AgentCredentialModel {
        allowed_source_ranges: credential_source_ranges(&model)?,
        expired: !model.is_current(OffsetDateTime::now_utc()),
        id: model.id,
        label: model.label,
        created: model.created,
        expiry: model.expiry,
        created_by_user_id: model.created_by_user_id,
        last_used_at: model.last_used_at,
        last_used_ip: model.last_used_ip,
    })
}

async fn agent_model(
    db: &sea_orm::DatabaseConnection,
    user: User::Model,
) -> Result<AgentModel, WarpgateError> {
    let now = OffsetDateTime::now_utc();
    let credentials = user.find_related(AgentCredential::Entity).all(db).await?;
    let config = warpgate_common::User::try_from(user)?;
    Ok(AgentModel {
        id: config.id,
        username: config.username,
        description: config.description,
        allowed_ip_ranges: config
            .allowed_ip_ranges
            .map(|ranges| ranges.iter().map(|range| range.to_string()).collect()),
        live_credentials: u32::try_from(credentials.iter().filter(|c| c.is_current(now)).count())
            .unwrap_or(u32::MAX),
        last_used_at: credentials.iter().filter_map(|c| c.last_used_at).max(),
        disabled: config.disabled,
    })
}

async fn find_agent(
    db: &sea_orm::DatabaseConnection,
    id: UserId,
) -> Result<Option<User::Model>, WarpgateError> {
    Ok(User::Entity::find_by_id(id)
        .one(db)
        .await?
        .filter(|user| user.is_agent))
}

/// Validates name, uniqueness and ranges. `Err` carries the 400 body.
async fn validate_agent_data(
    db: &sea_orm::DatabaseConnection,
    body: &AgentDataRequest,
    excluding: Option<UserId>,
) -> Result<Result<serde_json::Value, Json<String>>, WarpgateError> {
    if !is_valid_agent_username(&body.username) {
        return Ok(Err(invalid_field(
            "username",
            &format!(
                "must be {AGENT_USERNAME_PREFIX:?} followed by 1-58 lowercase letters, digits or hyphens"
            ),
        )));
    }
    if let Some(Err(reason)) = body
        .description
        .as_deref()
        .map(warpgate_common::fork_names::check_description)
    {
        return Err(WarpgateError::InvalidRequest(reason));
    }
    let mut taken = User::Entity::find().filter(User::Entity::username_eq_ci(&body.username));
    if let Some(id) = excluding {
        taken = taken.filter(User::Column::Id.ne(id));
    }
    if taken.one(db).await?.is_some() {
        return Ok(Err(invalid_field(
            "username",
            "an account with this username already exists",
        )));
    }
    Ok(Ok(match body.allowed_ip_ranges.clone() {
        Some(ranges) => match User::parse_allowed_ip_ranges(ranges) {
            Ok(ranges) => {
                serde_json::to_value(ranges.iter().map(ToString::to_string).collect::<Vec<_>>())?
            }
            Err(WarpgateError::InvalidNetworkAddress(range)) => {
                return Ok(Err(invalid_field(
                    "allowed_ip_ranges",
                    &format!("not a valid IP network: {range}"),
                )));
            }
            Err(error) => return Err(error),
        },
        None => serde_json::Value::Null,
    }))
}

fn actor_id(admin: &AdminContext) -> Option<UserId> {
    let id = admin.auth.user_id();
    if id.0.is_nil() { None } else { Some(id) }
}

pub struct Api;

#[OpenApi]
impl Api {
    #[oai(path = "/agents", method = "get", operation_id = "get_agents")]
    async fn api_get_agents(
        &self,
        admin: AdminContext,
    ) -> Result<GetAgentsResponse, WarpgateError> {
        let db = &admin.services().db;
        let users = User::Entity::find()
            .filter(User::Column::IsAgent.eq(true))
            .order_by_asc(User::Column::Username)
            .all(db)
            .await?;
        let mut agents = Vec::with_capacity(users.len());
        for user in users {
            agents.push(agent_model(db, user).await?);
        }
        Ok(GetAgentsResponse::Ok(Json(agents)))
    }

    #[oai(path = "/agents", method = "post", operation_id = "create_agent")]
    async fn api_create_agent(
        &self,
        admin: AdminContext,
        body: Json<AgentDataRequest>,
    ) -> Result<AgentResponse, WarpgateError> {
        admin.require(AdminPermission::UsersCreate)?;
        let db = &admin.services().db;
        let allowed_ip_ranges = match validate_agent_data(db, &body, None).await? {
            Ok(ranges) => ranges,
            Err(message) => return Ok(AgentResponse::BadRequest(message)),
        };
        let user = User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(body.username.clone()),
            // No interactive login exists for an agent; the policy is unused.
            credential_policy: Set(serde_json::Value::Null),
            description: Set(body
                .description
                .as_deref()
                .map(warpgate_common::fork_names::canonical)
                .unwrap_or_default()),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(allowed_ip_ranges),
            provider: Set(None),
            is_agent: Set(true),
            disabled: Set(false),
        }
        .insert(db)
        .await?;
        // Default roles are not granted: an agent's reach is exactly the roles
        // an administrator assigns to it.
        AuditEvent::AgentCreated {
            user_id: user.id,
            username: user.username.clone(),
            actor_user_id: admin.auth.user_id(),
        }
        .emit();
        Ok(AgentResponse::Created(Json(agent_model(db, user).await?)))
    }

    #[oai(path = "/agents/:id", method = "get", operation_id = "get_agent")]
    async fn api_get_agent(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<AgentResponse, WarpgateError> {
        let db = &admin.services().db;
        let Some(user) = find_agent(db, id.0).await? else {
            return Ok(AgentResponse::NotFound);
        };
        Ok(AgentResponse::Ok(Json(agent_model(db, user).await?)))
    }

    #[oai(
        path = "/agents/:id",
        method = "put",
        operation_id = "update_agent",
        transform = "guard_user_mutation"
    )]
    async fn api_update_agent(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        body: Json<AgentDataRequest>,
    ) -> Result<AgentResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;
        let db = &admin.services().db;
        let Some(user) = find_agent(db, id.0).await? else {
            return Ok(AgentResponse::NotFound);
        };
        let allowed_ip_ranges = match validate_agent_data(db, &body, Some(user.id)).await? {
            Ok(ranges) => ranges,
            Err(message) => return Ok(AgentResponse::BadRequest(message)),
        };
        let mut model: User::ActiveModel = user.clone().into();
        model.username = Set(body.username.clone());
        model.description = Set(body
            .description
            .as_deref()
            .map(warpgate_common::fork_names::canonical)
            .unwrap_or_default());
        model.allowed_ip_ranges = Set(allowed_ip_ranges);
        let updated = model.update(db).await?;
        warpgate_core::resources::audit::updated(db, admin.changed_by(), &user, &updated).await;
        Ok(AgentResponse::Ok(Json(agent_model(db, updated).await?)))
    }

    /// Disables or enables the agent account. Disabling ends its sessions.
    #[oai(
        path = "/agents/:id/disabled",
        method = "put",
        operation_id = "set_agent_disabled",
        transform = "guard_user_mutation"
    )]
    async fn api_set_agent_disabled(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        body: Json<AccountDisabledRequest>,
    ) -> Result<AgentResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;
        let db = &admin.services().db;
        let Some(user) = find_agent(db, id.0).await? else {
            return Ok(AgentResponse::NotFound);
        };
        account_disable::apply(&admin, &user, body.disabled).await?;
        let Some(updated) = find_agent(db, user.id).await? else {
            return Ok(AgentResponse::NotFound);
        };
        Ok(AgentResponse::Ok(Json(agent_model(db, updated).await?)))
    }

    #[oai(
        path = "/agents/:id",
        method = "delete",
        operation_id = "delete_agent",
        transform = "guard_user_mutation"
    )]
    async fn api_delete_agent(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<DeleteAgentResponse, WarpgateError> {
        admin.require(AdminPermission::UsersDelete)?;
        let db = &admin.services().db;
        let Some(user) = find_agent(db, id.0).await? else {
            return Ok(DeleteAgentResponse::NotFound);
        };
        // The same checks as deleting a person. An agent holds no admin
        // role, so neither refuses in practice; the transaction in
        // `delete_account` still checks at commit.
        refuse_own_user(acting_user(&admin), user.id)?;
        if deleting_user_removes_last_full_admin(db, user.id).await? {
            return Err(WarpgateError::LastFullAdministrator);
        }
        // Records the start, then the deletion or the failure
        delete_account(
            db,
            &user,
            AccountKind::Agent,
            admin.auth.user_id(),
            admin
                .services()
                .close_sessions(SessionsFilter::User { user_id: user.id }),
            &mut |event| event.emit(),
        )
        .await?;
        Ok(DeleteAgentResponse::Deleted)
    }

    #[oai(
        path = "/agents/:id/credentials",
        method = "get",
        operation_id = "get_agent_credentials"
    )]
    async fn api_get_agent_credentials(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<GetAgentCredentialsResponse, WarpgateError> {
        let db = &admin.services().db;
        let Some(user) = find_agent(db, id.0).await? else {
            return Ok(GetAgentCredentialsResponse::NotFound);
        };
        let credentials = user
            .find_related(AgentCredential::Entity)
            .order_by_desc(AgentCredential::Column::Created)
            .all(db)
            .await?;
        Ok(GetAgentCredentialsResponse::Ok(Json(
            credentials
                .into_iter()
                .map(credential_model)
                .collect::<Result<_, _>>()?,
        )))
    }

    #[oai(
        path = "/agents/:id/credentials",
        method = "post",
        operation_id = "create_agent_credential",
        transform = "guard_user_mutation"
    )]
    async fn api_create_agent_credential(
        &self,
        session: &Session,
        admin: AdminContext,
        id: Path<UserId>,
        body: Json<NewAgentCredentialRequest>,
    ) -> Result<CreateAgentCredentialResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;
        // Issuing a working credential, like issuing a ticket, needs a recent login.
        if web_reauth_required(&admin, session).await? {
            return Ok(CreateAgentCredentialResponse::ReauthRequired);
        }
        let db = &admin.services().db;
        if find_agent(db, id.0).await?.is_none() {
            return Ok(CreateAgentCredentialResponse::NotFound);
        }
        let max_lifetime = admin
            .services()
            .config
            .lock()
            .await
            .store
            .agents
            .credential_max_lifetime;
        match create_agent_credential(
            db,
            id.0,
            NewAgentCredential {
                label: body.label.clone(),
                expiry: body.expiry,
                allowed_source_ranges: body.allowed_source_ranges.clone(),
            },
            max_lifetime,
            actor_id(&admin),
        )
        .await
        {
            Ok((model, secret)) => Ok(CreateAgentCredentialResponse::Created(Json(
                AgentCredentialAndSecret {
                    credential: credential_model(model)?,
                    secret: secret.expose_secret().clone(),
                },
            ))),
            Err(CreateAgentCredentialError::InvalidInput(message)) => {
                Ok(CreateAgentCredentialResponse::BadRequest(Json(message)))
            }
            Err(CreateAgentCredentialError::Internal(error)) => Err(error),
        }
    }

    #[oai(
        path = "/agents/:id/credentials/:credential_id",
        method = "delete",
        operation_id = "revoke_agent_credential",
        transform = "guard_user_mutation"
    )]
    async fn api_revoke_agent_credential(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        credential_id: Path<Uuid>,
    ) -> Result<DeleteAgentCredentialResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;
        let db = &admin.services().db;
        if find_agent(db, id.0).await?.is_none() {
            return Ok(DeleteAgentCredentialResponse::NotFound);
        }
        if revoke_agent_credential(db, id.0, credential_id.0, admin.auth.user_id()).await? {
            Ok(DeleteAgentCredentialResponse::Deleted)
        } else {
            Ok(DeleteAgentCredentialResponse::NotFound)
        }
    }
}
