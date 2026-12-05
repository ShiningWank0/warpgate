use std::sync::Arc;

use anyhow::anyhow;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect,
};
use time::{Duration, OffsetDateTime};
use tracing::*;
use uuid::Uuid;
use warpgate_common::helpers::hash::{generate_ticket_secret, hash_secret};
pub use warpgate_common::ticket_request_policy::may_request_ticket_for;
use warpgate_common::ticket_request_policy::{
    Activation, DurationError, RequestStatus, activation, activation_duration,
    auto_approves_with_grant, grant_cap, may_request_elevation, may_request_permanent,
    may_request_target, requested_duration, resolved_duration,
};
use warpgate_common::{Secret, TargetId, UserId, WarpgateError};
use warpgate_db_entities::Ticket::TicketOrigin;
use warpgate_db_entities::TicketRequest::TicketRequestStatus;
use warpgate_db_entities::{Parameters, Target, Ticket, TicketRequest, begin_write};

use crate::logging::AuditEvent;
use crate::operation_grants::{self, GrantAsk, GrantRefusal};
use crate::{ConfigProvider, ConfigProviderEnum};

pub struct TicketRequestResult {
    pub request: TicketRequest::Model,
    pub target: Target::Model,
    pub auto_approved_secret: Option<Secret<String>>,
}

pub struct ActivatedTicket {
    pub request: TicketRequest::Model,
    pub target: Target::Model,
    pub secret: Secret<String>,
}

pub struct CreateTicketRequestParams {
    pub user_id: UserId,
    pub username: String,
    pub target_name: String,
    pub duration_seconds: Option<i64>,
    pub permanent: bool,
    pub description: String,
    /// `agents.auto_approve` from the configuration file. Only consulted when
    /// the requester is an agent.
    pub agents_auto_approve: bool,
    /// Named operations asked for beyond the target's own set. Such a request
    /// always waits for a human
    pub grant: Option<GrantAsk>,
}

#[derive(Debug, thiserror::Error)]
pub enum CreateTicketRequestError {
    #[error("{0}")]
    InvalidInput(String),
    /// The target does not exist or the requester may not see it. One variant
    /// for both, so callers cannot reveal which.
    #[error("Target not found")]
    TargetNotFound,
    /// The named operations asked for cannot be granted
    #[error("{}", .0.message())]
    Grant(GrantRefusal),
    #[error(transparent)]
    Internal(#[from] WarpgateError),
}

impl From<sea_orm::DbErr> for CreateTicketRequestError {
    fn from(e: sea_orm::DbErr) -> Self {
        Self::Internal(e.into())
    }
}

pub async fn create_ticket_request(
    db: &sea_orm::DatabaseConnection,
    config_provider: &Arc<ConfigProviderEnum>,
    params: CreateTicketRequestParams,
) -> Result<TicketRequestResult, CreateTicketRequestError> {
    let db_conn = db;

    let policy = Parameters::Entity::get(db_conn).await?;

    if !policy.ticket_self_service_enabled {
        return Err(CreateTicketRequestError::InvalidInput(
            "Self-service tickets are not enabled".into(),
        ));
    }

    let target = Target::Entity::find()
        .filter(
            Target::Column::Name.is_in(warpgate_common::fork_names::lookup_forms(
                &params.target_name,
            )),
        )
        .one(db_conn)
        .await?;

    let Some(target) = target else {
        return Err(CreateTicketRequestError::TargetNotFound);
    };

    let has_access = config_provider
        .authorize_target_by_id(params.user_id, target.id)
        .await?;

    // Read from the database rather than trusted from the caller.
    let requester_is_agent = warpgate_db_entities::User::Entity::find_by_id(params.user_id)
        .one(db_conn)
        .await?
        .is_some_and(|user| user.is_agent);

    // Return generic "not found" to avoid revealing target existence to unauthorized users.
    // An agent's roles bound what it may ask for, whatever the visibility setting.
    if !may_request_target(
        policy.ticket_request_show_all_targets,
        target.ticket_requests_role_holders_only,
        has_access,
        requester_is_agent,
    ) {
        return Err(CreateTicketRequestError::TargetNotFound);
    }

    if params.permanent && !may_request_permanent(requester_is_agent) {
        return Err(CreateTicketRequestError::InvalidInput(
            "Agents cannot request permanent access".into(),
        ));
    }
    if requester_is_agent && params.duration_seconds.is_none() {
        return Err(CreateTicketRequestError::InvalidInput(
            "Agents must request a duration".into(),
        ));
    }

    if target.ticket_requests_disabled {
        return Err(CreateTicketRequestError::InvalidInput(
            "Ticket requests are not allowed for this target".into(),
        ));
    }

    if policy.ticket_require_description && params.description.trim().is_empty() {
        return Err(CreateTicketRequestError::InvalidInput(
            "A description is required for ticket requests".into(),
        ));
    }

    if params.description.chars().count() > 2000 {
        return Err(CreateTicketRequestError::InvalidInput(
            "Description must be 2000 characters or fewer".into(),
        ));
    }

    // A grant raises what a target the requester can already use permits;
    // it never opens a target
    let grant = match &params.grant {
        None => None,
        Some(ask) => {
            if params.permanent {
                return Err(CreateTicketRequestError::InvalidInput(
                    "A request for operations must be temporary".into(),
                ));
            }
            let ops = operation_grants::named_operations_of(&target);
            if !may_request_elevation(has_access, ops.is_some()) {
                return Err(CreateTicketRequestError::Grant(GrantRefusal::NotElevatable));
            }
            let Some(ops) = ops else {
                return Err(CreateTicketRequestError::Grant(GrantRefusal::NotElevatable));
            };
            Some(operation_grants::resolve(&ops, ask).map_err(CreateTicketRequestError::Grant)?)
        }
    };

    let max_duration = grant_cap(
        target
            .ticket_max_duration_seconds
            .or(policy.ticket_max_duration_seconds),
        grant.as_ref().map(|g| g.max_seconds),
    );
    let effective_duration = requested_duration(
        params.duration_seconds,
        params.permanent,
        policy.ticket_default_duration_seconds,
        max_duration,
    )
    .map_err(|error| {
        CreateTicketRequestError::InvalidInput(match error {
            DurationError::NotPositive => "Duration must be a positive number".into(),
            DurationError::BelowMinimum => "Minimum ticket duration is 60 seconds".into(),
            DurationError::AboveMaximum { max } => {
                format!("Requested duration exceeds maximum of {max} seconds")
            }
        })
    })?;

    // Refused here rather than when the ticket is minted: a lifetime past the
    // last representable time cannot be issued as asked
    let created = OffsetDateTime::now_utc();
    let expiry = effective_duration
        .map(|duration| ticket_expiry(created, duration))
        .transpose()
        .map_err(|_| {
            CreateTicketRequestError::InvalidInput("Ticket duration is out of range".into())
        })?;

    // Uses are always admin-controlled (target-level or global policy), not user-specified
    let effective_uses = target.ticket_max_uses.or(policy.ticket_max_uses);

    let db_conn = db;

    let existing_pending = TicketRequest::Entity::find()
        .filter(TicketRequest::Column::UserId.eq(params.user_id))
        .filter(TicketRequest::Column::TargetId.eq(target.id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .count(db_conn)
        .await?;

    if existing_pending > 0 {
        return Err(CreateTicketRequestError::InvalidInput(
            "You already have a pending request for this target".into(),
        ));
    }

    let auto_approve = auto_approves_with_grant(
        params.permanent,
        has_access,
        policy.ticket_auto_approve_existing_access,
        target.ticket_require_approval,
        requester_is_agent,
        params.agents_auto_approve,
        grant.is_some(),
    );
    let (operation_grant, operation_grant_label) = match grant {
        Some(grant) => (Some(grant.text), grant.label),
        None => (None, None),
    };

    if auto_approve && requester_is_agent {
        // An agent receives its ticket only through activation, so the secret
        // has a single exit and the ticket's clock starts when it is used.
        let request_id = Uuid::new_v4();
        let now = OffsetDateTime::now_utc();
        let request_model = TicketRequest::ActiveModel {
            id: Set(request_id),
            user_id: Set(params.user_id),
            target_id: Set(target.id),
            requested_duration_seconds: Set(effective_duration),
            permanent: Set(false),
            description: Set(params.description),
            status: Set(TicketRequestStatus::Approved),
            resolved_by_user_id: Set(None),
            ticket_id: Set(None),
            created: Set(now),
            resolved_at: Set(Some(now)),
            deny_reason: Set(None),
            operation_grant: Set(None),
            operation_grant_label: Set(None),
        }
        .insert(db_conn)
        .await?;

        info!(
            target: "audit",
            _type = "TicketApprovalDecided1",
            %request_id,
            user_id = %request_model.user_id,
            target_id = %request_model.target_id,
            principal_kind = "agent",
            approved = true,
            permanent = false,
            "Agent ticket request approved automatically (agents.auto_approve)"
        );

        Ok(TicketRequestResult {
            request: request_model,
            target,
            auto_approved_secret: None,
        })
    } else if auto_approve {
        let txn = begin_write(db_conn).await?;

        let (ticket_id, secret) = insert_self_service_ticket(
            &txn,
            params.user_id,
            target.id,
            created,
            expiry,
            effective_uses,
            &params.description,
            TicketOrigin::RoleAccess,
            (None, None),
        )
        .await?;

        let request_id = Uuid::new_v4();
        let request = TicketRequest::ActiveModel {
            id: Set(request_id),
            user_id: Set(params.user_id),
            target_id: Set(target.id),
            requested_duration_seconds: Set(effective_duration),
            permanent: Set(false),
            description: Set(params.description),
            status: Set(TicketRequestStatus::Approved),
            resolved_by_user_id: Set(None),
            ticket_id: Set(Some(ticket_id)),
            created: Set(OffsetDateTime::now_utc()),
            resolved_at: Set(Some(OffsetDateTime::now_utc())),
            deny_reason: Set(None),
            operation_grant: Set(None),
            operation_grant_label: Set(None),
        };
        let request_model = request.insert(&txn).await?;

        txn.commit().await?;

        audit_self_service_ticket(
            ticket_id,
            params.user_id,
            params.username.clone(),
            params.target_name.clone(),
        );
        info!(
            "Auto-approved ticket request {} for user {} to target {}",
            request_id, params.username, params.target_name
        );

        Ok(TicketRequestResult {
            request: request_model,
            target,
            auto_approved_secret: Some(secret),
        })
    } else {
        let request_id = Uuid::new_v4();
        let request = TicketRequest::ActiveModel {
            id: Set(request_id),
            user_id: Set(params.user_id),
            target_id: Set(target.id),
            requested_duration_seconds: Set(effective_duration),
            permanent: Set(params.permanent),
            description: Set(params.description),
            status: Set(TicketRequestStatus::Pending),
            resolved_by_user_id: Set(None),
            ticket_id: Set(None),
            created: Set(OffsetDateTime::now_utc()),
            resolved_at: Set(None),
            deny_reason: Set(None),
            operation_grant: Set(operation_grant),
            operation_grant_label: Set(operation_grant_label),
        };
        let txn = begin_write(db_conn).await?;
        let request_model = request.insert(&txn).await?;
        crate::ticket_notifications::enqueue(&txn, request_id).await?;
        txn.commit().await?;

        info!(
            target: "audit",
            _type = "TicketApprovalRequested1",
            %request_id,
            user_id = %request_model.user_id,
            target_id = %request_model.target_id,
            permanent = request_model.permanent,
            operation_grant = request_model.operation_grant_label.as_deref().unwrap_or_default(),
            operation_grant_lines = %request_model.operation_grant.as_deref().unwrap_or_default().escape_default(),
            "Ticket request requires administrator approval"
        );

        info!(
            "Created pending ticket request {} for user {} to target {}",
            request_id, params.username, params.target_name
        );

        Ok(TicketRequestResult {
            request: request_model,
            target,
            auto_approved_secret: None,
        })
    }
}

/// A self-service ticket is a working credential, so it is audited like an admin-issued one;
/// the user it was issued to is the actor. Emitted only after the minting transaction commits.
fn audit_self_service_ticket(ticket_id: Uuid, user_id: UserId, username: String, target: String) {
    AuditEvent::TicketCreated {
        ticket_id,
        user_id,
        username,
        target,
        actor_user_id: user_id,
    }
    .emit();
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DurationOutOfRange;

/// The expiry of a ticket created at `created` that lives `duration_seconds`.
/// Exact or refused: a lifetime that cannot be represented is never wrapped
/// or saturated into a different one, and nothing here panics
pub(crate) fn ticket_expiry(
    created: OffsetDateTime,
    duration_seconds: i64,
) -> Result<OffsetDateTime, DurationOutOfRange> {
    created
        .checked_add(Duration::seconds(duration_seconds))
        .ok_or(DurationOutOfRange)
}

#[allow(clippy::too_many_arguments)]
async fn insert_self_service_ticket(
    db_conn: &impl ConnectionTrait,
    user_id: UserId,
    target_id: TargetId,
    created: OffsetDateTime,
    expiry: Option<OffsetDateTime>,
    uses: Option<i16>,
    description: &str,
    origin: TicketOrigin,
    grant: (Option<String>, Option<String>),
) -> Result<(Uuid, Secret<String>), WarpgateError> {
    let secret = generate_ticket_secret();
    let ticket_id = Uuid::new_v4();

    let ticket = Ticket::ActiveModel {
        id: Set(ticket_id),
        secret_hash: Set(hash_secret(secret.expose_secret())),
        user_id: Set(user_id),
        target_id: Set(target_id),
        created: Set(created),
        expiry: Set(expiry),
        uses_left: Set(uses),
        description: Set(description.to_string()),
        origin: Set(origin),
        operation_grant: Set(grant.0),
        operation_grant_label: Set(grant.1),
    };
    ticket.insert(db_conn).await?;

    Ok((ticket_id, secret))
}

pub async fn approve_ticket_request(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
    admin_user_id: Option<UserId>,
    permanent: Option<bool>,
) -> Result<Option<TicketRequest::Model>, WarpgateError> {
    let db_conn = db;

    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .one(db_conn)
        .await?
    else {
        return Ok(None);
    };

    let user_exists = warpgate_db_entities::User::Entity::find_by_id(request.user_id)
        .count(db_conn)
        .await?
        > 0;

    if !user_exists {
        return Err(WarpgateError::UserNotFound(request.user_id.to_string()));
    }

    let target_exists = Target::Entity::find_by_id(request.target_id)
        .count(db_conn)
        .await?
        > 0;

    if !target_exists {
        return Err(WarpgateError::from(anyhow!("Target no longer exists")));
    }

    let permanent = permanent.unwrap_or(request.permanent);
    if permanent && request.operation_grant.is_some() {
        return Err(WarpgateError::InvalidRequest(
            "A request for operations cannot be approved as permanent".into(),
        ));
    }
    if permanent
        && warpgate_db_entities::User::Entity::find_by_id(request.user_id)
            .one(db_conn)
            .await?
            .is_some_and(|user| user.is_agent)
    {
        return Err(WarpgateError::InvalidRequest(
            "Agents cannot be granted permanent access; approve as temporary".into(),
        ));
    }
    resolve_ticket_request(
        db,
        request,
        TicketRequestStatus::Approved,
        admin_user_id,
        None,
        permanent,
    )
    .await
}

#[derive(Debug, thiserror::Error)]
pub enum ActivateTicketRequestError {
    #[error("ticket request not found")]
    NotFound,
    #[error("ticket request already activated")]
    AlreadyActivated,
    #[error("the requested target no longer exists")]
    TargetGone,
    /// The requester could not request this target any more (for example a
    /// role was removed after approval). Approval is not a standing grant.
    #[error("the requester may no longer request this target")]
    NoLongerEligible,
    /// The target no longer offers the approved grant of named operations
    #[error("{}", GrantRefusal::Changed.message())]
    GrantChanged,
    #[error(transparent)]
    Internal(#[from] WarpgateError),
}

impl From<sea_orm::DbErr> for ActivateTicketRequestError {
    fn from(e: sea_orm::DbErr) -> Self {
        Self::Internal(e.into())
    }
}

pub async fn activate_ticket_request(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
    user_id: UserId,
) -> Result<ActivatedTicket, ActivateTicketRequestError> {
    let db_conn = db;

    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .one(db_conn)
        .await?
    else {
        return Err(ActivateTicketRequestError::NotFound);
    };

    // Ticket is only created on activation, not on approval — this prevents
    // the duration clock from starting before the user is ready to connect.
    // The guarded update below repeats these conditions for concurrent calls
    // Eligibility is decided inside the write transaction below; here only
    // the request's own state is checked.
    match activation(
        request.user_id == user_id,
        request_status(&request.status),
        request.permanent,
        request.ticket_id.is_some(),
        true,
    ) {
        Activation::Allowed | Activation::NoLongerEligible => {}
        Activation::NotFound => return Err(ActivateTicketRequestError::NotFound),
        Activation::AlreadyActivated => return Err(ActivateTicketRequestError::AlreadyActivated),
    }

    let target = Target::Entity::find_by_id(request.target_id)
        .one(db_conn)
        .await?;

    let Some(target) = target else {
        return Err(ActivateTicketRequestError::TargetGone);
    };

    let policy = Parameters::Entity::get(db_conn).await?;
    // Re-cap duration against current policy at activation time, in case
    // max duration was lowered between approval and activation
    let max_duration = target
        .ticket_max_duration_seconds
        .or(policy.ticket_max_duration_seconds);
    // Checked again inside the write transaction below; this only sizes the
    // ticket's lifetime
    let grant_max = match &request.operation_grant {
        None => None,
        Some(text) => Some(
            operation_grants::recheck(
                operation_grants::named_operations_of(&target).as_ref(),
                text,
                request.operation_grant_label.as_deref(),
            )
            .unwrap_or(0),
        ),
    };
    let effective_duration = activation_duration(
        request.requested_duration_seconds,
        grant_cap(max_duration, grant_max),
    );

    let created = OffsetDateTime::now_utc();
    let expiry = effective_duration
        .map(|duration| ticket_expiry(created, duration))
        .transpose()
        .map_err(|_| {
            WarpgateError::InconsistentState("The ticket lifetime is out of range".into())
        })?;

    let max_uses = target.ticket_max_uses.or(policy.ticket_max_uses);

    // Looked up before minting, so a failure here cannot leave a ticket the user never receives.
    let username = warpgate_db_entities::User::Entity::find_by_id(user_id)
        .one(db_conn)
        .await?
        .map_or_default(|user| user.username);

    let txn = begin_write(db_conn).await?;

    // The same decision as for a new request, from the state in force now:
    // the target's settings, the requester's roles and whether it is an
    // agent. Read in the write transaction, with the role assignment rows
    // locked (PostgreSQL, MySQL; SQLite's write transaction excludes other
    // writers), so a role removed concurrently either blocks until this
    // activation commits or is seen here.
    let requester_is_agent = warpgate_db_entities::User::Entity::find_by_id(request.user_id)
        .one(&txn)
        .await?
        .is_some_and(|user| user.is_agent);
    let Some(target_now) = Target::Entity::find_by_id(request.target_id)
        .lock_exclusive()
        .one(&txn)
        .await?
    else {
        return Err(ActivateTicketRequestError::TargetGone);
    };
    let show_all_targets = Parameters::Entity::find()
        .one(&txn)
        .await?
        .is_some_and(|p| p.ticket_request_show_all_targets);
    let holds_role = crate::config_providers::holds_role_for_target(
        &txn,
        request.user_id,
        request.target_id,
        true,
    )
    .await?;
    let still_eligible = may_request_target(
        show_all_targets,
        target_now.ticket_requests_role_holders_only,
        holds_role,
        requester_is_agent,
    );
    // A grant is used only while it could still be asked for, and only as
    // approved: the same bundle lines (or operation) on the target now
    let grant_refusal = match &request.operation_grant {
        None => None,
        Some(text) => {
            let ops = operation_grants::named_operations_of(&target_now);
            if may_request_elevation(holds_role, ops.is_some()) {
                operation_grants::recheck(
                    ops.as_ref(),
                    text,
                    request.operation_grant_label.as_deref(),
                )
                .err()
            } else {
                Some(GrantRefusal::NotElevatable)
            }
        }
    };
    if activation(
        request.user_id == user_id,
        request_status(&request.status),
        request.permanent,
        request.ticket_id.is_some(),
        still_eligible,
    ) == Activation::NoLongerEligible
    {
        drop(txn);
        AuditEvent::TicketActivationRefused {
            request_id,
            user_id,
            username,
            target: target_now.name,
            requester_is_agent,
            reason: "no_longer_eligible",
        }
        .emit();
        return Err(ActivateTicketRequestError::NoLongerEligible);
    }
    if let Some(refusal) = grant_refusal
        && request.user_id == user_id
    {
        drop(txn);
        AuditEvent::TicketActivationRefused {
            request_id,
            user_id,
            username,
            target: target_now.name,
            requester_is_agent,
            reason: refusal.code(),
        }
        .emit();
        return Err(ActivateTicketRequestError::GrantChanged);
    }

    let (ticket_id, secret) = insert_self_service_ticket(
        &txn,
        request.user_id,
        request.target_id,
        created,
        expiry,
        max_uses,
        &request.description,
        activated_ticket_origin(requester_is_agent, request.resolved_by_user_id.is_some()),
        (
            request.operation_grant.clone(),
            request.operation_grant_label.clone(),
        ),
    )
    .await?;

    let update_res = TicketRequest::Entity::update_many()
        .col_expr(
            TicketRequest::Column::TicketId,
            Expr::value(Some(ticket_id)),
        )
        .filter(TicketRequest::Column::Id.eq(request_id))
        .filter(TicketRequest::Column::UserId.eq(user_id))
        .filter(TicketRequest::Column::TargetId.eq(request.target_id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Approved))
        .filter(TicketRequest::Column::Permanent.eq(false))
        .filter(TicketRequest::Column::TicketId.is_null())
        .exec(&txn)
        .await?;
    if update_res.rows_affected == 0 {
        return Err(ActivateTicketRequestError::AlreadyActivated);
    }

    let mut updated = request;
    updated.ticket_id = Some(ticket_id);

    txn.commit().await?;

    audit_self_service_ticket(ticket_id, user_id, username, target.name.clone());
    info!(
        "User activated approved ticket request {}, ticket {} created",
        request_id, ticket_id
    );

    Ok(ActivatedTicket {
        request: updated,
        target,
        secret,
    })
}

/// The origin of a ticket minted when an approved request is activated. An
/// agent's request with no resolving user was approved automatically for its
/// role access (`agents.auto_approve`), or with the admin token, which records
/// no user either; m00104 classifies such tickets the same way. Its ticket
/// then needs role access for as long as it is used.
const fn activated_ticket_origin(requester_is_agent: bool, resolved_by_user: bool) -> TicketOrigin {
    if requester_is_agent && !resolved_by_user {
        TicketOrigin::RoleAccess
    } else {
        TicketOrigin::AdminApproved
    }
}

pub async fn deny_ticket_request(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
    admin_user_id: Option<UserId>,
    reason: Option<String>,
) -> Result<Option<TicketRequest::Model>, WarpgateError> {
    let db_conn = db;

    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .one(db_conn)
        .await?
    else {
        return Ok(None);
    };

    let reason = reason.map(|r| {
        if r.chars().count() > 2000 {
            r.chars().take(2000).collect::<String>()
        } else {
            r
        }
    });

    let permanent = request.permanent;
    resolve_ticket_request(
        db,
        request,
        TicketRequestStatus::Denied,
        admin_user_id,
        reason,
        permanent,
    )
    .await
}

async fn resolve_ticket_request(
    db: &sea_orm::DatabaseConnection,
    mut request: TicketRequest::Model,
    status: TicketRequestStatus,
    admin_user_id: Option<UserId>,
    reason: Option<String>,
    permanent: bool,
) -> Result<Option<TicketRequest::Model>, WarpgateError> {
    // Activation also applies the current target and global duration caps.
    let duration = resolved_duration(
        permanent,
        request.permanent,
        request.requested_duration_seconds,
    );
    let now = OffsetDateTime::now_utc();
    let update = TicketRequest::Entity::update_many()
        .col_expr(TicketRequest::Column::Status, Expr::value(status.clone()))
        .col_expr(TicketRequest::Column::Permanent, Expr::value(permanent))
        .col_expr(
            TicketRequest::Column::RequestedDurationSeconds,
            Expr::value(duration),
        )
        .col_expr(
            TicketRequest::Column::ResolvedByUserId,
            Expr::value(admin_user_id),
        )
        .col_expr(TicketRequest::Column::ResolvedAt, Expr::value(now))
        .col_expr(
            TicketRequest::Column::DenyReason,
            Expr::value(reason.clone()),
        )
        .filter(TicketRequest::Column::Id.eq(request.id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .exec(db)
        .await?;
    if update.rows_affected != 1 {
        return Ok(None);
    }

    request.status = status;
    request.permanent = permanent;
    request.requested_duration_seconds = duration;
    request.resolved_by_user_id = admin_user_id;
    request.resolved_at = Some(now);
    request.deny_reason = reason;
    info!(
        target: "audit",
        _type = "TicketApprovalDecided1",
        request_id = %request.id,
        user_id = %request.user_id,
        target_id = %request.target_id,
        actor_user_id = admin_user_id.map(|id| id.to_string()),
        approved = request.status == TicketRequestStatus::Approved,
        permanent,
        "Administrator decided a ticket request"
    );
    Ok(Some(request))
}

const fn request_status(status: &TicketRequestStatus) -> RequestStatus {
    match status {
        TicketRequestStatus::Pending => RequestStatus::Pending,
        TicketRequestStatus::Approved => RequestStatus::Approved,
        TicketRequestStatus::Denied => RequestStatus::Denied,
    }
}

pub async fn list_ticket_requests(
    db: &sea_orm::DatabaseConnection,
    status_filter: Option<TicketRequestStatus>,
) -> Result<Vec<TicketRequest::Model>, WarpgateError> {
    let db_conn = db;
    let mut query = TicketRequest::Entity::find().order_by_desc(TicketRequest::Column::Created);

    if let Some(status) = status_filter {
        query = query.filter(TicketRequest::Column::Status.eq(status));
    }

    Ok(query.all(db_conn).await?)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests;
