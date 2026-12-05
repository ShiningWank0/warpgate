//! Ticket requests: asking for a role one does not hold, for a limited
//! time. Approving a request grants the role until the time is up, through
//! the requester's own role assignment; nothing is handed out and nothing
//! has to be activated. When the grant ends, the role sweep in
//! `Services` ends the sessions that depended on it. Requests filed for a
//! target before requests asked for a role are kept as history only.

use std::collections::HashSet;

use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect,
};
use time::{Duration, OffsetDateTime};
use tracing::*;
use uuid::Uuid;
use warpgate_common::request_weight::RequestWeight;
use warpgate_common::ticket_request_policy::{
    Assignment, DurationError, RoleRequestRefusal, grant_duration, granted_expiry, max_duration,
    may_approve_role, may_request_role, requested_duration,
};
use warpgate_common::{RoleId, UserId, WarpgateError};
use warpgate_db_entities::TicketRequest::{TicketRequestDeniedVia, TicketRequestStatus};
use warpgate_db_entities::{
    Parameters, RequestableRole, Role, TicketRequest, User, UserRoleAssignment, begin_write,
};

use crate::logging::AuditEvent;

pub struct TicketRequestResult {
    pub request: TicketRequest::Model,
    pub role: Role::Model,
}

pub struct CreateTicketRequestParams {
    pub user_id: UserId,
    pub username: String,
    pub role_name: String,
    /// The default (or else the maximum) applies when unset
    pub duration_seconds: Option<i64>,
    pub description: String,
}

#[derive(Debug, thiserror::Error)]
pub enum CreateTicketRequestError {
    #[error("{0}")]
    InvalidInput(String),
    /// The role does not exist, is not requestable, or the requester does
    /// not meet its requirement. One variant for all, so callers cannot
    /// reveal which.
    #[error("Role not found")]
    RoleNotFound,
    /// Nobody needs a request inside their own roles
    #[error("You already hold this role")]
    AlreadyHeld,
    #[error(transparent)]
    Internal(#[from] WarpgateError),
}

impl From<sea_orm::DbErr> for CreateTicketRequestError {
    fn from(e: sea_orm::DbErr) -> Self {
        Self::Internal(e.into())
    }
}

/// A role the user may request, with the longest grant they may ask for
pub struct RequestableRoleInfo {
    pub role: Role::Model,
    pub max_duration_seconds: Option<i64>,
}

/// The roles that are active for the user now
async fn held_roles(
    db: &impl ConnectionTrait,
    user_id: UserId,
) -> Result<HashSet<RoleId>, sea_orm::DbErr> {
    Ok(UserRoleAssignment::Entity::find_active()
        .filter(UserRoleAssignment::Column::UserId.eq(user_id))
        .all(db)
        .await?
        .into_iter()
        .map(|a| a.role_id)
        .collect())
}

fn eligible(row: &RequestableRole::Model, held: &HashSet<RoleId>) -> bool {
    row.requestable_by_role_id
        .is_none_or(|required| held.contains(&required))
}

/// The roles this user could request now, by name. Empty when ticket
/// requests are switched off.
pub async fn requestable_roles(
    db: &sea_orm::DatabaseConnection,
    user_id: UserId,
) -> Result<Vec<RequestableRoleInfo>, WarpgateError> {
    let policy = Parameters::Entity::get(db).await?;
    let held = held_roles(db, user_id).await?;
    let mut out = vec![];
    for (row, role) in RequestableRole::Entity::find()
        .find_also_related(Role::Entity)
        .all(db)
        .await?
    {
        let Some(role) = role else { continue };
        if may_request_role(
            policy.ticket_self_service_enabled,
            true,
            eligible(&row, &held),
            held.contains(&role.id),
        )
        .is_ok()
        {
            out.push(RequestableRoleInfo {
                max_duration_seconds: max_duration(
                    row.max_duration_seconds,
                    policy.ticket_max_duration_seconds,
                ),
                role,
            });
        }
    }
    out.sort_by(|a, b| a.role.name.cmp(&b.role.name));
    Ok(out)
}

pub async fn create_ticket_request(
    db: &sea_orm::DatabaseConnection,
    params: CreateTicketRequestParams,
) -> Result<TicketRequestResult, CreateTicketRequestError> {
    let policy = Parameters::Entity::get(db).await?;

    let role = Role::Entity::find()
        .filter(
            Role::Column::Name.is_in(warpgate_common::fork_names::lookup_forms(
                params.role_name.trim(),
            )),
        )
        .one(db)
        .await?;
    let row = match &role {
        Some(role) => RequestableRole::Entity::find_by_id(role.id).one(db).await?,
        None => None,
    };
    let held = held_roles(db, params.user_id).await?;
    match may_request_role(
        policy.ticket_self_service_enabled,
        row.is_some(),
        row.as_ref().is_some_and(|row| eligible(row, &held)),
        role.as_ref().is_some_and(|role| held.contains(&role.id)),
    ) {
        Ok(()) => {}
        Err(RoleRequestRefusal::Disabled) => {
            return Err(CreateTicketRequestError::InvalidInput(
                "Ticket requests are not enabled".into(),
            ));
        }
        Err(RoleRequestRefusal::NotRequestable | RoleRequestRefusal::NotEligible) => {
            return Err(CreateTicketRequestError::RoleNotFound);
        }
        Err(RoleRequestRefusal::AlreadyHeld) => return Err(CreateTicketRequestError::AlreadyHeld),
    }
    let (Some(role), Some(row)) = (role, row) else {
        return Err(CreateTicketRequestError::RoleNotFound);
    };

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

    let duration = requested_duration(
        params.duration_seconds,
        policy.ticket_default_duration_seconds,
        max_duration(row.max_duration_seconds, policy.ticket_max_duration_seconds),
    )
    .map_err(|error| {
        CreateTicketRequestError::InvalidInput(match error {
            DurationError::NotPositive => "Duration must be a positive number".into(),
            DurationError::BelowMinimum => "Minimum duration is 60 seconds".into(),
            DurationError::AboveMaximum { max } => {
                format!("Requested duration exceeds maximum of {max} seconds")
            }
            DurationError::Missing => "A duration is required".into(),
        })
    })?;

    // Refused here rather than at approval: a grant ending past the last
    // representable time cannot be given as asked
    let created = OffsetDateTime::now_utc();
    grant_end(created, duration)
        .map_err(|_| CreateTicketRequestError::InvalidInput("Duration is out of range".into()))?;

    let txn = begin_write(db).await?;
    let existing_pending = TicketRequest::Entity::find()
        .filter(TicketRequest::Column::UserId.eq(params.user_id))
        .filter(TicketRequest::Column::RoleId.eq(role.id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .count(&txn)
        .await?;
    if existing_pending > 0 {
        return Err(CreateTicketRequestError::InvalidInput(
            "You already have a pending request for this role".into(),
        ));
    }

    let request_id = Uuid::new_v4();
    let request = TicketRequest::ActiveModel {
        id: Set(request_id),
        user_id: Set(params.user_id),
        target_id: Set(None),
        role_id: Set(Some(role.id)),
        requested_duration_seconds: Set(Some(duration)),
        permanent: Set(false),
        description: Set(params.description),
        status: Set(TicketRequestStatus::Pending),
        resolved_by_user_id: Set(None),
        ticket_id: Set(None),
        created: Set(created),
        resolved_at: Set(None),
        deny_reason: Set(None),
        denied_via: Set(None),
    }
    .insert(&txn)
    .await?;
    crate::ticket_notifications::enqueue(&txn, request_id).await?;
    txn.commit().await?;

    info!(
        target: "audit",
        _type = "TicketApprovalRequested1",
        %request_id,
        user_id = %request.user_id,
        role_id = %role.id,
        role_name = %role.name,
        duration_seconds = duration,
        "Ticket request for a role requires approval"
    );
    info!(
        "Created pending ticket request {} for user {} for role {}",
        request_id, params.username, role.name
    );

    Ok(TicketRequestResult { request, role })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DurationOutOfRange;

/// When a grant of `duration_seconds` made at `start` ends. Exact or
/// refused: a duration that cannot be represented is never wrapped or
/// saturated into a different one, and nothing here panics
pub(crate) fn grant_end(
    start: OffsetDateTime,
    duration_seconds: i64,
) -> Result<OffsetDateTime, DurationOutOfRange> {
    start
        .checked_add(Duration::seconds(duration_seconds))
        .ok_or(DurationOutOfRange)
}

/// When the grant from an approved request for a role ends (it may end
/// earlier if the assignment is revoked, or last longer if the requester
/// holds the role otherwise). `None` for other requests
pub fn grant_ends_at(request: &TicketRequest::Model) -> Option<OffsetDateTime> {
    if request.status != TicketRequestStatus::Approved || request.role_id.is_none() {
        return None;
    }
    grant_end(request.resolved_at?, request.requested_duration_seconds?).ok()
}

/// What a request asks for, for display
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestSubject {
    Role(Role::Model),
    /// A request filed for a target before requests asked for a role
    Target(String),
    /// The role or target was deleted
    Gone,
}

impl RequestSubject {
    /// The role's or target's name, empty when it is gone
    pub fn name(&self) -> &str {
        match self {
            Self::Role(role) => &role.name,
            Self::Target(name) => name,
            Self::Gone => "",
        }
    }
}

pub async fn request_subject(
    db: &impl ConnectionTrait,
    request: &TicketRequest::Model,
) -> Result<RequestSubject, sea_orm::DbErr> {
    if let Some(role_id) = request.role_id {
        return Ok(Role::Entity::find_by_id(role_id)
            .one(db)
            .await?
            .map_or(RequestSubject::Gone, RequestSubject::Role));
    }
    if let Some(target_id) = request.target_id {
        return Ok(warpgate_db_entities::Target::Entity::find_by_id(target_id)
            .one(db)
            .await?
            .map_or(RequestSubject::Gone, |t| RequestSubject::Target(t.name)));
    }
    Ok(RequestSubject::Gone)
}

/// Whether the request asks for heavy access: a role that allows any
/// command, or shows secrets unmasked. Requests for a target, and for a
/// role that is gone, are not heavy.
pub const fn request_weight(subject: &RequestSubject) -> RequestWeight {
    match subject {
        RequestSubject::Role(role) => RequestWeight {
            any_command: role.any_command,
            secrets_unmasked: role.secrets_unmasked,
        },
        RequestSubject::Target(_) | RequestSubject::Gone => RequestWeight {
            any_command: false,
            secrets_unmasked: false,
        },
    }
}

/// Approves a pending request for a role and grants the role until the
/// grant ends. `Ok(None)` when the request is not pending (any more).
///
/// `shown` is the weight the approver was shown (the marker on the list row
/// or the chat post). When the role allows more now, nothing is decided and
/// the answer is [`WarpgateError::RequestHeavierThanShown`]
pub async fn approve_ticket_request(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
    admin_user_id: Option<UserId>,
    shown: RequestWeight,
) -> Result<Option<TicketRequest::Model>, WarpgateError> {
    let txn = begin_write(db).await?;

    let Some(mut request) = TicketRequest::Entity::find_by_id(request_id)
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .one(&txn)
        .await?
    else {
        return Ok(None);
    };
    let Some(role_id) = request.role_id else {
        return Err(WarpgateError::InvalidRequest(
            "This request asks for a target; requests for a target can no longer be approved"
                .into(),
        ));
    };
    let Some(user) = User::Entity::find_by_id(request.user_id).one(&txn).await? else {
        return Err(WarpgateError::UserNotFound(request.user_id.to_string()));
    };
    // Locked so that the role cannot become heavier between this check and
    // the commit
    let Some(role) = Role::Entity::find_by_id(role_id)
        .lock_exclusive()
        .one(&txn)
        .await?
    else {
        return Err(WarpgateError::InvalidRequest(
            "The requested role no longer exists".into(),
        ));
    };
    if request_weight(&RequestSubject::Role(role.clone())).exceeds(shown) {
        return Err(WarpgateError::RequestHeavierThanShown);
    }

    // The settings in force now, read in the write transaction
    let policy = Parameters::Entity::find()
        .one(&txn)
        .await?
        .ok_or_else(|| WarpgateError::InconsistentState("the parameters row is missing".into()))?;
    let row = RequestableRole::Entity::find_by_id(role_id)
        .one(&txn)
        .await?;
    let held = held_roles(&txn, request.user_id).await?;
    if let Err(refusal) = may_approve_role(
        policy.ticket_self_service_enabled,
        row.is_some(),
        row.as_ref().is_some_and(|row| eligible(row, &held)),
    ) {
        return Err(WarpgateError::InvalidRequest(
            match refusal {
                RoleRequestRefusal::Disabled => "Ticket requests are not enabled",
                RoleRequestRefusal::NotRequestable => "The role is no longer requestable",
                RoleRequestRefusal::NotEligible | RoleRequestRefusal::AlreadyHeld => {
                    "The requester no longer meets the role's requirement"
                }
            }
            .into(),
        ));
    }
    let Some(duration) = grant_duration(
        request.requested_duration_seconds,
        max_duration(
            row.and_then(|row| row.max_duration_seconds),
            policy.ticket_max_duration_seconds,
        ),
    ) else {
        return Err(WarpgateError::InvalidRequest(
            "The configured maximum leaves no time to grant".into(),
        ));
    };

    let now = OffsetDateTime::now_utc();
    let ends = grant_end(now, duration)
        .map_err(|_| WarpgateError::InconsistentState("The grant is out of range".into()))?;

    let existing = UserRoleAssignment::Entity::find()
        .filter(UserRoleAssignment::Column::UserId.eq(request.user_id))
        .filter(UserRoleAssignment::Column::RoleId.eq(role_id))
        .lock_exclusive()
        .one(&txn)
        .await?;
    let assignment = match &existing {
        Some(a) if a.active() => a.expires_at.map_or(Assignment::Standing, |t| {
            Assignment::Until(t.unix_timestamp())
        }),
        _ => Assignment::Inactive,
    };
    let assignment_changed = granted_expiry(assignment, ends.unix_timestamp()).is_some();
    if assignment_changed {
        match existing {
            Some(existing) => {
                let was_active = existing.active();
                let mut model: UserRoleAssignment::ActiveModel = existing.into();
                if !was_active {
                    model.granted_at = Set(Some(now));
                }
                model.expires_at = Set(Some(ends));
                model.revoked_at = Set(None);
                model.update(&txn).await?;
            }
            None => {
                UserRoleAssignment::ActiveModel {
                    user_id: Set(request.user_id),
                    role_id: Set(role_id),
                    granted_at: Set(Some(now)),
                    expires_at: Set(Some(ends)),
                    revoked_at: Set(None),
                }
                .insert(&txn)
                .await?;
            }
        }
    }

    let update = TicketRequest::Entity::update_many()
        .col_expr(
            TicketRequest::Column::Status,
            Expr::value(TicketRequestStatus::Approved),
        )
        .col_expr(
            TicketRequest::Column::RequestedDurationSeconds,
            Expr::value(Some(duration)),
        )
        .col_expr(
            TicketRequest::Column::ResolvedByUserId,
            Expr::value(admin_user_id),
        )
        .col_expr(TicketRequest::Column::ResolvedAt, Expr::value(now))
        .filter(TicketRequest::Column::Id.eq(request.id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .exec(&txn)
        .await?;
    if update.rows_affected != 1 {
        return Ok(None);
    }
    txn.commit().await?;

    request.status = TicketRequestStatus::Approved;
    request.requested_duration_seconds = Some(duration);
    request.resolved_by_user_id = admin_user_id;
    request.resolved_at = Some(now);
    audit_decision(&request, admin_user_id);
    AuditEvent::TicketRoleGranted {
        request_id: request.id,
        user_id: request.user_id,
        username: user.username,
        role_id,
        role_name: role.name,
        expires_at: ends,
        assignment_changed,
        actor_user_id: admin_user_id,
    }
    .emit();
    Ok(Some(request))
}

fn audit_decision(request: &TicketRequest::Model, admin_user_id: Option<UserId>) {
    info!(
        target: "audit",
        _type = "TicketApprovalDecided1",
        request_id = %request.id,
        user_id = %request.user_id,
        role_id = request.role_id.map(|id| id.to_string()),
        target_id = request.target_id.map(|id| id.to_string()),
        actor_user_id = admin_user_id.map(|id| id.to_string()),
        approved = request.status == TicketRequestStatus::Approved,
        duration_seconds = request.requested_duration_seconds,
        "Ticket request decided"
    );
}

/// `via` records where the human denied it, for the requester to see
pub async fn deny_ticket_request(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
    admin_user_id: Option<UserId>,
    reason: Option<String>,
    via: TicketRequestDeniedVia,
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

    let now = OffsetDateTime::now_utc();
    let update = TicketRequest::Entity::update_many()
        .col_expr(
            TicketRequest::Column::Status,
            Expr::value(TicketRequestStatus::Denied),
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
        .col_expr(TicketRequest::Column::DeniedVia, Expr::value(Some(via)))
        .filter(TicketRequest::Column::Id.eq(request.id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .exec(db)
        .await?;
    if update.rows_affected != 1 {
        return Ok(None);
    }
    let mut request = request;
    request.status = TicketRequestStatus::Denied;
    request.resolved_by_user_id = admin_user_id;
    request.resolved_at = Some(now);
    request.deny_reason = reason;
    request.denied_via = Some(via);
    audit_decision(&request, admin_user_id);
    Ok(Some(request))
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
