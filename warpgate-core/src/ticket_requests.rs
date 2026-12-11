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
use tokio::sync::Mutex;
use tracing::*;
use uuid::Uuid;
use warpgate_common::request_weight::RequestWeight;
use warpgate_common::ticket_request_policy::{
    Assignment, DurationError, GrantRefusal, RoleRequestRefusal, grant_duration, granted_expiry,
    max_duration, may_approve_role, may_request_role, requested_duration, shown_maximum,
};
use warpgate_common::{RoleId, UserId, WarpgateConfig, WarpgateError};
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

/// `log.audit_retention` in force, in seconds: after it, the cleanup
/// deletes a request (unless its approval is still in force), so no request
/// asks for longer and no grant ends later
async fn audit_retention_seconds(
    config: &Mutex<WarpgateConfig>,
    db: &sea_orm::DatabaseConnection,
) -> Result<i64, WarpgateError> {
    let log = crate::setting_overrides::log_from(config, db).await?;
    Ok(seconds(&log))
}

fn seconds(log: &warpgate_common::LogConfig) -> i64 {
    i64::try_from(log.audit_retention.as_secs()).unwrap_or(i64::MAX)
}

/// The roles this user could request now, by name. Empty when ticket
/// requests are switched off.
pub async fn requestable_roles(
    db: &sea_orm::DatabaseConnection,
    config: &Mutex<WarpgateConfig>,
    user_id: UserId,
) -> Result<Vec<RequestableRoleInfo>, WarpgateError> {
    let retention = audit_retention_seconds(config, db).await?;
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
                max_duration_seconds: Some(shown_maximum(
                    max_duration(row.max_duration_seconds, policy.ticket_max_duration_seconds),
                    retention,
                )),
                role,
            });
        }
    }
    out.sort_by(|a, b| a.role.name.cmp(&b.role.name));
    Ok(out)
}

/// Who filed a request, as the audit log names them
struct Requester {
    username: String,
    is_agent: bool,
}

/// Why filing was refused, for the server's audit log only: unlike the
/// answer to the requester, it tells an unknown role from one that is not
/// requestable or not for them
struct Refused {
    reason: &'static str,
    error: CreateTicketRequestError,
}

/// A refusal to file, or a failure that is not one
enum FilingError {
    Refused(Refused),
    Internal(CreateTicketRequestError),
}

impl From<sea_orm::DbErr> for FilingError {
    fn from(e: sea_orm::DbErr) -> Self {
        Self::Internal(e.into())
    }
}

const fn refused(reason: &'static str, error: CreateTicketRequestError) -> FilingError {
    FilingError::Refused(Refused { reason, error })
}

fn invalid(reason: &'static str, message: impl Into<String>) -> FilingError {
    refused(
        reason,
        CreateTicketRequestError::InvalidInput(message.into()),
    )
}

/// Untrusted text from a request, as it goes into the audit log: one line,
/// and no longer than the stored reason may be
pub(crate) fn audit_text(text: &str, max_chars: usize) -> String {
    warpgate_common::fork_names::one_line(&text.chars().take(max_chars).collect::<String>())
}

/// Longest reason a request keeps, in characters
const MAX_DESCRIPTION_CHARS: usize = 2000;

/// Records a request that was refused when it was filed: who asked, for
/// what, and why it was refused. Used here, and by the APIs for what they
/// refuse before asking this module.
pub fn audit_filing_refused(
    user_id: UserId,
    username: &str,
    is_agent: bool,
    role_name: &str,
    duration_seconds: Option<i64>,
    description: &str,
    reason: &str,
) {
    AuditEvent::TicketRequestRefused {
        user_id,
        username: username.to_owned(),
        is_agent,
        role_name: audit_text(role_name, warpgate_common::fork_names::MAX_NAME_CHARS),
        duration_seconds,
        description: audit_text(description, MAX_DESCRIPTION_CHARS),
        reason: reason.to_owned(),
    }
    .emit();
}

pub async fn create_ticket_request(
    db: &sea_orm::DatabaseConnection,
    config: &Mutex<WarpgateConfig>,
    params: CreateTicketRequestParams,
) -> Result<TicketRequestResult, CreateTicketRequestError> {
    let requester = User::Entity::find_by_id(params.user_id).one(db).await?;
    let requester = Requester {
        is_agent: requester.as_ref().is_some_and(|u| u.is_agent),
        username: requester.map_or_else(|| params.username.clone(), |u| u.username),
    };
    let (user_id, role_name, duration_seconds, description) = (
        params.user_id,
        params.role_name.clone(),
        params.duration_seconds,
        params.description.clone(),
    );
    match file_request(db, config, params, &requester).await {
        Ok(result) => Ok(result),
        Err(FilingError::Internal(error)) => Err(error),
        Err(FilingError::Refused(Refused { reason, error })) => {
            audit_filing_refused(
                user_id,
                &requester.username,
                requester.is_agent,
                &role_name,
                duration_seconds,
                &description,
                reason,
            );
            Err(error)
        }
    }
}

async fn file_request(
    db: &sea_orm::DatabaseConnection,
    config: &Mutex<WarpgateConfig>,
    params: CreateTicketRequestParams,
    requester: &Requester,
) -> Result<TicketRequestResult, FilingError> {
    let retention = audit_retention_seconds(config, db)
        .await
        .map_err(|e| FilingError::Internal(e.into()))?;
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
            return Err(invalid("disabled", "Ticket requests are not enabled"));
        }
        Err(RoleRequestRefusal::NotRequestable) => {
            return Err(refused(
                if role.is_some() {
                    "not_requestable"
                } else {
                    "unknown_role"
                },
                CreateTicketRequestError::RoleNotFound,
            ));
        }
        Err(RoleRequestRefusal::NotEligible) => {
            return Err(refused(
                "not_eligible",
                CreateTicketRequestError::RoleNotFound,
            ));
        }
        Err(RoleRequestRefusal::AlreadyHeld) => {
            return Err(refused(
                "already_held",
                CreateTicketRequestError::AlreadyHeld,
            ));
        }
    }
    let (Some(role), Some(row)) = (role, row) else {
        return Err(refused(
            "unknown_role",
            CreateTicketRequestError::RoleNotFound,
        ));
    };

    if policy.ticket_require_description && params.description.trim().is_empty() {
        return Err(invalid(
            "description_required",
            "A description is required for ticket requests",
        ));
    }
    if params.description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(invalid(
            "description_too_long",
            "Description must be 2000 characters or fewer",
        ));
    }

    let duration = requested_duration(
        params.duration_seconds,
        policy.ticket_default_duration_seconds,
        max_duration(row.max_duration_seconds, policy.ticket_max_duration_seconds),
        retention,
    )
    .map_err(|error| match error {
        DurationError::NotPositive => {
            invalid("invalid_duration", "Duration must be a positive number")
        }
        DurationError::BelowMinimum => {
            invalid("invalid_duration", "Minimum duration is 60 seconds")
        }
        DurationError::AboveMaximum { max } => invalid(
            "duration_above_maximum",
            format!("Requested duration exceeds maximum of {max} seconds"),
        ),
        DurationError::Missing => invalid("no_duration", "A duration is required"),
    })?;

    // Refused here rather than at approval: a grant ending past the last
    // representable time cannot be given as asked
    let created = OffsetDateTime::now_utc();
    grant_end(created, duration)
        .map_err(|_| invalid("invalid_duration", "Duration is out of range"))?;

    let txn = begin_write(db).await?;
    let existing_pending = TicketRequest::Entity::find()
        .filter(TicketRequest::Column::UserId.eq(params.user_id))
        .filter(TicketRequest::Column::RoleId.eq(role.id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .count(&txn)
        .await?;
    if existing_pending > 0 {
        return Err(invalid(
            "already_pending",
            "You already have a pending request for this role",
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
    txn.commit().await?;

    AuditEvent::TicketRequestFiled {
        request_id,
        user_id: request.user_id,
        username: requester.username.clone(),
        is_agent: requester.is_agent,
        role_id: role.id,
        role_name: role.name.clone(),
        duration_seconds: duration,
        description: audit_text(&request.description, MAX_DESCRIPTION_CHARS),
        weight: role.weight(),
    }
    .emit();
    info!(
        "Created pending ticket request {} for user {} for role {}",
        request_id, requester.username, role.name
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

/// What the request's role allows, and whether it is heavy
/// (`Role::Model::weight`). Requests for a target, and for a role that is
/// gone, are not heavy.
pub const fn request_weight(subject: &RequestSubject) -> RequestWeight {
    match subject {
        RequestSubject::Role(role) => role.weight(),
        RequestSubject::Target(_) | RequestSubject::Gone => RequestWeight {
            any_command: false,
            secrets_unmasked: false,
            heavy: false,
        },
    }
}

/// Approves a pending request for a role and grants the role until the
/// grant ends. `Ok(None)` when the request is not pending (any more).
///
/// `shown` is the weight the approver was shown (the marker on the list row
/// or the chat post). When the role allows more now, nothing is decided and
/// the answer is [`WarpgateError::RequestHeavierThanShown`].
///
/// `shown_digest` is the digest of what a chat post showed of the role
/// ([`crate::shown_role::ShownRole::digest`]). When it is given and the role
/// is not what the post showed any more, nothing is decided and the answer
/// is [`WarpgateError::RequestChangedSinceShown`]. The admin interface does
/// not give one. `via` says where the human approved it, for the audit log
pub async fn approve_ticket_request(
    db: &sea_orm::DatabaseConnection,
    config: &Mutex<WarpgateConfig>,
    request_id: Uuid,
    admin_user_id: Option<UserId>,
    shown: RequestWeight,
    shown_digest: Option<&str>,
    via: TicketRequestDeniedVia,
) -> Result<Option<TicketRequest::Model>, WarpgateError> {
    // The file's value before the write transaction, so that the
    // configuration mutex is never awaited inside it
    let file_log = config.lock().await.store.log.clone();
    let txn = begin_write(db).await?;
    // The saved value, read first in the write transaction with the
    // parameters row locked until the commit (after the grant is written).
    // A shorter retention saved in the admin interface either applies to
    // this grant or waits for it and sees it (the save is refused while it
    // would delete the audit log of a grant in force:
    // `approval_cancel::audit_retention_needed`). The first lock this
    // transaction takes, so it is never part of a lock cycle
    let retention = seconds(&crate::setting_overrides::log_over_for_update(file_log, &txn).await?);

    let Some(mut request) = TicketRequest::Entity::find_by_id(request_id)
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .one(&txn)
        .await?
    else {
        return Ok(None);
    };
    // Refused before anything else: the expiry sweep denies it
    let expiry = Parameters::Entity::find()
        .one(&txn)
        .await?
        .and_then(|p| p.ticket_request_expiry_seconds);
    if expired(request.created, expiry, OffsetDateTime::now_utc()) {
        return Err(WarpgateError::RequestExpired);
    }
    let Some(role_id) = request.role_id else {
        return Err(WarpgateError::InvalidRequest(
            "This request asks for a target; requests for a target can no longer be approved"
                .into(),
        ));
    };
    let Some(user) = User::Entity::find_by_id(request.user_id).one(&txn).await? else {
        return Err(WarpgateError::UserNotFound(request.user_id.to_string()));
    };
    // The one check for every surface (admin interface and API, Slack,
    // Discord): the request stays pending and can still be denied
    if user.disabled {
        return Err(WarpgateError::InvalidRequest(
            "The requester's account is disabled".into(),
        ));
    }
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
    // Read in the write transaction, after the role row is locked
    let shown_role = match shown_digest {
        Some(digest) => {
            let now = crate::shown_role::load(&txn, &role, request.user_id).await?;
            if now.digest() != digest {
                return Err(WarpgateError::RequestChangedSinceShown);
            }
            Some((now.targets, digest.to_owned()))
        }
        None => None,
    };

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
    let now = OffsetDateTime::now_utc();
    // The grant ends no later than the moment the cleanup may delete the
    // request
    let left = request
        .created
        .checked_add(Duration::seconds(retention))
        .map_or(i64::MAX, |deleted| (deleted - now).whole_seconds());
    let duration = match grant_duration(
        request.requested_duration_seconds,
        max_duration(
            row.and_then(|row| row.max_duration_seconds),
            policy.ticket_max_duration_seconds,
        ),
        left,
    ) {
        Ok(duration) => duration,
        Err(GrantRefusal::NoTimeUnderMaximum) => {
            return Err(WarpgateError::InvalidRequest(
                "The configured maximum leaves no time to grant".into(),
            ));
        }
        Err(GrantRefusal::RetentionTooClose) => {
            return Err(WarpgateError::InvalidRequest(
                "The audit log retention leaves no time to grant".into(),
            ));
        }
    };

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
    // What the requester holds outside requests, so that cancelling this
    // approval can take back only what it granted
    let assigned = crate::approval_cancel::assigned_outside_requests(
        &txn,
        request.user_id,
        role_id,
        existing.as_ref(),
    )
    .await?;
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
    crate::approval_cancel::record_grant(
        &txn,
        crate::approval_cancel::NewGrant {
            request_id: request.id,
            user_id: request.user_id,
            role_id,
            granted_at: now,
            ends_at: ends,
            changed: assignment_changed,
            assigned,
        },
    )
    .await?;
    txn.commit().await?;

    request.status = TicketRequestStatus::Approved;
    request.requested_duration_seconds = Some(duration);
    request.resolved_by_user_id = admin_user_id;
    request.resolved_at = Some(now);
    audit_decision(
        db,
        &request,
        admin_user_id,
        Decision {
            requester: Some(user.username.clone()),
            role_name: Some(role.name.clone()),
            via,
            shown: Some(shown),
            shown_role,
        },
    )
    .await;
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

/// What the audit log says about a decision beyond the request row
struct Decision {
    /// `None` when the user is gone
    requester: Option<String>,
    /// `None` for a request for a target, or a role that is gone
    role_name: Option<String>,
    via: TicketRequestDeniedVia,
    /// The weight the approver was shown; `None` for a denial, which
    /// carries none
    shown: Option<RequestWeight>,
    /// For an approval from a chat post: the target names it showed, and
    /// the digest of everything it showed of the role
    shown_role: Option<(Vec<String>, String)>,
}

async fn audit_decision(
    db: &impl ConnectionTrait,
    request: &TicketRequest::Model,
    admin_user_id: Option<UserId>,
    decision: Decision,
) {
    // After the commit: a lookup that fails names nobody rather than
    // undoing the decision
    let decider = match admin_user_id {
        Some(id) => User::Entity::find_by_id(id)
            .one(db)
            .await
            .ok()
            .flatten()
            .map(|u| u.username),
        None => None,
    };
    AuditEvent::TicketRequestDecided {
        request_id: request.id,
        user_id: request.user_id,
        username: decision.requester,
        role_id: request.role_id,
        role_name: decision.role_name,
        target_id: request.target_id,
        actor_user_id: admin_user_id,
        actor_username: decider,
        approved: request.status == TicketRequestStatus::Approved,
        via: decision.via,
        deny_reason: request
            .deny_reason
            .as_deref()
            .map(|r| audit_text(r, MAX_DESCRIPTION_CHARS)),
        shown: decision.shown,
        shown_targets: decision.shown_role.as_ref().map(|(t, _)| t.clone()),
        shown_digest: decision.shown_role.map(|(_, d)| d),
        duration_seconds: request.requested_duration_seconds,
    }
    .emit();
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
        if r.chars().count() > MAX_DESCRIPTION_CHARS {
            r.chars().take(MAX_DESCRIPTION_CHARS).collect::<String>()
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
    let requester = User::Entity::find_by_id(request.user_id)
        .one(db)
        .await
        .ok()
        .flatten()
        .map(|u| u.username);
    let role_name = match request.role_id {
        Some(id) => Role::Entity::find_by_id(id)
            .one(db)
            .await
            .ok()
            .flatten()
            .map(|r| r.name),
        None => None,
    };
    audit_decision(
        db,
        &request,
        admin_user_id,
        Decision {
            requester,
            role_name,
            via,
            shown: None,
            shown_role: None,
        },
    )
    .await;
    Ok(Some(request))
}

/// The reason recorded on a request denied because nobody decided it in
/// time. Kept in English, like every recorded value
pub const EXPIRED_REASON: &str = "Expired: not decided in time";

/// Whether a request filed at `created` has been pending for the limit
/// (`limit_seconds`) or longer at `now`. No limit, a limit that is not
/// positive or one that reaches past the representable range: never
pub fn expired(created: OffsetDateTime, limit_seconds: Option<i64>, now: OffsetDateTime) -> bool {
    limit_seconds
        .filter(|limit| *limit > 0)
        .and_then(|limit| created.checked_add(Duration::seconds(limit)))
        .is_some_and(|end| end <= now)
}

/// Denies the pending requests that have been pending for the limit in
/// force or longer, each the way [`deny_ticket_request`] denies one: with
/// no deciding user, [`EXPIRED_REASON`] and
/// [`TicketRequestDeniedVia::Expiry`], audited. Nothing without a limit.
/// Returns how many were denied
pub async fn deny_expired_ticket_requests(
    db: &sea_orm::DatabaseConnection,
) -> Result<usize, WarpgateError> {
    let Some(limit) = Parameters::Entity::get(db)
        .await?
        .ticket_request_expiry_seconds
        .filter(|limit| *limit > 0)
    else {
        return Ok(0);
    };
    let Some(cutoff) = OffsetDateTime::now_utc().checked_sub(Duration::seconds(limit)) else {
        return Ok(0);
    };
    let ids: Vec<Uuid> = TicketRequest::Entity::find()
        .select_only()
        .column(TicketRequest::Column::Id)
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .filter(TicketRequest::Column::Created.lte(cutoff))
        .into_tuple()
        .all(db)
        .await?;
    let mut denied = 0;
    for id in ids {
        // `None`: decided in the meantime
        if deny_ticket_request(
            db,
            id,
            None,
            Some(EXPIRED_REASON.into()),
            TicketRequestDeniedVia::Expiry,
        )
        .await?
        .is_some()
        {
            denied += 1;
        }
    }
    Ok(denied)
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
