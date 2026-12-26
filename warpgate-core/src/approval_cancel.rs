//! Cancelling an approval: of a role request (from the admin interface or
//! a Slack or Discord button), or of a login's browser approval.
//!
//! A role request's approval takes back only what it granted. Each approval
//! records (`role_request_grants`) when its grant ends, whether it set the
//! assignment's end, and what the requester held outside requests at that
//! moment. Cancelling looks at the assignment as it is now:
//!
//! * when its end is the one this approval set, it becomes what it would be
//!   without the approval: the part held outside requests (if it has not
//!   ended) or the latest end of the other approvals still running, whichever
//!   lasts longer; with neither, the role ends now. When that end is another
//!   approval's, it is recorded as set by that approval, with what was held
//!   outside requests, so that a later cancel or approval reads it the same
//!   way;
//! * otherwise the assignment was set by something else since (an
//!   administrator, a longer approval) and is left as it is.
//!
//! An administrator who revokes the role or moves its end closer cuts the
//! grants recorded until then to that end ([`crate::role_assignments`]). A
//! grant cut to the moment of a revocation has nothing left to cancel.
//!
//! The sessions of the requester that lose their target are closed at once.
//!
//! A login's approval closes that one connection if it is still open, and
//! ends the reuse of an approval given for a target or all targets.
//!
//! Every cancel is one write transaction that changes an approval only
//! while it is approved, so two presses (or a press and an expiry) cancel
//! it once. Approvals made before grants were recorded cannot be cancelled.

use std::collections::HashMap;

use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, Set,
};
use time::OffsetDateTime;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::auth::{ApprovalKind, ApprovalScope};
use warpgate_common::{RoleId, UserId, UserSessionId, WarpgateError};
use warpgate_db_entities::SessionApprovalRequest::{self as Sar, ApprovalRequestStatus};
use warpgate_db_entities::TicketRequest::{TicketRequestDeniedVia, TicketRequestStatus};
use warpgate_db_entities::{
    Parameters, Role, RoleRequestGrant, TicketRequest, User, UserRoleAssignment, UserSession,
    begin_write,
};

use crate::cluster::ClusterNotification;
use crate::logging::AuditEvent;
use crate::{Services, SessionsFilter};

/// What the requester held of a role outside requests
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Assigned {
    pub standing: bool,
    pub until: Option<OffsetDateTime>,
}

/// What the requester holds of the role outside requests, given the
/// assignment as it is before an approval: nothing when it is not active;
/// when its end is one an earlier approval set, what that approval found;
/// otherwise the assignment itself.
pub(crate) async fn assigned_outside_requests(
    db: &impl ConnectionTrait,
    user_id: UserId,
    role_id: RoleId,
    existing: Option<&UserRoleAssignment::Model>,
) -> Result<Assigned, sea_orm::DbErr> {
    let Some(existing) = existing.filter(|a| a.active()) else {
        return Ok(Assigned::default());
    };
    let Some(until) = existing.expires_at else {
        return Ok(Assigned {
            standing: true,
            until: None,
        });
    };
    let set_by = RoleRequestGrant::Entity::find()
        .filter(RoleRequestGrant::Column::UserId.eq(user_id))
        .filter(RoleRequestGrant::Column::RoleId.eq(role_id))
        .filter(RoleRequestGrant::Column::Changed.eq(true))
        .filter(RoleRequestGrant::Column::EndsAt.eq(until))
        .order_by_desc(RoleRequestGrant::Column::GrantedAt)
        .one(db)
        .await?;
    Ok(set_by.map_or(
        Assigned {
            standing: false,
            until: Some(until),
        },
        |g| Assigned {
            standing: g.assigned_standing,
            until: g.assigned_until,
        },
    ))
}

pub(crate) struct NewGrant {
    pub request_id: Uuid,
    pub user_id: UserId,
    pub role_id: RoleId,
    pub granted_at: OffsetDateTime,
    pub ends_at: OffsetDateTime,
    pub changed: bool,
    pub assigned: Assigned,
}

pub(crate) async fn record_grant(
    db: &impl ConnectionTrait,
    grant: NewGrant,
) -> Result<(), sea_orm::DbErr> {
    RoleRequestGrant::ActiveModel {
        request_id: Set(grant.request_id),
        user_id: Set(grant.user_id),
        role_id: Set(grant.role_id),
        granted_at: Set(grant.granted_at),
        ends_at: Set(grant.ends_at),
        changed: Set(grant.changed),
        assigned_standing: Set(grant.assigned.standing),
        assigned_until: Set(grant.assigned.until),
        cancelled_at: Set(None),
        cancelled_by_user_id: Set(None),
        role_kept: Set(None),
    }
    .insert(db)
    .await?;
    Ok(())
}

/// How an approval stands
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalState {
    /// What it granted is still in force: it may be cancelled
    InForce,
    Cancelled {
        at: OffsetDateTime,
        /// `None` for the admin token, or a user that is gone
        by: Option<String>,
        /// A role request's role stayed in force another way
        role_kept: bool,
    },
    /// Nothing left to cancel: the granted time ran out, or the login's
    /// connection ended
    Ended,
    /// Not an approval that can be cancelled: not approved, or approved
    /// before approvals were recorded
    NotCancellable,
}

async fn username(
    db: &impl ConnectionTrait,
    id: Option<UserId>,
) -> Result<Option<String>, sea_orm::DbErr> {
    Ok(match id {
        Some(id) => User::Entity::find_by_id(id)
            .one(db)
            .await?
            .map(|u| u.username),
        None => None,
    })
}

/// Whether the approval of a role request still grants something, given its
/// recorded grant: approved, and the granted time not over
pub fn role_grant_in_force(
    request: &TicketRequest::Model,
    grant: Option<&RoleRequestGrant::Model>,
    now: OffsetDateTime,
) -> bool {
    request.status == TicketRequestStatus::Approved && grant.is_some_and(|g| g.ends_at > now)
}

/// The recorded grants of these requests, by request
pub async fn grants_of(
    db: &impl ConnectionTrait,
    request_ids: impl IntoIterator<Item = Uuid>,
) -> Result<HashMap<Uuid, RoleRequestGrant::Model>, sea_orm::DbErr> {
    Ok(RoleRequestGrant::Entity::find()
        .filter(RoleRequestGrant::Column::RequestId.is_in(request_ids))
        .all(db)
        .await?
        .into_iter()
        .map(|g| (g.request_id, g))
        .collect())
}

/// The role requests whose approval is in force now (so can be cancelled),
/// oldest approval first
pub async fn role_approvals_in_force(
    db: &impl ConnectionTrait,
) -> Result<Vec<TicketRequest::Model>, sea_orm::DbErr> {
    let running: Vec<Uuid> = RoleRequestGrant::Entity::find()
        .filter(RoleRequestGrant::Column::EndsAt.gt(OffsetDateTime::now_utc()))
        .filter(RoleRequestGrant::Column::CancelledAt.is_null())
        .order_by_asc(RoleRequestGrant::Column::GrantedAt)
        .select_only()
        .column(RoleRequestGrant::Column::RequestId)
        .into_tuple()
        .all(db)
        .await?;
    let mut requests: HashMap<Uuid, TicketRequest::Model> = TicketRequest::Entity::find()
        .filter(TicketRequest::Column::Id.is_in(running.clone()))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Approved))
        .all(db)
        .await?
        .into_iter()
        .map(|r| (r.id, r))
        .collect();
    Ok(running
        .into_iter()
        .filter_map(|id| requests.remove(&id))
        .collect())
}

/// The shortest audit log retention (seconds) that keeps the audit log of
/// every role request whose approval is in force until its grant ends: over
/// those approvals, the longest time from the filing of the request to the
/// end of the grant, rounded up to a whole second. `None` with no approval
/// in force. Same filter as [`role_approvals_in_force`]
pub async fn audit_retention_needed(
    db: &impl ConnectionTrait,
) -> Result<Option<i64>, sea_orm::DbErr> {
    let running: Vec<(Uuid, OffsetDateTime)> = RoleRequestGrant::Entity::find()
        .filter(RoleRequestGrant::Column::EndsAt.gt(OffsetDateTime::now_utc()))
        .filter(RoleRequestGrant::Column::CancelledAt.is_null())
        .select_only()
        .column(RoleRequestGrant::Column::RequestId)
        .column(RoleRequestGrant::Column::EndsAt)
        .into_tuple()
        .all(db)
        .await?;
    let filed: HashMap<Uuid, OffsetDateTime> = TicketRequest::Entity::find()
        .filter(TicketRequest::Column::Id.is_in(running.iter().map(|(id, _)| *id)))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Approved))
        .select_only()
        .column(TicketRequest::Column::Id)
        .column(TicketRequest::Column::Created)
        .into_tuple()
        .all(db)
        .await?
        .into_iter()
        .collect();
    Ok(running
        .into_iter()
        .filter_map(|(id, ends)| {
            let span = ends - *filed.get(&id)?;
            Some(span.whole_seconds() + i64::from(span.subsec_nanoseconds() > 0))
        })
        .max())
}

/// The browser approvals of logins in force now (so can be cancelled):
/// their connection is open, or they may still be reused. Oldest first.
pub async fn login_approvals_in_force(
    db: &impl ConnectionTrait,
) -> Result<Vec<Sar::Model>, sea_orm::DbErr> {
    let open: Vec<UserSessionId> = UserSession::Entity::find()
        .filter(UserSession::Column::Ended.is_null())
        .select_only()
        .column(UserSession::Column::Id)
        .into_tuple()
        .all(db)
        .await?;
    let approved = || {
        Sar::Entity::find()
            .filter(Sar::Column::Kind.eq(ApprovalKind::User))
            .filter(Sar::Column::Status.eq(ApprovalRequestStatus::Approved))
    };
    let mut rows = approved()
        .filter(Sar::Column::SessionId.is_in(open))
        .all(db)
        .await?;
    let grace = Parameters::Entity::find()
        .one(db)
        .await?
        .and_then(|p| p.web_approval_grace_period_seconds)
        .filter(|s| *s > 0);
    if let Some(seconds) = grace {
        let reusable = approved()
            .filter(Sar::Column::Scope.is_in([ApprovalScope::Target, ApprovalScope::AllTargets]))
            .filter(
                Sar::Column::ResolvedAt
                    .gt(OffsetDateTime::now_utc() - time::Duration::seconds(seconds)),
            )
            .all(db)
            .await?;
        for row in reusable {
            let key = (row.session_id, row.target.clone(), row.started);
            if !rows
                .iter()
                .any(|r| (r.session_id, r.target.clone(), r.started) == key)
            {
                rows.push(row);
            }
        }
    }
    rows.sort_by_key(|r| r.resolved_at.unwrap_or(r.started));
    Ok(rows)
}

/// How the approval of a role request stands now
pub async fn role_approval_state(
    db: &impl ConnectionTrait,
    request: &TicketRequest::Model,
) -> Result<ApprovalState, sea_orm::DbErr> {
    let Some(grant) = RoleRequestGrant::Entity::find_by_id(request.id)
        .one(db)
        .await?
    else {
        return Ok(ApprovalState::NotCancellable);
    };
    Ok(match request.status {
        TicketRequestStatus::Cancelled => ApprovalState::Cancelled {
            at: grant.cancelled_at.unwrap_or(grant.granted_at),
            by: username(db, grant.cancelled_by_user_id).await?,
            role_kept: grant.role_kept == Some(true),
        },
        TicketRequestStatus::Approved
            if role_grant_in_force(request, Some(&grant), OffsetDateTime::now_utc()) =>
        {
            ApprovalState::InForce
        }
        TicketRequestStatus::Approved => ApprovalState::Ended,
        TicketRequestStatus::Pending | TicketRequestStatus::Denied => ApprovalState::NotCancellable,
    })
}

/// Whether a login's approval still grants something: its connection is
/// open, or (given for a target or all targets) it may still be reused
async fn login_in_force(
    db: &impl ConnectionTrait,
    row: &Sar::Model,
) -> Result<(bool, bool), sea_orm::DbErr> {
    let open = UserSession::Entity::find_by_id(row.session_id)
        .one(db)
        .await?
        .is_some_and(|s| s.ended.is_none());
    let reusable = matches!(
        row.scope,
        Some(ApprovalScope::Target | ApprovalScope::AllTargets)
    );
    let reused = match (reusable, row.resolved_at) {
        (true, Some(resolved_at)) => {
            let grace = Parameters::Entity::find()
                .one(db)
                .await?
                .and_then(|p| p.web_approval_grace_period_seconds)
                .filter(|s| *s > 0);
            grace.is_some_and(|seconds| {
                resolved_at + time::Duration::seconds(seconds) > OffsetDateTime::now_utc()
            })
        }
        _ => false,
    };
    Ok((open, reused))
}

/// How a login's browser approval stands now
pub async fn login_approval_state(
    db: &impl ConnectionTrait,
    row: &Sar::Model,
) -> Result<ApprovalState, sea_orm::DbErr> {
    if row.kind != ApprovalKind::User {
        return Ok(ApprovalState::NotCancellable);
    }
    Ok(match row.status {
        ApprovalRequestStatus::Cancelled => ApprovalState::Cancelled {
            at: row.cancelled_at.or(row.resolved_at).unwrap_or(row.started),
            by: row.cancelled_by_username.clone(),
            role_kept: false,
        },
        ApprovalRequestStatus::Approved => {
            let (open, reused) = login_in_force(db, row).await?;
            if open || reused {
                ApprovalState::InForce
            } else {
                ApprovalState::Ended
            }
        }
        _ => ApprovalState::NotCancellable,
    })
}

/// Who cancels
#[derive(Clone, Debug)]
pub struct CancelActor {
    /// `None` for the admin token
    pub user_id: Option<UserId>,
    pub username: Option<String>,
}

#[derive(Debug)]
pub enum CancelOutcome<T> {
    /// Cancelled by this call
    Cancelled(T),
    /// It was cancelled before: nothing changed
    AlreadyCancelled,
    /// Nothing left to cancel (or never an approval that can be cancelled):
    /// nothing changed
    NothingLeft,
    NotFound,
}

/// A role request's approval, cancelled
#[derive(Debug)]
pub struct RoleCancelled {
    pub request: TicketRequest::Model,
    /// The role stayed in force another way
    pub role_kept: bool,
    /// Until when it stays, when kept (`None`: with no end)
    pub kept_until: Option<OffsetDateTime>,
}

/// An assignment's end as compared here: `None` means not in force
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Held {
    Until(OffsetDateTime),
    Standing,
}

/// Cancels the approval of a role request, in one write transaction. See
/// the module documentation for what it takes back.
pub async fn cancel_role_approval_in_db(
    db: &DatabaseConnection,
    request_id: Uuid,
    actor: &CancelActor,
) -> Result<CancelOutcome<RoleCancelled>, WarpgateError> {
    let txn = begin_write(db).await?;
    let Some(mut request) = TicketRequest::Entity::find_by_id(request_id)
        .lock_exclusive()
        .one(&txn)
        .await?
    else {
        return Ok(CancelOutcome::NotFound);
    };
    match request.status {
        TicketRequestStatus::Cancelled => return Ok(CancelOutcome::AlreadyCancelled),
        TicketRequestStatus::Approved => {}
        TicketRequestStatus::Pending | TicketRequestStatus::Denied => {
            return Ok(CancelOutcome::NothingLeft);
        }
    }
    let (Some(role_id), Some(grant)) = (
        request.role_id,
        RoleRequestGrant::Entity::find_by_id(request_id)
            .lock_exclusive()
            .one(&txn)
            .await?,
    ) else {
        return Ok(CancelOutcome::NothingLeft);
    };
    let now = OffsetDateTime::now_utc();
    if grant.ends_at <= now {
        return Ok(CancelOutcome::NothingLeft);
    }

    let assignment = UserRoleAssignment::Entity::find()
        .filter(UserRoleAssignment::Column::UserId.eq(request.user_id))
        .filter(UserRoleAssignment::Column::RoleId.eq(role_id))
        .lock_exclusive()
        .one(&txn)
        .await?;
    // The other approvals of the same role for the same user still running
    let others: Vec<Uuid> = RoleRequestGrant::Entity::find()
        .filter(RoleRequestGrant::Column::UserId.eq(request.user_id))
        .filter(RoleRequestGrant::Column::RoleId.eq(role_id))
        .filter(RoleRequestGrant::Column::RequestId.ne(request_id))
        .filter(RoleRequestGrant::Column::EndsAt.gt(now))
        .select_only()
        .column(RoleRequestGrant::Column::RequestId)
        .into_tuple()
        .all(&txn)
        .await?;
    let running_ids: Vec<Uuid> = TicketRequest::Entity::find()
        .filter(TicketRequest::Column::Id.is_in(others))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Approved))
        .select_only()
        .column(TicketRequest::Column::Id)
        .into_tuple()
        .all(&txn)
        .await?;
    let running = RoleRequestGrant::Entity::find()
        .filter(RoleRequestGrant::Column::RequestId.is_in(running_ids))
        .all(&txn)
        .await?;
    let others_end = running.iter().map(|g| g.ends_at).max();

    let (role_kept, kept_until) = match assignment {
        Some(a) if a.active() => {
            let set_by_this = grant.changed && a.expires_at == Some(grant.ends_at);
            if set_by_this {
                let outside = if grant.assigned_standing {
                    Some(Held::Standing)
                } else {
                    grant.assigned_until.filter(|t| *t > now).map(Held::Until)
                };
                let without = outside.max(others_end.map(Held::Until));
                let mut model: UserRoleAssignment::ActiveModel = a.into();
                match without {
                    None => {
                        model.revoked_at = Set(Some(now));
                        model.update(&txn).await?;
                        (false, None)
                    }
                    Some(Held::Standing) => {
                        model.expires_at = Set(None);
                        model.update(&txn).await?;
                        (true, None)
                    }
                    Some(Held::Until(t)) => {
                        model.expires_at = Set(Some(t));
                        model.update(&txn).await?;
                        if others_end == Some(t) {
                            // The end now is another approval's: it set it,
                            // over what was held outside requests
                            RoleRequestGrant::Entity::update_many()
                                .col_expr(RoleRequestGrant::Column::Changed, Expr::value(true))
                                .col_expr(
                                    RoleRequestGrant::Column::AssignedStanding,
                                    Expr::value(grant.assigned_standing),
                                )
                                .col_expr(
                                    RoleRequestGrant::Column::AssignedUntil,
                                    Expr::value(grant.assigned_until),
                                )
                                .filter(
                                    RoleRequestGrant::Column::RequestId.is_in(
                                        running
                                            .iter()
                                            .filter(|g| g.ends_at == t)
                                            .map(|g| g.request_id),
                                    ),
                                )
                                .exec(&txn)
                                .await?;
                        }
                        (true, Some(t))
                    }
                }
            } else {
                // Set by something else since: it stays as it is
                (true, a.expires_at)
            }
        }
        // Not in force (revoked or expired by other means): nothing to end
        _ => (false, None),
    };

    let update = TicketRequest::Entity::update_many()
        .col_expr(
            TicketRequest::Column::Status,
            Expr::value(TicketRequestStatus::Cancelled),
        )
        .filter(TicketRequest::Column::Id.eq(request_id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Approved))
        .exec(&txn)
        .await?;
    if update.rows_affected != 1 {
        return Ok(CancelOutcome::AlreadyCancelled);
    }
    RoleRequestGrant::Entity::update_many()
        .col_expr(
            RoleRequestGrant::Column::CancelledAt,
            Expr::value(Some(now)),
        )
        .col_expr(
            RoleRequestGrant::Column::CancelledByUserId,
            Expr::value(actor.user_id),
        )
        .col_expr(
            RoleRequestGrant::Column::RoleKept,
            Expr::value(Some(role_kept)),
        )
        .filter(RoleRequestGrant::Column::RequestId.eq(request_id))
        .exec(&txn)
        .await?;
    txn.commit().await?;
    request.status = TicketRequestStatus::Cancelled;
    Ok(CancelOutcome::Cancelled(RoleCancelled {
        request,
        role_kept,
        kept_until,
    }))
}

/// A login's approval, cancelled
#[derive(Debug)]
pub struct LoginCancelled {
    pub row: Sar::Model,
    /// Its connection was open, and is closed now
    pub connection_open: bool,
    /// It could still be reused, and is not any more
    pub reuse_ended: bool,
}

/// Cancels the browser approval of the login `session_id` for `target`, in
/// one write transaction. With `started`, only the question asked then.
pub async fn cancel_login_approval_in_db(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    target: &str,
    started: Option<OffsetDateTime>,
    actor: &CancelActor,
) -> Result<CancelOutcome<LoginCancelled>, WarpgateError> {
    let txn = begin_write(db).await?;
    let Some(mut row) = Sar::Entity::find_by_id((session_id, ApprovalKind::User, target.into()))
        .lock_exclusive()
        .one(&txn)
        .await?
        .filter(|row| started.is_none_or(|s| s == row.started))
    else {
        return Ok(CancelOutcome::NotFound);
    };
    match row.status {
        ApprovalRequestStatus::Cancelled => return Ok(CancelOutcome::AlreadyCancelled),
        ApprovalRequestStatus::Approved => {}
        _ => return Ok(CancelOutcome::NothingLeft),
    }
    let (open, reused) = login_in_force(&txn, &row).await?;
    if !open && !reused {
        return Ok(CancelOutcome::NothingLeft);
    }
    let now = OffsetDateTime::now_utc();
    let update = Sar::Entity::update_many()
        .col_expr(
            Sar::Column::Status,
            Expr::value(ApprovalRequestStatus::Cancelled),
        )
        .col_expr(Sar::Column::CancelledAt, Expr::value(Some(now)))
        .col_expr(Sar::Column::CancelledByUserId, Expr::value(actor.user_id))
        .col_expr(
            Sar::Column::CancelledByUsername,
            Expr::value(actor.username.clone()),
        )
        .filter(Sar::Column::SessionId.eq(row.session_id))
        .filter(Sar::Column::Kind.eq(ApprovalKind::User))
        .filter(Sar::Column::Target.eq(row.target.clone()))
        .filter(Sar::Column::Started.eq(row.started))
        .filter(Sar::Column::Status.eq(ApprovalRequestStatus::Approved))
        .exec(&txn)
        .await?;
    if update.rows_affected != 1 {
        return Ok(CancelOutcome::AlreadyCancelled);
    }
    txn.commit().await?;
    row.status = ApprovalRequestStatus::Cancelled;
    row.cancelled_at = Some(now);
    row.cancelled_by_user_id = actor.user_id;
    row.cancelled_by_username.clone_from(&actor.username);
    Ok(CancelOutcome::Cancelled(LoginCancelled {
        row,
        connection_open: open,
        reuse_ended: reused,
    }))
}

impl Services {
    /// Cancels the approval of a role request (see the module
    /// documentation), records it, and closes at once the requester's
    /// sessions that lost their target.
    pub async fn cancel_role_approval(
        &self,
        request_id: Uuid,
        actor: &CancelActor,
        via: TicketRequestDeniedVia,
    ) -> Result<CancelOutcome<RoleCancelled>, WarpgateError> {
        let outcome = cancel_role_approval_in_db(&self.db, request_id, actor).await?;
        if let CancelOutcome::Cancelled(cancelled) = &outcome {
            let request = &cancelled.request;
            // After the commit: a lookup that fails names nobody rather
            // than undoing the cancel
            let requester = username(&self.db, Some(request.user_id))
                .await
                .ok()
                .flatten();
            let role_name = match request.role_id {
                Some(id) => Role::Entity::find_by_id(id)
                    .one(&self.db)
                    .await
                    .ok()
                    .flatten()
                    .map(|r| r.name),
                None => None,
            };
            AuditEvent::TicketApprovalCancelled {
                request_id,
                user_id: request.user_id,
                username: requester,
                role_id: request.role_id,
                role_name,
                actor_user_id: actor.user_id,
                actor_username: actor.username.clone(),
                via,
                role_ended: !cancelled.role_kept,
                kept_until: cancelled.kept_until,
            }
            .emit();
            if let Err(error) = self
                .close_sessions_without_role_access_of(Some(request.user_id))
                .await
            {
                // The periodic sweep closes them in any case
                warn!(%error, %request_id, "Could not close the sessions of a cancelled approval");
            }
        }
        Ok(outcome)
    }

    /// Cancels the browser approval of a login: its connection is closed if
    /// still open, and the approval is not reused any more.
    pub async fn cancel_login_approval(
        &self,
        session_id: UserSessionId,
        target: &str,
        started: Option<OffsetDateTime>,
        actor: &CancelActor,
        via: TicketRequestDeniedVia,
    ) -> Result<CancelOutcome<LoginCancelled>, WarpgateError> {
        let outcome =
            cancel_login_approval_in_db(&self.db, session_id, target, started, actor).await?;
        if let CancelOutcome::Cancelled(cancelled) = &outcome {
            let row = &cancelled.row;
            AuditEvent::LoginApprovalCancelled {
                session_id,
                user_id: row.user_id,
                username: row.username.clone(),
                target: row.target.clone(),
                scope: row.scope,
                actor_user_id: actor.user_id,
                actor_username: actor.username.clone(),
                via,
                connection_closed: cancelled.connection_open,
                reuse_ended: cancelled.reuse_ended,
            }
            .emit();
            self.cluster
                .notify_global(ClusterNotification::SessionApprovalsChanged);
            if cancelled.connection_open
                && let Err(error) = self
                    .close_sessions(SessionsFilter::Sessions {
                        ids: vec![session_id],
                    })
                    .await
            {
                warn!(%error, %session_id, "Could not close the connection of a cancelled approval");
                return Err(error);
            }
        }
        Ok(outcome)
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests;
