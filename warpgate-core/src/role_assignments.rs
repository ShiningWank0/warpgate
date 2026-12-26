//! Taking back or moving the end of a role a user holds, outside requests: an
//! administrator, or the roles an SSO login maps.
//!
//! What such a change decides also holds for the approvals of role requests
//! made before it. Their recorded grants (`role_request_grants`) are cut to
//! the new end in the same transaction, so that no later cancel or approval
//! counts them as running past it.

use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QuerySelect, Set,
};
use time::OffsetDateTime;
use warpgate_common::{RoleId, UserId, WarpgateError};
use warpgate_db_entities::{RoleRequestGrant, UserRoleAssignment, begin_write};

async fn find(
    db: &impl ConnectionTrait,
    user_id: UserId,
    role_id: RoleId,
) -> Result<Option<UserRoleAssignment::Model>, WarpgateError> {
    Ok(UserRoleAssignment::Entity::find()
        .filter(UserRoleAssignment::Column::UserId.eq(user_id))
        .filter(UserRoleAssignment::Column::RoleId.eq(role_id))
        .lock_exclusive()
        .one(db)
        .await?)
}

/// Cuts the recorded grants of the role that run past `end`. The assignment's
/// end is no longer one they set
async fn cut_grants(
    db: &impl ConnectionTrait,
    user_id: UserId,
    role_id: RoleId,
    end: OffsetDateTime,
) -> Result<(), WarpgateError> {
    RoleRequestGrant::Entity::update_many()
        .col_expr(RoleRequestGrant::Column::EndsAt, Expr::value(end))
        .col_expr(RoleRequestGrant::Column::Changed, Expr::value(false))
        .filter(RoleRequestGrant::Column::UserId.eq(user_id))
        .filter(RoleRequestGrant::Column::RoleId.eq(role_id))
        .filter(RoleRequestGrant::Column::CancelledAt.is_null())
        .filter(RoleRequestGrant::Column::EndsAt.gt(end))
        .exec(db)
        .await?;
    Ok(())
}

/// Revokes the role now. `false` when the user has no assignment of it
pub async fn revoke(
    db: &DatabaseConnection,
    user_id: UserId,
    role_id: RoleId,
) -> Result<bool, WarpgateError> {
    let txn = begin_write(db).await?;
    let Some(assignment) = find(&txn, user_id, role_id).await? else {
        return Ok(false);
    };
    let now = OffsetDateTime::now_utc();
    let mut model: UserRoleAssignment::ActiveModel = assignment.into();
    model.revoked_at = Set(Some(now));
    model.update(&txn).await?;
    cut_grants(&txn, user_id, role_id, now).await?;
    txn.commit().await?;
    Ok(true)
}

/// An assignment whose end was set
#[derive(Debug)]
pub struct EndSet {
    pub assignment: UserRoleAssignment::Model,
    /// It was revoked, and is not any more
    pub revocation_cleared: bool,
}

/// Sets when the role ends (`None`: it does not), and puts a revoked one back
/// in force. `None` when the user has no assignment of it
pub async fn set_end(
    db: &DatabaseConnection,
    user_id: UserId,
    role_id: RoleId,
    expires_at: Option<OffsetDateTime>,
) -> Result<Option<EndSet>, WarpgateError> {
    let txn = begin_write(db).await?;
    let Some(assignment) = find(&txn, user_id, role_id).await? else {
        return Ok(None);
    };
    let revocation_cleared = assignment.revoked_at.is_some();
    let mut model: UserRoleAssignment::ActiveModel = assignment.into();
    model.expires_at = Set(expires_at);
    model.revoked_at = Set(None);
    let assignment = model.update(&txn).await?;
    if let Some(end) = expires_at {
        cut_grants(&txn, user_id, role_id, end).await?;
    }
    txn.commit().await?;
    Ok(Some(EndSet {
        assignment,
        revocation_cleared,
    }))
}
