//! Disabling and enabling a whole account, a person's or an agent's.
//!
//! A disabled account is refused at every entry point by every method, its
//! logins in progress are refused and its open sessions end at once, and its
//! pending requests cannot be approved. Nothing is deleted: roles,
//! credentials, keys, API tokens, the per-entry settings of its credential
//! policy and its history stay, so enabling it restores it exactly as it was.
//! Nobody disables their own account, and a disable that would leave no
//! enabled full administrator is refused
//! ([`super::admin_self_guard`]).

use poem_openapi::Object;
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter};
use warpgate_common::{UserId, WarpgateError};
use warpgate_core::SessionsFilter;
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::User;

use super::AdminContext;
use super::admin_self_guard::{AdminRemovalTxn, acting_user};

#[derive(Object)]
pub struct AccountDisabledRequest {
    /// `true` disables the account, `false` enables it again
    pub disabled: bool,
}

/// Disables or enables `user_id` for `actor`. `Ok(true)` when the account
/// changed, `Ok(false)` when it already was so.
pub async fn set_account_disabled(
    db: &DatabaseConnection,
    actor: Option<UserId>,
    user_id: UserId,
    disabled: bool,
) -> Result<bool, WarpgateError> {
    if !disabled {
        return flip(db, user_id, false).await;
    }
    if actor == Some(user_id) {
        return Err(WarpgateError::InvalidRequest(
            "You cannot disable your own account.".into(),
        ));
    }
    let guard = AdminRemovalTxn::begin(db).await?;
    let changed = flip(guard.conn(), user_id, true).await?;
    guard.finish().await?;
    Ok(changed)
}

async fn flip<C: ConnectionTrait>(
    db: &C,
    user_id: UserId,
    disabled: bool,
) -> Result<bool, WarpgateError> {
    let result = User::Entity::update_many()
        .col_expr(User::Column::Disabled, Expr::value(disabled))
        .filter(User::Column::Id.eq(user_id))
        .filter(User::Column::Disabled.eq(!disabled))
        .exec(db)
        .await?;
    Ok(result.rows_affected == 1)
}

/// The admin API's disable and enable, for a person or an agent: the change,
/// then the account's logins in progress and its sessions end (all protocols,
/// web sessions included), then the audit event.
pub async fn apply(
    admin: &AdminContext,
    user: &User::Model,
    disabled: bool,
) -> Result<(), WarpgateError> {
    let services = admin.services();
    let changed = set_account_disabled(&services.db, acting_user(admin), user.id, disabled).await?;
    if disabled {
        services.refuse_logins_of_disabled_account(user.id).await;
        // As deleting a user does. Also when it already was disabled, so that
        // nothing opened in between stays.
        services
            .close_sessions(SessionsFilter::User { user_id: user.id })
            .await?;
    }
    if changed {
        let user_id = user.id;
        let username = user.username.clone();
        let is_agent = user.is_agent;
        let actor_user_id = admin.auth.user_id();
        if disabled {
            AuditEvent::AccountDisabled {
                user_id,
                username,
                is_agent,
                actor_user_id,
            }
        } else {
            AuditEvent::AccountEnabled {
                user_id,
                username,
                is_agent,
                actor_user_id,
            }
        }
        .emit();
    }
    Ok(())
}
