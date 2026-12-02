//! The admin permissions a Warpgate user holds through admin roles.

use sea_orm::{EntityTrait, ModelTrait};
use warpgate_common::{AdminPermissionSet, UserId, WarpgateError};
use warpgate_db_entities::{AdminRole, User};

pub async fn user_admin_permission_set(
    db: &sea_orm::DatabaseConnection,
    user_id: UserId,
) -> Result<AdminPermissionSet, WarpgateError> {
    let Some(user_model) = User::Entity::find_by_id(user_id).one(db).await? else {
        return Ok(AdminPermissionSet::none());
    };
    // An agent holds no admin permission, whatever assignment rows exist.
    if user_model.is_agent {
        return Ok(AdminPermissionSet::none());
    }

    let roles = user_model.find_related(AdminRole::Entity).all(db).await?;
    Ok(AdminPermissionSet::from_roles(
        roles.into_iter().map(Into::into),
    ))
}
