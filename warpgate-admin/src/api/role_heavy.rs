//! Whether a role is marked heavy (fork addition). A request for a heavy
//! role carries the heavy marker in its Slack and Discord posts. The mark
//! grants nothing. Changing it needs the permission to edit roles and is
//! audited; reading it is part of the role (`GET /role/{id}`).

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use warpgate_common::{AdminPermission, RoleId, WarpgateError};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{Role, begin_write};

use super::AdminContext;

#[derive(Object)]
struct RoleHeavy {
    /// Requests for this role are marked heavy in chat posts
    heavy: bool,
}

#[derive(ApiResponse)]
enum HeavyResponse {
    #[oai(status = 200)]
    Ok(Json<RoleHeavy>),
    #[oai(status = 404)]
    NotFound,
}

pub struct Api;

#[OpenApi]
impl Api {
    #[oai(
        path = "/role/:id/heavy",
        method = "put",
        operation_id = "update_role_heavy"
    )]
    async fn api_update(
        &self,
        admin: AdminContext,
        id: Path<RoleId>,
        body: Json<RoleHeavy>,
    ) -> Result<HeavyResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesEdit)?;
        let db = &admin.services().db;
        let txn = begin_write(db).await?;
        let Some(role) = Role::Entity::find_by_id(id.0).one(&txn).await? else {
            return Ok(HeavyResponse::NotFound);
        };
        let before = role.heavy;
        let mut model: Role::ActiveModel = role.into();
        model.heavy = Set(body.heavy);
        let role = model.update(&txn).await?;
        txn.commit().await?;
        if before != role.heavy {
            AuditEvent::RoleHeavyChanged {
                role_id: role.id,
                role_name: role.name.clone(),
                heavy: role.heavy,
                actor_user_id: admin.auth.user_id(),
            }
            .emit();
        }
        Ok(HeavyResponse::Ok(Json(RoleHeavy { heavy: role.heavy })))
    }
}
