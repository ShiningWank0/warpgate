//! Which roles can be requested with a ticket request, by whom and for how
//! long (fork addition). Listing is open to every administrator; a change
//! needs the permission to assign roles, since an approved request assigns
//! the role, and is audited.

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ActiveModelTrait, EntityTrait, QueryOrder, Set};
use warpgate_common::{AdminPermission, RoleId, WarpgateError};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{RequestableRole, Role, begin_write};

use super::AdminContext;

/// Longest maximum accepted: a year
const MAX_DURATION_LIMIT_SECONDS: i64 = 366 * 24 * 3600;

#[derive(Object)]
struct RoleRequestSettings {
    /// Users (and agents) may request the role
    requestable: bool,
    /// Longest grant a request may ask for; the global maximum applies too
    max_duration_seconds: Option<i64>,
    /// Only holders of this role may request it; anyone when unset
    requestable_by_role_id: Option<RoleId>,
}

#[derive(Object)]
struct RequestableRoleView {
    role_id: RoleId,
    role_name: String,
    max_duration_seconds: Option<i64>,
    requestable_by_role_id: Option<RoleId>,
}

#[derive(ApiResponse)]
enum ListResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<RequestableRoleView>>),
}

#[derive(ApiResponse)]
enum SettingsResponse {
    #[oai(status = 200)]
    Ok(Json<RoleRequestSettings>),
    /// The settings are refused; the body says why
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

fn view(row: Option<RequestableRole::Model>) -> RoleRequestSettings {
    row.map_or(
        RoleRequestSettings {
            requestable: false,
            max_duration_seconds: None,
            requestable_by_role_id: None,
        },
        |row| RoleRequestSettings {
            requestable: true,
            max_duration_seconds: row.max_duration_seconds,
            requestable_by_role_id: row.requestable_by_role_id,
        },
    )
}

pub struct Api;

#[OpenApi]
impl Api {
    #[oai(
        path = "/requestable-roles",
        method = "get",
        operation_id = "get_requestable_roles"
    )]
    async fn api_list(&self, admin: AdminContext) -> Result<ListResponse, WarpgateError> {
        let rows = RequestableRole::Entity::find()
            .find_also_related(Role::Entity)
            .order_by_asc(Role::Column::Name)
            .all(&admin.services().db)
            .await?;
        Ok(ListResponse::Ok(Json(
            rows.into_iter()
                .filter_map(|(row, role)| {
                    role.map(|role| RequestableRoleView {
                        role_id: row.role_id,
                        role_name: role.name,
                        max_duration_seconds: row.max_duration_seconds,
                        requestable_by_role_id: row.requestable_by_role_id,
                    })
                })
                .collect(),
        )))
    }

    #[oai(
        path = "/role/:id/requests",
        method = "get",
        operation_id = "get_role_request_settings"
    )]
    async fn api_get(
        &self,
        admin: AdminContext,
        id: Path<RoleId>,
    ) -> Result<SettingsResponse, WarpgateError> {
        let db = &admin.services().db;
        if Role::Entity::find_by_id(id.0).one(db).await?.is_none() {
            return Ok(SettingsResponse::NotFound);
        }
        let row = RequestableRole::Entity::find_by_id(id.0).one(db).await?;
        Ok(SettingsResponse::Ok(Json(view(row))))
    }

    #[oai(
        path = "/role/:id/requests",
        method = "put",
        operation_id = "update_role_request_settings"
    )]
    async fn api_update(
        &self,
        admin: AdminContext,
        id: Path<RoleId>,
        body: Json<RoleRequestSettings>,
    ) -> Result<SettingsResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesAssign)?;
        if let Some(max) = body.max_duration_seconds
            && !(60..=MAX_DURATION_LIMIT_SECONDS).contains(&max)
        {
            return Ok(SettingsResponse::BadRequest(Json(format!(
                "max_duration_seconds: from 60 to {MAX_DURATION_LIMIT_SECONDS}"
            ))));
        }
        if body.requestable_by_role_id == Some(id.0) {
            return Ok(SettingsResponse::BadRequest(Json(
                "requestable_by_role_id: holders of the role do not need to request it".into(),
            )));
        }
        let db = &admin.services().db;
        let txn = begin_write(db).await?;
        let Some(role) = Role::Entity::find_by_id(id.0).one(&txn).await? else {
            return Ok(SettingsResponse::NotFound);
        };
        if let Some(required) = body.requestable_by_role_id
            && Role::Entity::find_by_id(required)
                .one(&txn)
                .await?
                .is_none()
        {
            return Ok(SettingsResponse::BadRequest(Json(
                "requestable_by_role_id: no such role".into(),
            )));
        }
        RequestableRole::Entity::delete_by_id(role.id)
            .exec(&txn)
            .await?;
        let row = if body.requestable {
            Some(
                RequestableRole::ActiveModel {
                    role_id: Set(role.id),
                    max_duration_seconds: Set(body.max_duration_seconds),
                    requestable_by_role_id: Set(body.requestable_by_role_id),
                }
                .insert(&txn)
                .await?,
            )
        } else {
            None
        };
        txn.commit().await?;
        let settings = view(row);
        AuditEvent::RequestableRoleChanged {
            role_id: role.id,
            role_name: role.name,
            requestable: settings.requestable,
            max_duration_seconds: settings.max_duration_seconds,
            requestable_by_role_id: settings.requestable_by_role_id,
            actor_user_id: admin.auth.user_id(),
        }
        .emit();
        Ok(SettingsResponse::Ok(Json(settings)))
    }
}
