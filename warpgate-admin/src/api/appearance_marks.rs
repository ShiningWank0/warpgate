//! Appearance marks (fork addition): colours for users, roles and targets and
//! icons for users and targets, shown in the web UI.
//!
//! Any administrator may read them, as any administrator may list users,
//! roles and targets. Setting one needs the permission that editing that
//! object needs (`users_edit` plus the rank check for users, `access_roles_edit`,
//! `targets_edit`). Values are checked against the closed lists by the request
//! types themselves.

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use tracing::info;
use uuid::Uuid;
use warpgate_common::{AdminPermission, RoleId, TargetId, UserId, WarpgateError};
use warpgate_common_http::errors::bad_request;
use warpgate_core::appearance_marks::{self as marks, Mark, MarkSubject, SetMarkError};
use warpgate_db_entities::AppearanceMark::{MarkColor, MarkIcon};

use super::{AdminContext, guard_user_mutation};

pub struct Api;

/// The mark of one user, role or target.
#[derive(Object)]
#[oai(rename = "AppearanceMarkEntry")]
struct Entry {
    id: Uuid,
    color: Option<MarkColor>,
    icon: Option<MarkIcon>,
}

/// Every mark. Objects without a mark are not listed.
#[derive(Object)]
#[oai(rename = "AppearanceMarks")]
struct AllMarks {
    users: Vec<Entry>,
    roles: Vec<Entry>,
    targets: Vec<Entry>,
}

/// A new mark. Leaving out both parts removes the mark.
#[derive(Object)]
#[oai(rename = "AppearanceMarkRequest", deny_unknown_fields)]
struct MarkRequest {
    color: Option<MarkColor>,
    /// Users and targets only.
    icon: Option<MarkIcon>,
}

#[derive(Object)]
#[oai(rename = "AppearanceMark")]
struct MarkResponse {
    color: Option<MarkColor>,
    icon: Option<MarkIcon>,
}

#[derive(ApiResponse)]
enum GetResponse {
    #[oai(status = 200)]
    Ok(Json<AllMarks>),
}

#[derive(ApiResponse)]
enum SetResponse {
    #[oai(status = 200)]
    Ok(Json<MarkResponse>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

fn entries(marks: impl IntoIterator<Item = (Uuid, Mark)>) -> Vec<Entry> {
    let mut entries: Vec<Entry> = marks
        .into_iter()
        .map(|(id, mark)| Entry {
            id,
            color: mark.color,
            icon: mark.icon,
        })
        .collect();
    entries.sort_by_key(|e| e.id);
    entries
}

async fn set(
    admin: &AdminContext,
    subject: MarkSubject,
    body: MarkRequest,
) -> Result<SetResponse, WarpgateError> {
    let mark = Mark {
        color: body.color,
        icon: body.icon,
    };
    match marks::set_mark(&admin.services().db, subject, mark).await {
        Ok(()) => {
            info!(
                ?subject,
                color = mark.color.map(MarkColor::as_str),
                icon = mark.icon.map(MarkIcon::as_str),
                by = %admin.auth.user_id(),
                "Appearance mark changed"
            );
            Ok(SetResponse::Ok(Json(MarkResponse {
                color: mark.color,
                icon: mark.icon,
            })))
        }
        Err(SetMarkError::NotFound) => Ok(SetResponse::NotFound),
        Err(err @ SetMarkError::IconNotAllowed) => {
            Ok(SetResponse::BadRequest(bad_request(err.to_string())))
        }
        Err(SetMarkError::Db(err)) => Err(err.into()),
    }
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/appearance-marks",
        method = "get",
        operation_id = "get_appearance_marks"
    )]
    async fn api_get(&self, admin: AdminContext) -> Result<GetResponse, WarpgateError> {
        // Readable by any administrator, like the lists of users, roles and
        // targets themselves
        let all = marks::all_marks(&admin.services().db).await?;
        Ok(GetResponse::Ok(Json(AllMarks {
            users: entries(all.users.into_iter().map(|(id, m)| (id.0, m))),
            roles: entries(all.roles.into_iter().map(|(id, m)| (id.0, m))),
            targets: entries(all.targets.into_iter().map(|(id, m)| (id.0, m))),
        })))
    }

    #[oai(
        path = "/appearance-marks/users/:id",
        method = "put",
        operation_id = "set_user_appearance_mark",
        transform = "guard_user_mutation"
    )]
    async fn api_set_user(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        body: Json<MarkRequest>,
    ) -> Result<SetResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;
        set(&admin, MarkSubject::User(id.0), body.0).await
    }

    #[oai(
        path = "/appearance-marks/roles/:id",
        method = "put",
        operation_id = "set_role_appearance_mark"
    )]
    async fn api_set_role(
        &self,
        admin: AdminContext,
        id: Path<RoleId>,
        body: Json<MarkRequest>,
    ) -> Result<SetResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesEdit)?;
        set(&admin, MarkSubject::Role(id.0), body.0).await
    }

    #[oai(
        path = "/appearance-marks/targets/:id",
        method = "put",
        operation_id = "set_target_appearance_mark"
    )]
    async fn api_set_target(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
        body: Json<MarkRequest>,
    ) -> Result<SetResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;
        set(&admin, MarkSubject::Target(id.0), body.0).await
    }
}
