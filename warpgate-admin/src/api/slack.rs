//! The Slack integration's admin side: which Slack account (workspace and
//! user ID) acts as which Warpgate user.
//!
//! A link lets a Slack account decide requests from Slack with the linked
//! user's permissions, so managing links takes the admin-roles permission,
//! the one that already governs who holds which admin permission.

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ActiveModelTrait, EntityTrait, QueryOrder, Set};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::slack_ids::{is_team_id, is_user_id};
use warpgate_common::{AdminPermission, UserId, WarpgateError};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{SlackUserLink, User};

use super::AdminContext;
use super::common::is_unique_violation;

pub struct Api;

#[derive(Object)]
struct SlackUserLinkView {
    id: Uuid,
    slack_team_id: String,
    slack_user_id: String,
    user_id: UserId,
    username: String,
    created: OffsetDateTime,
}

#[derive(Object)]
struct NewSlackUserLink {
    /// The Slack workspace (team) ID, such as `T0123ABCD`.
    slack_team_id: String,
    /// The person's Slack member ID in that workspace, such as `U0123ABCD`.
    slack_user_id: String,
    user_id: UserId,
}

#[derive(ApiResponse)]
enum ListLinksResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<SlackUserLinkView>>),
}

#[derive(ApiResponse)]
enum CreateLinkResponse {
    #[oai(status = 201)]
    Created(Json<SlackUserLinkView>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(ApiResponse)]
enum DeleteLinkResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/slack/user-links",
        method = "get",
        operation_id = "get_slack_user_links"
    )]
    async fn list_links(&self, admin: AdminContext) -> Result<ListLinksResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;
        let db = &admin.services().db;
        let links = SlackUserLink::Entity::find()
            .find_also_related(User::Entity)
            .order_by_asc(SlackUserLink::Column::Created)
            .all(db)
            .await?;
        Ok(ListLinksResponse::Ok(Json(
            links
                .into_iter()
                .map(|(link, user)| SlackUserLinkView {
                    id: link.id,
                    slack_team_id: link.team_id,
                    slack_user_id: link.slack_user_id,
                    user_id: link.user_id,
                    username: user.map(|u| u.username).unwrap_or_default(),
                    created: link.created,
                })
                .collect(),
        )))
    }

    #[oai(
        path = "/slack/user-links",
        method = "post",
        operation_id = "create_slack_user_link"
    )]
    async fn create_link(
        &self,
        admin: AdminContext,
        body: Json<NewSlackUserLink>,
    ) -> Result<CreateLinkResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;
        let db = &admin.services().db;
        let team_id = body.slack_team_id.trim().to_string();
        let slack_user_id = body.slack_user_id.trim().to_string();
        if !is_team_id(&team_id) {
            return Ok(CreateLinkResponse::BadRequest(Json(
                "slack_team_id must be a Slack workspace ID (T…)".into(),
            )));
        }
        if !is_user_id(&slack_user_id) {
            return Ok(CreateLinkResponse::BadRequest(Json(
                "slack_user_id must be a Slack member ID (U… or W…)".into(),
            )));
        }
        let Some(user) = User::Entity::find_by_id(body.user_id).one(db).await? else {
            return Ok(CreateLinkResponse::BadRequest(Json("no such user".into())));
        };
        if user.is_agent {
            return Ok(CreateLinkResponse::BadRequest(Json(
                "agents cannot be linked to Slack accounts".into(),
            )));
        }
        let inserted = SlackUserLink::ActiveModel {
            id: Set(Uuid::new_v4()),
            team_id: Set(team_id.clone()),
            slack_user_id: Set(slack_user_id.clone()),
            user_id: Set(user.id),
            created: Set(OffsetDateTime::now_utc()),
            created_by_user_id: Set(Some(admin.auth.user_id())),
        }
        .insert(db)
        .await;
        let link = match inserted {
            Ok(link) => link,
            Err(e) if is_unique_violation(&e) => {
                return Ok(CreateLinkResponse::Conflict(Json(
                    "this Slack account is already linked".into(),
                )));
            }
            Err(e) => return Err(e.into()),
        };
        AuditEvent::SlackUserLinked {
            slack_team_id: team_id,
            slack_user_id,
            user_id: user.id,
            username: user.username.clone(),
            actor_user_id: Some(admin.auth.user_id()),
        }
        .emit();
        Ok(CreateLinkResponse::Created(Json(SlackUserLinkView {
            id: link.id,
            slack_team_id: link.team_id,
            slack_user_id: link.slack_user_id,
            user_id: link.user_id,
            username: user.username,
            created: link.created,
        })))
    }

    #[oai(
        path = "/slack/user-links/:id",
        method = "delete",
        operation_id = "delete_slack_user_link"
    )]
    async fn delete_link(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<DeleteLinkResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;
        let db = &admin.services().db;
        let Some(link) = SlackUserLink::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(DeleteLinkResponse::NotFound);
        };
        SlackUserLink::Entity::delete_by_id(link.id)
            .exec(db)
            .await?;
        let username = User::Entity::find_by_id(link.user_id)
            .one(db)
            .await?
            .map(|u| u.username)
            .unwrap_or_default();
        AuditEvent::SlackUserUnlinked {
            slack_team_id: link.team_id,
            slack_user_id: link.slack_user_id,
            user_id: link.user_id,
            username,
            actor_user_id: Some(admin.auth.user_id()),
        }
        .emit();
        Ok(DeleteLinkResponse::Deleted)
    }
}
