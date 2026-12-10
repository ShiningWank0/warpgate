//! The Discord integration's admin side: which Discord account acts as which
//! Warpgate user, and the comments recorded from Discord threads.
//!
//! A link lets a Discord account decide requests, approve logins and cancel
//! approvals from Discord with the linked user's permissions, so managing links takes the admin-roles permission,
//! the one that already governs who holds which admin permission.

use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Enum, Object, OpenApi};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set,
};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{AdminPermission, UserId, WarpgateError};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{DiscordComment, DiscordUserLink, User};

use super::AdminContext;
use super::common::is_unique_violation;

const MAX_COMMENTS: u64 = 500;

pub struct Api;

#[derive(Object)]
struct DiscordUserLinkView {
    id: Uuid,
    discord_user_id: String,
    user_id: UserId,
    username: String,
    created: OffsetDateTime,
}

#[derive(Object)]
struct NewDiscordUserLink {
    /// The person's Discord user ID (Discord: Settings → Advanced → Developer
    /// Mode, then "Copy User ID").
    discord_user_id: String,
    user_id: UserId,
}

#[derive(Enum, Clone, Copy, PartialEq, Eq)]
#[oai(rename_all = "snake_case")]
enum DiscordCommentKind {
    TicketRequest,
    AgentReport,
}

impl DiscordCommentKind {
    const fn stored(self) -> &'static str {
        match self {
            Self::TicketRequest => "ticket_request",
            Self::AgentReport => "agent_report",
        }
    }

    /// The permission needed to read the comments on this kind of item:
    /// the same one that is needed to see the item itself.
    const fn read_permission(self) -> AdminPermission {
        match self {
            Self::TicketRequest => AdminPermission::TicketRequestsManage,
            Self::AgentReport => AdminPermission::SessionsView,
        }
    }
}

#[derive(Object)]
struct DiscordCommentView {
    id: Uuid,
    author_discord_id: String,
    /// The Warpgate user the author was linked to when they wrote it.
    author_user_id: Option<UserId>,
    author_username: Option<String>,
    /// Plain text written in Discord. Never interpret it as markup.
    content: String,
    created: OffsetDateTime,
}

#[derive(ApiResponse)]
enum ListLinksResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<DiscordUserLinkView>>),
}

#[derive(ApiResponse)]
enum CreateLinkResponse {
    #[oai(status = 201)]
    Created(Json<DiscordUserLinkView>),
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

#[derive(ApiResponse)]
enum CommentsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<DiscordCommentView>>),
}

/// Discord ids are unsigned 64-bit integers written in decimal.
fn is_snowflake(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 20
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u64>().is_ok()
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/discord/user-links",
        method = "get",
        operation_id = "get_discord_user_links"
    )]
    async fn list_links(&self, admin: AdminContext) -> Result<ListLinksResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;
        let db = &admin.services().db;
        let links = DiscordUserLink::Entity::find()
            .find_also_related(User::Entity)
            .order_by_asc(DiscordUserLink::Column::Created)
            .all(db)
            .await?;
        Ok(ListLinksResponse::Ok(Json(
            links
                .into_iter()
                .map(|(link, user)| DiscordUserLinkView {
                    id: link.id,
                    discord_user_id: link.discord_user_id,
                    user_id: link.user_id,
                    username: user.map(|u| u.username).unwrap_or_default(),
                    created: link.created,
                })
                .collect(),
        )))
    }

    #[oai(
        path = "/discord/user-links",
        method = "post",
        operation_id = "create_discord_user_link"
    )]
    async fn create_link(
        &self,
        admin: AdminContext,
        body: Json<NewDiscordUserLink>,
    ) -> Result<CreateLinkResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;
        let db = &admin.services().db;
        let discord_user_id = body.discord_user_id.trim().to_string();
        if !is_snowflake(&discord_user_id) {
            return Ok(CreateLinkResponse::BadRequest(Json(
                "discord_user_id must be a numeric Discord user ID".into(),
            )));
        }
        let Some(user) = User::Entity::find_by_id(body.user_id).one(db).await? else {
            return Ok(CreateLinkResponse::BadRequest(Json("no such user".into())));
        };
        if user.is_agent {
            return Ok(CreateLinkResponse::BadRequest(Json(
                "agents cannot be linked to Discord accounts".into(),
            )));
        }
        let inserted = DiscordUserLink::ActiveModel {
            id: Set(Uuid::new_v4()),
            discord_user_id: Set(discord_user_id.clone()),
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
                    "this Discord account is already linked".into(),
                )));
            }
            Err(e) => return Err(e.into()),
        };
        AuditEvent::DiscordUserLinked {
            discord_user_id,
            user_id: user.id,
            username: user.username.clone(),
            actor_user_id: Some(admin.auth.user_id()),
        }
        .emit();
        Ok(CreateLinkResponse::Created(Json(DiscordUserLinkView {
            id: link.id,
            discord_user_id: link.discord_user_id,
            user_id: link.user_id,
            username: user.username,
            created: link.created,
        })))
    }

    #[oai(
        path = "/discord/user-links/:id",
        method = "delete",
        operation_id = "delete_discord_user_link"
    )]
    async fn delete_link(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<DeleteLinkResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;
        let db = &admin.services().db;
        let Some(link) = DiscordUserLink::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(DeleteLinkResponse::NotFound);
        };
        DiscordUserLink::Entity::delete_by_id(link.id)
            .exec(db)
            .await?;
        let username = User::Entity::find_by_id(link.user_id)
            .one(db)
            .await?
            .map(|u| u.username)
            .unwrap_or_default();
        AuditEvent::DiscordUserUnlinked {
            discord_user_id: link.discord_user_id,
            user_id: link.user_id,
            username,
            actor_user_id: Some(admin.auth.user_id()),
        }
        .emit();
        Ok(DeleteLinkResponse::Deleted)
    }

    /// Comments recorded from the Discord thread of a request or report,
    /// oldest first.
    #[oai(
        path = "/discord/comments",
        method = "get",
        operation_id = "get_discord_comments"
    )]
    async fn comments(
        &self,
        admin: AdminContext,
        kind: Query<DiscordCommentKind>,
        ref_id: Query<Uuid>,
    ) -> Result<CommentsResponse, WarpgateError> {
        admin.require(kind.0.read_permission())?;
        let db = &admin.services().db;
        let comments = DiscordComment::Entity::find()
            .filter(DiscordComment::Column::Kind.eq(kind.0.stored()))
            .filter(DiscordComment::Column::RefId.eq(ref_id.0.to_string()))
            .order_by_asc(DiscordComment::Column::Created)
            .limit(MAX_COMMENTS)
            .find_also_related(User::Entity)
            .all(db)
            .await?;
        Ok(CommentsResponse::Ok(Json(
            comments
                .into_iter()
                .map(|(c, user)| DiscordCommentView {
                    id: c.id,
                    author_discord_id: c.author_discord_id,
                    author_user_id: c.author_user_id,
                    author_username: user.map(|u| u.username),
                    content: c.content,
                    created: c.created,
                })
                .collect(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use warpgate_common::AdminPermission;

    use super::{DiscordCommentKind, is_snowflake};

    #[test]
    fn comments_need_the_permission_of_their_item() {
        assert!(matches!(
            DiscordCommentKind::TicketRequest.read_permission(),
            AdminPermission::TicketRequestsManage
        ));
        assert!(matches!(
            DiscordCommentKind::AgentReport.read_permission(),
            AdminPermission::SessionsView
        ));
    }

    #[test]
    fn discord_ids() {
        assert!(is_snowflake("80351110224678912"));
        assert!(!is_snowflake("alice#1234"));
        assert!(!is_snowflake(""));
        assert!(!is_snowflake("18446744073709551616"));
    }
}
