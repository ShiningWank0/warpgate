//! Appearance marks for the signed-in user (fork addition).
//!
//! Returns the caller's own mark and the marks of the targets the caller may
//! see in `GET /targets`, decided by the same rules as that list, and nothing
//! about any other user, role or target.

use std::collections::HashSet;

use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use warpgate_common::{TargetId, UserId, WarpgateError};
use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
use warpgate_core::{ConfigProvider, appearance_marks as marks};
use warpgate_db_entities::AppearanceMark::{MarkColor, MarkIcon};

use crate::api::auth_scheme::AuthedSession;

pub struct Api;

#[derive(Object)]
#[oai(rename = "AppearanceMark")]
pub struct MarkInfo {
    pub color: Option<MarkColor>,
    pub icon: Option<MarkIcon>,
}

#[derive(Object)]
#[oai(rename = "TargetAppearanceMark")]
pub struct TargetMark {
    pub id: TargetId,
    pub name: String,
    pub color: Option<MarkColor>,
    pub icon: Option<MarkIcon>,
}

#[derive(Object)]
#[oai(rename = "AppearanceMarks")]
pub struct MyMarks {
    /// The caller's own mark
    pub user: Option<MarkInfo>,
    /// Marks of the targets the caller can see. Targets without a mark are
    /// not listed.
    pub targets: Vec<TargetMark>,
}

#[derive(ApiResponse)]
enum GetResponse {
    #[oai(status = 200)]
    Ok(Json<MyMarks>),
}

/// The targets `GET /targets` would list for this caller (without a search),
/// and the caller's own user, if the caller is a user.
async fn visible(
    ctx: &AuthedSession,
) -> Result<(HashSet<TargetId>, Option<UserId>), WarpgateError> {
    let services = ctx.services();
    let existing: HashSet<TargetId> = services
        .config_provider
        .list_targets()
        .await?
        .into_iter()
        .map(|t| t.id)
        .collect();

    let (allowed, user) = match &ctx.auth {
        RequestAuthorization::Session(SessionAuthorization::Ticket {
            target_id, user_id, ..
        }) => (HashSet::from([*target_id]), Some(*user_id)),
        RequestAuthorization::Session(SessionAuthorization::User { user_id, .. })
        | RequestAuthorization::UserToken { user_id, .. } => (
            services
                .config_provider
                .authorized_target_ids(*user_id)
                .await?,
            Some(*user_id),
        ),
        // Same as the target list: an admin token sees no targets. Agent
        // tokens never reach this endpoint; a bare cluster peer is no user.
        RequestAuthorization::AdminToken
        | RequestAuthorization::AgentToken { .. }
        | RequestAuthorization::ClusterPeer => (HashSet::new(), None),
    };

    Ok((&existing & &allowed, user))
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/appearance-marks",
        method = "get",
        operation_id = "get_appearance_marks"
    )]
    async fn api_get(&self, ctx: AuthedSession) -> Result<GetResponse, WarpgateError> {
        let (target_ids, user_id) = visible(&ctx).await?;
        let services = ctx.services();
        let db = &services.db;

        let user = match user_id {
            Some(id) => marks::mark_for_user(db, id).await?,
            None => None,
        }
        .map(|m| MarkInfo {
            color: m.color,
            icon: m.icon,
        });

        let by_id = marks::marks_for_targets(db, &target_ids).await?;
        let mut targets = Vec::with_capacity(by_id.len());
        if !by_id.is_empty() {
            for target in services.config_provider.list_targets().await? {
                if let Some(mark) = by_id.get(&target.id) {
                    targets.push(TargetMark {
                        id: target.id,
                        name: target.name,
                        color: mark.color,
                        icon: mark.icon,
                    });
                }
            }
        }

        Ok(GetResponse::Ok(Json(MyMarks { user, targets })))
    }
}
