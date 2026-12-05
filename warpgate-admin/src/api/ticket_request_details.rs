use std::collections::{HashMap, HashSet};

use poem_openapi::Object;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{RoleId, TargetId, UserId, WarpgateError};
use warpgate_core::ticket_requests::{grant_ends_at, request_subject, request_weight};
use warpgate_db_entities::TicketRequest::TicketRequestStatus;
use warpgate_db_entities::{Target, TicketRequest, User};

/// ticket request with resolved username and role (or target) name
#[derive(Debug, Clone, Serialize, Object)]
#[oai(rename = "TicketRequest")]
pub struct TicketRequestDetails {
    pub id: Uuid,
    pub user_id: UserId,
    /// Empty if the user has been deleted
    pub username: Option<String>,
    /// The role asked for
    pub role_id: Option<RoleId>,
    /// Empty if the role has been deleted
    pub role_name: Option<String>,
    /// Set instead of the role on requests for a target, filed before
    /// requests asked for a role
    pub target_id: Option<TargetId>,
    /// Empty if the target has been deleted
    pub target_name: Option<String>,
    /// The role allows any command: a heavy request
    pub any_command: bool,
    /// The role shows secrets unmasked: a heavy request
    pub secrets_unmasked: bool,
    /// When the grant from an approved request ends
    pub grant_expires_at: Option<OffsetDateTime>,
    pub requested_duration_seconds: Option<i64>,
    pub permanent: bool,
    pub description: String,
    pub status: TicketRequestStatus,
    pub resolved_by_user_id: Option<UserId>,
    pub resolved_by_username: Option<String>,
    pub ticket_id: Option<Uuid>,
    pub created: OffsetDateTime,
    pub resolved_at: Option<OffsetDateTime>,
    pub deny_reason: Option<String>,
}

pub async fn batch_resolve_ticket_request_names(
    db: &DatabaseConnection,
    requests: Vec<TicketRequest::Model>,
) -> Result<Vec<TicketRequestDetails>, WarpgateError> {
    if requests.is_empty() {
        return Ok(vec![]);
    }

    let user_ids: HashSet<UserId> = requests
        .iter()
        .flat_map(|r| [Some(r.user_id), r.resolved_by_user_id])
        .flatten()
        .collect();
    let target_ids: HashSet<TargetId> = requests.iter().filter_map(|r| r.target_id).collect();

    let usernames: HashMap<UserId, String> = User::Entity::find()
        .filter(User::Column::Id.is_in(user_ids))
        .all(db)
        .await?
        .into_iter()
        .map(|u| (u.id, u.username))
        .collect();
    let target_names: HashMap<TargetId, String> = Target::Entity::find()
        .filter(Target::Column::Id.is_in(target_ids))
        .all(db)
        .await?
        .into_iter()
        .map(|t| (t.id, t.name))
        .collect();

    let mut out = Vec::with_capacity(requests.len());
    for r in requests {
        let subject = request_subject(db, &r).await?;
        let weight = request_weight(db, &subject).await?;
        let role_name = match (&subject, r.role_id) {
            (warpgate_core::ticket_requests::RequestSubject::Role(role), _) => {
                Some(role.name.clone())
            }
            _ => None,
        };
        out.push(TicketRequestDetails {
            username: usernames.get(&r.user_id).cloned(),
            target_name: r.target_id.and_then(|id| target_names.get(&id).cloned()),
            role_name,
            role_id: r.role_id,
            any_command: weight.any_command,
            secrets_unmasked: weight.secrets_unmasked,
            grant_expires_at: grant_ends_at(&r),
            id: r.id,
            user_id: r.user_id,
            target_id: r.target_id,
            requested_duration_seconds: r.requested_duration_seconds,
            permanent: r.permanent,
            status: r.status,
            resolved_by_username: r
                .resolved_by_user_id
                .and_then(|id| usernames.get(&id).cloned()),
            resolved_by_user_id: r.resolved_by_user_id,
            ticket_id: r.ticket_id,
            created: r.created,
            resolved_at: r.resolved_at,
            deny_reason: r.deny_reason,
            description: r.description,
        });
    }
    Ok(out)
}
