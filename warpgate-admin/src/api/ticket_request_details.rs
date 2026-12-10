use std::collections::{HashMap, HashSet};

use poem_openapi::Object;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{RoleId, TargetId, UserId, WarpgateError};
use warpgate_core::approval_cancel::{grants_of, role_grant_in_force};
use warpgate_core::ticket_requests::{grant_ends_at, request_subject, request_weight};
use warpgate_db_entities::TicketRequest::{TicketRequestDeniedVia, TicketRequestStatus};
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
    /// The role allows any command (this also makes it heavy)
    pub any_command: bool,
    /// The role shows secrets unmasked (this also makes it heavy)
    pub secrets_unmasked: bool,
    /// The role is heavy: marked by hand, or allowing any command or
    /// showing secrets unmasked. A heavy request
    pub heavy: bool,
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
    // Where the request was denied (`expiry`: nobody decided it in time);
    // none for other statuses and for requests denied before this was
    // recorded. A plain comment: a doc comment would wrap the enum in
    // `allOf` in the API schema
    pub denied_via: Option<TicketRequestDeniedVia>,
    /// The approval is in force and can be cancelled now
    pub cancellable: bool,
    /// When the approval was cancelled
    pub cancelled_at: Option<OffsetDateTime>,
    /// Who cancelled it; empty for the admin token or a deleted user
    pub cancelled_by_username: Option<String>,
    /// After a cancel: the role stayed in force another way (assigned by
    /// an administrator, or through another approved request)
    pub role_kept: Option<bool>,
}

pub async fn batch_resolve_ticket_request_names(
    db: &DatabaseConnection,
    requests: Vec<TicketRequest::Model>,
) -> Result<Vec<TicketRequestDetails>, WarpgateError> {
    if requests.is_empty() {
        return Ok(vec![]);
    }

    let grants = grants_of(db, requests.iter().map(|r| r.id)).await?;
    let user_ids: HashSet<UserId> = requests
        .iter()
        .flat_map(|r| {
            [
                Some(r.user_id),
                r.resolved_by_user_id,
                grants.get(&r.id).and_then(|g| g.cancelled_by_user_id),
            ]
        })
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

    let now = OffsetDateTime::now_utc();
    let mut out = Vec::with_capacity(requests.len());
    for r in requests {
        let grant = grants.get(&r.id);
        let cancelled = grant.filter(|_| r.status == TicketRequestStatus::Cancelled);
        let cancellable = role_grant_in_force(&r, grant, now);
        let subject = request_subject(db, &r).await?;
        let weight = request_weight(&subject);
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
            heavy: weight.heavy,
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
            cancellable,
            cancelled_at: cancelled.and_then(|g| g.cancelled_at),
            cancelled_by_username: cancelled
                .and_then(|g| g.cancelled_by_user_id)
                .and_then(|id| usernames.get(&id).cloned()),
            role_kept: cancelled.and_then(|g| g.role_kept),
            deny_reason: r.deny_reason,
            denied_via: r.denied_via,
            description: r.description,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use sea_orm::{ActiveModelTrait, Database, Set};
    use serde_json::json;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::Role;
    use warpgate_db_migrations::migrate_database;

    use super::*;

    /// The admin request list returns, for the row itself, whether the role
    /// is heavy (the marker: marked by hand, any command or secrets
    /// unmasked) and whether it allows any command or shows secrets
    /// unmasked (facts).
    #[tokio::test]
    async fn the_list_marks_heavy_requests() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let user_id = UserId(Uuid::new_v4());
        User::ActiveModel {
            id: Set(user_id),
            username: Set("bob".into()),
            description: Set(String::new()),
            credential_policy: Set(json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        let mut requests = vec![];
        for (name, any_command, secrets_unmasked, heavy) in [
            ("plain", false, false, false),
            ("root", true, false, false),
            ("auditor", false, true, false),
            ("prod", false, false, true),
            ("root-prod", true, false, true),
        ] {
            let role_id = RoleId(Uuid::new_v4());
            Role::ActiveModel {
                id: Set(role_id),
                name: Set(name.into()),
                description: Set(String::new()),
                is_default: Set(false),
                provider: Set(None),
                any_command: Set(any_command),
                secrets_unmasked: Set(secrets_unmasked),
                marked_heavy: Set(heavy),
            }
            .insert(&db)
            .await
            .unwrap();
            requests.push(
                TicketRequest::ActiveModel {
                    id: Set(Uuid::new_v4()),
                    user_id: Set(user_id),
                    target_id: Set(None),
                    role_id: Set(Some(role_id)),
                    requested_duration_seconds: Set(Some(600)),
                    permanent: Set(false),
                    description: Set(String::new()),
                    status: Set(TicketRequestStatus::Pending),
                    resolved_by_user_id: Set(None),
                    ticket_id: Set(None),
                    created: Set(OffsetDateTime::now_utc()),
                    resolved_at: Set(None),
                    deny_reason: Set(None),
                    denied_via: Set(None),
                }
                .insert(&db)
                .await
                .unwrap(),
            );
        }
        let rows = batch_resolve_ticket_request_names(&db, requests)
            .await
            .unwrap();
        let flags: Vec<_> = rows
            .iter()
            .map(|r| {
                (
                    r.role_name.as_deref().unwrap(),
                    r.any_command,
                    r.secrets_unmasked,
                    r.heavy,
                )
            })
            .collect();
        assert_eq!(
            flags,
            [
                // Any command and unmasked secrets make the role heavy
                ("plain", false, false, false),
                ("root", true, false, true),
                ("auditor", false, true, true),
                ("prod", false, false, true),
                ("root-prod", true, false, true)
            ]
        );
    }

    /// The view says where a request was denied, `expiry` for one nobody
    /// decided in time, and nothing for a pending one
    #[tokio::test]
    async fn the_view_says_where_a_request_was_denied() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let user_id = UserId(Uuid::new_v4());
        User::ActiveModel {
            id: Set(user_id),
            username: Set("bob".into()),
            description: Set(String::new()),
            credential_policy: Set(json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        let mut ids = vec![];
        for name in ["pending", "expired"] {
            let role_id = RoleId(Uuid::new_v4());
            Role::ActiveModel {
                id: Set(role_id),
                name: Set(name.into()),
                description: Set(String::new()),
                is_default: Set(false),
                provider: Set(None),
                any_command: Set(false),
                secrets_unmasked: Set(false),
                marked_heavy: Set(false),
            }
            .insert(&db)
            .await
            .unwrap();
            let id = Uuid::new_v4();
            TicketRequest::ActiveModel {
                id: Set(id),
                user_id: Set(user_id),
                target_id: Set(None),
                role_id: Set(Some(role_id)),
                requested_duration_seconds: Set(Some(600)),
                permanent: Set(false),
                description: Set(String::new()),
                status: Set(TicketRequestStatus::Pending),
                resolved_by_user_id: Set(None),
                ticket_id: Set(None),
                created: Set(OffsetDateTime::now_utc()),
                resolved_at: Set(None),
                deny_reason: Set(None),
                denied_via: Set(None),
            }
            .insert(&db)
            .await
            .unwrap();
            ids.push(id);
        }
        warpgate_core::ticket_requests::deny_ticket_request(
            &db,
            ids[1],
            None,
            Some(warpgate_core::ticket_requests::EXPIRED_REASON.into()),
            TicketRequestDeniedVia::Expiry,
        )
        .await
        .unwrap()
        .unwrap();

        let requests = TicketRequest::Entity::find()
            .filter(TicketRequest::Column::Id.is_in(ids.clone()))
            .all(&db)
            .await
            .unwrap();
        let rows = batch_resolve_ticket_request_names(&db, requests)
            .await
            .unwrap();
        let via = |id: Uuid| rows.iter().find(|r| r.id == id).unwrap().denied_via;
        assert_eq!(via(ids[0]), None);
        assert_eq!(via(ids[1]), Some(TicketRequestDeniedVia::Expiry));
    }
}
