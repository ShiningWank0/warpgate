use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::prelude::Expr;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::WarpgateError;
use warpgate_db_entities::LogEntry;

use super::AdminContext;
use crate::api::common::{case_insensitive_search_expr, json_as_text};

pub struct Api;

#[derive(ApiResponse)]
enum GetLogsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<LogEntryItem>>),
}

// A stored log entry as the API shows it: every column but `stored_at`,
// which is internal. A plain comment: it would change the schema.
#[derive(Object)]
#[oai(rename = "LogEntry")]
struct LogEntryItem {
    id: Uuid,
    text: String,
    target: String,
    values: sea_orm::query::JsonValue,
    timestamp: OffsetDateTime,
    session_id: Option<Uuid>,
    username: Option<String>,
    related_users: Option<String>,
    related_access_roles: Option<String>,
    related_admin_roles: Option<String>,
}

impl From<LogEntry::Model> for LogEntryItem {
    fn from(entry: LogEntry::Model) -> Self {
        Self {
            id: entry.id,
            text: entry.text,
            target: entry.target,
            values: entry.values,
            timestamp: entry.timestamp,
            session_id: entry.session_id,
            username: entry.username,
            related_users: entry.related_users,
            related_access_roles: entry.related_access_roles,
            related_admin_roles: entry.related_admin_roles,
        }
    }
}

#[derive(Object)]
struct GetLogsRequest {
    before: Option<OffsetDateTime>,
    after: Option<OffsetDateTime>,
    limit: Option<u64>,
    session_id: Option<Uuid>,
    username: Option<String>,
    search: Option<String>,
    target: Option<String>,
    related_users: Option<Uuid>,
    related_access_roles: Option<Uuid>,
    related_admin_roles: Option<Uuid>,
}

#[OpenApi]
impl Api {
    #[oai(path = "/logs", method = "post", operation_id = "get_logs")]
    async fn api_get_all_logs(
        &self,
        admin: AdminContext,
        body: Json<GetLogsRequest>,
    ) -> Result<GetLogsResponse, WarpgateError> {
        use warpgate_db_entities::LogEntry;

        let db = &admin.services().db;
        let mut q = LogEntry::Entity::find()
            .order_by_desc(LogEntry::Column::Timestamp)
            .limit(body.limit.unwrap_or(100));

        if let Some(before) = body.before {
            q = q.filter(LogEntry::Column::Timestamp.lt(before));
        }
        if let Some(after) = body.after {
            q = q
                .filter(LogEntry::Column::Timestamp.gt(after))
                .order_by_asc(LogEntry::Column::Timestamp);
        }
        if let Some(ref session_id) = body.session_id {
            q = q.filter(LogEntry::Column::SessionId.eq(*session_id));
        }
        if let Some(ref username) = body.username {
            q = q.filter(LogEntry::Column::Username.eq(username.clone()));
        }
        if let Some(ref target) = body.target
            && !target.is_empty()
        {
            q = q.filter(LogEntry::Column::Target.eq(target.clone()));
        }
        if let Some(ref related_user) = body.related_users {
            q = q.filter(LogEntry::Column::RelatedUsers.contains(format!("${related_user}$")));
        }
        if let Some(ref related_access_role) = body.related_access_roles {
            q = q.filter(
                LogEntry::Column::RelatedAccessRoles.contains(format!("${related_access_role}$")),
            );
        }
        if let Some(ref related_admin_role) = body.related_admin_roles {
            q = q.filter(
                LogEntry::Column::RelatedAdminRoles.contains(format!("${related_admin_role}$")),
            );
        }
        if let Some(ref search) = body.search
            && !search.is_empty()
        {
            q = q.filter(case_insensitive_search_expr(
                search,
                [
                    Expr::col(LogEntry::Column::Text),
                    Expr::col(LogEntry::Column::Username),
                    // `values` is a JSON column and needs an explicit cast on Postgres
                    json_as_text(db.get_database_backend(), LogEntry::Column::Values),
                ],
            ));
        }

        let logs = q.all(db).await?;
        Ok(GetLogsResponse::Ok(Json(
            logs.into_iter().map(LogEntryItem::from).collect(),
        )))
    }
}
