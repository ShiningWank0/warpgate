//! Reports filed by agents, for administrators. Bodies are untrusted agent
//! output: the API returns them as plain strings and the admin UI shows them
//! as inert text.

use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::agent_policy::{ReportKind, ReportSeverity};
use warpgate_common::{AdminPermission, UserId, WarpgateError};
use warpgate_db_entities::AgentReport;

use super::AdminContext;
use super::pagination::PaginatedResponse;

const MAX_PAGE: u64 = 200;

pub struct Api;

#[derive(Object)]
struct AgentReportSummary {
    id: Uuid,
    /// Absent if the row holds a kind this build does not know.
    kind: Option<AgentReport::Kind>,
    severity: Option<AgentReport::Severity>,
    title: String,
    agent_id: Option<UserId>,
    agent_username: String,
    target_name: Option<String>,
    created: OffsetDateTime,
}

#[derive(Object)]
struct AgentReportDetail {
    id: Uuid,
    kind: Option<AgentReport::Kind>,
    severity: Option<AgentReport::Severity>,
    title: String,
    agent_id: Option<UserId>,
    agent_username: String,
    credential_id: Option<Uuid>,
    target_id: Option<Uuid>,
    target_name: Option<String>,
    ticket_request_id: Option<Uuid>,
    session_id: Option<Uuid>,
    created: OffsetDateTime,
    /// Plain text written by the agent. Never interpret it as markup.
    body: String,
}

fn summary(r: AgentReport::Model) -> AgentReportSummary {
    AgentReportSummary {
        id: r.id,
        kind: r.report_kind(),
        severity: r.report_severity(),
        title: r.title,
        agent_id: r.agent_id,
        agent_username: r.agent_username,
        target_name: r.target_name,
        created: r.created,
    }
}

#[derive(ApiResponse)]
enum ListResponse {
    #[oai(status = 200)]
    Ok(Json<PaginatedResponse<AgentReportSummary>>),
}

#[derive(ApiResponse)]
enum GetResponse {
    #[oai(status = 200)]
    Ok(Json<AgentReportDetail>),
    #[oai(status = 404)]
    NotFound,
}

#[OpenApi]
impl Api {
    /// Reports, newest first, filtered by kind, severity, agent and period.
    #[oai(
        path = "/agent-reports",
        method = "get",
        operation_id = "get_agent_reports"
    )]
    #[allow(clippy::too_many_arguments)]
    async fn list(
        &self,
        admin: AdminContext,
        kind: Query<Option<AgentReport::Kind>>,
        severity: Query<Option<AgentReport::Severity>>,
        agent_id: Query<Option<Uuid>>,
        since: Query<Option<OffsetDateTime>>,
        until: Query<Option<OffsetDateTime>>,
        offset: Query<Option<u64>>,
        limit: Query<Option<u64>>,
    ) -> Result<ListResponse, WarpgateError> {
        admin.require(AdminPermission::SessionsView)?;
        let db = &admin.services().db;
        let mut q = AgentReport::Entity::find()
            .order_by_desc(AgentReport::Column::Created)
            .order_by_desc(AgentReport::Column::Id);
        if let Some(kind) = kind.0 {
            q = q.filter(AgentReport::Column::Kind.eq(ReportKind::from(kind).as_str()));
        }
        if let Some(severity) = severity.0 {
            q = q.filter(AgentReport::Column::Severity.eq(ReportSeverity::from(severity).as_str()));
        }
        if let Some(agent_id) = agent_id.0 {
            q = q.filter(AgentReport::Column::AgentId.eq(agent_id));
        }
        if let Some(since) = since.0 {
            q = q.filter(AgentReport::Column::Created.gte(since));
        }
        if let Some(until) = until.0 {
            q = q.filter(AgentReport::Column::Created.lt(until));
        }
        let offset = offset.0.unwrap_or(0);
        let limit = limit.0.unwrap_or(100).min(MAX_PAGE);
        let total = q.clone().count(db).await?;
        let items = q.offset(offset).limit(limit).all(db).await?;
        Ok(ListResponse::Ok(Json(PaginatedResponse::from_parts(
            items.into_iter().map(summary).collect(),
            offset,
            total,
        ))))
    }

    #[oai(
        path = "/agent-reports/:id",
        method = "get",
        operation_id = "get_agent_report"
    )]
    async fn get(&self, admin: AdminContext, id: Path<Uuid>) -> Result<GetResponse, WarpgateError> {
        admin.require(AdminPermission::SessionsView)?;
        let db = &admin.services().db;
        let Some(r) = AgentReport::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(GetResponse::NotFound);
        };
        Ok(GetResponse::Ok(Json(AgentReportDetail {
            id: r.id,
            kind: r.report_kind(),
            severity: r.report_severity(),
            title: r.title,
            agent_id: r.agent_id,
            agent_username: r.agent_username,
            credential_id: r.credential_id,
            target_id: r.target_id.map(|t| t.0),
            target_name: r.target_name,
            ticket_request_id: r.ticket_request_id,
            session_id: r.user_session_id.map(|s| s.0),
            created: r.created,
            body: r.body,
        })))
    }
}
