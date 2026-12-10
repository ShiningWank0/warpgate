//! The agent API: the only endpoints an agent credential can reach (see
//! `warpgate_common::agent_policy::agent_endpoint`). Each handler also
//! requires the caller to *be* an agent credential, so a human cannot use
//! these and an agent cannot use anything else.

use poem::Request;
use poem_openapi::auth::ApiKey;
use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Enum, Object, OpenApi, SecurityScheme};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::agent_policy::{
    MAX_REASON_CHARS, MAX_REPORT_BODY_BYTES, MAX_REPORT_BODY_JSON_BYTES, MAX_REPORT_TITLE_CHARS,
    ReportRejection,
};
use warpgate_common::{UserId, WarpgateError};
use warpgate_common_http::{AuthenticatedRequestContext, RequestAuthorization};
use warpgate_core::ConfigProvider;
use warpgate_core::agent_reports::{
    NewAgentReport, ReportingAgent, SubmitReportError, submit_report,
};
use warpgate_core::ticket_requests::{
    CreateTicketRequestError, CreateTicketRequestParams, RequestSubject, audit_filing_refused,
    create_ticket_request, grant_ends_at, request_subject, requestable_roles,
};
use warpgate_db_entities::TicketRequest::{TicketRequestDeniedVia, TicketRequestStatus};
use warpgate_db_entities::{AgentCredential, AgentReport, Target, TicketRequest};

const LIST_LIMIT: u64 = 100;

#[derive(Clone)]
pub struct AgentAccess {
    ctx: AuthenticatedRequestContext,
    user_id: UserId,
    username: String,
    credential_id: Uuid,
}

#[allow(clippy::unused_async)]
async fn agent_access(req: &Request, _key: ApiKey) -> Option<AgentAccess> {
    let ctx = req.data::<AuthenticatedRequestContext>().cloned()?;
    let RequestAuthorization::AgentToken {
        user_id,
        username,
        credential_id,
    } = ctx.auth.clone()
    else {
        return None;
    };
    Some(AgentAccess {
        ctx,
        user_id,
        username,
        credential_id,
    })
}

/// An agent credential (`wgagent_…`) in the `X-Warpgate-Token` header.
#[derive(SecurityScheme)]
#[oai(
    rename = "AgentTokenSecurityScheme",
    ty = "api_key",
    key_name = "X-Warpgate-Token",
    key_in = "header",
    checker = "agent_access"
)]
pub struct AgentAuth(AgentAccess);

impl std::ops::Deref for AgentAuth {
    type Target = AgentAccess;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub struct Api;

#[derive(Object)]
struct AgentCredentialInfo {
    id: Uuid,
    label: String,
    /// Null: the credential does not expire; it is usable until revoked.
    expires_at: Option<OffsetDateTime>,
}

#[derive(Object)]
struct AgentIdentity {
    id: UserId,
    username: String,
    description: String,
    credential: AgentCredentialInfo,
    server_time: OffsetDateTime,
}

#[derive(Object)]
struct AgentTarget {
    name: String,
    kind: Target::TargetKind,
}

/// A role this agent may request.
#[derive(Object)]
struct AgentRequestableRole {
    name: String,
    description: String,
    /// Longest grant a request may ask for, if limited.
    max_duration_seconds: Option<i64>,
}

#[derive(Enum, Clone, Copy, PartialEq, Eq, Debug)]
#[oai(rename_all = "lowercase")]
enum AgentRequestStatus {
    /// Waiting for a human.
    Pending,
    /// Approved: the role is granted until `grant_expires_at`.
    Approved,
    /// A request for a target, approved and activated before requests asked
    /// for a role.
    Activated,
    Denied,
    /// Approved, then the approval was cancelled: the role it granted was
    /// taken back.
    Cancelled,
}

/// Where a request was denied.
#[derive(Enum, Clone, Copy, PartialEq, Eq, Debug)]
#[oai(rename_all = "lowercase")]
enum AgentDeniedVia {
    /// The Warpgate admin interface or admin API.
    Admin,
    /// A button in Slack.
    Slack,
    /// A button in Discord.
    Discord,
    /// Nobody decided it before the pending-request limit in force.
    Expiry,
}

#[derive(Object)]
struct AgentTicketRequest {
    id: Uuid,
    /// The role asked for.
    role: Option<String>,
    /// Set instead of `role` on requests for a target, filed before requests
    /// asked for a role.
    target: Option<String>,
    status: AgentRequestStatus,
    duration_seconds: Option<i64>,
    reason: String,
    created: OffsetDateTime,
    resolved_at: Option<OffsetDateTime>,
    deny_reason: Option<String>,
    // Set when the request was denied: where, or that it expired. Unset for
    // other statuses and for requests denied before this was recorded. A
    // plain comment: a doc comment would wrap the enum in `allOf`
    denied_via: Option<AgentDeniedVia>,
    /// When the grant from an approved request ends. The role works with
    /// the agent's own credentials until then.
    grant_expires_at: Option<OffsetDateTime>,
}

#[derive(Object)]
struct CreateAgentTicketRequest {
    /// Name of a requestable role (see `/agent/requestable-roles`).
    role: String,
    /// How long the role is wanted, capped by the role's and the global
    /// maximum. The configured default, or else the maximum, when unset.
    duration_seconds: Option<i64>,
    /// Why access is needed; shown to the approver.
    reason: String,
}

#[derive(ApiResponse)]
enum WhoAmIResponse {
    #[oai(status = 200)]
    Ok(Json<AgentIdentity>),
    #[oai(status = 401)]
    Unauthorized,
}

#[derive(ApiResponse)]
enum TargetsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<AgentTarget>>),
}

#[derive(ApiResponse)]
enum RequestableRolesResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<AgentRequestableRole>>),
    #[oai(status = 403)]
    Forbidden(Json<String>),
}

#[derive(ApiResponse)]
enum ListResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<AgentTicketRequest>>),
}

#[derive(ApiResponse)]
enum CreateResponse {
    #[oai(status = 201)]
    Created(Json<AgentTicketRequest>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    /// No such requestable role for this agent.
    #[oai(status = 404)]
    RoleNotFound(Json<String>),
    /// The agent already holds the role.
    #[oai(status = 409)]
    AlreadyHeld(Json<String>),
}

#[derive(ApiResponse)]
enum GetResponse {
    #[oai(status = 200)]
    Ok(Json<AgentTicketRequest>),
    #[oai(status = 404)]
    NotFound(Json<String>),
}

#[derive(Object)]
struct SubmitAgentReport {
    kind: AgentReport::Kind,
    severity: AgentReport::Severity,
    /// One line, at most 200 characters.
    title: String,
    /// Plain text, at most 32 KiB of UTF-8 and 48 KiB once JSON-encoded
    /// (control characters take up to six bytes there). Kept in Warpgate
    /// only: it is never included in chat notifications.
    body: String,
    /// Name of a target this agent's roles grant.
    target: Option<String>,
    /// One of this agent's ticket requests.
    ticket_request_id: Option<Uuid>,
    /// One of this agent's sessions.
    session_id: Option<Uuid>,
}

#[derive(Object)]
struct AgentReportView {
    id: Uuid,
    kind: Option<AgentReport::Kind>,
    severity: Option<AgentReport::Severity>,
    title: String,
    target: Option<String>,
    ticket_request_id: Option<Uuid>,
    session_id: Option<Uuid>,
    created: OffsetDateTime,
    /// Left out of lists.
    body: Option<String>,
}

fn report_view(report: AgentReport::Model, with_body: bool) -> AgentReportView {
    AgentReportView {
        id: report.id,
        kind: report.report_kind(),
        severity: report.report_severity(),
        target: report.target_name.clone(),
        ticket_request_id: report.ticket_request_id,
        session_id: report.user_session_id.map(|id| id.0),
        created: report.created,
        body: with_body.then_some(report.body),
        title: report.title,
    }
}

#[derive(ApiResponse)]
enum SubmitReportResponse {
    #[oai(status = 201)]
    Created(Json<AgentReportView>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    /// The agent has as many reports stored as the gateway allows.
    #[oai(status = 409)]
    AtCapacity(Json<String>),
}

#[derive(ApiResponse)]
enum ListReportsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<AgentReportView>>),
}

#[derive(ApiResponse)]
enum GetReportResponse {
    #[oai(status = 200)]
    Ok(Json<AgentReportView>),
    #[oai(status = 404)]
    NotFound(Json<String>),
}

fn rejection_message(rejection: ReportRejection) -> String {
    match rejection {
        ReportRejection::TitleMissing => "title is required".into(),
        ReportRejection::TitleTooLong => {
            format!("title must be {MAX_REPORT_TITLE_CHARS} characters or fewer")
        }
        ReportRejection::TitleNotOneLine => {
            "title must be one line without control characters".into()
        }
        ReportRejection::BodyTooLarge => format!(
            "body must be {MAX_REPORT_BODY_BYTES} bytes or fewer, and \
             {MAX_REPORT_BODY_JSON_BYTES} bytes or fewer once JSON-encoded \
             (control characters take up to six)"
        ),
        ReportRejection::BodyHasNul => "body must not contain NUL characters".into(),
        ReportRejection::AtCapacity => {
            "this agent has reached its report limit; older reports must age out first".into()
        }
    }
}

const fn status_of(request: &TicketRequest::Model) -> AgentRequestStatus {
    match request.status {
        TicketRequestStatus::Pending => AgentRequestStatus::Pending,
        TicketRequestStatus::Denied => AgentRequestStatus::Denied,
        TicketRequestStatus::Approved if request.ticket_id.is_some() => {
            AgentRequestStatus::Activated
        }
        TicketRequestStatus::Approved => AgentRequestStatus::Approved,
        TicketRequestStatus::Cancelled => AgentRequestStatus::Cancelled,
    }
}

fn view(request: TicketRequest::Model, subject: &RequestSubject) -> AgentTicketRequest {
    let (role, target) = match (request.role_id, subject) {
        (Some(_), subject) => (Some(subject.name().to_string()), None),
        (None, subject) => (None, Some(subject.name().to_string())),
    };
    AgentTicketRequest {
        id: request.id,
        role,
        target,
        status: status_of(&request),
        duration_seconds: request.requested_duration_seconds,
        grant_expires_at: grant_ends_at(&request),
        reason: request.description,
        created: request.created,
        resolved_at: request.resolved_at,
        deny_reason: request.deny_reason,
        denied_via: request.denied_via.map(|via| match via {
            TicketRequestDeniedVia::Admin => AgentDeniedVia::Admin,
            TicketRequestDeniedVia::Slack => AgentDeniedVia::Slack,
            TicketRequestDeniedVia::Discord => AgentDeniedVia::Discord,
            TicketRequestDeniedVia::Expiry => AgentDeniedVia::Expiry,
        }),
    }
}

#[OpenApi]
impl Api {
    /// The agent this credential belongs to.
    #[oai(path = "/agent/whoami", method = "get", operation_id = "agent_whoami")]
    async fn whoami(&self, agent: AgentAuth) -> Result<WhoAmIResponse, WarpgateError> {
        let db = &agent.ctx.services().db;
        let Some(user) = warpgate_db_entities::User::Entity::find_by_id(agent.user_id)
            .one(db)
            .await?
        else {
            return Ok(WhoAmIResponse::Unauthorized);
        };
        let Some(credential) = AgentCredential::Entity::find_by_id(agent.credential_id)
            .one(db)
            .await?
        else {
            return Ok(WhoAmIResponse::Unauthorized);
        };
        Ok(WhoAmIResponse::Ok(Json(AgentIdentity {
            id: user.id,
            username: user.username,
            description: user.description,
            credential: AgentCredentialInfo {
                id: credential.id,
                label: credential.label,
                expires_at: credential.expiry,
            },
            server_time: OffsetDateTime::now_utc(),
        })))
    }

    /// Targets this agent's roles grant now, including roles granted for a
    /// limited time by an approved request.
    #[oai(
        path = "/agent/targets",
        method = "get",
        operation_id = "agent_list_targets"
    )]
    async fn targets(&self, agent: AgentAuth) -> Result<TargetsResponse, WarpgateError> {
        let services = agent.ctx.services();
        let authorized = services
            .config_provider
            .authorized_target_ids(agent.user_id)
            .await?;
        let mut targets = services.config_provider.list_targets().await?;
        targets.retain(|t| authorized.contains(&t.id));
        targets.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(TargetsResponse::Ok(Json(
            targets
                .into_iter()
                .map(|t| AgentTarget {
                    kind: (&t.options).into(),
                    name: t.name,
                })
                .collect(),
        )))
    }

    /// Roles this agent may request: those an administrator made
    /// requestable, whose requirement it meets and that it does not hold.
    #[oai(
        path = "/agent/requestable-roles",
        method = "get",
        operation_id = "agent_list_requestable_roles"
    )]
    async fn requestable_roles(
        &self,
        agent: AgentAuth,
    ) -> Result<RequestableRolesResponse, WarpgateError> {
        let policy = agent.ctx.parameters().await?;
        if !policy.ticket_self_service_enabled {
            return Ok(RequestableRolesResponse::Forbidden(Json(
                "Ticket requests are not enabled on this gateway".into(),
            )));
        }
        let roles = requestable_roles(
            &agent.ctx.services().db,
            &agent.ctx.services().config,
            agent.user_id,
        )
        .await?;
        Ok(RequestableRolesResponse::Ok(Json(
            roles
                .into_iter()
                .map(|r| AgentRequestableRole {
                    name: r.role.name,
                    description: r.role.description,
                    max_duration_seconds: r.max_duration_seconds,
                })
                .collect(),
        )))
    }

    /// This agent's most recent requests, newest first.
    #[oai(
        path = "/agent/ticket-requests",
        method = "get",
        operation_id = "agent_list_ticket_requests"
    )]
    async fn list(&self, agent: AgentAuth) -> Result<ListResponse, WarpgateError> {
        let db = &agent.ctx.services().db;
        let requests = TicketRequest::Entity::find()
            .filter(TicketRequest::Column::UserId.eq(agent.user_id))
            .order_by_desc(TicketRequest::Column::Created)
            .limit(LIST_LIMIT)
            .all(db)
            .await?;
        let mut views = Vec::with_capacity(requests.len());
        for request in requests {
            let subject = request_subject(db, &request).await?;
            views.push(view(request, &subject));
        }
        Ok(ListResponse::Ok(Json(views)))
    }

    /// Ask for a role for a limited time. Once a human approves, the role
    /// works with this agent's own credentials until the grant ends.
    #[oai(
        path = "/agent/ticket-requests",
        method = "post",
        operation_id = "agent_create_ticket_request"
    )]
    async fn create(
        &self,
        agent: AgentAuth,
        body: Json<CreateAgentTicketRequest>,
    ) -> Result<CreateResponse, WarpgateError> {
        let role = body.role.trim().to_string();
        let reason = body.reason.trim().to_string();
        let refuse = |why| {
            audit_filing_refused(
                agent.user_id,
                &agent.username,
                true,
                &role,
                body.duration_seconds,
                &reason,
                why,
            );
        };
        if role.is_empty() {
            refuse("no_role");
            return Ok(CreateResponse::BadRequest(Json("role is required".into())));
        }
        if reason.is_empty() {
            refuse("description_required");
            return Ok(CreateResponse::BadRequest(Json(
                "reason is required: say what the access is for".into(),
            )));
        }
        if reason.chars().count() > MAX_REASON_CHARS {
            refuse("description_too_long");
            return Ok(CreateResponse::BadRequest(Json(format!(
                "reason must be {MAX_REASON_CHARS} characters or fewer"
            ))));
        }
        let services = agent.ctx.services();
        match create_ticket_request(
            &services.db,
            &services.config,
            CreateTicketRequestParams {
                user_id: agent.user_id,
                username: agent.username.clone(),
                role_name: role.clone(),
                duration_seconds: body.duration_seconds,
                description: reason,
            },
        )
        .await
        {
            Ok(result) => Ok(CreateResponse::Created(Json(view(
                result.request,
                &RequestSubject::Role(result.role),
            )))),
            Err(CreateTicketRequestError::RoleNotFound) => Ok(CreateResponse::RoleNotFound(Json(
                format!("role {role:?} not found or not requestable by this agent"),
            ))),
            Err(CreateTicketRequestError::AlreadyHeld) => Ok(CreateResponse::AlreadyHeld(Json(
                format!("this agent already holds role {role:?}; no request is needed"),
            ))),
            Err(CreateTicketRequestError::InvalidInput(msg)) => {
                Ok(CreateResponse::BadRequest(Json(msg)))
            }
            Err(CreateTicketRequestError::Internal(e)) => Err(e),
        }
    }

    /// One of this agent's requests.
    #[oai(
        path = "/agent/ticket-requests/:id",
        method = "get",
        operation_id = "agent_get_ticket_request"
    )]
    async fn get(&self, agent: AgentAuth, id: Path<Uuid>) -> Result<GetResponse, WarpgateError> {
        let db = &agent.ctx.services().db;
        let Some(request) = TicketRequest::Entity::find_by_id(id.0)
            .filter(TicketRequest::Column::UserId.eq(agent.user_id))
            .one(db)
            .await?
        else {
            return Ok(GetResponse::NotFound(Json("no such request".into())));
        };
        let subject = request_subject(db, &request).await?;
        Ok(GetResponse::Ok(Json(view(request, &subject))))
    }

    /// File a report: a periodic check, a vulnerability investigation or a
    /// work log. The report stays in Warpgate; notifications carry only its
    /// title, severity and a link.
    #[oai(
        path = "/agent/reports",
        method = "post",
        operation_id = "agent_submit_report"
    )]
    async fn submit_report(
        &self,
        agent: AgentAuth,
        body: Json<SubmitAgentReport>,
    ) -> Result<SubmitReportResponse, WarpgateError> {
        let services = agent.ctx.services();
        let body = body.0;
        let target = match body.target.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(name) => {
                let authorized = services
                    .config_provider
                    .authorized_target_ids(agent.user_id)
                    .await?;
                let found = services
                    .config_provider
                    .list_targets()
                    .await?
                    .into_iter()
                    .find(|t| {
                        warpgate_common::fork_names::lookup_forms(name).contains(&t.name)
                            && authorized.contains(&t.id)
                    });
                let Some(found) = found else {
                    return Ok(SubmitReportResponse::NotFound(Json(format!(
                        "target {name:?} not found or not granted to this agent"
                    ))));
                };
                Some((found.id, found.name))
            }
        };
        let max_per_agent = warpgate_core::setting_overrides::agents(services)
            .await?
            .reports
            .max_per_agent;
        let submitted = submit_report(
            &services.db,
            &ReportingAgent {
                id: agent.user_id,
                username: agent.username.clone(),
                credential_id: agent.credential_id,
            },
            NewAgentReport {
                kind: body.kind.into(),
                severity: body.severity.into(),
                title: body.title,
                body: body.body,
                target,
                ticket_request_id: body.ticket_request_id,
                user_session_id: body.session_id.map(warpgate_common::UserSessionId),
            },
            max_per_agent,
        )
        .await;
        match submitted {
            Ok(report) => Ok(SubmitReportResponse::Created(Json(report_view(
                report, true,
            )))),
            Err(SubmitReportError::Invalid(ReportRejection::AtCapacity)) => {
                Ok(SubmitReportResponse::AtCapacity(Json(rejection_message(
                    ReportRejection::AtCapacity,
                ))))
            }
            Err(SubmitReportError::Invalid(rejection)) => Ok(SubmitReportResponse::BadRequest(
                Json(rejection_message(rejection)),
            )),
            Err(SubmitReportError::RequestNotFound) => Ok(SubmitReportResponse::NotFound(Json(
                "ticket request not found among this agent's requests".into(),
            ))),
            Err(SubmitReportError::SessionNotFound) => Ok(SubmitReportResponse::NotFound(Json(
                "session not found among this agent's sessions".into(),
            ))),
            Err(SubmitReportError::Internal(e)) => Err(e),
        }
    }

    /// This agent's most recent reports, newest first, without bodies.
    #[oai(
        path = "/agent/reports",
        method = "get",
        operation_id = "agent_list_reports"
    )]
    async fn list_reports(&self, agent: AgentAuth) -> Result<ListReportsResponse, WarpgateError> {
        let db = &agent.ctx.services().db;
        let reports = AgentReport::Entity::find()
            .filter(AgentReport::Column::AgentId.eq(agent.user_id))
            .order_by_desc(AgentReport::Column::Created)
            .limit(LIST_LIMIT)
            .all(db)
            .await?;
        Ok(ListReportsResponse::Ok(Json(
            reports.into_iter().map(|r| report_view(r, false)).collect(),
        )))
    }

    /// One of this agent's reports.
    #[oai(
        path = "/agent/reports/:id",
        method = "get",
        operation_id = "agent_get_report"
    )]
    async fn get_report(
        &self,
        agent: AgentAuth,
        id: Path<Uuid>,
    ) -> Result<GetReportResponse, WarpgateError> {
        let db = &agent.ctx.services().db;
        let Some(report) = AgentReport::Entity::find_by_id(id.0)
            .filter(AgentReport::Column::AgentId.eq(agent.user_id))
            .one(db)
            .await?
        else {
            return Ok(GetReportResponse::NotFound(Json("no such report".into())));
        };
        Ok(GetReportResponse::Ok(Json(report_view(report, true))))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use poem_openapi::OpenApiService;
    use serde_json::Value;
    use warpgate_common::agent_policy::{AgentEndpoint, agent_endpoint};

    const AGENT_SCHEME: &str = "AgentTokenSecurityScheme";
    const SAMPLE_ID: &str = "0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b";
    const METHODS: [&str; 7] = ["get", "put", "post", "delete", "patch", "head", "options"];

    fn spec(api: impl poem_openapi::OpenApi) -> Value {
        serde_json::from_str(&OpenApiService::new(api, "test", "1").spec()).unwrap()
    }

    fn concrete(template: &str) -> String {
        template
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') && segment.ends_with('}') {
                    SAMPLE_ID
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    fn security_schemes(operation: &Value) -> HashSet<String> {
        operation["security"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .flat_map(|requirement| requirement.keys().cloned())
            .collect()
    }

    /// Walks every operation registered in the user and admin APIs. An agent
    /// credential reaches exactly the operations listed in `AgentEndpoint`,
    /// and those accept nothing but an agent credential. A newly added
    /// endpoint is therefore denied to agents unless it is put on the list.
    #[test]
    fn agent_credentials_reach_only_the_agent_api() {
        let apis = [
            ("/api", spec(crate::api::get())),
            ("/admin/api", spec(warpgate_admin::api::get())),
        ];
        let mut seen = HashSet::new();
        let mut operations = 0;
        for prefix in ["/@warpgate", "/_warpgate"] {
            for (mount, spec) in &apis {
                let paths = spec["paths"].as_object().unwrap();
                for (template, item) in paths {
                    for method in METHODS {
                        let Some(operation) = item.get(method) else {
                            continue;
                        };
                        operations += 1;
                        let method = method.to_uppercase();
                        let path = format!("{prefix}{mount}{}", concrete(template));
                        let expected = (*mount == "/api")
                            .then(|| {
                                AgentEndpoint::ALL
                                    .into_iter()
                                    .find(|e| e.route() == (method.as_str(), template.as_str()))
                            })
                            .flatten();
                        assert_eq!(
                            agent_endpoint(&method, &path),
                            expected,
                            "{method} {path} ({template})"
                        );
                        let schemes = security_schemes(operation);
                        if let Some(endpoint) = expected {
                            seen.insert(endpoint);
                            assert_eq!(
                                schemes,
                                HashSet::from([AGENT_SCHEME.to_string()]),
                                "{method} {template} must accept only agent credentials"
                            );
                        } else {
                            assert!(
                                !schemes.contains(AGENT_SCHEME),
                                "{method} {template} accepts agent credentials but is not on the allow-list"
                            );
                        }
                    }
                }
            }
        }
        assert!(
            operations > 100,
            "the walk saw only {operations} operations"
        );
        assert_eq!(
            seen,
            AgentEndpoint::ALL.into_iter().collect(),
            "every allow-listed endpoint must exist"
        );
    }

    /// Routes registered outside the OpenAPI services (see `HttpProtocolServer`)
    /// and the proxied target surface.
    #[test]
    fn routes_outside_openapi_are_denied() {
        for prefix in ["/@warpgate", "/_warpgate"] {
            for path in [
                "",
                "/",
                "/admin",
                "/api/openapi.json",
                "/api/playground",
                "/api/logo",
                crate::api::gitops_webhook::PATH,
                "/api/auth/web-auth-requests/stream",
                "/api/web-ssh/sessions/x/stream",
                "/api/web-desktop/sessions/x/stream",
                "/assets/index.js",
                "/admin/api/openapi.json",
            ] {
                for method in ["GET", "POST", "PUT", "DELETE"] {
                    assert_eq!(agent_endpoint(method, &format!("{prefix}{path}")), None);
                }
            }
        }
        for path in ["/", "/anything", "/api/agent/whoami", "/some/target/path"] {
            assert_eq!(agent_endpoint("GET", path), None);
        }
    }
}
