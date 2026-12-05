//! The agent API: the only endpoints an agent credential can reach (see
//! `warpgate_common::agent_policy::agent_endpoint`). Each handler also
//! requires the caller to *be* an agent credential, so a human cannot use
//! these and an agent cannot use anything else.

use poem::Request;
use poem_openapi::auth::ApiKey;
use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Enum, Object, OpenApi, SecurityScheme};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::agent_policy::{
    MAX_REASON_CHARS, MAX_REPORT_BODY_BYTES, MAX_REPORT_BODY_JSON_BYTES, MAX_REPORT_TITLE_CHARS,
    ReportRejection,
};
use warpgate_common::ticket_request_policy::{auto_approves_request, may_request_target};
use warpgate_common::{UserId, WarpgateError};
use warpgate_common_http::{AuthenticatedRequestContext, RequestAuthorization};
use warpgate_core::ConfigProvider;
use warpgate_core::agent_reports::{
    NewAgentReport, ReportingAgent, SubmitReportError, submit_report,
};
use warpgate_core::operation_grants::{self, GrantAsk, GrantRefusal};
use warpgate_core::ticket_requests::{
    ActivateTicketRequestError, CreateTicketRequestError, CreateTicketRequestParams,
    activate_ticket_request, create_ticket_request,
};
use warpgate_db_entities::TicketRequest::TicketRequestStatus;
use warpgate_db_entities::{AgentCredential, AgentReport, Target, Ticket, TicketRequest};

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
    expires_at: OffsetDateTime,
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
    /// Longest duration a request for this target may ask for, if limited.
    max_duration_seconds: Option<i64>,
    /// Whether a human has to approve requests for this target.
    requires_approval: bool,
}

#[derive(Enum, Clone, Copy, PartialEq, Eq, Debug)]
#[oai(rename_all = "lowercase")]
enum AgentRequestStatus {
    /// Waiting for a human.
    Pending,
    /// Approved; activate it to receive the ticket.
    Approved,
    /// Approved and activated; the ticket was handed out.
    Activated,
    Denied,
}

#[derive(Object)]
struct AgentTicketRequest {
    id: Uuid,
    target: String,
    status: AgentRequestStatus,
    duration_seconds: Option<i64>,
    reason: String,
    created: OffsetDateTime,
    resolved_at: Option<OffsetDateTime>,
    deny_reason: Option<String>,
    /// The bundle the request asks for, if it names one.
    bundle: Option<String>,
    /// The named operations the request asks for beyond the target's own
    /// set, one `operation param=value,...` line each. Empty for a plain
    /// request.
    operations: Vec<String>,
}

#[derive(Object)]
struct CreateAgentTicketRequest {
    /// Target name.
    target: String,
    /// Requested ticket lifetime, capped by the target's and the global maximum.
    duration_seconds: i64,
    /// Why access is needed; shown to the approver.
    reason: String,
    /// A bundle of the target whose operations the ticket should grant.
    /// Such a request always waits for a human.
    bundle: Option<String>,
    /// One named operation with all its arguments (`name key=value ...`)
    /// the ticket should grant. Such a request always waits for a human.
    operation: Option<String>,
}

#[derive(Object)]
struct AgentOperationParam {
    name: String,
    /// The type, as written in the catalog (`service`, `integer 1-500`, ...).
    r#type: String,
}

#[derive(Object)]
struct AgentOperation {
    name: String,
    description: String,
    /// `read` or `change`.
    class: String,
    params: Vec<AgentOperationParam>,
    /// Runs without a ticket grant. Anything else needs a ticket that grants
    /// it: request a bundle that contains it, or the operation itself.
    standing: bool,
}

#[derive(Object)]
struct AgentBundle {
    name: String,
    description: String,
    /// Longest ticket that may grant this bundle.
    max_duration_seconds: i64,
    /// `operation param=value,...` lines. A parameter not listed may take
    /// any value its type accepts.
    operations: Vec<String>,
}

#[derive(Object)]
struct AgentOperations {
    target: String,
    operations: Vec<AgentOperation>,
    bundles: Vec<AgentBundle>,
}

#[derive(Object)]
struct AgentTicket {
    request: AgentTicketRequest,
    target_kind: Target::TargetKind,
    /// The ticket secret. Shown once; keep it out of logs and process arguments.
    secret: String,
    expires_at: Option<OffsetDateTime>,
    uses_left: Option<i16>,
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
    #[oai(status = 404)]
    TargetNotFound(Json<String>),
}

#[derive(ApiResponse)]
enum OperationsResponse {
    #[oai(status = 200)]
    Ok(Json<AgentOperations>),
    #[oai(status = 403)]
    Forbidden(Json<String>),
    #[oai(status = 404)]
    NotFound(Json<String>),
}

#[derive(ApiResponse)]
enum GetResponse {
    #[oai(status = 200)]
    Ok(Json<AgentTicketRequest>),
    #[oai(status = 404)]
    NotFound(Json<String>),
}

#[derive(ApiResponse)]
enum ActivateResponse {
    #[oai(status = 200)]
    Ok(Json<AgentTicket>),
    #[oai(status = 404)]
    NotFound(Json<String>),
    #[oai(status = 409)]
    AlreadyActivated(Json<String>),
    #[oai(status = 410)]
    TargetGone(Json<String>),
    /// The requester may no longer request the target (a role was removed
    /// after approval, ...); the approval cannot be used.
    #[oai(status = 403)]
    NoLongerEligible(Json<String>),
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
    }
}

fn view(request: TicketRequest::Model, target: String) -> AgentTicketRequest {
    AgentTicketRequest {
        id: request.id,
        target,
        status: status_of(&request),
        duration_seconds: request.requested_duration_seconds,
        reason: request.description,
        created: request.created,
        resolved_at: request.resolved_at,
        deny_reason: request.deny_reason,
        operations: request
            .operation_grant
            .as_deref()
            .map(operation_grants::grant_lines)
            .unwrap_or_default(),
        bundle: request.operation_grant_label,
    }
}

async fn target_name(
    db: &sea_orm::DatabaseConnection,
    request: &TicketRequest::Model,
) -> Result<String, WarpgateError> {
    Ok(Target::Entity::find_by_id(request.target_id)
        .one(db)
        .await?
        .map(|t| t.name)
        .unwrap_or_default())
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

    /// Targets this agent may request: those its roles grant, except targets
    /// closed to ticket requests.
    #[oai(
        path = "/agent/targets",
        method = "get",
        operation_id = "agent_list_targets"
    )]
    async fn targets(&self, agent: AgentAuth) -> Result<TargetsResponse, WarpgateError> {
        let services = agent.ctx.services();
        let policy = agent.ctx.parameters().await?;
        if !policy.ticket_self_service_enabled {
            return Ok(TargetsResponse::Forbidden(Json(
                "Self-service tickets are not enabled on this gateway".into(),
            )));
        }
        let agents_auto_approve = services.config.lock().await.store.agents.auto_approve;
        let authorized = services
            .config_provider
            .authorized_target_ids(agent.user_id)
            .await?;
        let mut targets = services.config_provider.list_targets().await?;
        // The same rule the request itself is checked with
        targets.retain(|t| {
            !t.ticket_requests_disabled
                && may_request_target(
                    policy.ticket_request_show_all_targets,
                    t.ticket_requests_role_holders_only,
                    authorized.contains(&t.id),
                    true,
                )
        });
        targets.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(TargetsResponse::Ok(Json(
            targets
                .into_iter()
                .map(|t| AgentTarget {
                    requires_approval: !auto_approves_request(
                        false,
                        true,
                        policy.ticket_auto_approve_existing_access,
                        t.ticket_require_approval,
                        true,
                        agents_auto_approve,
                    ),
                    max_duration_seconds: t
                        .ticket_max_duration_seconds
                        .or(policy.ticket_max_duration_seconds),
                    kind: (&t.options).into(),
                    name: t.name,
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
            let name = target_name(db, &request).await?;
            views.push(view(request, name));
        }
        Ok(ListResponse::Ok(Json(views)))
    }

    /// Ask for a time-boxed ticket to one target.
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
        let target = body.target.trim().to_string();
        if target.is_empty() {
            return Ok(CreateResponse::BadRequest(Json(
                "target is required".into(),
            )));
        }
        let reason = body.reason.trim().to_string();
        if reason.is_empty() {
            return Ok(CreateResponse::BadRequest(Json(
                "reason is required: say what the access is for".into(),
            )));
        }
        if reason.chars().count() > MAX_REASON_CHARS {
            return Ok(CreateResponse::BadRequest(Json(format!(
                "reason must be {MAX_REASON_CHARS} characters or fewer"
            ))));
        }
        let grant = match (&body.bundle, &body.operation) {
            (None, None) => None,
            (Some(bundle), None) => Some(GrantAsk::Bundle(bundle.clone())),
            (None, Some(operation)) => Some(GrantAsk::Operation(operation.clone())),
            (Some(_), Some(_)) => {
                return Ok(CreateResponse::BadRequest(Json(
                    "give a bundle or an operation, not both".into(),
                )));
            }
        };
        let services = agent.ctx.services();
        let agents_auto_approve = services.config.lock().await.store.agents.auto_approve;
        match create_ticket_request(
            &services.db,
            &services.config_provider,
            CreateTicketRequestParams {
                user_id: agent.user_id,
                username: agent.username.clone(),
                target_name: target.clone(),
                duration_seconds: Some(body.duration_seconds),
                permanent: false,
                description: reason,
                agents_auto_approve,
                grant,
            },
        )
        .await
        {
            Ok(result) => Ok(CreateResponse::Created(Json(view(
                result.request,
                result.target.name,
            )))),
            Err(CreateTicketRequestError::TargetNotFound) => {
                Ok(CreateResponse::TargetNotFound(Json(format!(
                    "target {target:?} not found or not granted to this agent"
                ))))
            }
            Err(CreateTicketRequestError::InvalidInput(msg)) => {
                Ok(CreateResponse::BadRequest(Json(msg)))
            }
            Err(CreateTicketRequestError::Grant(refusal)) => {
                Ok(CreateResponse::BadRequest(Json(refusal.message().into())))
            }
            Err(CreateTicketRequestError::Internal(e)) => Err(e),
        }
    }

    /// What can be run or requested on one target: its named operations
    /// (`standing` ones run without a ticket grant) and its bundles. Only for
    /// a target this agent may request.
    #[oai(
        path = "/agent/operations",
        method = "get",
        operation_id = "agent_list_operations"
    )]
    async fn operations(
        &self,
        agent: AgentAuth,
        target: Query<String>,
    ) -> Result<OperationsResponse, WarpgateError> {
        let services = agent.ctx.services();
        let policy = agent.ctx.parameters().await?;
        if !policy.ticket_self_service_enabled {
            return Ok(OperationsResponse::Forbidden(Json(
                "Self-service tickets are not enabled on this gateway".into(),
            )));
        }
        let name = target.0.trim().to_string();
        let not_found = || {
            OperationsResponse::NotFound(Json(format!(
                "target {name:?} not found or not granted to this agent"
            )))
        };
        let Some(model) = Target::Entity::find()
            .filter(Target::Column::Name.is_in(warpgate_common::fork_names::lookup_forms(&name)))
            .one(&services.db)
            .await?
        else {
            return Ok(not_found());
        };
        let holds_role = services
            .config_provider
            .authorize_target_by_id(agent.user_id, model.id)
            .await?;
        // The same rule a request is checked with, and elevation needs a role
        if model.ticket_requests_disabled
            || !may_request_target(
                policy.ticket_request_show_all_targets,
                model.ticket_requests_role_holders_only,
                holds_role,
                true,
            )
        {
            return Ok(not_found());
        }
        let listing = operation_grants::named_operations_of(&model)
            .filter(|_| holds_role)
            .and_then(|ops| operation_grants::requestable(&ops));
        let Some((operations, bundles)) = listing else {
            return Ok(OperationsResponse::NotFound(Json(
                GrantRefusal::NotElevatable.message().into(),
            )));
        };
        Ok(OperationsResponse::Ok(Json(AgentOperations {
            target: model.name,
            operations: operations
                .into_iter()
                .map(|op| AgentOperation {
                    class: if op.change { "change" } else { "read" }.into(),
                    params: op
                        .params
                        .into_iter()
                        .map(|(name, r#type)| AgentOperationParam { name, r#type })
                        .collect(),
                    name: op.name,
                    description: op.description,
                    standing: op.standing,
                })
                .collect(),
            bundles: bundles
                .into_iter()
                .map(|b| AgentBundle {
                    name: b.name,
                    description: b.description,
                    max_duration_seconds: b.max_seconds,
                    operations: b.operations,
                })
                .collect(),
        })))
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
        let name = target_name(db, &request).await?;
        Ok(GetResponse::Ok(Json(view(request, name))))
    }

    /// Turn an approved request into a ticket. The ticket secret is returned
    /// once and the ticket's lifetime starts now.
    #[oai(
        path = "/agent/ticket-requests/:id/activate",
        method = "post",
        operation_id = "agent_activate_ticket_request"
    )]
    async fn activate(
        &self,
        agent: AgentAuth,
        id: Path<Uuid>,
    ) -> Result<ActivateResponse, WarpgateError> {
        let db = &agent.ctx.services().db;
        match activate_ticket_request(db, id.0, agent.user_id).await {
            Ok(activated) => {
                let ticket = match activated.request.ticket_id {
                    Some(ticket_id) => Ticket::Entity::find_by_id(ticket_id).one(db).await?,
                    None => None,
                };
                Ok(ActivateResponse::Ok(Json(AgentTicket {
                    target_kind: (&warpgate_common::Target::try_from(activated.target.clone())?
                        .options)
                        .into(),
                    request: view(activated.request, activated.target.name),
                    secret: activated.secret.expose_secret().clone(),
                    expires_at: ticket.as_ref().and_then(|t| t.expiry),
                    uses_left: ticket.and_then(|t| t.uses_left),
                })))
            }
            Err(ActivateTicketRequestError::NotFound) => Ok(ActivateResponse::NotFound(Json(
                "no approved request with this id; check its status".into(),
            ))),
            Err(ActivateTicketRequestError::AlreadyActivated) => {
                Ok(ActivateResponse::AlreadyActivated(Json(
                    "this request was already activated; file a new request".into(),
                )))
            }
            Err(ActivateTicketRequestError::TargetGone) => Ok(ActivateResponse::TargetGone(Json(
                "the target no longer exists".into(),
            ))),
            Err(ActivateTicketRequestError::NoLongerEligible) => {
                Ok(ActivateResponse::NoLongerEligible(Json(
                    "this agent no longer holds a role for the target; the approval cannot be used"
                        .into(),
                )))
            }
            Err(ActivateTicketRequestError::GrantChanged) => Ok(
                ActivateResponse::NoLongerEligible(Json(GrantRefusal::Changed.message().into())),
            ),
            Err(ActivateTicketRequestError::Internal(e)) => Err(e),
        }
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
        let max_per_agent = services
            .config
            .lock()
            .await
            .store
            .agents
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
