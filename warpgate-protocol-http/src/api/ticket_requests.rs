use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ColumnTrait, EntityTrait, ModelTrait, QueryFilter, QueryOrder};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{RoleId, TargetId, UserId, WarpgateError};
use warpgate_common_http::SessionAuthorization;
use warpgate_common_http::auth::AuthenticatedRequestContext;
use warpgate_common_http::errors::bad_request;
use warpgate_core::ticket_requests::{
    CreateTicketRequestError, CreateTicketRequestParams, RequestSubject, audit_filing_refused,
    create_ticket_request, grant_ends_at, request_subject,
};
use warpgate_db_entities::TicketRequest::TicketRequestDeniedVia;
use warpgate_db_entities::{Target, Ticket, TicketRequest};

use super::common::get_user;
use crate::api::auth_scheme::{AuthedSession, FullUser};

const fn is_ticket_session(ctx: &AuthenticatedRequestContext) -> bool {
    matches!(
        &ctx.auth,
        warpgate_common_http::RequestAuthorization::Session(SessionAuthorization::Ticket { .. })
    )
}

pub struct Api;

#[derive(Object)]
struct CreateTicketRequestBody {
    /// The role asked for (see `/ticket-request-roles`)
    role_name: String,
    /// The configured default, or else the maximum, when unset
    duration_seconds: Option<i64>,
    description: Option<String>,
}

#[derive(Object)]
struct TicketRequestResponse {
    request: TicketRequest::Model,
}

#[derive(Object)]
struct TicketRequestModel {
    pub id: Uuid,
    pub user_id: UserId,
    pub role_id: Option<RoleId>,
    /// Empty if the role has been deleted
    pub role_name: Option<String>,
    /// Set instead of the role on requests for a target, filed before
    /// requests asked for a role
    pub target_id: Option<TargetId>,
    pub target_name: Option<String>,
    /// When the grant from an approved request ends
    pub grant_expires_at: Option<OffsetDateTime>,
    pub requested_duration_seconds: Option<i64>,
    pub permanent: bool,
    pub description: String,
    pub status: warpgate_db_entities::TicketRequest::TicketRequestStatus,
    pub resolved_by_user_id: Option<UserId>,
    pub ticket_id: Option<Uuid>,
    pub created: OffsetDateTime,
    pub resolved_at: Option<OffsetDateTime>,
    pub deny_reason: Option<String>,
    // Where the request was denied (`expiry`: nobody decided it in time);
    // none for other statuses and for requests denied before this was
    // recorded. A plain comment: a doc comment would wrap the enum in
    // `allOf` in the API schema
    pub denied_via: Option<TicketRequestDeniedVia>,
}

/// The requester's view of their request
fn request_view(req: TicketRequest::Model, subject: RequestSubject) -> TicketRequestModel {
    let (role_name, target_name) = match subject {
        RequestSubject::Role(role) => (Some(role.name), None),
        RequestSubject::Target(name) => (None, Some(name)),
        RequestSubject::Gone => (None, None),
    };
    TicketRequestModel {
        grant_expires_at: grant_ends_at(&req),
        id: req.id,
        user_id: req.user_id,
        role_id: req.role_id,
        role_name,
        target_id: req.target_id,
        target_name,
        requested_duration_seconds: req.requested_duration_seconds,
        permanent: req.permanent,
        description: req.description,
        status: req.status,
        resolved_by_user_id: req.resolved_by_user_id,
        ticket_id: req.ticket_id,
        created: req.created,
        resolved_at: req.resolved_at,
        deny_reason: req.deny_reason,
        denied_via: req.denied_via,
    }
}

#[derive(Object)]
struct MyTicketModel {
    pub id: Uuid,
    pub target_name: String,
    pub description: String,
    pub uses_left: Option<i16>,
    pub expiry: Option<OffsetDateTime>,
    pub created: OffsetDateTime,
}

#[derive(Object)]
struct CreatedRequest {
    pub request: TicketRequest::Model,
    pub role_name: String,
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum CreateTicketRequestResponse {
    #[oai(status = 201)]
    Created(Json<CreatedRequest>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 401)]
    Unauthorized,
    #[oai(status = 403)]
    Forbidden(Json<String>),
    /// No such requestable role for this user
    #[oai(status = 404)]
    RoleNotFound(Json<String>),
    /// The user already holds the role
    #[oai(status = 409)]
    AlreadyHeld(Json<String>),
}

#[derive(ApiResponse)]
enum GetTicketRequestsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TicketRequestModel>>),
}

#[derive(ApiResponse)]
enum GetTicketRequestResponse {
    #[oai(status = 200)]
    Ok(Json<TicketRequestResponse>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum GetMyTicketsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<MyTicketModel>>),
}

#[derive(ApiResponse)]
enum DeleteMyTicketResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/ticket-requests",
        method = "post",
        operation_id = "create_ticket_request"
    )]
    async fn api_create_ticket_request(
        &self,
        ctx: AuthedSession,
        body: Json<CreateTicketRequestBody>,
    ) -> Result<CreateTicketRequestResponse, WarpgateError> {
        if let warpgate_common_http::RequestAuthorization::Session(SessionAuthorization::Ticket {
            user_id,
            username,
            ..
        }) = &ctx.auth
        {
            audit_filing_refused(
                *user_id,
                username,
                false,
                &body.role_name,
                body.duration_seconds,
                body.description.as_deref().unwrap_or_default(),
                "ticket_session",
            );
        }
        if is_ticket_session(&ctx) {
            return Ok(CreateTicketRequestResponse::Forbidden(Json(
                "Ticket-authenticated sessions cannot request new tickets".into(),
            )));
        }

        let db = &ctx.services().db;
        let Some(full) = ctx.auth.as_full_user() else {
            return Ok(CreateTicketRequestResponse::Unauthorized);
        };
        let Some(user_model) = get_user(&full, db).await? else {
            return Ok(CreateTicketRequestResponse::Unauthorized);
        };

        let role_name = body.role_name.trim().to_string();
        if role_name.is_empty() {
            audit_filing_refused(
                user_model.id,
                &user_model.username,
                user_model.is_agent,
                &role_name,
                body.duration_seconds,
                body.description.as_deref().unwrap_or_default(),
                "no_role",
            );
            return Ok(CreateTicketRequestResponse::BadRequest(bad_request(
                "role_name is required",
            )));
        }

        let result = create_ticket_request(
            &ctx.services().db,
            &ctx.services().config,
            CreateTicketRequestParams {
                user_id: user_model.id,
                username: user_model.username.clone(),
                role_name,
                duration_seconds: body.duration_seconds,
                description: body.description.clone().unwrap_or_default(),
            },
        )
        .await;

        match result {
            Ok(result) => Ok(CreateTicketRequestResponse::Created(Json(CreatedRequest {
                request: result.request,
                role_name: result.role.name,
            }))),
            Err(CreateTicketRequestError::InvalidInput(msg)) => {
                Ok(CreateTicketRequestResponse::BadRequest(bad_request(msg)))
            }
            Err(CreateTicketRequestError::RoleNotFound) => Ok(
                CreateTicketRequestResponse::RoleNotFound(Json("Role not found".into())),
            ),
            Err(CreateTicketRequestError::AlreadyHeld) => Ok(
                CreateTicketRequestResponse::AlreadyHeld(Json("You already hold this role".into())),
            ),
            Err(CreateTicketRequestError::Internal(e)) => Err(e),
        }
    }

    #[oai(
        path = "/ticket-requests",
        method = "get",
        operation_id = "get_my_ticket_requests"
    )]
    async fn api_get_my_ticket_requests(
        &self,
        ctx: FullUser,
    ) -> Result<GetTicketRequestsResponse, WarpgateError> {
        let db = &ctx.services().db;
        let user_model = &ctx.user;

        let requests = TicketRequest::Entity::find()
            .filter(TicketRequest::Column::UserId.eq(user_model.id))
            .order_by_desc(TicketRequest::Column::Created)
            .all(db)
            .await?;

        let mut views = Vec::with_capacity(requests.len());
        for req in requests {
            let subject = request_subject(db, &req).await?;
            views.push(request_view(req, subject));
        }

        Ok(GetTicketRequestsResponse::Ok(Json(views)))
    }

    #[oai(
        path = "/ticket-requests/:id",
        method = "get",
        operation_id = "get_my_ticket_request"
    )]
    async fn api_get_my_ticket_request(
        &self,
        ctx: FullUser,
        id: Path<Uuid>,
    ) -> Result<GetTicketRequestResponse, WarpgateError> {
        let db = &ctx.services().db;
        let user_model = &ctx.user;

        let Some(request) = TicketRequest::Entity::find_by_id(id.0)
            .filter(TicketRequest::Column::UserId.eq(user_model.id))
            .one(db)
            .await?
        else {
            return Ok(GetTicketRequestResponse::NotFound);
        };

        Ok(GetTicketRequestResponse::Ok(Json(TicketRequestResponse {
            request,
        })))
    }

    #[oai(path = "/my-tickets", method = "get", operation_id = "get_my_tickets")]
    async fn api_get_my_tickets(
        &self,
        ctx: FullUser,
    ) -> Result<GetMyTicketsResponse, WarpgateError> {
        let db = &ctx.services().db;
        let user_model = &ctx.user;

        // Only show self-service tickets — admin-created tickets are not visible to the user
        let tickets = Ticket::Entity::find()
            .filter(Ticket::Column::UserId.eq(user_model.id))
            .filter(Ticket::Column::Origin.ne(Ticket::TicketOrigin::AdminIssued))
            .order_by_desc(Ticket::Column::Created)
            .all(db)
            .await?;

        let mut result = Vec::with_capacity(tickets.len());
        for ticket in tickets {
            let target_name = ticket
                .find_related(Target::Entity)
                .one(db)
                .await?
                .map_or_default(|t| t.name);
            result.push(MyTicketModel {
                id: ticket.id,
                target_name,
                description: ticket.description,
                uses_left: ticket.uses_left,
                expiry: ticket.expiry,
                created: ticket.created,
            });
        }

        Ok(GetMyTicketsResponse::Ok(Json(result)))
    }

    #[oai(
        path = "/my-tickets/:id",
        method = "delete",
        operation_id = "delete_my_ticket"
    )]
    async fn api_delete_my_ticket(
        &self,
        ctx: FullUser,
        id: Path<Uuid>,
    ) -> Result<DeleteMyTicketResponse, WarpgateError> {
        let db = &ctx.services().db;
        let user_model = &ctx.user;

        // Users can only delete their own self-service tickets, not admin-issued ones
        let Some(ticket) = Ticket::Entity::find_by_id(id.0)
            .filter(Ticket::Column::UserId.eq(user_model.id))
            .filter(Ticket::Column::Origin.ne(Ticket::TicketOrigin::AdminIssued))
            .one(db)
            .await?
        else {
            return Ok(DeleteMyTicketResponse::NotFound);
        };

        ctx.services()
            .delete_ticket_closing_sessions(ticket.id)
            .await?;
        Ok(DeleteMyTicketResponse::Deleted)
    }
}

#[cfg(test)]
mod tests {
    use warpgate_db_entities::TicketRequest::TicketRequestStatus;

    use super::*;

    fn request(
        status: TicketRequestStatus,
        denied_via: Option<TicketRequestDeniedVia>,
    ) -> TicketRequest::Model {
        TicketRequest::Model {
            id: Uuid::new_v4(),
            user_id: UserId(Uuid::new_v4()),
            target_id: None,
            role_id: Some(RoleId(Uuid::new_v4())),
            requested_duration_seconds: Some(600),
            permanent: false,
            description: String::new(),
            status,
            resolved_by_user_id: None,
            ticket_id: None,
            created: OffsetDateTime::now_utc(),
            resolved_at: None,
            deny_reason: None,
            denied_via,
        }
    }

    /// The requester sees where their request was denied, `expiry` for one
    /// nobody decided in time, and nothing for a pending one
    #[test]
    fn the_view_says_where_a_request_was_denied() {
        let pending = request_view(
            request(TicketRequestStatus::Pending, None),
            RequestSubject::Gone,
        );
        assert_eq!(pending.denied_via, None);
        let expired = request_view(
            request(
                TicketRequestStatus::Denied,
                Some(TicketRequestDeniedVia::Expiry),
            ),
            RequestSubject::Gone,
        );
        assert_eq!(expired.denied_via, Some(TicketRequestDeniedVia::Expiry));
    }
}
