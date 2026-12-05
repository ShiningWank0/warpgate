use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use uuid::Uuid;
use warpgate_common::{AdminPermission, UserId, WarpgateError};
use warpgate_common_http::AuthenticatedRequestContext;
use warpgate_core::ticket_requests::{approve_ticket_request, deny_ticket_request};
use warpgate_db_entities::TicketRequest::TicketRequestDeniedVia;

use super::AdminContext;
use crate::api::ticket_request_details::{
    TicketRequestDetails, batch_resolve_ticket_request_names,
};

const fn admin_user_id(ctx: &AuthenticatedRequestContext) -> Option<UserId> {
    let id = ctx.auth.user_id();
    if id.0.is_nil() { None } else { Some(id) }
}

pub struct Api;

#[derive(Object)]
struct DenyTicketRequestBody {
    reason: Option<String>,
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum ApproveTicketRequestResponse {
    #[oai(status = 200)]
    Ok(Json<TicketRequestDetails>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum DenyTicketRequestResponse {
    #[oai(status = 200)]
    Ok(Json<TicketRequestDetails>),
    #[oai(status = 404)]
    NotFound,
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/ticket-requests/:id/approve",
        method = "post",
        operation_id = "approve_ticket_request"
    )]
    async fn api_approve_ticket_request(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
        permanent: Query<Option<bool>>,
    ) -> Result<ApproveTicketRequestResponse, WarpgateError> {
        admin.require(AdminPermission::TicketRequestsManage)?;

        let uid = admin_user_id(&admin);
        match approve_ticket_request(&admin.services().db, id.0, uid, permanent.0).await? {
            Some(request) => {
                match batch_resolve_ticket_request_names(&admin.services().db, vec![request])
                    .await?
                    .pop()
                {
                    Some(details) => Ok(ApproveTicketRequestResponse::Ok(Json(details))),
                    // The row was resolved but has since gone.
                    None => Ok(ApproveTicketRequestResponse::NotFound),
                }
            }
            None => Ok(ApproveTicketRequestResponse::NotFound),
        }
    }

    #[oai(
        path = "/ticket-requests/:id/deny",
        method = "post",
        operation_id = "deny_ticket_request"
    )]
    async fn api_deny_ticket_request(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
        body: Json<DenyTicketRequestBody>,
    ) -> Result<DenyTicketRequestResponse, WarpgateError> {
        admin.require(AdminPermission::TicketRequestsManage)?;

        let uid = admin_user_id(&admin);
        match deny_ticket_request(
            &admin.services().db,
            id.0,
            uid,
            body.reason.clone(),
            TicketRequestDeniedVia::Admin,
        )
        .await?
        {
            Some(request) => {
                match batch_resolve_ticket_request_names(&admin.services().db, vec![request])
                    .await?
                    .pop()
                {
                    Some(details) => Ok(DenyTicketRequestResponse::Ok(Json(details))),
                    // The row was resolved but has since gone.
                    None => Ok(DenyTicketRequestResponse::NotFound),
                }
            }
            None => Ok(DenyTicketRequestResponse::NotFound),
        }
    }
}
