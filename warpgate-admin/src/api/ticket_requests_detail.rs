use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use uuid::Uuid;
use warpgate_common::request_weight::RequestWeight;
use warpgate_common::{AdminPermission, UserId, WarpgateError};
use warpgate_common_http::AuthenticatedRequestContext;
use warpgate_core::approval_cancel::{CancelActor, CancelOutcome};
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
    /// The role allows more now than the approver was shown (`any_command`,
    /// `secrets_unmasked`); nothing was decided. Load the request again
    #[oai(status = 409)]
    HeavierThanShown(Json<String>),
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum DenyTicketRequestResponse {
    #[oai(status = 200)]
    Ok(Json<TicketRequestDetails>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum CancelTicketRequestResponse {
    /// Cancelled; `role_kept` says whether the role stayed in force another
    /// way
    #[oai(status = 200)]
    Ok(Json<TicketRequestDetails>),
    #[oai(status = 404)]
    NotFound,
    /// Nothing changed: already cancelled, or nothing left to cancel (the
    /// granted time is over, or it was never approved)
    #[oai(status = 409)]
    Conflict(Json<String>),
}

/// Who cancels from the admin interface or the admin API
pub(crate) fn cancel_actor(ctx: &AuthenticatedRequestContext) -> CancelActor {
    CancelActor {
        user_id: admin_user_id(ctx),
        username: ctx.auth.username().cloned(),
    }
}

/// The answer to a cancel that changed nothing
pub(crate) fn nothing_cancelled<T>(outcome: &CancelOutcome<T>) -> Option<String> {
    match outcome {
        CancelOutcome::AlreadyCancelled => Some("The approval was already cancelled".into()),
        CancelOutcome::NothingLeft => Some("The approval has already ended".into()),
        CancelOutcome::Cancelled(_) | CancelOutcome::NotFound => None,
    }
}

#[OpenApi]
impl Api {
    /// Cancels the approval of a role request: what it granted is taken
    /// back, and the requester's sessions that need it are closed
    #[oai(
        path = "/ticket-requests/:id/cancel",
        method = "post",
        operation_id = "cancel_ticket_request"
    )]
    async fn api_cancel_ticket_request(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<CancelTicketRequestResponse, WarpgateError> {
        admin.require(AdminPermission::TicketRequestsManage)?;

        let services = admin.services();
        let outcome = services
            .cancel_role_approval(id.0, &cancel_actor(&admin), TicketRequestDeniedVia::Admin)
            .await?;
        if let Some(message) = nothing_cancelled(&outcome) {
            return Ok(CancelTicketRequestResponse::Conflict(Json(message)));
        }
        let CancelOutcome::Cancelled(cancelled) = outcome else {
            return Ok(CancelTicketRequestResponse::NotFound);
        };
        match batch_resolve_ticket_request_names(&services.db, vec![cancelled.request])
            .await?
            .pop()
        {
            Some(details) => Ok(CancelTicketRequestResponse::Ok(Json(details))),
            None => Ok(CancelTicketRequestResponse::NotFound),
        }
    }

    #[oai(
        path = "/ticket-requests/:id/approve",
        method = "post",
        operation_id = "approve_ticket_request"
    )]
    async fn api_approve_ticket_request(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
        /// The approver was shown that the role allows any command
        #[oai(default)]
        any_command: Query<bool>,
        /// The approver was shown that the role shows secrets unmasked
        #[oai(default)]
        secrets_unmasked: Query<bool>,
        /// The approver was shown that the role is marked heavy
        #[oai(default)]
        heavy: Query<bool>,
    ) -> Result<ApproveTicketRequestResponse, WarpgateError> {
        admin.require(AdminPermission::TicketRequestsManage)?;

        let uid = admin_user_id(&admin);
        // The heavy mark grants nothing: it is audited as shown but not
        // compared (`RequestWeight::exceeds` ignores it)
        let shown = RequestWeight {
            any_command: any_command.0,
            secrets_unmasked: secrets_unmasked.0,
            heavy: heavy.0,
        };
        let approved = match approve_ticket_request(
            &admin.services().db,
            &admin.services().config,
            id.0,
            uid,
            shown,
            None,
            TicketRequestDeniedVia::Admin,
        )
        .await
        {
            Err(e @ WarpgateError::RequestHeavierThanShown) => {
                return Ok(ApproveTicketRequestResponse::HeavierThanShown(Json(
                    e.to_string(),
                )));
            }
            other => other?,
        };
        match approved {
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
