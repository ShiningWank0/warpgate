use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use warpgate_common::{RoleId, WarpgateError};
use warpgate_core::ticket_requests::requestable_roles;

use crate::api::auth_scheme::FullUser;

pub struct Api;

/// A role the user may request
#[derive(Object)]
struct TicketRequestRole {
    pub id: RoleId,
    pub name: String,
    pub description: String,
    /// Longest grant a request may ask for, if limited
    pub max_duration_seconds: Option<i64>,
}

#[derive(ApiResponse)]
enum GetTicketRequestRolesResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TicketRequestRole>>),
    #[oai(status = 403)]
    Forbidden(Json<String>),
}

#[OpenApi]
impl Api {
    /// Roles the user may request: those an administrator made requestable,
    /// whose requirement they meet and that they do not hold
    #[oai(
        path = "/ticket-request-roles",
        method = "get",
        operation_id = "get_ticket_request_roles"
    )]
    async fn api_get_ticket_request_roles(
        &self,
        ctx: FullUser,
    ) -> Result<GetTicketRequestRolesResponse, WarpgateError> {
        let policy = ctx.parameters().await?;
        if !policy.ticket_self_service_enabled {
            return Ok(GetTicketRequestRolesResponse::Forbidden(Json(
                "Ticket requests are not enabled".into(),
            )));
        }
        let roles =
            requestable_roles(&ctx.services().db, &ctx.services().config, ctx.user.id).await?;
        Ok(GetTicketRequestRolesResponse::Ok(Json(
            roles
                .into_iter()
                .map(|r| TicketRequestRole {
                    id: r.role.id,
                    name: r.role.name,
                    description: r.role.description,
                    max_duration_seconds: r.max_duration_seconds,
                })
                .collect(),
        )))
    }
}
