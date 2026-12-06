use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{EntityTrait, ModelTrait};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{TargetId, UserId, WarpgateError};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{Target, Ticket, User};

use super::AdminContext;

pub struct Api;

#[derive(Object)]
#[oai(rename = "Ticket")]
pub struct TicketModel {
    pub id: Uuid,
    pub user_id: UserId,
    pub username: String,
    pub description: String,
    pub target_id: TargetId,
    pub target: String,
    pub uses_left: Option<i16>,
    pub self_service: bool,
    pub expiry: Option<OffsetDateTime>,
    pub created: OffsetDateTime,
}

impl TicketModel {
    async fn from_entity(
        ticket: Ticket::Model,
        db: &sea_orm::DatabaseConnection,
    ) -> Result<Self, WarpgateError> {
        let user = ticket
            .find_related(User::Entity)
            .one(db)
            .await?
            .ok_or_else(|| WarpgateError::InconsistentState("ticket user not found".into()))?;
        let target = ticket
            .find_related(Target::Entity)
            .one(db)
            .await?
            .ok_or_else(|| WarpgateError::InconsistentState("ticket target not found".into()))?;

        Ok(Self {
            id: ticket.id,
            user_id: ticket.user_id,
            username: user.username,
            description: ticket.description,
            target_id: ticket.target_id,
            target: target.name,
            uses_left: ticket.uses_left,
            expiry: ticket.expiry,
            created: ticket.created,
            self_service: ticket.origin.is_self_service(),
        })
    }
}

#[derive(ApiResponse)]
enum GetTicketsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TicketModel>>),
}

/// Accepted so that a refused request can be recorded with what it named.
/// Nothing in it is acted on
#[derive(Object)]
#[allow(dead_code)]
struct CreateTicketRequest {
    username: Option<String>,
    user_id: Option<UserId>,
    target_id: Option<TargetId>,
    target_name: Option<String>,
    expiry: Option<OffsetDateTime>,
    number_of_uses: Option<i16>,
    description: Option<String>,
}

#[derive(ApiResponse)]
enum CreateTicketResponse {
    /// Tickets for a target are no longer issued
    #[oai(status = 403)]
    Forbidden(Json<String>),
}

#[OpenApi]
impl Api {
    #[oai(path = "/tickets", method = "get", operation_id = "get_tickets")]
    async fn api_get_all_tickets(
        &self,
        admin: AdminContext,
    ) -> Result<GetTicketsResponse, WarpgateError> {
        use warpgate_db_entities::Ticket;

        let db = &admin.services().db;
        let tickets = Ticket::Entity::find().all(db).await?;
        let tickets = futures::future::join_all(
            tickets
                .into_iter()
                .map(|ticket| TicketModel::from_entity(ticket, db)),
        )
        .await
        .into_iter()
        .collect::<Result<_, _>>()?;
        Ok(GetTicketsResponse::Ok(Json(tickets)))
    }

    // Tickets for a target are no longer issued, to anyone: access for a
    // limited time is a role granted until a set time. Every request is
    // refused and recorded. No code outside the tests writes a ticket
    // (`security/no_ticket_insert.py`)
    /// Refused: tickets for a target are no longer issued
    #[oai(path = "/tickets", method = "post", operation_id = "create_ticket")]
    async fn api_create_ticket(
        &self,
        admin: AdminContext,
        body: Json<CreateTicketRequest>,
    ) -> CreateTicketResponse {
        AuditEvent::TicketCreationRefused {
            actor_user_id: admin.auth.user_id(),
            user_id: body.user_id,
            username: body.username.clone(),
            target_id: body.target_id,
            target_name: body.target_name.clone(),
        }
        .emit();
        CreateTicketResponse::Forbidden(Json(
            "Tickets for a target are no longer issued; grant a role instead".into(),
        ))
    }
}
