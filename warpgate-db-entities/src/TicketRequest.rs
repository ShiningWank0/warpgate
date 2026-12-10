use poem_openapi::{Enum, Object};
use sea_orm::entity::prelude::*;
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{RoleId, TargetId, UserId};

#[derive(Debug, PartialEq, Eq, Serialize, Clone, Enum, EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(16))")]
#[oai(rename = "TicketRequestStatus")]
pub enum TicketRequestStatus {
    #[sea_orm(string_value = "pending")]
    Pending,
    #[sea_orm(string_value = "approved")]
    Approved,
    #[sea_orm(string_value = "denied")]
    Denied,
    /// Approved, then the approval was cancelled: what it granted was taken
    /// back
    #[sea_orm(string_value = "cancelled")]
    Cancelled,
}

/// Where a request was denied
#[derive(Debug, PartialEq, Eq, Serialize, Clone, Copy, Enum, EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(16))")]
#[oai(rename = "TicketRequestDeniedVia", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum TicketRequestDeniedVia {
    /// The admin interface or the admin API
    #[sea_orm(string_value = "admin")]
    Admin,
    /// A button in Slack
    #[sea_orm(string_value = "slack")]
    Slack,
    /// A button in Discord
    #[sea_orm(string_value = "discord")]
    Discord,
    /// Nobody decided it before the pending-request limit in force
    #[sea_orm(string_value = "expiry")]
    Expiry,
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Object)]
#[sea_orm(table_name = "ticket_requests")]
#[oai(rename = "TicketRequest")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub user_id: UserId,
    // Set on requests for a target, filed before requests asked for a role
    pub target_id: Option<TargetId>,
    // The role asked for; unset on requests for a target
    pub role_id: Option<RoleId>,
    pub requested_duration_seconds: Option<i64>,
    pub permanent: bool,
    #[sea_orm(column_type = "Text")]
    pub description: String,
    pub status: TicketRequestStatus,
    pub resolved_by_user_id: Option<UserId>,
    pub ticket_id: Option<Uuid>,
    pub created: OffsetDateTime,
    pub resolved_at: Option<OffsetDateTime>,
    #[sea_orm(column_type = "Text", nullable)]
    pub deny_reason: Option<String>,
    // Where the request was denied; none for requests denied before this
    // was recorded. A plain comment: a doc comment would wrap the enum in
    // `allOf` in the API schema
    pub denied_via: Option<TicketRequestDeniedVia>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::User::Entity",
        from = "Column::UserId",
        to = "super::User::Column::Id"
    )]
    User,
    #[sea_orm(
        belongs_to = "super::Target::Entity",
        from = "Column::TargetId",
        to = "super::Target::Column::Id"
    )]
    Target,
    #[sea_orm(
        belongs_to = "super::Ticket::Entity",
        from = "Column::TicketId",
        to = "super::Ticket::Column::Id"
    )]
    Ticket,
    #[sea_orm(
        belongs_to = "super::Role::Entity",
        from = "Column::RoleId",
        to = "super::Role::Column::Id",
        on_delete = "Cascade"
    )]
    Role,
}

impl Related<super::User::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::User.def()
    }
}

impl Related<super::Target::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Target.def()
    }
}

impl Related<super::Ticket::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Ticket.def()
    }
}

impl Related<super::Role::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Role.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
