use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use uuid::Uuid;

/// A Slack post that is output only (a security alert, an agent report
/// notice) waiting to be posted. `(kind, ref_id)` is unique, so an event is
/// posted once however often it is seen.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "slack_outbox")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub kind: String,
    pub ref_id: String,
    pub created: OffsetDateTime,
    pub next_attempt_at: OffsetDateTime,
    pub delivered_at: Option<OffsetDateTime>,
    /// When posting was given up (a permanent error, or too many attempts):
    /// it is not tried again. Not delivered.
    pub gave_up_at: Option<OffsetDateTime>,
    pub attempts: i32,
    /// When the event happened, for an alert (its log entry's `timestamp`):
    /// due alerts are posted in this order. `None` for other kinds.
    pub event_at: Option<OffsetDateTime>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
