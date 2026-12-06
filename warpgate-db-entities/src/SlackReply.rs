use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use uuid::Uuid;

/// One part of the Slack reply under a ticket request's message: the role's
/// targets and command lines. Kept so that a refresh rewrites the parts in
/// place, and a retry continues where it stopped.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "slack_replies")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub request_id: Uuid,
    /// 1, 2, …
    pub part: i32,
    pub channel_id: String,
    /// The `ts` of the request's message: the thread the reply is in
    pub thread_ts: String,
    /// The reply's own `ts`
    pub message_ts: String,
    pub created: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
