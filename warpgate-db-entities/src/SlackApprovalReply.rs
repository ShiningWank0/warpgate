use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use uuid::Uuid;

/// The Slack reply with the Cancel button, under the post of an approved
/// role request (`kind` "ticket", `ref_id` the request) or login (`kind`
/// "login", `ref_id` its `slack_login_posts` row). One per approval.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "slack_approval_replies")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub kind: String,
    pub ref_id: Uuid,
    pub channel_id: String,
    /// The `ts` of the post: the thread the reply is in
    pub thread_ts: String,
    /// The reply's own `ts`
    pub message_ts: String,
    /// What the reply shows now: "open" (with the button), "cancelled" or
    /// "ended"
    pub shown: String,
    pub created: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
