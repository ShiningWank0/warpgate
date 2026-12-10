use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use uuid::Uuid;

/// The reply with the Cancel button under an approval's Discord message:
/// the decision message of a role request (`kind` "ticket", `ref_id` the
/// request), or the message of a login (`kind` "login", `ref_id` its
/// `discord_login_posts` row). One per approval. `shown` is what it shows
/// now: "open" (with the button), "cancelled" or "ended" (without).
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "discord_approval_replies")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub kind: String,
    pub ref_id: Uuid,
    pub channel_id: String,
    /// The message replied to
    pub reply_to_id: String,
    pub message_id: String,
    pub shown: String,
    pub created: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
