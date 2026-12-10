use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use uuid::Uuid;

/// A first press of a Discord Cancel button, waiting for its confirm press:
/// for one approval (`kind`, `ref_id` as in `discord_approval_replies`), by
/// one Discord user, on one confirm message shown to that user only
/// (`message_id`, once posted). Used once, and only until `expires_at`;
/// lapsed rows are deleted.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "discord_cancel_confirms")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub kind: String,
    pub ref_id: Uuid,
    pub discord_user_id: String,
    pub message_id: Option<String>,
    pub expires_at: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
