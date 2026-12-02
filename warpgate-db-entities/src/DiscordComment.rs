use sea_orm::entity::prelude::*;
use sea_orm::sea_query::ForeignKeyAction;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::UserId;

/// What a person wrote in the Discord thread of a request or report, kept in
/// Warpgate so that the record survives Discord. Untrusted text.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "discord_comments")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(unique)]
    pub discord_message_id: String,
    pub thread_id: String,
    pub kind: String,
    pub ref_id: String,
    pub author_discord_id: String,
    /// The Warpgate user the author's Discord account is linked to, if any.
    pub author_user_id: Option<UserId>,
    #[sea_orm(column_type = "Text")]
    pub content: String,
    pub created: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    Author,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::Author => Entity::belongs_to(super::User::Entity)
                .from(Column::AuthorUserId)
                .to(super::User::Column::Id)
                .on_delete(ForeignKeyAction::SetNull)
                .into(),
        }
    }
}

impl Related<super::User::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Author.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
