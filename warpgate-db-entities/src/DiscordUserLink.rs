use sea_orm::entity::prelude::*;
use sea_orm::sea_query::ForeignKeyAction;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::UserId;

/// A Discord account an administrator linked to a Warpgate user. Only linked
/// accounts can decide requests, approve logins and cancel approvals from
/// Discord, and only with the linked user's permissions. People cannot link themselves.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "discord_user_links")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Discord user ID (a numeric snowflake, as text).
    #[sea_orm(unique)]
    pub discord_user_id: String,
    pub user_id: UserId,
    pub created: OffsetDateTime,
    pub created_by_user_id: Option<UserId>,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    User,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::User => Entity::belongs_to(super::User::Entity)
                .from(Column::UserId)
                .to(super::User::Column::Id)
                .on_delete(ForeignKeyAction::Cascade)
                .into(),
        }
    }
}

impl Related<super::User::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::User.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
