//! A registered command assigned to a role (fork addition). Both columns are
//! foreign keys with `ON DELETE CASCADE`.

use sea_orm::entity::prelude::*;
use uuid::Uuid;
use warpgate_common::RoleId;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "role_commands")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub role_id: RoleId,
    #[sea_orm(primary_key, auto_increment = false)]
    pub command_id: Uuid,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    Role,
    Command,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::Role => Entity::belongs_to(super::Role::Entity)
                .from(Column::RoleId)
                .to(super::Role::Column::Id)
                .into(),
            Self::Command => Entity::belongs_to(super::RegisteredCommand::Entity)
                .from(Column::CommandId)
                .to(super::RegisteredCommand::Column::Id)
                .into(),
        }
    }
}

impl ActiveModelBehavior for ActiveModel {}
