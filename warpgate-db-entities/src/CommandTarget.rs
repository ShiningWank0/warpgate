//! A target a registered command is limited to (fork addition). It counts
//! only while the command's `all_targets` is off. Both columns are foreign
//! keys with `ON DELETE CASCADE`.

use sea_orm::entity::prelude::*;
use uuid::Uuid;
use warpgate_common::TargetId;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "command_targets")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub command_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub target_id: TargetId,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    Command,
    Target,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::Command => Entity::belongs_to(super::RegisteredCommand::Entity)
                .from(Column::CommandId)
                .to(super::RegisteredCommand::Column::Id)
                .into(),
            Self::Target => Entity::belongs_to(super::Target::Entity)
                .from(Column::TargetId)
                .to(super::Target::Column::Id)
                .into(),
        }
    }
}

impl ActiveModelBehavior for ActiveModel {}
