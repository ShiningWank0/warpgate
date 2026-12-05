use poem_openapi::Object;
use sea_orm::entity::prelude::*;
use serde::Serialize;
use warpgate_common::RoleId;

/// A role that can be asked for through a ticket request. Roles without a
/// row cannot be requested.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Object)]
#[sea_orm(table_name = "requestable_roles")]
#[oai(rename = "RequestableRole")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub role_id: RoleId,
    /// Longest grant, in seconds; the global maximum applies when unset
    pub max_duration_seconds: Option<i64>,
    /// Only holders of this role may request it; anyone when unset
    pub requestable_by_role_id: Option<RoleId>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::Role::Entity",
        from = "Column::RoleId",
        to = "super::Role::Column::Id",
        on_delete = "Cascade"
    )]
    Role,
}

impl Related<super::Role::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Role.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
