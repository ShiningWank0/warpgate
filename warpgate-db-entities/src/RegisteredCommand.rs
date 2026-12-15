//! A registered command (fork addition): what a role without "any command"
//! may run, by name. Warpgate checks a request `name key=value …` against it
//! and builds the command line itself (`warpgate_named_ops::Command`).
//!
//! The columns hold the definition as an administrator wrote it. It is
//! parsed again where it is used, so a definition that no longer parses lets
//! nothing run instead of failing the query.

use sea_orm::entity::prelude::*;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "commands")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// The name a request starts with
    pub name: String,
    #[sea_orm(column_type = "Text")]
    pub description: String,
    /// Absolute path of the program
    #[sea_orm(column_type = "Text")]
    pub program: String,
    /// The argument template: elements separated by spaces, `{param}`
    /// placeholders after an optional literal prefix
    #[sea_orm(column_type = "Text")]
    pub args: String,
    /// One `name type` per line
    #[sea_orm(column_type = "Text")]
    pub params: String,
    /// Runs on every target its roles include. Off: only on the targets in
    /// `command_targets`, and on none when there are none
    pub all_targets: bool,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl Related<super::Role::Entity> for Entity {
    fn to() -> RelationDef {
        super::RoleCommand::Relation::Role.def()
    }

    fn via() -> Option<RelationDef> {
        Some(super::RoleCommand::Relation::Command.def().rev())
    }
}

impl ActiveModelBehavior for ActiveModel {}
