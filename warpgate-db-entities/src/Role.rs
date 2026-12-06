use warpgate_common::RoleId;
use warpgate_common::UserId;
use poem_openapi::Object;
use sea_orm::entity::prelude::*;
use sea_orm::{ColumnTrait, QueryFilter};
use serde::Serialize;
use warpgate_common::request_weight::RequestWeight;
use warpgate_common::{ProviderId, Role};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Object)]
#[sea_orm(table_name = "roles")]
#[oai(rename = "Role")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: RoleId,
    pub name: String,
    #[sea_orm(column_type = "Text")]
    pub description: String,
    pub is_default: bool,
    pub provider: Option<ProviderId>,
    /// Any command may run on the role's targets. Otherwise only the
    /// registered commands assigned to the role (`role_commands`)
    pub any_command: bool,
    /// Secrets in the output of the role's sessions are not masked
    pub secrets_unmasked: bool,
    /// Marked heavy by hand by an administrator. Never read this alone:
    /// whether the role is heavy is `heavy()`, which also counts any command
    /// and unmasked secrets
    #[sea_orm(column_name = "heavy")]
    #[serde(rename = "heavy")]
    #[oai(rename = "heavy")]
    pub marked_heavy: bool,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl Related<super::Target::Entity> for Entity {
    fn to() -> RelationDef {
        super::TargetRoleAssignment::Relation::Target.def()
    }

    fn via() -> Option<RelationDef> {
        Some(super::TargetRoleAssignment::Relation::Role.def().rev())
    }
}

impl Related<super::User::Entity> for Entity {
    fn to() -> RelationDef {
        super::UserRoleAssignment::Relation::User.def()
    }

    fn via() -> Option<RelationDef> {
        Some(
            super::UserRoleAssignment::Relation::Role
                .def()
                .rev()
                .on_condition(|_role, assignment| {
                    super::UserRoleAssignment::Entity::active_condition(assignment)
                }),
        )
    }
}

impl Related<super::RegisteredCommand::Entity> for Entity {
    fn to() -> RelationDef {
        super::RoleCommand::Relation::Command.def()
    }

    fn via() -> Option<RelationDef> {
        Some(super::RoleCommand::Relation::Role.def().rev())
    }
}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    /// Whether the role is heavy: see `RequestWeight::of_role`
    pub const fn heavy(&self) -> bool {
        self.weight().heavy
    }

    /// The role's weight, with the heavy mark that is in effect
    pub const fn weight(&self) -> RequestWeight {
        RequestWeight::of_role(self.any_command, self.secrets_unmasked, self.marked_heavy)
    }
}

impl Entity {
    pub async fn get_default_roles(db: &DatabaseConnection) -> Result<Vec<Model>, DbErr> {
        Self::find()
            .filter(Column::IsDefault.eq(true))
            .all(db)
            .await
    }

    pub async fn grant_default_roles(
        db: &DatabaseConnection,
        user_id: UserId,
    ) -> Result<Vec<Model>, DbErr> {
        let roles = Self::get_default_roles(db).await?;

        for role in &roles {
            super::UserRoleAssignment::Entity::idempotent_grant(db, user_id, role.id, None).await?;
        }

        Ok(roles)
    }
}

impl From<Model> for Role {
    fn from(model: Model) -> Self {
        let heavy = model.heavy();
        Self {
            id: model.id,
            name: model.name,
            description: model.description,
            is_default: model.is_default,
            provider: model.provider,
            any_command: model.any_command,
            secrets_unmasked: model.secrets_unmasked,
            heavy,
        }
    }
}
