use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use uuid::Uuid;

/// A secret registered in the admin interface: a name with one or more
/// values (`MaskedSecretValue`), to be masked wherever session content leaves
/// Warpgate or is kept (session output, recordings, logs). See
/// `warpgate_core::secret_masking`.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "masked_secrets")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(unique)]
    pub name: String,
    /// The text that replaces the values, or none for the name in capitals
    /// in square brackets. Checked with
    /// `warpgate_common::secret_mask::check_replacement` when it is set and
    /// again when it is used. Not secret.
    pub replacement: Option<String>,
    pub created: OffsetDateTime,
    pub updated: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    Values,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::Values => Entity::has_many(super::MaskedSecretValue::Entity).into(),
        }
    }
}

impl Related<super::MaskedSecretValue::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Values.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
