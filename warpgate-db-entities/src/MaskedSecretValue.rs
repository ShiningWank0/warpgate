use sea_orm::entity::prelude::*;
use sea_orm::sea_query::ForeignKeyAction;
use time::OffsetDateTime;
use uuid::Uuid;

/// One of the values of a masked secret (`MaskedSecret`): a secret holds one
/// to five, all replaced with the same text.
// Debug is written by hand below: the value is never printed
#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "masked_secret_values")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub secret_id: Uuid,
    /// The value, encrypted at rest when `WARPGATE_ENCRYPTION_KEY` is set
    /// (as stored by `StoredSecret`). Never returned by the API.
    #[sea_orm(column_type = "Text")]
    pub value: String,
    pub created: OffsetDateTime,
}

impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Model")
            .field("id", &self.id)
            .field("secret_id", &self.secret_id)
            .field("value", &"<hidden>")
            .field("created", &self.created)
            .finish()
    }
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    Secret,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::Secret => Entity::belongs_to(super::MaskedSecret::Entity)
                .from(Column::SecretId)
                .to(super::MaskedSecret::Column::Id)
                .on_delete(ForeignKeyAction::Cascade)
                .into(),
        }
    }
}

impl Related<super::MaskedSecret::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Secret.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_show_the_value() {
        let model = Model {
            id: Uuid::nil(),
            secret_id: Uuid::nil(),
            value: "not-shown-value".into(),
            created: OffsetDateTime::UNIX_EPOCH,
        };
        assert!(!format!("{model:?}").contains("not-shown-value"));
    }
}
