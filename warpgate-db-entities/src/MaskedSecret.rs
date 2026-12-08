use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use uuid::Uuid;

/// A secret value registered in the admin interface, to be masked wherever
/// session content leaves Warpgate or is kept (session output, recordings,
/// logs). See `warpgate_core::secret_masking`.
// Debug is written by hand below: the value is never printed
#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "masked_secrets")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(unique)]
    pub name: String,
    /// The value, encrypted at rest when `WARPGATE_ENCRYPTION_KEY` is set
    /// (as stored by `StoredSecret`). Never returned by the API.
    #[sea_orm(column_type = "Text")]
    pub value: String,
    /// The text that replaces the value, or none for the name in capitals
    /// in square brackets. Checked with
    /// `warpgate_common::secret_mask::check_replacement` when it is set and
    /// again when it is used. Not secret.
    pub replacement: Option<String>,
    pub created: OffsetDateTime,
    pub updated: OffsetDateTime,
}

impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Model")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("value", &"<hidden>")
            .field("replacement", &self.replacement)
            .field("created", &self.created)
            .field("updated", &self.updated)
            .finish()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_show_the_value() {
        let model = Model {
            id: Uuid::nil(),
            name: "db".into(),
            value: "not-shown-value".into(),
            replacement: None,
            created: OffsetDateTime::UNIX_EPOCH,
            updated: OffsetDateTime::UNIX_EPOCH,
        };
        let shown = format!("{model:?}");
        assert!(!shown.contains("not-shown-value"));
        assert!(shown.contains(r#"name: "db""#));
    }
}
