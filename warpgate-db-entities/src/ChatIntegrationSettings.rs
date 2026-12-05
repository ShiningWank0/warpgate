use sea_orm::entity::prelude::*;
use time::OffsetDateTime;

/// Settings of a chat integration (`discord` or `slack`) saved in the admin
/// interface. A setting saved here wins over the configuration file; a
/// setting not saved here comes from the file. See
/// `warpgate_core::chat_settings`.
// Debug is written by hand below: the tokens print as set or not set
#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "chat_integration_settings")]
pub struct Model {
    /// `discord` or `slack`
    #[sea_orm(primary_key, auto_increment = false)]
    pub integration: String,
    /// The saved settings, shaped like the integration's section of the
    /// configuration file (`{"channels": {"approvals": "…"}}`). Holds only
    /// the keys saved here; never a token.
    #[sea_orm(column_type = "Json")]
    pub values: serde_json::Value,
    /// The bot token, encrypted at rest when `WARPGATE_ENCRYPTION_KEY` is set
    /// (as stored by `StoredSecret`). Never returned by the API.
    #[sea_orm(column_type = "Text", nullable)]
    pub bot_token: Option<String>,
    /// Slack's app-level token, stored like `bot_token`.
    #[sea_orm(column_type = "Text", nullable)]
    pub app_token: Option<String>,
    pub updated: OffsetDateTime,
}

impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let set = |token: &Option<String>| if token.is_some() { "set" } else { "not set" };
        f.debug_struct("Model")
            .field("integration", &self.integration)
            .field("values", &self.values)
            .field("bot_token", &set(&self.bot_token))
            .field("app_token", &set(&self.app_token))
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
    fn debug_does_not_show_the_tokens() {
        let model = Model {
            integration: "slack".into(),
            values: serde_json::json!({}),
            bot_token: Some("xoxb-not-shown".into()),
            app_token: None,
            updated: OffsetDateTime::UNIX_EPOCH,
        };
        let shown = format!("{model:?}");
        assert!(!shown.contains("xoxb-not-shown"));
        assert!(shown.contains(r#"bot_token: "set""#));
        assert!(shown.contains(r#"app_token: "not set""#));
    }
}
