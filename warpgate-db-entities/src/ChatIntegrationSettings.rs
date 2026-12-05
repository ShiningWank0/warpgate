use sea_orm::entity::prelude::*;
use time::OffsetDateTime;

/// Settings of a chat integration (`discord` or `slack`) saved in the admin
/// interface. A setting saved here wins over the configuration file; a
/// setting not saved here comes from the file. See
/// `warpgate_core::chat_settings`.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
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

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
