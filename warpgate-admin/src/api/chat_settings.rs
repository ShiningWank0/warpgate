//! Settings of the chat integrations (Discord, Slack), edited in the admin
//! interface. A value saved here wins over the configuration file; a setting
//! with nothing saved here comes from the file (see
//! `warpgate_core::chat_settings`).
//!
//! Viewing and changing them takes the instance settings permission
//! (`ConfigEdit`). Changing which requests may be decided from the chat
//! (`chat_approval.*`) also takes the admin-roles permission, like linking a
//! chat account: both widen who can decide what.
//!
//! Tokens are write-only: they are saved, replaced or removed, never
//! returned. The answer says only whether a token is in force and where it
//! comes from.

use std::collections::BTreeMap;

use poem_openapi::payload::Json;
use poem_openapi::types::Any;
use poem_openapi::{ApiResponse, Enum, Object, OpenApi};
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use serde_json::Value;
use time::OffsetDateTime;
use warpgate_common::{AdminPermission, DiscordConfig, SlackConfig, StoredSecret, WarpgateError};
use warpgate_core::chat_settings::{self, Integration, TokenSlot};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::ChatIntegrationSettings;

use super::AdminContext;
use super::background_tasks::BackgroundTaskStop;

pub struct Api;

/// Where the value in force comes from.
#[derive(Enum, Clone, Copy, Debug, PartialEq, Eq)]
#[oai(rename = "ChatSettingSource", rename_all = "snake_case")]
enum Source {
    /// Saved in the admin interface
    Web,
    /// The configuration file, or its default when the file does not set it
    File,
    /// An environment variable (tokens only)
    Environment,
    /// Nothing (tokens only)
    None,
}

#[derive(Object)]
struct ChatSettingView {
    /// Dotted path into the integration's configuration section, such as
    /// `channels.approvals`
    key: String,
    /// The value in force
    value: Any<Value>,
    source: Source,
}

#[derive(Object)]
struct ChatTokenView {
    /// `bot_token` or `app_token`
    key: String,
    /// Whether a token is in force. The token itself is never returned.
    set: bool,
    source: Source,
}

#[derive(Enum, Clone, Copy, Debug, PartialEq, Eq)]
#[oai(rename = "ChatIntegrationState", rename_all = "snake_case")]
enum State {
    Off,
    Running,
    Failed,
    /// Stopped by an unexpected error; started again only by an
    /// administrator (`start_background_task`)
    Stopped,
}

#[derive(Object)]
struct ChatSettingsView {
    settings: Vec<ChatSettingView>,
    tokens: Vec<ChatTokenView>,
    // The integration on the node that answered. Not a doc comment: one
    // would wrap the enum's $ref in allOf, which generated clients mistake
    // for a model.
    state: State,
    /// Why it is off or not working, if known
    reason: Option<String>,
    // Why it is stopped, when `state` is `stopped` (not a doc comment, as
    // above)
    stopped: Option<BackgroundTaskStop>,
    /// Posts given up (not tried again after a permanent error or too many
    /// attempts) in the last 7 days, on any node
    given_up_recently: u64,
}

#[derive(Object)]
struct ChatSettingsUpdate {
    /// Settings to save, by key. A saved value wins over the file.
    #[oai(default)]
    values: BTreeMap<String, Any<Value>>,
    /// Keys whose saved value is removed, so that the file applies again.
    #[oai(default)]
    reset: Vec<String>,
    /// Tokens to save, by key (`bot_token`, `app_token`). Write-only.
    #[oai(default, write_only)]
    tokens: BTreeMap<String, String>,
    /// Tokens whose saved value is removed, so that the file or the
    /// environment applies again.
    #[oai(default)]
    reset_tokens: Vec<String>,
}

#[derive(ApiResponse)]
enum GetResponse {
    #[oai(status = 200)]
    Ok(Json<ChatSettingsView>),
}

#[derive(ApiResponse)]
enum UpdateResponse {
    #[oai(status = 200)]
    Ok(Json<ChatSettingsView>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
}

/// Bounds on what is saved: no setting needs more.
const MAX_VALUE_BYTES: usize = 16 * 1024;
const MAX_TOKEN_BYTES: usize = 512;

/// The two integrations' file sections, checks and status, behind one face.
trait Chat {
    const INTEGRATION: Integration;
    /// Its name in `warpgate_core::background_tasks`
    const TASK: &'static str;
    type Config: serde::Serialize + serde::de::DeserializeOwned + Clone + Default;
    fn file(config: &warpgate_common::WarpgateConfig) -> Self::Config;
    fn enabled(config: &Self::Config) -> bool;
    fn check(config: &Self::Config, external_host: Option<&str>) -> Result<(), String>;
    fn check_token(slot: TokenSlot, token: &str) -> Result<(), String>;
    fn file_reference(config: &Self::Config, slot: TokenSlot) -> Option<String>;
    fn env(slot: TokenSlot) -> &'static str;
    fn status() -> (State, Option<String>);
}

struct Discord;
struct Slack;

impl Chat for Discord {
    const INTEGRATION: Integration = Integration::Discord;
    const TASK: &'static str = warpgate_core::background_tasks::DISCORD;
    type Config = DiscordConfig;
    fn file(config: &warpgate_common::WarpgateConfig) -> DiscordConfig {
        config.store.discord.clone()
    }
    fn enabled(config: &DiscordConfig) -> bool {
        config.enabled
    }
    fn check(config: &DiscordConfig, external_host: Option<&str>) -> Result<(), String> {
        warpgate_discord::check(config, external_host)
    }
    fn check_token(_slot: TokenSlot, token: &str) -> Result<(), String> {
        warpgate_discord::check_token(token)
    }
    fn file_reference(config: &DiscordConfig, _slot: TokenSlot) -> Option<String> {
        config.bot_token.clone()
    }
    fn env(_slot: TokenSlot) -> &'static str {
        warpgate_discord::TOKEN_ENV
    }
    fn status() -> (State, Option<String>) {
        match warpgate_discord::status() {
            warpgate_discord::Status::Off => (State::Off, None),
            warpgate_discord::Status::Running { problem } => (State::Running, problem),
            warpgate_discord::Status::Failed { reason } => (State::Failed, Some(reason)),
        }
    }
}

impl Chat for Slack {
    const INTEGRATION: Integration = Integration::Slack;
    const TASK: &'static str = warpgate_core::background_tasks::SLACK;
    type Config = SlackConfig;
    fn file(config: &warpgate_common::WarpgateConfig) -> SlackConfig {
        config.store.slack.clone()
    }
    fn enabled(config: &SlackConfig) -> bool {
        config.enabled
    }
    fn check(config: &SlackConfig, external_host: Option<&str>) -> Result<(), String> {
        warpgate_slack::check(config, external_host)
    }
    fn check_token(slot: TokenSlot, token: &str) -> Result<(), String> {
        warpgate_slack::check_token(slot, token)
    }
    fn file_reference(config: &SlackConfig, slot: TokenSlot) -> Option<String> {
        match slot {
            TokenSlot::Bot => config.bot_token.clone(),
            TokenSlot::App => config.app_token.clone(),
        }
    }
    fn env(slot: TokenSlot) -> &'static str {
        match slot {
            TokenSlot::Bot => warpgate_slack::BOT_TOKEN_ENV,
            TokenSlot::App => warpgate_slack::APP_TOKEN_ENV,
        }
    }
    fn status() -> (State, Option<String>) {
        match warpgate_slack::status() {
            warpgate_slack::Status::Off => (State::Off, None),
            warpgate_slack::Status::Running { problem } => (State::Running, problem),
            warpgate_slack::Status::Failed { reason } => (State::Failed, Some(reason)),
        }
    }
}

fn slot_named(integration: Integration, name: &str) -> Option<TokenSlot> {
    integration
        .token_slots()
        .iter()
        .copied()
        .find(|s| s.name() == name)
}

fn is_key(integration: Integration, key: &str) -> bool {
    integration.keys().contains(&key)
}

async fn view<C: Chat>(admin: &AdminContext) -> Result<ChatSettingsView, WarpgateError> {
    let services = admin.services();
    let file = C::file(&*services.config.lock().await);
    let row = chat_settings::load(&services.db, C::INTEGRATION).await?;
    let saved = chat_settings::saved_values(row.as_ref());
    let file_values = serde_json::to_value(&file)?;
    let settings = C::INTEGRATION
        .keys()
        .iter()
        .map(|key| {
            let (value, source) = match chat_settings::get_key(&saved, key) {
                Some(v) => (v.clone(), Source::Web),
                None => (
                    chat_settings::get_key(&file_values, key)
                        .cloned()
                        .unwrap_or(Value::Null),
                    Source::File,
                ),
            };
            ChatSettingView {
                key: (*key).to_string(),
                value: Any(value),
                source,
            }
        })
        .collect();
    let tokens = C::INTEGRATION
        .token_slots()
        .iter()
        .map(|slot| {
            let source = if chat_settings::saved_token(row.as_ref(), *slot).is_some() {
                Source::Web
            } else if C::file_reference(&file, *slot).is_some() {
                Source::File
            } else if std::env::var(C::env(*slot)).is_ok_and(|v| !v.trim().is_empty()) {
                Source::Environment
            } else {
                Source::None
            };
            ChatTokenView {
                key: slot.name().to_string(),
                set: source != Source::None,
                source,
            }
        })
        .collect();
    let stopped = warpgate_core::background_tasks::stopped(C::TASK);
    let (state, reason) = if stopped.is_some() {
        (State::Stopped, None)
    } else {
        C::status()
    };
    let given_up_recently = match C::INTEGRATION {
        Integration::Discord => warpgate_discord::given_up_recently(&services.db).await?,
        Integration::Slack => warpgate_slack::given_up_recently(&services.db).await?,
    };
    Ok(ChatSettingsView {
        settings,
        tokens,
        state,
        reason,
        stopped: stopped.map(Into::into),
        given_up_recently,
    })
}

/// Whether `saved` may be saved over `file`. Switched on, the settings that
/// would be in force must read and check like the file alone. Switched off,
/// a problem in the file alone never blocks the save (switching off is
/// always possible); the values saved here are still checked, on their own.
fn check_saved<C: Chat>(
    file: &C::Config,
    saved: &Value,
    external_host: Option<&str>,
) -> Result<(), String> {
    let merged = chat_settings::overlay(C::INTEGRATION, file, saved)?;
    if C::enabled(&merged) {
        return C::check(&merged, external_host);
    }
    let mut alone = saved.clone();
    chat_settings::set_key(&mut alone, "enabled", Value::Bool(false));
    let alone = chat_settings::overlay(C::INTEGRATION, &C::Config::default(), &alone)?;
    C::check(&alone, external_host)
}

async fn update<C: Chat>(
    admin: &AdminContext,
    body: ChatSettingsUpdate,
) -> Result<UpdateResponse, WarpgateError> {
    let integration = C::INTEGRATION;
    let bad = |message: String| Ok(UpdateResponse::BadRequest(Json(message)));

    for key in body.values.keys().chain(body.reset.iter()) {
        if !is_key(integration, key) {
            return bad(format!("unknown setting: {key}"));
        }
    }
    for key in body.tokens.keys().chain(body.reset_tokens.iter()) {
        if slot_named(integration, key).is_none() {
            return bad(format!("unknown token: {key}"));
        }
    }
    if let Some(key) = body.values.keys().find(|k| body.reset.contains(k)) {
        return bad(format!("{key} is both saved and reset"));
    }
    if let Some(key) = body.tokens.keys().find(|k| body.reset_tokens.contains(k)) {
        return bad(format!("{key} is both saved and removed"));
    }
    for (key, value) in &body.values {
        if serde_json::to_vec(&value.0).map_or(true, |v| v.len() > MAX_VALUE_BYTES) {
            return bad(format!("{key} is too long"));
        }
    }
    for (key, token) in &body.tokens {
        let Some(slot) = slot_named(integration, key) else {
            return bad(format!("unknown token: {key}"));
        };
        if token.len() > MAX_TOKEN_BYTES {
            return bad(format!("{key} is too long"));
        }
        if let Err(e) = C::check_token(slot, token.trim()) {
            return bad(e);
        }
    }
    let services = admin.services();
    let (file, external_host) = {
        let config = services.config.lock().await;
        (C::file(&config), config.store.external_host.clone())
    };
    let txn = warpgate_db_entities::begin_write(&services.db).await?;
    let row = chat_settings::load(&txn, integration).await?;
    let mut saved = chat_settings::saved_values(row.as_ref());
    for key in &body.reset {
        chat_settings::remove_key(&mut saved, key);
    }
    for (key, value) in &body.values {
        chat_settings::set_key(&mut saved, key, value.0.clone());
    }
    if let Err(e) = check_saved::<C>(&file, &saved, external_host.as_deref()) {
        return bad(e);
    }

    let mut bot_token = row.as_ref().and_then(|r| r.bot_token.clone());
    let mut app_token = row.as_ref().and_then(|r| r.app_token.clone());
    for key in &body.reset_tokens {
        match slot_named(integration, key) {
            Some(TokenSlot::Bot) => bot_token = None,
            Some(TokenSlot::App) => app_token = None,
            None => {}
        }
    }
    for (key, token) in &body.tokens {
        // Encrypted at rest like every other stored credential
        let stored = StoredSecret::encrypted(token.trim().to_string())
            .map_err(|e| WarpgateError::Other(e.into()))?
            .stored_value()
            .to_string();
        match slot_named(integration, key) {
            Some(TokenSlot::Bot) => bot_token = Some(stored),
            Some(TokenSlot::App) => app_token = Some(stored),
            None => {}
        }
    }

    let model = ChatIntegrationSettings::ActiveModel {
        integration: Set(integration.name().to_string()),
        values: Set(saved),
        bot_token: Set(bot_token),
        app_token: Set(app_token),
        updated: Set(OffsetDateTime::now_utc()),
    };
    if row.is_some() {
        model.update(&txn).await?;
    } else {
        ChatIntegrationSettings::Entity::insert(model)
            .exec_without_returning(&txn)
            .await?;
    }
    txn.commit().await?;

    let mut saved_keys: Vec<String> = body.values.keys().cloned().collect();
    saved_keys.extend(body.tokens.keys().cloned());
    let mut reset_keys = body.reset.clone();
    reset_keys.extend(body.reset_tokens.iter().cloned());
    if !saved_keys.is_empty() || !reset_keys.is_empty() {
        AuditEvent::ChatSettingsChanged {
            integration: integration.name().to_string(),
            saved: saved_keys,
            reset: reset_keys,
            actor_user_id: admin.auth.user_id(),
        }
        .emit();
    }
    chat_settings::changed().notify_waiters();
    Ok(UpdateResponse::Ok(Json(view::<C>(admin).await?)))
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/discord/settings",
        method = "get",
        operation_id = "get_discord_settings"
    )]
    async fn get_discord(&self, admin: AdminContext) -> Result<GetResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        Ok(GetResponse::Ok(Json(view::<Discord>(&admin).await?)))
    }

    #[oai(
        path = "/discord/settings",
        method = "put",
        operation_id = "update_discord_settings"
    )]
    async fn update_discord(
        &self,
        admin: AdminContext,
        body: Json<ChatSettingsUpdate>,
    ) -> Result<UpdateResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        update::<Discord>(&admin, body.0).await
    }

    #[oai(
        path = "/slack/settings",
        method = "get",
        operation_id = "get_slack_settings"
    )]
    async fn get_slack(&self, admin: AdminContext) -> Result<GetResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        Ok(GetResponse::Ok(Json(view::<Slack>(&admin).await?)))
    }

    #[oai(
        path = "/slack/settings",
        method = "put",
        operation_id = "update_slack_settings"
    )]
    async fn update_slack(
        &self,
        admin: AdminContext,
        body: Json<ChatSettingsUpdate>,
    ) -> Result<UpdateResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        update::<Slack>(&admin, body.0).await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn switching_off_is_not_blocked_by_the_file() {
        // Broken in the file alone
        let mut file = SlackConfig {
            enabled: true,
            team_id: Some("T0FILE".into()),
            proxy: Some("socks5://127.0.0.1:1080".into()),
            ..Default::default()
        };
        file.channels.approvals = Some("C0FILE".into());
        let refused = check_saved::<Slack>(&file, &json!({}), None).unwrap_err();
        assert!(refused.contains("proxy"), "{refused}");
        assert!(check_saved::<Slack>(&file, &json!({"proxy": null}), None).is_ok());
        assert!(check_saved::<Slack>(&file, &json!({"enabled": false}), None).is_ok());
        // Values saved here are still checked when switching off
        assert!(
            check_saved::<Slack>(&file, &json!({"enabled": false, "team_id": "nope"}), None)
                .is_err()
        );
        assert!(
            check_saved::<Slack>(
                &file,
                &json!({"enabled": false, "proxy": "socks5://x"}),
                None
            )
            .is_err()
        );
        assert!(check_saved::<Slack>(&file, &json!({"enabled": "no"}), None).is_err());
        // Switched on again: the full check
        assert!(check_saved::<Slack>(&file, &json!({"enabled": true}), None).is_err());
    }

    #[test]
    fn switching_off_discord_is_not_blocked_by_the_file() {
        let mut file = DiscordConfig {
            enabled: true,
            ..Default::default()
        };
        file.channels.approvals = Some("100000000000000000".into());
        file.channels.alerts = Some("not-a-channel".into());
        let refused = check_saved::<Discord>(&file, &json!({}), None).unwrap_err();
        assert!(refused.contains("alerts"), "{refused}");
        assert!(check_saved::<Discord>(&file, &json!({"enabled": false}), None).is_ok());
        assert!(
            check_saved::<Discord>(
                &file,
                &json!({"enabled": false, "channels": {"approvals": "nope"}}),
                None
            )
            .is_err()
        );
        // Not a setting saved here any more: ignored
        assert!(
            check_saved::<Discord>(
                &file,
                &json!({"enabled": false, "chat_approval": {"max_duration": "30d"}}),
                None
            )
            .is_ok()
        );
        // A saved fix makes switching on possible
        assert!(
            check_saved::<Discord>(
                &file,
                &json!({"channels": {"alerts": "100000000000000001"}}),
                None
            )
            .is_ok()
        ); // The proxy is checked like Slack's
        let refused = check_saved::<Discord>(
            &file,
            &json!({"enabled": false, "proxy": "socks5://127.0.0.1:1080"}),
            None,
        )
        .unwrap_err();
        assert!(refused.contains("discord.proxy"), "{refused}");
        assert!(
            check_saved::<Discord>(
                &file,
                &json!({"channels": {"alerts": "100000000000000001"}, "proxy": "http://127.0.0.1:3128"}),
                None
            )
            .is_ok()
        );
    }

    #[test]
    fn a_kind_switched_on_needs_its_channel() {
        let mut discord = DiscordConfig {
            enabled: true,
            ..Default::default()
        };
        discord.channels.approvals = Some("100000000000000000".into());
        assert!(check_saved::<Discord>(&discord, &json!({}), None).is_ok());
        let refused = check_saved::<Discord>(&discord, &json!({"posts": {"alerts": true}}), None)
            .unwrap_err();
        assert!(refused.contains("channels.alerts"), "{refused}");
        // Switched off with its channel set, or on with one: fine
        assert!(
            check_saved::<Discord>(
                &discord,
                &json!({"channels": {"alerts": "100000000000000001"}, "posts": {"alerts": false}}),
                None
            )
            .is_ok()
        );
        // Login approvals: switched on, they need their channel
        let refused =
            check_saved::<Discord>(&discord, &json!({"posts": {"login_approvals": true}}), None)
                .unwrap_err();
        assert!(refused.contains("channels.login_approvals"), "{refused}");
        assert!(
            check_saved::<Discord>(
                &discord,
                &json!({"posts": {"login_approvals": true}, "channels": {"login_approvals": "100000000000000002"}}),
                None
            )
            .is_ok()
        );
        assert!(
            check_saved::<Discord>(
                &discord,
                &json!({"channels": {"login_approvals": "not-a-channel"}}),
                None
            )
            .is_err()
        );
        // Enabled without an approvals channel: refused
        discord.channels.approvals = None;
        let refused = check_saved::<Discord>(&discord, &json!({}), None).unwrap_err();
        assert!(refused.contains("channels.approvals"), "{refused}");

        let mut slack = SlackConfig {
            enabled: true,
            team_id: Some("T0FILE".into()),
            ..Default::default()
        };
        slack.channels.approvals = Some("C0FILE".into());
        assert!(check_saved::<Slack>(&slack, &json!({}), None).is_ok());
        for kind in [
            "alerts",
            "periodic_checks",
            "vulnerabilities",
            "work_logs",
            "login_approvals",
        ] {
            let refused =
                check_saved::<Slack>(&slack, &json!({"posts": {kind: true}}), None).unwrap_err();
            assert!(refused.contains(&format!("channels.{kind}")), "{refused}");
            assert!(
                check_saved::<Slack>(
                    &slack,
                    &json!({"posts": {kind: true}, "channels": {kind: "C0KIND"}}),
                    None
                )
                .is_ok()
            );
            assert!(
                check_saved::<Slack>(&slack, &json!({"channels": {kind: "not-a-channel"}}), None)
                    .is_err()
            );
        }
        // While switched off, a switch may wait for its channel
        assert!(
            check_saved::<Slack>(
                &slack,
                &json!({"enabled": false, "posts": {"alerts": true}}),
                None
            )
            .is_ok()
        );
    }
}
