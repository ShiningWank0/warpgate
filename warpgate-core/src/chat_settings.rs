//! Settings of the chat integrations (Discord, Slack) saved in the admin
//! interface, and how they combine with the configuration file.
//!
//! The rule, per setting: a value saved in the admin interface wins; a
//! setting with nothing saved there takes its value from the configuration
//! file (or the file's default). For tokens: a token saved in the admin
//! interface wins, then the file's `secret://` reference, then the
//! environment variable.
//!
//! Saved values are kept shaped like the integration's section of the
//! configuration file, so the combined section is read and checked by the
//! same code as the file alone: the same types, the same validation.

use std::sync::OnceLock;

use sea_orm::{ConnectionTrait, DbErr, EntityTrait};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use tokio::sync::Notify;
use warpgate_common::{Secret, StoredSecret};
use warpgate_db_entities::ChatIntegrationSettings;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Integration {
    Discord,
    Slack,
}

impl Integration {
    /// The row key, and the name of the file's section
    pub const fn name(self) -> &'static str {
        match self {
            Self::Discord => "discord",
            Self::Slack => "slack",
        }
    }

    /// The settings that can be saved in the admin interface, as dotted
    /// paths into the file's section. Tokens are kept apart (see
    /// [`TokenSlot`]); the file's token references are not among these.
    pub const fn keys(self) -> &'static [&'static str] {
        match self {
            Self::Discord => &[
                "enabled",
                "language",
                "admin_url",
                "channels.approvals",
                "channels.alerts",
                "channels.periodic_checks",
                "channels.vulnerabilities",
                "channels.work_logs",
                "posts.alerts",
                "posts.periodic_checks",
                "posts.vulnerabilities",
                "posts.work_logs",
                "chat_approval.targets",
                "chat_approval.max_duration",
                "alert_events",
                "record_thread_comments",
            ],
            Self::Slack => &[
                "enabled",
                "language",
                "admin_url",
                "team_id",
                "channels.approvals",
                "channels.alerts",
                "channels.periodic_checks",
                "channels.vulnerabilities",
                "channels.work_logs",
                "posts.alerts",
                "posts.periodic_checks",
                "posts.vulnerabilities",
                "posts.work_logs",
                "chat_approval.targets",
                "chat_approval.max_duration",
                "alert_events",
                "proxy",
            ],
        }
    }

    pub const fn token_slots(self) -> &'static [TokenSlot] {
        match self {
            Self::Discord => &[TokenSlot::Bot],
            Self::Slack => &[TokenSlot::Bot, TokenSlot::App],
        }
    }
}

/// Settings that widen what can be decided from the chat. Changing them
/// asks for more than changing the rest (see the admin API).
pub const DECISION_KEYS: &[&str] = &["chat_approval.targets", "chat_approval.max_duration"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenSlot {
    Bot,
    App,
}

impl TokenSlot {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bot => "bot_token",
            Self::App => "app_token",
        }
    }
}

/// Woken whenever settings are saved in the admin interface, so that the
/// integrations on this node apply them at once. Other nodes notice the
/// change at their next check, a few seconds later.
pub fn changed() -> &'static Notify {
    static CHANGED: OnceLock<Notify> = OnceLock::new();
    CHANGED.get_or_init(Notify::new)
}

pub async fn load<C: ConnectionTrait>(
    db: &C,
    integration: Integration,
) -> Result<Option<ChatIntegrationSettings::Model>, DbErr> {
    ChatIntegrationSettings::Entity::find_by_id(integration.name().to_string())
        .one(db)
        .await
}

/// The saved values of a row, or an empty object.
pub fn saved_values(row: Option<&ChatIntegrationSettings::Model>) -> Value {
    row.map_or_else(|| Value::Object(Map::new()), |r| r.values.clone())
}

/// A saved token, as stored (maybe encrypted).
pub fn saved_token(
    row: Option<&ChatIntegrationSettings::Model>,
    slot: TokenSlot,
) -> Option<StoredSecret> {
    let row = row?;
    let stored = match slot {
        TokenSlot::Bot => row.bot_token.as_ref(),
        TokenSlot::App => row.app_token.as_ref(),
    }?;
    Some(StoredSecret::new(Secret::new(stored.clone())))
}

/// The value at a dotted path, if the path is present.
pub fn get_key<'a>(values: &'a Value, key: &str) -> Option<&'a Value> {
    key.split('.').try_fold(values, |v, part| v.get(part))
}

/// Sets the value at a dotted path, creating objects on the way.
pub fn set_key(values: &mut Value, key: &str, value: Value) {
    let mut parts = key.split('.').peekable();
    let mut here = values;
    while let Some(part) = parts.next() {
        if !here.is_object() {
            *here = Value::Object(Map::new());
        }
        let Value::Object(object) = here else {
            return;
        };
        if parts.peek().is_none() {
            object.insert(part.to_string(), value);
            return;
        }
        here = object
            .entry(part.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
    }
}

/// Removes the value at a dotted path, and objects left empty by it.
pub fn remove_key(values: &mut Value, key: &str) {
    fn remove(here: &mut Value, parts: &[&str]) {
        let Value::Object(object) = here else {
            return;
        };
        match parts {
            [] => {}
            [last] => {
                object.remove(*last);
            }
            [first, rest @ ..] => {
                if let Some(child) = object.get_mut(*first) {
                    remove(child, rest);
                    if child.as_object().is_some_and(Map::is_empty) {
                        object.remove(*first);
                    }
                }
            }
        }
    }
    let parts: Vec<&str> = key.split('.').collect();
    remove(values, &parts);
}

/// The keys of `integration` that have a saved value.
pub fn saved_keys(integration: Integration, values: &Value) -> Vec<&'static str> {
    integration
        .keys()
        .iter()
        .copied()
        .filter(|k| get_key(values, k).is_some())
        .collect()
}

/// The file's section with the saved values laid over it, key by key. Only
/// the keys of `integration` are taken from `saved`; anything else stored
/// there is ignored. The result is read by the section's own type, so a
/// saved value of the wrong form is an error here, as it would be in the
/// file.
pub fn overlay<T: Serialize + DeserializeOwned>(
    integration: Integration,
    file: &T,
    saved: &Value,
) -> Result<T, String> {
    let mut merged =
        serde_json::to_value(file).map_err(|e| format!("could not read the settings: {e}"))?;
    for key in integration.keys() {
        if let Some(value) = get_key(saved, key) {
            set_key(&mut merged, key, value.clone());
        }
    }
    serde_json::from_value(merged).map_err(|e| format!("a saved setting is not valid: {e}"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use warpgate_common::{DiscordConfig, SlackConfig};

    use super::*;

    #[test]
    fn keys_are_set_and_removed() {
        let mut v = json!({});
        set_key(&mut v, "channels.approvals", json!("C1"));
        set_key(&mut v, "enabled", json!(true));
        assert_eq!(v, json!({"channels": {"approvals": "C1"}, "enabled": true}));
        assert_eq!(get_key(&v, "channels.approvals"), Some(&json!("C1")));
        assert_eq!(get_key(&v, "channels.alerts"), None);
        remove_key(&mut v, "channels.approvals");
        assert_eq!(v, json!({"enabled": true}));
        remove_key(&mut v, "nothing.here");
        assert_eq!(v, json!({"enabled": true}));
    }

    #[test]
    fn saved_values_win_and_the_rest_comes_from_the_file() {
        let mut file = SlackConfig {
            enabled: true,
            team_id: Some("T0FILE".into()),
            proxy: Some("http://127.0.0.1:3128".into()),
            bot_token: Some("secret://vault/kv/slack#bot".into()),
            ..Default::default()
        };
        file.channels.approvals = Some("C0FILE".into());
        let saved = json!({
            "channels": {"approvals": "C0WEB"},
            "proxy": null,
            "chat_approval": {"max_duration": "10m"},
            // Not a key the admin interface saves: ignored
            "bot_token": "xoxb-not-taken",
        });
        let merged = overlay(Integration::Slack, &file, &saved).unwrap();
        assert_eq!(merged.channels.approvals.as_deref(), Some("C0WEB"));
        assert_eq!(merged.team_id.as_deref(), Some("T0FILE"));
        // A saved "no proxy" wins over the file's proxy
        assert_eq!(merged.proxy, None);
        assert_eq!(merged.chat_approval.max_duration.as_secs(), 600);
        assert_eq!(
            merged.bot_token.as_deref(),
            Some("secret://vault/kv/slack#bot")
        );
        assert!(merged.enabled);
        assert_eq!(
            saved_keys(Integration::Slack, &saved),
            vec!["channels.approvals", "chat_approval.max_duration", "proxy"]
        );
    }

    #[test]
    fn a_saved_value_of_the_wrong_form_is_an_error() {
        let file = DiscordConfig::default();
        assert!(overlay(Integration::Discord, &file, &json!({"enabled": "yes"})).is_err());
        assert!(overlay(Integration::Discord, &file, &json!({"language": "fr"})).is_err());
        assert!(
            overlay(
                Integration::Discord,
                &file,
                &json!({"chat_approval": {"max_duration": "soon"}})
            )
            .is_err()
        );
        assert!(overlay(Integration::Discord, &file, &json!({"language": "ja"})).is_ok());
    }
}
