//! The Discord integration. A bot inside Warpgate connects *out* to Discord's
//! Gateway; Warpgate exposes nothing to Discord. It
//!
//! * posts ticket requests, their decisions and expiry, security alerts and
//!   the arrival of agent reports (title, severity and a link only — never a
//!   report body) to configured channels,
//! * lets linked people approve or deny the narrow class of requests the
//!   operator allowed (see `warpgate_common::chat_approval_policy`), through
//!   the same functions the admin interface uses,
//! * optionally records what people write in the threads under those
//!   messages, so the discussion stays in Warpgate when Discord is gone.
//!
//! Warpgate is the record. If Discord is down or the token is missing, the
//! integration logs it and stays out of the way; nothing else depends on it.

mod comments;
mod gateway;
mod http;
mod interactions;
mod lang;
mod notify;
mod text;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use sea_orm::DatabaseConnection;
use tokio::sync::{Mutex, RwLock, mpsc};
use tracing::{error, info, warn};
use url::Url;
use warpgate_common::secrets::SecretResolver;
use warpgate_common::{ChatLanguage, DiscordConfig, Secret, SecretRef, WarpgateConfig};
use warpgate_core::Services;

pub use crate::http::is_snowflake;

/// `value` at a JSON pointer such as `/member/user/id`, or `null`.
pub(crate) fn at<'a>(value: &'a serde_json::Value, pointer: &str) -> &'a serde_json::Value {
    static NULL: serde_json::Value = serde_json::Value::Null;
    value.pointer(pointer).unwrap_or(&NULL)
}

const TOKEN_ENV: &str = "WARPGATE_DISCORD_BOT_TOKEN";

/// The configuration, checked and with defaults applied.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    pub approvals_channel: Option<String>,
    pub alerts_channel: Option<String>,
    pub periodic_checks_channel: Option<String>,
    pub vulnerabilities_channel: Option<String>,
    pub work_logs_channel: Option<String>,
    pub chat_targets: HashSet<String>,
    pub chat_max_duration_seconds: u32,
    pub alert_events: HashSet<String>,
    pub record_thread_comments: bool,
    /// Base of links into the admin interface, without a trailing slash.
    pub admin_url: Option<String>,
    /// The language of what the bot shows people.
    pub language: ChatLanguage,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SettingsError {
    #[error("discord.channels.{0} must be a numeric Discord channel ID")]
    Channel(&'static str),
    #[error("discord.admin_url must be an https:// URL")]
    AdminUrl,
    #[error("discord.chat_approval.max_duration must be between 1 second and 7 days")]
    MaxDuration,
}

impl Settings {
    pub fn from_config(
        config: &DiscordConfig,
        external_host: Option<&str>,
    ) -> Result<Self, SettingsError> {
        let channel = |value: &Option<String>, name: &'static str| match value {
            None => Ok(None),
            Some(id) if is_snowflake(id.trim()) => Ok(Some(id.trim().to_string())),
            Some(_) => Err(SettingsError::Channel(name)),
        };
        let admin_url = match (&config.admin_url, external_host) {
            (Some(url), _) => {
                let parsed = Url::parse(url).map_err(|_| SettingsError::AdminUrl)?;
                if parsed.scheme() != "https"
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                {
                    return Err(SettingsError::AdminUrl);
                }
                Some(url.trim_end_matches('/').to_string())
            }
            (None, Some(host)) if !host.is_empty() => {
                Some(format!("https://{host}/@warpgate/admin"))
            }
            (None, _) => None,
        };
        let max = config.chat_approval.max_duration.as_secs();
        if max == 0 || max > 7 * 24 * 60 * 60 {
            return Err(SettingsError::MaxDuration);
        }
        Ok(Self {
            approvals_channel: channel(&config.channels.approvals, "approvals")?,
            alerts_channel: channel(&config.channels.alerts, "alerts")?,
            periodic_checks_channel: channel(&config.channels.periodic_checks, "periodic_checks")?,
            vulnerabilities_channel: channel(&config.channels.vulnerabilities, "vulnerabilities")?,
            work_logs_channel: channel(&config.channels.work_logs, "work_logs")?,
            chat_targets: config.chat_approval.targets.iter().cloned().collect(),
            chat_max_duration_seconds: u32::try_from(max)
                .map_err(|_| SettingsError::MaxDuration)?,
            alert_events: config.alert_events.iter().cloned().collect(),
            record_thread_comments: config.record_thread_comments,
            admin_url,
            language: config.language,
        })
    }

    /// Nothing configured: no channels, no chat approval.
    pub fn disabled() -> Self {
        Self {
            approvals_channel: None,
            alerts_channel: None,
            periodic_checks_channel: None,
            vulnerabilities_channel: None,
            work_logs_channel: None,
            chat_targets: HashSet::new(),
            chat_max_duration_seconds: 0,
            alert_events: HashSet::new(),
            record_thread_comments: false,
            admin_url: None,
            language: ChatLanguage::En,
        }
    }

    pub fn intents(&self) -> u64 {
        let mut intents = gateway::INTENT_GUILDS;
        if self.record_thread_comments {
            intents |= gateway::INTENT_GUILD_MESSAGES | gateway::INTENT_MESSAGE_CONTENT;
        }
        intents
    }
}

/// What the running bot shares between its tasks.
pub(crate) struct Bot {
    pub db: DatabaseConnection,
    pub http: http::DiscordHttp,
    /// Warpgate's configuration as it is now: it is reloaded while running,
    /// and every scan and every button press reads its `discord` section
    /// afresh through [`Bot::settings`].
    pub config: Arc<Mutex<WarpgateConfig>>,
    /// The settings at start. Only what cannot change without reconnecting
    /// comes from here: the Gateway intents.
    pub started: Settings,
    /// The bot's own user id, once READY arrived; its messages are not comments.
    pub bot_user_id: RwLock<Option<String>>,
    /// Whether a configuration that does not validate was already reported.
    pub reported_invalid: std::sync::atomic::AtomicBool,
}

impl Bot {
    /// The settings in force now. `None` when the integration was switched
    /// off or the reloaded `discord` section no longer validates: then nothing
    /// is posted and no button decides anything until it is fixed.
    pub async fn settings(&self) -> Option<Settings> {
        use std::sync::atomic::Ordering;
        let config = self.config.lock().await;
        if !config.store.discord.enabled {
            return None;
        }
        match Settings::from_config(&config.store.discord, config.store.external_host.as_deref()) {
            Ok(settings) => {
                self.reported_invalid.store(false, Ordering::Relaxed);
                Some(settings)
            }
            Err(e) => {
                if !self.reported_invalid.swap(true, Ordering::Relaxed) {
                    error!(error = %e, "Discord settings no longer valid; posting and buttons are paused");
                }
                None
            }
        }
    }
}

async fn load_token(
    config: &DiscordConfig,
    secrets: &dyn SecretResolver,
) -> Result<Secret<String>, String> {
    let token = match &config.bot_token {
        Some(reference) => {
            let reference = SecretRef::from_str(reference).map_err(|_| {
                "discord.bot_token must be a secret:// reference; put the token itself in WARPGATE_DISCORD_BOT_TOKEN".to_string()
            })?;
            secrets
                .resolve(&reference)
                .await
                .map_err(|_| "the discord.bot_token secret could not be read".to_string())?
                .expose_secret()
                .clone()
        }
        None => std::env::var(TOKEN_ENV)
            .map_err(|_| format!("no bot token: set {TOKEN_ENV} or discord.bot_token"))?,
    };
    let token = token.trim().to_string();
    // A token is ASCII without whitespace; anything else would also break the header
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the Discord bot token is malformed".into());
    }
    Ok(Secret::new(token))
}

/// Starts the integration if `discord.enabled` is set. Problems are logged
/// and leave the integration off; they never stop Warpgate.
pub async fn spawn(services: &Services) {
    let (config, external_host) = {
        let config = services.config.lock().await;
        (
            config.store.discord.clone(),
            config.store.external_host.clone(),
        )
    };
    if !config.enabled {
        return;
    }
    let settings = match Settings::from_config(&config, external_host.as_deref()) {
        Ok(settings) => settings,
        Err(e) => {
            error!(error = %e, "Discord integration not started");
            return;
        }
    };
    let token = match load_token(&config, services.secret_backends.as_ref()).await {
        Ok(token) => token,
        Err(e) => {
            error!(error = %e, "Discord integration not started");
            return;
        }
    };
    #[allow(clippy::unwrap_used)] // a constant that parses
    let base = Url::parse(http::API_BASE).unwrap();
    let http = match http::DiscordHttp::new(token.clone(), base) {
        Ok(http) => http,
        Err(e) => {
            error!(error = %e, "Discord integration not started");
            return;
        }
    };
    start(
        Arc::new(Bot {
            db: services.db.clone(),
            http,
            config: services.config.clone(),
            started: settings,
            bot_user_id: RwLock::new(None),
            reported_invalid: std::sync::atomic::AtomicBool::new(false),
        }),
        token,
        None,
    );
    info!("Discord integration started");
}

/// Runs the Gateway connection and the notification loops. `gateway_url`
/// overrides the URL from Discord (tests only).
pub(crate) fn start(bot: Arc<Bot>, token: Secret<String>, gateway_url: Option<String>) {
    let (events_tx, mut events_rx) = mpsc::channel(256);
    let gateway = gateway::Gateway {
        token,
        intents: bot.started.intents(),
        allow_plaintext: gateway_url.is_some(),
        hello_timeout: gateway::HELLO_TIMEOUT,
    };
    tokio::spawn({
        let bot = bot.clone();
        async move {
            let fatal = gateway
                .run(
                    || {
                        let bot = bot.clone();
                        let fixed = gateway_url.clone();
                        async move {
                            match fixed {
                                Some(url) => Some(url),
                                None => match bot.http.gateway_url().await {
                                    Ok(url) => Some(url),
                                    Err(e) => {
                                        warn!(error = %e, "Could not get the Discord Gateway URL");
                                        None
                                    }
                                },
                            }
                        }
                    },
                    events_tx,
                )
                .await;
            error!(error = %fatal, "Discord Gateway stopped; notifications continue, buttons and thread comments do not");
        }
    });

    tokio::spawn({
        let bot = bot.clone();
        async move {
            while let Some(event) = events_rx.recv().await {
                match event {
                    gateway::Event::Ready { bot_user_id } => {
                        *bot.bot_user_id.write().await = Some(bot_user_id);
                    }
                    gateway::Event::Interaction(data) => {
                        // Each press is answered on its own, so a slow one does not hold others up
                        let bot = bot.clone();
                        tokio::spawn(async move { interactions::handle(&bot, &data).await });
                    }
                    gateway::Event::MessageCreate(data) => {
                        let record = bot
                            .settings()
                            .await
                            .is_some_and(|s| s.record_thread_comments);
                        if record && let Err(e) = comments::record(&bot, &data).await {
                            warn!(error = %e, "Could not record a Discord thread comment");
                        }
                    }
                }
            }
        }
    });

    tokio::spawn({
        let bot = bot.clone();
        async move {
            loop {
                if let Err(e) = notify::scan(&bot).await {
                    warn!(error = %e, "Discord notification scan failed");
                }
                if let Err(e) = notify::deliver_due(&bot).await {
                    warn!(error = %e, "Discord notification delivery failed");
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    });
}
