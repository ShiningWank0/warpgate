//! The Slack integration. A Slack app inside Warpgate connects *out* to
//! Slack over Socket Mode; Warpgate exposes nothing to Slack. It
//!
//! * posts ticket requests to one configured channel and updates each
//!   message when the request is decided (anywhere),
//! * lets linked people approve or deny the narrow class of requests the
//!   operator allowed (see `warpgate_common::chat_approval_policy`, the same
//!   policy as for Discord), through the same functions the admin interface
//!   uses.
//!
//! Nothing typed in Slack is read: the app asks for no scope to read
//! messages, and only button presses on the messages it posted count.
//!
//! Every connection goes to Slack only: Web API calls to
//! `https://slack.com/api/`, and the Socket Mode WebSocket only to a `wss://`
//! URL on port 443 under `.slack.com`, optionally through one configured
//! HTTP CONNECT proxy and then never directly.
//!
//! Warpgate is the record. If Slack is down or the tokens are missing, the
//! integration logs it and stays out of the way; nothing else depends on it.

mod api;
mod lang;
mod net;
mod notify;
mod press;
mod socket;
mod text;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use sea_orm::DatabaseConnection;
use tokio::sync::{Mutex, Notify, RwLock};
use tracing::{error, info, warn};
use url::Url;
use warpgate_common::secrets::SecretResolver;
use warpgate_common::slack_ids::{is_channel_id, is_team_id};
use warpgate_common::{ChatLanguage, Secret, SecretRef, SlackConfig, WarpgateConfig};
use warpgate_core::Services;

pub use crate::net::{ProxyAddr, check_socket_url};

/// `value` at a JSON pointer such as `/user/id`, or `null`.
pub(crate) fn at<'a>(value: &'a serde_json::Value, pointer: &str) -> &'a serde_json::Value {
    static NULL: serde_json::Value = serde_json::Value::Null;
    value.pointer(pointer).unwrap_or(&NULL)
}

pub const BOT_TOKEN_ENV: &str = "WARPGATE_SLACK_BOT_TOKEN";
pub const APP_TOKEN_ENV: &str = "WARPGATE_SLACK_APP_TOKEN";

/// The configuration, checked and with defaults applied.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    pub team_id: String,
    pub approvals_channel: String,
    pub chat_targets: HashSet<String>,
    pub chat_max_duration_seconds: u32,
    /// Base of links into the admin interface, without a trailing slash.
    pub admin_url: Option<String>,
    pub proxy: Option<ProxyAddr>,
    /// The language of what the app shows people.
    pub language: ChatLanguage,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SettingsError {
    #[error("slack.team_id must be a Slack workspace ID (T…)")]
    Team,
    #[error("slack.channels.approvals must be a Slack channel ID (C… or G…)")]
    Channel,
    #[error("slack.admin_url must be an https:// URL")]
    AdminUrl,
    #[error("slack.chat_approval.max_duration must be between 1 second and 7 days")]
    MaxDuration,
    #[error("slack.proxy must be http://host:port, without credentials or a path")]
    Proxy,
}

impl Settings {
    pub fn from_config(
        config: &SlackConfig,
        external_host: Option<&str>,
    ) -> Result<Self, SettingsError> {
        let team_id = config
            .team_id
            .as_deref()
            .map(str::trim)
            .filter(|t| is_team_id(t))
            .ok_or(SettingsError::Team)?
            .to_string();
        let approvals_channel = config
            .channels
            .approvals
            .as_deref()
            .map(str::trim)
            .filter(|c| is_channel_id(c))
            .ok_or(SettingsError::Channel)?
            .to_string();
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
        let proxy = match &config.proxy {
            None => None,
            Some(p) => Some(ProxyAddr::parse(p).ok_or(SettingsError::Proxy)?),
        };
        Ok(Self {
            team_id,
            approvals_channel,
            chat_targets: config.chat_approval.targets.iter().cloned().collect(),
            chat_max_duration_seconds: u32::try_from(max)
                .map_err(|_| SettingsError::MaxDuration)?,
            admin_url,
            proxy,
            language: config.language,
        })
    }
}

/// What the running app shares between its tasks.
pub(crate) struct Bot {
    pub db: DatabaseConnection,
    pub api: api::SlackApi,
    /// Warpgate's configuration as it is now: it is reloaded while running,
    /// and every scan and every button press reads its `slack` section
    /// afresh through [`Bot::settings`].
    pub config: Arc<Mutex<WarpgateConfig>>,
    /// The app ID Slack named in the current connection's `hello`. Until it
    /// is known, every button press is refused.
    pub app_id: RwLock<Option<String>>,
    /// Wakes the posting loop (after a decision from Slack).
    pub wake: Notify,
    /// Whether a configuration that does not validate was already reported.
    pub reported_invalid: std::sync::atomic::AtomicBool,
}

impl Bot {
    /// The settings in force now. `None` when the integration was switched
    /// off or the reloaded `slack` section no longer validates: then nothing
    /// is posted and no button decides anything until it is fixed.
    pub async fn settings(&self) -> Option<Settings> {
        use std::sync::atomic::Ordering;
        let config = self.config.lock().await;
        if !config.store.slack.enabled {
            return None;
        }
        match Settings::from_config(&config.store.slack, config.store.external_host.as_deref()) {
            Ok(settings) => {
                self.reported_invalid.store(false, Ordering::Relaxed);
                Some(settings)
            }
            Err(e) => {
                if !self.reported_invalid.swap(true, Ordering::Relaxed) {
                    error!(error = %e, "Slack settings no longer valid; posting and buttons are paused");
                }
                None
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum TokenKind {
    Bot,
    App,
}

impl TokenKind {
    const fn env(self) -> &'static str {
        match self {
            Self::Bot => BOT_TOKEN_ENV,
            Self::App => APP_TOKEN_ENV,
        }
    }

    const fn key(self) -> &'static str {
        match self {
            Self::Bot => "slack.bot_token",
            Self::App => "slack.app_token",
        }
    }

    const fn prefix(self) -> &'static str {
        match self {
            Self::Bot => "xoxb-",
            Self::App => "xapp-",
        }
    }
}

/// A token as Warpgate accepts it: the expected prefix, ASCII without
/// whitespace (it goes into a header), bounded length.
pub(crate) fn token_is_well_formed(kind: TokenKind, token: &str) -> bool {
    token.starts_with(kind.prefix())
        && token.len() > kind.prefix().len()
        && token.len() <= 512
        && token.bytes().all(|b| b.is_ascii_graphic())
}

async fn load_token(
    kind: TokenKind,
    reference: Option<&String>,
    secrets: &dyn SecretResolver,
) -> Result<Secret<String>, String> {
    let token = match reference {
        Some(reference) => {
            let reference = SecretRef::from_str(reference).map_err(|_| {
                format!(
                    "{} must be a secret:// reference; put the token itself in {}",
                    kind.key(),
                    kind.env()
                )
            })?;
            secrets
                .resolve(&reference)
                .await
                .map_err(|_| format!("the {} secret could not be read", kind.key()))?
                .expose_secret()
                .clone()
        }
        None => std::env::var(kind.env())
            .map_err(|_| format!("no token: set {} or {}", kind.env(), kind.key()))?,
    };
    let token = token.trim().to_string();
    if !token_is_well_formed(kind, &token) {
        return Err(format!(
            "the Slack token from {} is malformed (expected {}…)",
            kind.env(),
            kind.prefix()
        ));
    }
    Ok(Secret::new(token))
}

/// Starts the integration if `slack.enabled` is set. Problems are logged
/// and leave the integration off; they never stop Warpgate.
pub async fn spawn(services: &Services) {
    let (config, external_host) = {
        let config = services.config.lock().await;
        (
            config.store.slack.clone(),
            config.store.external_host.clone(),
        )
    };
    if !config.enabled {
        return;
    }
    let settings = match Settings::from_config(&config, external_host.as_deref()) {
        Ok(settings) => settings,
        Err(e) => {
            error!(error = %e, "Slack integration not started");
            return;
        }
    };
    let secrets = services.secret_backends.as_ref();
    let tokens = match (
        load_token(TokenKind::Bot, config.bot_token.as_ref(), secrets).await,
        load_token(TokenKind::App, config.app_token.as_ref(), secrets).await,
    ) {
        (Ok(bot), Ok(app)) => api::Tokens { bot, app },
        (Err(e), _) | (_, Err(e)) => {
            error!(error = %e, "Slack integration not started");
            return;
        }
    };
    let net = net::Net::new(settings.proxy.clone());
    let api = match api::SlackApi::new(&net, tokens) {
        Ok(api) => api,
        Err(e) => {
            error!(error = %e, "Slack integration not started");
            return;
        }
    };
    let bot = Arc::new(Bot {
        db: services.db.clone(),
        api,
        config: services.config.clone(),
        app_id: RwLock::new(None),
        wake: Notify::new(),
        reported_invalid: std::sync::atomic::AtomicBool::new(false),
    });
    start_socket(bot.clone(), net);
    start_posting(bot);
    if let Some(proxy) = &settings.proxy {
        info!(%proxy, "Slack integration started (through the proxy)");
    } else {
        info!("Slack integration started");
    }
}

/// Runs the Socket Mode connection; each button press is handled in a task
/// of its own.
pub(crate) fn start_socket(bot: Arc<Bot>, net: net::Net) {
    tokio::spawn(async move {
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let runner = tokio::spawn({
            let bot = bot.clone();
            async move { socket::run(&bot, &net, tx).await }
        });
        while let Some(event) = rx.recv().await {
            match event {
                socket::Event::Hello { app_id } => {
                    *bot.app_id.write().await = app_id;
                }
                socket::Event::BlockActions(payload) => {
                    let bot = bot.clone();
                    tokio::spawn(async move { press::handle(&bot, &payload).await });
                }
            }
        }
        if let Err(e) = runner.await {
            warn!(error = %e, "Slack Socket Mode task ended");
        }
    });
}

/// Posts new requests and shows decisions, every few seconds and right after
/// a decision made from Slack.
pub(crate) fn start_posting(bot: Arc<Bot>) {
    tokio::spawn(async move {
        loop {
            if let Err(e) = notify::run_once(&bot).await {
                warn!(error = %e, "Slack posting failed");
            }
            let _ = tokio::time::timeout(Duration::from_secs(5), bot.wake.notified()).await;
        }
    });
}
