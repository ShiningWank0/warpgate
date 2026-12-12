//! The Slack integration. A Slack app inside Warpgate connects *out* to
//! Slack over Socket Mode; Warpgate exposes nothing to Slack. It
//!
//! * posts ticket requests to one configured channel and updates each
//!   message when the request is decided (anywhere),
//! * posts security alerts and the arrival of agent reports (title,
//!   severity and a link only — never a report body) to channels of their
//!   own, each kind switchable; these posts are output only,
//! * lets linked people approve or deny the narrow class of requests the
//!   operator allowed (see `warpgate_common::chat_approval_policy`, the same
//!   policy as for Discord), through the same functions the admin interface
//!   uses,
//! * when switched on, posts logins waiting for their browser approval (once
//!   nothing else is left to give) with their security key, and lets linked
//!   administrators who may approve sessions approve or reject them, through
//!   the same function as the browser (see [`logins`]).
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
mod cancels;
mod lang;
mod logins;
mod net;
mod notices;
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
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use url::Url;
use warpgate_common::secrets::SecretResolver;
use warpgate_common::slack_ids::{is_channel_id, is_team_id};
use warpgate_common::{
    ChatLanguage, ChatPosts, PostQuantumService, Secret, SecretRef, SlackConfig, StoredSecret,
    WarpgateConfig,
};
use warpgate_core::Services;
use warpgate_core::background_tasks::{self, Group, SLACK};
use warpgate_core::chat_settings::{self, Integration, TokenSlot};
use warpgate_db_entities::{ChatIntegrationSettings, Parameters};
use warpgate_tls::TlsCryptoLevel;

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
    /// Where logins waiting for their browser approval are posted; `None`
    /// when login approvals are switched off
    pub login_approvals_channel: Option<String>,
    /// The output-only posts: alerts and report notices
    pub notices: Notices,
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
    #[error("slack.channels.{0} must be a Slack channel ID (C… or G…)")]
    KindChannel(&'static str),
    #[error("slack.posts.{0} is switched on, so slack.channels.{0} is required")]
    NoChannel(&'static str),
    #[error("slack.admin_url must be an https:// URL")]
    AdminUrl,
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
        // A kind switched on needs its channel; one switched off has none here
        let kind = |value: &Option<String>, switch: Option<bool>, name: &'static str| {
            let id = match value.as_deref().map(str::trim) {
                None => None,
                Some(c) if is_channel_id(c) => Some(c.to_string()),
                Some(_) => return Err(SettingsError::KindChannel(name)),
            };
            match (ChatPosts::on(switch, value.as_ref()), id) {
                (false, _) => Ok(None),
                (true, Some(id)) => Ok(Some(id)),
                // While switched off, the channel may still be missing
                (true, None) if config.enabled => Err(SettingsError::NoChannel(name)),
                (true, None) => Ok(None),
            }
        };
        let (c, p) = (&config.channels, &config.posts);
        let alerts_channel = kind(&c.alerts, p.alerts, "alerts")?;
        let periodic_checks_channel =
            kind(&c.periodic_checks, p.periodic_checks, "periodic_checks")?;
        let vulnerabilities_channel =
            kind(&c.vulnerabilities, p.vulnerabilities, "vulnerabilities")?;
        let work_logs_channel = kind(&c.work_logs, p.work_logs, "work_logs")?;
        // On only when switched on explicitly: a channel alone does not do it
        let login_approvals_channel = kind(
            &c.login_approvals,
            Some(p.login_approvals == Some(true)),
            "login_approvals",
        )?;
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
        let proxy = match &config.proxy {
            None => None,
            Some(p) => Some(ProxyAddr::parse(p).ok_or(SettingsError::Proxy)?),
        };
        Ok(Self {
            team_id,
            approvals_channel,
            login_approvals_channel,
            notices: Notices {
                alerts_channel,
                periodic_checks_channel,
                vulnerabilities_channel,
                work_logs_channel,
                alert_events: config.alert_events.iter().cloned().collect(),
            },
            admin_url,
            proxy,
            language: config.language,
        })
    }
}

/// Where the output-only posts go. A kind's channel is `None` when the kind
/// is switched off.
#[derive(Clone, Debug, Default)]
pub(crate) struct Notices {
    pub alerts_channel: Option<String>,
    pub periodic_checks_channel: Option<String>,
    pub vulnerabilities_channel: Option<String>,
    pub work_logs_channel: Option<String>,
    pub alert_events: HashSet<String>,
}

/// What the running app shares between its tasks.
pub(crate) struct Bot {
    pub db: DatabaseConnection,
    pub api: api::SlackApi,
    /// Warpgate's configuration as it is now: it is reloaded while running,
    /// and every scan and every button press reads its `slack` section
    /// afresh (with the settings saved in the admin interface laid over it)
    /// through [`Bot::settings`].
    pub config: Arc<Mutex<WarpgateConfig>>,
    /// Where a login decided from Slack is delivered at once and announced
    /// to the cluster, as from the browser. Without it (tests), the decision
    /// is still recorded and every node's sweep delivers it.
    pub services: Option<Services>,
    /// The app ID Slack named in the current connection's `hello`. Until it
    /// is known, every button press is refused.
    pub app_id: RwLock<Option<String>>,
    /// Wakes the posting loop (after a decision from Slack).
    pub wake: Notify,
    /// Whether a configuration that does not validate was already reported.
    pub reported_invalid: std::sync::atomic::AtomicBool,
    /// Set when this connection was replaced or stopped: from then on it
    /// decides nothing (a press already being handled is refused).
    pub retired: std::sync::atomic::AtomicBool,
    /// Why the connection to Slack does not work right now, for the admin
    /// interface. Cleared when Slack says hello.
    pub problem: std::sync::Mutex<Option<String>>,
}

/// The `slack` section in force: the file's, with the settings saved in the
/// admin interface laid over it (see `warpgate_core::chat_settings`).
pub(crate) async fn effective(
    db: &DatabaseConnection,
    file: &SlackConfig,
) -> Result<(SlackConfig, Option<ChatIntegrationSettings::Model>), String> {
    let row = chat_settings::load(db, Integration::Slack)
        .await
        .map_err(|_| "the settings saved in the admin interface could not be read".to_string())?;
    let merged = chat_settings::overlay(
        Integration::Slack,
        file,
        &chat_settings::saved_values(row.as_ref()),
    )?;
    Ok((merged, row))
}

/// Whether a `slack` section (as it would be in force) is usable: the same
/// checks as at start. While it is switched off, the workspace and channel
/// may still be missing, but every value that is there is checked.
pub fn check(config: &SlackConfig, external_host: Option<&str>) -> Result<(), String> {
    let mut probe = config.clone();
    if !config.enabled {
        probe.team_id.get_or_insert_with(|| "T000".into());
        probe
            .channels
            .approvals
            .get_or_insert_with(|| "C000".into());
    }
    Settings::from_config(&probe, external_host)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Whether a token typed into the admin interface has the right form.
pub fn check_token(slot: TokenSlot, token: &str) -> Result<(), String> {
    let kind = match slot {
        TokenSlot::Bot => TokenKind::Bot,
        TokenSlot::App => TokenKind::App,
    };
    if token_is_well_formed(kind, token) {
        Ok(())
    } else {
        Err(format!(
            "the {} must start with {} and hold no spaces",
            kind.name(),
            kind.prefix()
        ))
    }
}

impl Bot {
    /// The settings in force now. `None` when the integration was switched
    /// off or the settings no longer validate: then nothing is posted and no
    /// button decides anything until it is fixed.
    pub async fn settings(&self) -> Option<Settings> {
        use std::sync::atomic::Ordering;
        if self.retired.load(Ordering::SeqCst) {
            return None;
        }
        let (file, external_host) = {
            let config = self.config.lock().await;
            (
                config.store.slack.clone(),
                config.store.external_host.clone(),
            )
        };
        let checked = match effective(&self.db, &file).await {
            Ok((merged, _)) if !merged.enabled => return None,
            Ok((merged, _)) => {
                Settings::from_config(&merged, external_host.as_deref()).map_err(|e| e.to_string())
            }
            Err(e) => Err(e),
        };
        match checked {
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

    pub fn set_problem(&self, problem: Option<String>) {
        if let Ok(mut slot) = self.problem.lock() {
            *slot = problem;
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

    const fn name(self) -> &'static str {
        match self {
            Self::Bot => "bot token",
            Self::App => "app-level token",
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

/// Where a token in force came from.
#[derive(Clone, PartialEq, Eq)]
enum TokenFrom {
    Saved,
    Reference(String),
    Environment,
}

/// A token in force. `problem` is set when its `secret://` reference could
/// not be read again and the token read earlier is still used.
#[derive(Clone)]
struct Token {
    value: Secret<String>,
    from: TokenFrom,
    problem: Option<String>,
}

/// The token in force: one saved in the admin interface, else the file's
/// `secret://` reference, else the environment variable.
///
/// `earlier` is the token of the running connection. A reference it was read
/// from is asked again only when `fresh`; if asking fails, the earlier token
/// is kept with the problem noted, so that a secret backend that is briefly
/// unreachable does not cut a working connection.
async fn load_token(
    kind: TokenKind,
    saved: Option<StoredSecret>,
    reference: Option<&String>,
    secrets: &dyn SecretResolver,
    earlier: Option<&Token>,
    fresh: bool,
) -> Result<Token, String> {
    let from = match (&saved, reference) {
        (Some(_), _) => TokenFrom::Saved,
        (None, Some(reference)) => TokenFrom::Reference(reference.clone()),
        (None, None) => TokenFrom::Environment,
    };
    let earlier = earlier.filter(|t| t.from == from && matches!(from, TokenFrom::Reference(_)));
    let token = match (saved, reference) {
        (Some(saved), _) => saved
            .reveal()
            .map_err(|e| format!("the saved {} could not be decrypted: {e}", kind.name()))?
            .expose_secret()
            .clone(),
        (None, Some(reference)) => {
            let reference = SecretRef::from_str(reference).map_err(|_| {
                format!(
                    "{} must be a secret:// reference; put the token itself in {} or save it in the admin interface",
                    kind.key(),
                    kind.env()
                )
            })?;
            if let (Some(earlier), false) = (earlier, fresh) {
                return Ok(earlier.clone());
            }
            if let Ok(value) = secrets.resolve(&reference).await {
                value.expose_secret().clone()
            } else {
                let problem = format!("the {} secret could not be read", kind.key());
                return match earlier {
                    Some(earlier) => Ok(Token {
                        problem: Some(problem),
                        ..earlier.clone()
                    }),
                    None => Err(problem),
                };
            }
        }
        (None, None) => std::env::var(kind.env()).map_err(|_| {
            format!(
                "no {}: save it in the admin interface, or set {} or {}",
                kind.name(),
                kind.env(),
                kind.key()
            )
        })?,
    };
    let token = token.trim().to_string();
    if !token_is_well_formed(kind, &token) {
        return Err(format!(
            "the Slack {} is malformed (expected {}…)",
            kind.name(),
            kind.prefix()
        ));
    }
    Ok(Token {
        value: Secret::new(token),
        from,
        problem: None,
    })
}

/// What a connection to Slack is made with. A change of any of it means a
/// new connection.
struct Wanted {
    bot: Token,
    app: Token,
    proxy: Option<ProxyAddr>,
    /// The post-quantum policy's level for Slack
    crypto_level: TlsCryptoLevel,
}

impl Wanted {
    fn same(&self, other: &Self) -> bool {
        self.bot.value.expose_secret() == other.bot.value.expose_secret()
            && self.app.value.expose_secret() == other.app.value.expose_secret()
            && self.proxy == other.proxy
            && self.crypto_level == other.crypto_level
    }

    /// Why a token read earlier is still used, if one is
    fn secret_problem(&self) -> Option<&String> {
        self.bot.problem.as_ref().or(self.app.problem.as_ref())
    }
}

/// The running app's tasks; dropping it stops them (on purpose: nothing is
/// reported as stopped).
struct Running {
    wanted: Wanted,
    bot: Arc<Bot>,
    group: Arc<Group>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.group.retire();
        self.bot
            .retired
            .store(true, std::sync::atomic::Ordering::SeqCst);
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// The integration's state on this node, for the admin interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Off,
    Running { problem: Option<String> },
    Failed { reason: String },
}

static STATUS: std::sync::Mutex<Status> = std::sync::Mutex::new(Status::Off);

/// How far back [`given_up_recently`] counts
pub const GIVEN_UP_WINDOW: Duration = Duration::from_hours(7 * 24);

/// How many posts to Slack were given up (not tried again after a permanent
/// error or too many attempts) within [`GIVEN_UP_WINDOW`], on any node.
pub async fn given_up_recently(db: &DatabaseConnection) -> Result<u64, sea_orm::DbErr> {
    use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
    use warpgate_db_entities::{SlackLoginPost, SlackOutbox, SlackPost};
    let since = time::OffsetDateTime::now_utc() - GIVEN_UP_WINDOW;
    let count = SlackOutbox::Entity::find()
        .filter(SlackOutbox::Column::GaveUpAt.gte(since))
        .count(db)
        .await?
        + SlackPost::Entity::find()
            .filter(SlackPost::Column::GaveUpAt.gte(since))
            .count(db)
            .await?
        + SlackLoginPost::Entity::find()
            .filter(SlackLoginPost::Column::GaveUpAt.gte(since))
            .count(db)
            .await?;
    Ok(count)
}

pub fn status() -> Status {
    STATUS.lock().map_or(Status::Off, |s| s.clone())
}

fn set_status(status: Status) {
    if let Ok(mut slot) = STATUS.lock() {
        *slot = status;
    }
}

/// What the supervisor works with.
pub(crate) struct Ctx {
    pub db: DatabaseConnection,
    pub config: Arc<Mutex<WarpgateConfig>>,
    pub secrets: Arc<dyn SecretResolver>,
    pub services: Option<Services>,
    /// Where connections go in tests
    #[cfg(test)]
    pub test: Option<net::TestNet>,
}

/// The connection wanted now: `Ok(None)` when switched off, `Err` with the
/// reason when the settings in force cannot be used (then nothing runs).
///
/// `earlier` is what the running connection was made with; secret references
/// it was read from are asked again only when `fresh` (see [`load_token`]).
async fn wanted(
    ctx: &Ctx,
    earlier: Option<&Wanted>,
    fresh: bool,
) -> Result<Option<Wanted>, String> {
    let (file, external_host) = {
        let config = ctx.config.lock().await;
        (
            config.store.slack.clone(),
            config.store.external_host.clone(),
        )
    };
    let (merged, row) = effective(&ctx.db, &file).await?;
    if !merged.enabled {
        return Ok(None);
    }
    let settings =
        Settings::from_config(&merged, external_host.as_deref()).map_err(|e| e.to_string())?;
    let secrets = ctx.secrets.as_ref();
    let bot = load_token(
        TokenKind::Bot,
        chat_settings::saved_token(row.as_ref(), TokenSlot::Bot),
        merged.bot_token.as_ref(),
        secrets,
        earlier.map(|w| &w.bot),
        fresh,
    )
    .await?;
    let app = load_token(
        TokenKind::App,
        chat_settings::saved_token(row.as_ref(), TokenSlot::App),
        merged.app_token.as_ref(),
        secrets,
        earlier.map(|w| &w.app),
        fresh,
    )
    .await?;
    let crypto_level = crypto_level(&ctx.db).await?;
    Ok(Some(Wanted {
        bot,
        app,
        proxy: settings.proxy,
        crypto_level,
    }))
}

/// The post-quantum policy's level for Slack, read from the database (not
/// from a cache), so that a change saved in the admin interface applies at
/// once
async fn crypto_level(db: &DatabaseConnection) -> Result<TlsCryptoLevel, String> {
    Parameters::Entity::post_quantum_policy(db)
        .await
        .map(|policy| policy.service_level(PostQuantumService::Slack))
        .map_err(|e| format!("could not read the post-quantum policy: {e}"))
}

fn start(ctx: &Ctx, wanted: Wanted) -> Result<Running, String> {
    #[allow(unused_mut)]
    let mut net = net::Net::new(wanted.proxy.clone(), wanted.crypto_level);
    #[cfg(test)]
    {
        net.test = ctx.test.clone();
    }
    let api = api::SlackApi::new(
        &net,
        api::Tokens {
            bot: wanted.bot.value.clone(),
            app: wanted.app.value.clone(),
        },
    )
    .map_err(|e| e.to_string())?;
    let bot = Arc::new(Bot {
        db: ctx.db.clone(),
        api,
        config: ctx.config.clone(),
        services: ctx.services.clone(),
        app_id: RwLock::new(None),
        wake: Notify::new(),
        reported_invalid: std::sync::atomic::AtomicBool::new(false),
        retired: std::sync::atomic::AtomicBool::new(false),
        problem: std::sync::Mutex::new(None),
    });
    // A stop reports the message with these replaced by [token]
    background_tasks::set_scrub(
        SLACK,
        vec![wanted.bot.value.clone(), wanted.app.value.clone()],
    );
    let group = Arc::new(Group::new(SLACK));
    let mut tasks = start_socket(bot.clone(), net, group.clone());
    tasks.push(start_posting(bot.clone(), group.clone()));
    Ok(Running {
        wanted,
        bot,
        group,
        tasks,
    })
}

/// Runs the integration for as long as Warpgate runs: starts it when it is
/// switched on, and reconnects with the new values when the tokens or the
/// proxy change (in the file, the environment at start, or the admin
/// interface), or the post-quantum policy for Slack does. Problems are
/// logged and leave the integration off; they never stop Warpgate.
///
/// If the supervisor or one of the app's tasks stops (a panic), the stop is
/// recorded (see `warpgate_core::background_tasks`) and nothing runs until
/// an administrator starts it again or switches the integration off.
pub async fn spawn(services: &Services) {
    let ctx = Ctx {
        db: services.db.clone(),
        config: services.config.clone(),
        secrets: services.secret_backends.clone(),
        services: Some(services.clone()),
        #[cfg(test)]
        test: None,
    };
    background_tasks::keep(SLACK, "supervisor", || supervise(&ctx)).await;
}

/// Whether the integration is switched off in the settings in force.
async fn switched_off(ctx: &Ctx) -> bool {
    let file = ctx.config.lock().await.store.slack.clone();
    matches!(effective(&ctx.db, &file).await, Ok((merged, _)) if !merged.enabled)
}

pub(crate) async fn supervise(ctx: &Ctx) {
    let mut running: Option<Running> = None;
    let mut reported: Option<String> = None;
    let mut fresh = true;
    let mut last_fresh = tokio::time::Instant::now();
    loop {
        if fresh {
            last_fresh = tokio::time::Instant::now();
        }
        // Registered before reading, so that a change saved meanwhile is not missed
        let notified = chat_settings::changed().notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let tasks_changed = background_tasks::changed().notified();
        tokio::pin!(tasks_changed);
        tasks_changed.as_mut().enable();
        // Stopped by an unexpected error: nothing runs until an administrator
        // starts it again, or switches the integration off
        if background_tasks::stopped(SLACK).is_some() {
            running = None;
            if switched_off(ctx).await {
                background_tasks::clear(SLACK);
            } else {
                let _ = tokio::time::timeout(CHECK_EVERY, async {
                    tokio::select! {
                        () = &mut notified => {}
                        () = &mut tasks_changed => {}
                    }
                })
                .await;
                fresh = true;
                continue;
            }
        }
        let earlier = running.as_ref().map(|r| &r.wanted);
        match wanted(ctx, earlier, fresh).await {
            // A secret could not be read again: the connection made with the
            // token read earlier goes on, but no new one is made with it
            Ok(Some(wanted))
                if wanted.secret_problem().is_some()
                    && running.as_ref().is_some_and(|r| r.wanted.same(&wanted)) =>
            {
                let problem = wanted.secret_problem().cloned();
                if let Some(p) = problem.as_ref().filter(|_| reported != problem) {
                    warn!(problem = %p, "Slack integration keeps its connection with the token read earlier");
                }
                reported.clone_from(&problem);
                if let Some(r) = running.as_mut() {
                    r.wanted = wanted;
                }
                set_status(Status::Running { problem });
            }
            Ok(Some(wanted)) if wanted.secret_problem().is_some() => {
                let e = wanted.secret_problem().cloned().unwrap_or_default();
                if running.take().is_some() || reported.as_ref() != Some(&e) {
                    error!(error = %e, "Slack integration not started");
                }
                set_status(Status::Failed { reason: e.clone() });
                reported = Some(e);
            }
            Ok(Some(wanted)) => {
                if running.as_ref().is_none_or(|r| !r.wanted.same(&wanted)) {
                    let restart = running.take().is_some();
                    let proxy = wanted.proxy.clone();
                    match start(ctx, wanted) {
                        Ok(r) => {
                            running = Some(r);
                            reported = None;
                            match (&proxy, restart) {
                                (Some(proxy), false) => {
                                    info!(%proxy, "Slack integration started (through the proxy)");
                                }
                                (None, false) => info!("Slack integration started"),
                                (_, true) => {
                                    info!("Slack integration reconnected with new settings")
                                }
                            }
                        }
                        Err(e) => {
                            if reported.as_ref() != Some(&e) {
                                error!(error = %e, "Slack integration not started");
                            }
                            set_status(Status::Failed { reason: e.clone() });
                            reported = Some(e);
                        }
                    }
                } else if let Some(r) = running.as_mut() {
                    // Same connection; keep what was read now (a secret read
                    // again after a problem clears it)
                    if r.wanted.secret_problem().is_some() {
                        info!("Slack integration secrets readable again");
                        reported = None;
                    }
                    r.wanted = wanted;
                }
                if let Some(r) = &running {
                    let problem = r.bot.problem.lock().ok().and_then(|p| p.clone());
                    set_status(Status::Running { problem });
                }
            }
            Ok(None) => {
                if running.take().is_some() {
                    info!("Slack integration stopped");
                }
                reported = None;
                set_status(Status::Off);
                // Switching it on later posts what happens from then on
                if let Err(e) = notices::integration_off(&ctx.db).await {
                    warn!(error = %e, "Could not move the Slack scan positions on");
                }
            }
            Err(e) => {
                if running.take().is_some() || reported.as_ref() != Some(&e) {
                    error!(error = %e, "Slack integration not started");
                }
                set_status(Status::Failed { reason: e.clone() });
                reported = Some(e);
            }
        }
        // Secret references are asked again after a change saved in the
        // admin interface, and at least once a minute
        let woke = tokio::time::timeout(CHECK_EVERY, async {
            tokio::select! {
                () = notified => true,
                () = tasks_changed => false,
            }
        })
        .await;
        fresh = matches!(woke, Ok(true)) || last_fresh.elapsed() >= SECRETS_EVERY;
    }
}

/// How often the settings in force are read again
const CHECK_EVERY: Duration = Duration::from_secs(5);
/// How often secret references of a running connection are read again
const SECRETS_EVERY: Duration = Duration::from_secs(60);

/// Runs the Socket Mode connection; each button press is handled in a task
/// of its own.
pub(crate) fn start_socket(bot: Arc<Bot>, net: net::Net, group: Arc<Group>) -> Vec<JoinHandle<()>> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let runner = tokio::spawn({
        let bot = bot.clone();
        let group = group.clone();
        async move {
            background_tasks::watch(&group, "Socket Mode connection", async {
                socket::run(&bot, &net, tx).await;
            })
            .await;
        }
    });
    let events = tokio::spawn(async move {
        background_tasks::watch(&group, "button presses", async {
            while let Some(event) = rx.recv().await {
                match event {
                    socket::Event::Hello { app_id } => {
                        *bot.app_id.write().await = app_id;
                        bot.set_problem(None);
                    }
                    socket::Event::BlockActions(payload) => {
                        let bot = bot.clone();
                        tokio::spawn(async move { press::handle(&bot, &payload).await });
                    }
                }
            }
        })
        .await;
    });
    vec![runner, events]
}

/// A panic the posting loop of the bot with this bot token raises on its
/// next round: (token, message). Tests only; other bots leave it alone.
#[cfg(test)]
pub(crate) static TEST_PANIC: std::sync::Mutex<Option<(String, String)>> =
    std::sync::Mutex::new(None);

/// The message of a [`TEST_PANIC`] meant for `bot`
#[cfg(test)]
fn test_panic(bot: &Bot) -> Option<String> {
    let mut slot = TEST_PANIC.lock().ok()?;
    if slot.as_ref()?.0 != bot.api.bot_token() {
        return None;
    }
    slot.take().map(|(_, message)| message)
}

/// Posts new requests and shows decisions, every few seconds and right after
/// a decision made from Slack; also posts alerts and report notices.
pub(crate) fn start_posting(bot: Arc<Bot>, group: Arc<Group>) -> JoinHandle<()> {
    tokio::spawn(async move {
        background_tasks::watch(&group, "posting", async {
            loop {
                #[cfg(test)]
                if let Some(message) = test_panic(&bot) {
                    panic!("{message}");
                }
                if let Err(e) = notify::run_once(&bot).await {
                    warn!(error = %e, "Slack posting failed");
                }
                let _ = tokio::time::timeout(Duration::from_secs(5), bot.wake.notified()).await;
            }
        })
        .await;
    })
}
