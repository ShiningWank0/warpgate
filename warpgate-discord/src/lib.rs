//! The Discord integration. A bot inside Warpgate connects *out* to Discord's
//! Gateway; Warpgate exposes nothing to Discord. It
//!
//! * posts ticket requests, their decisions and expiry, security alerts and
//!   the arrival of agent reports (title, severity and a link only — never a
//!   report body) to configured channels,
//! * lets linked people approve or deny the narrow class of requests the
//!   operator allowed (see `warpgate_common::chat_approval_policy`), through
//!   the same functions the admin interface uses,
//! * when switched on, posts logins waiting for their browser approval (once
//!   nothing else is left to give) with their security key, and lets linked
//!   administrators who may approve sessions approve or reject them, through
//!   the same function as the browser (see [`logins`]),
//! * lets the same people cancel an approval from a reply under the message
//!   that shows it, with two presses, through the same functions as the
//!   admin interface (see [`cancels`]),
//! * optionally records what people write in the threads under those
//!   messages, so the discussion stays in Warpgate when Discord is gone.
//!
//! REST calls and the Gateway connect directly, or through one configured
//! HTTP CONNECT proxy (`discord.proxy`) and then never directly.
//!
//! Warpgate is the record. If Discord is down or the token is missing, the
//! integration logs it and stays out of the way; nothing else depends on it.

mod cancels;
mod comments;
mod gateway;
mod http;
mod interactions;
mod lang;
mod logins;
mod net;
mod notify;
mod text;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use sea_orm::DatabaseConnection;
use tokio::sync::{Mutex, Notify, RwLock, mpsc};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use url::Url;
use warpgate_common::secrets::SecretResolver;
use warpgate_common::{
    ChatLanguage, ChatPosts, DiscordConfig, PostQuantumService, Secret, SecretRef, StoredSecret,
    WarpgateConfig,
};
use warpgate_core::Services;
use warpgate_core::background_tasks::{self, DISCORD, Group};
use warpgate_core::chat_settings::{self, Integration, TokenSlot};
use warpgate_db_entities::{ChatIntegrationSettings, Parameters};
use warpgate_tls::TlsCryptoLevel;

pub use crate::http::is_snowflake;
pub use crate::net::ProxyAddr;

/// `value` at a JSON pointer such as `/member/user/id`, or `null`.
pub(crate) fn at<'a>(value: &'a serde_json::Value, pointer: &str) -> &'a serde_json::Value {
    static NULL: serde_json::Value = serde_json::Value::Null;
    value.pointer(pointer).unwrap_or(&NULL)
}

pub const TOKEN_ENV: &str = "WARPGATE_DISCORD_BOT_TOKEN";

/// The configuration, checked and with defaults applied. A kind's channel
/// is `None` when the kind is switched off.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    pub approvals_channel: Option<String>,
    pub alerts_channel: Option<String>,
    pub periodic_checks_channel: Option<String>,
    pub vulnerabilities_channel: Option<String>,
    pub work_logs_channel: Option<String>,
    /// Where logins waiting for their browser approval are posted; `None`
    /// when login approvals are switched off
    pub login_approvals_channel: Option<String>,
    pub alert_events: HashSet<String>,
    pub record_thread_comments: bool,
    /// Base of links into the admin interface, without a trailing slash.
    pub admin_url: Option<String>,
    /// The language of what the bot shows people.
    pub language: ChatLanguage,
    /// Every connection to Discord goes through this proxy when set
    pub proxy: Option<ProxyAddr>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SettingsError {
    #[error("discord.channels.{0} must be a numeric Discord channel ID")]
    Channel(&'static str),
    #[error("discord.channels.approvals is required while the integration is enabled")]
    NoApprovalsChannel,
    #[error("discord.posts.{0} is switched on, so discord.channels.{0} is required")]
    NoChannel(&'static str),
    #[error("discord.admin_url must be an https:// URL")]
    AdminUrl,
    #[error("discord.proxy must be http://host:port, without credentials or a path")]
    Proxy,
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
        // A kind switched on needs its channel; one switched off has none here
        let kind = |value: &Option<String>, switch: Option<bool>, name: &'static str| {
            let id = channel(value, name)?;
            match (ChatPosts::on(switch, value.as_ref()), id) {
                (false, _) => Ok(None),
                (true, Some(id)) => Ok(Some(id)),
                // While switched off, the channel may still be missing
                (true, None) if config.enabled => Err(SettingsError::NoChannel(name)),
                (true, None) => Ok(None),
            }
        };
        let approvals_channel = channel(&config.channels.approvals, "approvals")?;
        if config.enabled && approvals_channel.is_none() {
            return Err(SettingsError::NoApprovalsChannel);
        }
        let c = &config.channels;
        let p = &config.posts;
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
            approvals_channel,
            alerts_channel: kind(&c.alerts, p.alerts, "alerts")?,
            periodic_checks_channel: kind(
                &c.periodic_checks,
                p.periodic_checks,
                "periodic_checks",
            )?,
            vulnerabilities_channel: kind(
                &c.vulnerabilities,
                p.vulnerabilities,
                "vulnerabilities",
            )?,
            work_logs_channel: kind(&c.work_logs, p.work_logs, "work_logs")?,
            // On only when switched on explicitly: a channel alone does not do it
            login_approvals_channel: kind(
                &c.login_approvals,
                Some(p.login_approvals == Some(true)),
                "login_approvals",
            )?,
            alert_events: config.alert_events.iter().cloned().collect(),
            record_thread_comments: config.record_thread_comments,
            admin_url,
            language: config.language,
            proxy,
        })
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
    /// afresh (with the settings saved in the admin interface laid over it)
    /// through [`Bot::settings`].
    pub config: Arc<Mutex<WarpgateConfig>>,
    /// Where a login decided from Discord is delivered at once and announced
    /// to the cluster, as from the browser. Without it (tests), the decision
    /// is still recorded and every node's sweep delivers it.
    pub services: Option<Services>,
    /// Wakes the notification loop, so that a decided login's message shows
    /// the result now rather than at the next scan.
    pub wake: Notify,
    /// The settings at start. Only what cannot change without reconnecting
    /// comes from here: the Gateway intents (a change reconnects, see
    /// [`spawn`]).
    pub started: Settings,
    /// The bot's own user id, once READY arrived; its messages are not comments.
    pub bot_user_id: RwLock<Option<String>>,
    /// The application's id Discord named in this connection's READY. Until
    /// it is known, every press of a login button or of a Cancel approval
    /// button (or its confirmation) is refused.
    pub application_id: RwLock<Option<String>>,
    /// Whether a configuration that does not validate was already reported.
    pub reported_invalid: std::sync::atomic::AtomicBool,
    /// Set when this connection was replaced or stopped: from then on it
    /// decides nothing (a press already being handled is refused).
    pub retired: std::sync::atomic::AtomicBool,
    /// Why the Gateway connection does not work, for the admin interface.
    pub problem: std::sync::Mutex<Option<String>>,
}

/// The `discord` section in force: the file's, with the settings saved in
/// the admin interface laid over it (see `warpgate_core::chat_settings`).
pub(crate) async fn effective(
    db: &DatabaseConnection,
    file: &DiscordConfig,
) -> Result<(DiscordConfig, Option<ChatIntegrationSettings::Model>), String> {
    let row = chat_settings::load(db, Integration::Discord)
        .await
        .map_err(|_| "the settings saved in the admin interface could not be read".to_string())?;
    let merged = chat_settings::overlay(
        Integration::Discord,
        file,
        &chat_settings::saved_values(row.as_ref()),
    )?;
    Ok((merged, row))
}

/// Whether a `discord` section (as it would be in force) is usable: the
/// same checks as at start. While it is switched off the approvals channel
/// may be missing, but every value that is there is checked.
pub fn check(config: &DiscordConfig, external_host: Option<&str>) -> Result<(), String> {
    Settings::from_config(config, external_host)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Whether a token typed into the admin interface has the right form.
pub fn check_token(token: &str) -> Result<(), String> {
    if token_is_well_formed(token) {
        Ok(())
    } else {
        Err("the bot token must be ASCII without spaces".into())
    }
}

fn token_is_well_formed(token: &str) -> bool {
    !token.is_empty() && token.len() <= 512 && token.bytes().all(|b| b.is_ascii_graphic())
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
                config.store.discord.clone(),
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
                    error!(error = %e, "Discord settings no longer valid; posting and buttons are paused");
                }
                None
            }
        }
    }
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
    saved: Option<StoredSecret>,
    config: &DiscordConfig,
    secrets: &dyn SecretResolver,
    earlier: Option<&Token>,
    fresh: bool,
) -> Result<Token, String> {
    let from = match (&saved, &config.bot_token) {
        (Some(_), _) => TokenFrom::Saved,
        (None, Some(reference)) => TokenFrom::Reference(reference.clone()),
        (None, None) => TokenFrom::Environment,
    };
    let earlier = earlier.filter(|t| t.from == from && matches!(from, TokenFrom::Reference(_)));
    let token = match (saved, &config.bot_token) {
        (Some(saved), _) => saved
            .reveal()
            .map_err(|e| format!("the saved bot token could not be decrypted: {e}"))?
            .expose_secret()
            .clone(),
        (None, Some(reference)) => {
            let reference = SecretRef::from_str(reference).map_err(|_| {
                "discord.bot_token must be a secret:// reference; put the token itself in WARPGATE_DISCORD_BOT_TOKEN or save it in the admin interface".to_string()
            })?;
            if let (Some(earlier), false) = (earlier, fresh) {
                return Ok(earlier.clone());
            }
            if let Ok(value) = secrets.resolve(&reference).await {
                value.expose_secret().clone()
            } else {
                let problem = "the discord.bot_token secret could not be read".to_string();
                return match earlier {
                    Some(earlier) => Ok(Token {
                        problem: Some(problem),
                        ..earlier.clone()
                    }),
                    None => Err(problem),
                };
            }
        }
        (None, None) => std::env::var(TOKEN_ENV).map_err(|_| {
            format!(
                "no bot token: save it in the admin interface, or set {TOKEN_ENV} or discord.bot_token"
            )
        })?,
    };
    let token = token.trim().to_string();
    // A token is ASCII without whitespace; anything else would also break the header
    if !token_is_well_formed(&token) {
        return Err("the Discord bot token is malformed".into());
    }
    Ok(Token {
        value: Secret::new(token),
        from,
        problem: None,
    })
}

/// What the connections are made with (token, intents, proxy, post-quantum
/// policy). A change of any of it means new connections.
struct Wanted {
    token: Token,
    settings: Settings,
    /// The post-quantum policy's level for Discord
    crypto_level: TlsCryptoLevel,
}

impl Wanted {
    fn same(&self, other: &Self) -> bool {
        self.token.value.expose_secret() == other.token.value.expose_secret()
            && self.settings.intents() == other.settings.intents()
            && self.settings.proxy == other.settings.proxy
            && self.crypto_level == other.crypto_level
    }

    /// Why a token read earlier is still used, if it is
    const fn secret_problem(&self) -> Option<&String> {
        self.token.problem.as_ref()
    }
}

/// The running bot's tasks; dropping it stops them (on purpose: nothing is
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

/// How many posts to Discord were given up (not tried again after a permanent
/// error or too many attempts) within [`GIVEN_UP_WINDOW`], on any node.
pub async fn given_up_recently(db: &DatabaseConnection) -> Result<u64, sea_orm::DbErr> {
    use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
    use warpgate_db_entities::{DiscordLoginPost, DiscordOutbox};
    let since = time::OffsetDateTime::now_utc() - GIVEN_UP_WINDOW;
    let count = DiscordOutbox::Entity::find()
        .filter(DiscordOutbox::Column::GaveUpAt.gte(since))
        .count(db)
        .await?
        + DiscordLoginPost::Entity::find()
            .filter(DiscordLoginPost::Column::GaveUpAt.gte(since))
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
    /// The REST base and Gateway URL in tests
    #[cfg(test)]
    pub test: Option<(Url, String)>,
}

/// The connection wanted now: `Ok(None)` when switched off, `Err` with the
/// reason when the settings in force cannot be used (then nothing runs).
///
/// `earlier` is what the running connection was made with; a secret
/// reference it was read from is asked again only when `fresh` (see
/// [`load_token`]).
async fn wanted(
    ctx: &Ctx,
    earlier: Option<&Wanted>,
    fresh: bool,
) -> Result<Option<Wanted>, String> {
    let (file, external_host) = {
        let config = ctx.config.lock().await;
        (
            config.store.discord.clone(),
            config.store.external_host.clone(),
        )
    };
    let (merged, row) = effective(&ctx.db, &file).await?;
    if !merged.enabled {
        return Ok(None);
    }
    let settings =
        Settings::from_config(&merged, external_host.as_deref()).map_err(|e| e.to_string())?;
    let token = load_token(
        chat_settings::saved_token(row.as_ref(), TokenSlot::Bot),
        &merged,
        ctx.secrets.as_ref(),
        earlier.map(|w| &w.token),
        fresh,
    )
    .await?;
    let crypto_level = crypto_level(&ctx.db).await?;
    Ok(Some(Wanted {
        token,
        settings,
        crypto_level,
    }))
}

/// The post-quantum policy's level for Discord, read from the database (not
/// from a cache), so that a change saved in the admin interface applies at
/// once
async fn crypto_level(db: &DatabaseConnection) -> Result<TlsCryptoLevel, String> {
    Parameters::Entity::post_quantum_policy(db)
        .await
        .map(|policy| policy.service_level(PostQuantumService::Discord))
        .map_err(|e| format!("could not read the post-quantum policy: {e}"))
}

fn start_bot(ctx: &Ctx, wanted: Wanted) -> Result<Running, String> {
    #[allow(clippy::unwrap_used)] // a constant that parses
    let base = Url::parse(http::API_BASE).unwrap();
    #[allow(unused_mut)]
    let mut gateway_url = None;
    #[cfg(test)]
    let base = match &ctx.test {
        Some((rest, gateway)) => {
            gateway_url = Some(gateway.clone());
            rest.clone()
        }
        None => base,
    };
    let net = net::Net::new(wanted.settings.proxy.clone(), wanted.crypto_level);
    let http = http::DiscordHttp::new(wanted.token.value.clone(), base, &net)
        .map_err(|e| e.to_string())?;
    let bot = Arc::new(Bot {
        db: ctx.db.clone(),
        http,
        config: ctx.config.clone(),
        services: ctx.services.clone(),
        wake: Notify::new(),
        started: wanted.settings.clone(),
        bot_user_id: RwLock::new(None),
        application_id: RwLock::new(None),
        reported_invalid: std::sync::atomic::AtomicBool::new(false),
        retired: std::sync::atomic::AtomicBool::new(false),
        problem: std::sync::Mutex::new(None),
    });
    // A stop reports the message with the token replaced by [token]
    background_tasks::set_scrub(DISCORD, vec![wanted.token.value.clone()]);
    let group = Arc::new(Group::new(DISCORD));
    let tasks = start(
        bot.clone(),
        wanted.token.value.clone(),
        gateway_url,
        net,
        group.clone(),
    );
    Ok(Running {
        wanted,
        bot,
        group,
        tasks,
    })
}

/// Runs the integration for as long as Warpgate runs: starts it when it is
/// switched on, and reconnects with the new values when the token, the
/// intents (`record_thread_comments`) or the proxy change (in the file, the
/// environment at start, or the admin interface), or the post-quantum policy
/// for Discord does. Problems are logged and leave the integration off; they
/// never stop Warpgate.
///
/// If the supervisor or one of the bot's tasks stops (a panic), the stop is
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
    background_tasks::keep(DISCORD, "supervisor", || supervise(&ctx)).await;
}

/// Whether the integration is switched off in the settings in force.
async fn switched_off(ctx: &Ctx) -> bool {
    let file = ctx.config.lock().await.store.discord.clone();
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
        if background_tasks::stopped(DISCORD).is_some() {
            running = None;
            if switched_off(ctx).await {
                background_tasks::clear(DISCORD);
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
            // The secret could not be read again: the connection made with
            // the token read earlier goes on, but no new one is made with it
            Ok(Some(wanted))
                if wanted.secret_problem().is_some()
                    && running.as_ref().is_some_and(|r| r.wanted.same(&wanted)) =>
            {
                let problem = wanted.secret_problem().cloned();
                if let Some(p) = problem.as_ref().filter(|_| reported != problem) {
                    warn!(problem = %p, "Discord integration keeps its connection with the token read earlier");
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
                    error!(error = %e, "Discord integration not started");
                }
                set_status(Status::Failed { reason: e.clone() });
                reported = Some(e);
            }
            Ok(Some(wanted)) => {
                if running.as_ref().is_none_or(|r| !r.wanted.same(&wanted)) {
                    let restart = running.take().is_some();
                    match start_bot(ctx, wanted) {
                        Ok(r) => {
                            running = Some(r);
                            reported = None;
                            if restart {
                                info!("Discord integration reconnected with new settings");
                            } else {
                                info!("Discord integration started");
                            }
                        }
                        Err(e) => {
                            if reported.as_ref() != Some(&e) {
                                error!(error = %e, "Discord integration not started");
                            }
                            set_status(Status::Failed { reason: e.clone() });
                            reported = Some(e);
                        }
                    }
                } else if let Some(r) = running.as_mut() {
                    // Same connection; keep what was read now (a secret read
                    // again after a problem clears it)
                    if r.wanted.secret_problem().is_some() {
                        info!("Discord integration secret readable again");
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
                    info!("Discord integration stopped");
                }
                reported = None;
                set_status(Status::Off);
                // Switching it on later posts what happens from then on
                if let Err(e) = notify::integration_off(&ctx.db).await {
                    warn!(error = %e, "Could not move the Discord scan positions on");
                }
            }
            Err(e) => {
                if running.take().is_some() || reported.as_ref() != Some(&e) {
                    error!(error = %e, "Discord integration not started");
                }
                set_status(Status::Failed { reason: e.clone() });
                reported = Some(e);
            }
        }
        // The secret reference is asked again after a change saved in the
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
/// How often the secret reference of a running connection is read again
const SECRETS_EVERY: Duration = Duration::from_secs(60);

/// Runs the Gateway connection and the notification loops. `gateway_url`
/// overrides the URL from Discord (tests only); `net` is how the Gateway is
/// reached (the REST client in `bot` was made with the same).
pub(crate) fn start(
    bot: Arc<Bot>,
    token: Secret<String>,
    gateway_url: Option<String>,
    net: net::Net,
    group: Arc<Group>,
) -> Vec<JoinHandle<()>> {
    let (events_tx, mut events_rx) = mpsc::channel(256);
    let gateway = gateway::Gateway {
        token,
        intents: bot.started.intents(),
        allow_plaintext: gateway_url.is_some(),
        hello_timeout: gateway::HELLO_TIMEOUT,
        net,
        report: Box::new({
            let bot = bot.clone();
            move |problem| {
                if let Ok(mut slot) = bot.problem.lock() {
                    *slot = problem.map(String::from);
                }
            }
        }),
    };
    let gateway_task = tokio::spawn({
        let bot = bot.clone();
        let group = group.clone();
        async move {
            background_tasks::watch(&group, "Gateway", async {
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
                        events_tx.clone(),
                    )
                    .await;
                error!(error = %fatal, "Discord Gateway stopped; notifications continue, buttons and thread comments do not");
                if let Ok(mut problem) = bot.problem.lock() {
                    *problem = Some(format!(
                        "Gateway stopped: {fatal}; buttons and thread comments do not work"
                    ));
                }
                // That is the state shown until the settings change, not a
                // stop: the task (and the events channel) stays until then
                let _events_tx = events_tx;
                std::future::pending::<()>().await;
            })
            .await;
        }
    });

    let events_task = tokio::spawn({
        let bot = bot.clone();
        let group = group.clone();
        async move {
            background_tasks::watch(&group, "button presses and thread comments", async {
                while let Some(event) = events_rx.recv().await {
                    match event {
                        gateway::Event::Ready {
                            bot_user_id,
                            application_id,
                        } => {
                            *bot.bot_user_id.write().await = Some(bot_user_id);
                            *bot.application_id.write().await = application_id;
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
            })
            .await;
        }
    });

    let notify_task = tokio::spawn({
        let bot = bot.clone();
        async move {
            background_tasks::watch(&group, "notifications", async {
                loop {
                    #[cfg(test)]
                    if let Some(message) = test_panic(&bot) {
                        panic!("{message}");
                    }
                    if let Err(e) = notify::scan(&bot).await {
                        warn!(error = %e, "Discord notification scan failed");
                    }
                    if let Err(e) = cancels::watch(&bot).await {
                        warn!(error = %e, "Discord Cancel replies could not be checked");
                    }
                    if let Err(e) = notify::deliver_due(&bot).await {
                        warn!(error = %e, "Discord notification delivery failed");
                    }
                    if let Some(s) = bot.settings().await
                        && let Err(e) = logins::run_once(&bot, &s).await
                    {
                        warn!(error = %e, "Discord login approvals failed");
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(5), bot.wake.notified()).await;
                }
            })
            .await;
        }
    });
    vec![gateway_task, events_task, notify_task]
}

/// A panic the notification loop of the bot with this token raises on its
/// next round: (token, message). Tests only; other bots leave it alone.
#[cfg(test)]
pub(crate) static TEST_PANIC: std::sync::Mutex<Option<(String, String)>> =
    std::sync::Mutex::new(None);

/// The message of a [`TEST_PANIC`] meant for `bot`
#[cfg(test)]
fn test_panic(bot: &Bot) -> Option<String> {
    let mut slot = TEST_PANIC.lock().ok()?;
    if slot.as_ref()?.0 != bot.http.token() {
        return None;
    }
    slot.take().map(|(_, message)| message)
}
