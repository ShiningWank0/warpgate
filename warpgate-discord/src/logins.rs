//! Login approvals, as the Slack integration has them. A login can ask for a
//! browser approval (the `WebUserApproval` credential, for example the
//! security key an SSH terminal shows); Warpgate keeps the question in a
//! `session_approval_requests` row. With login approvals switched on, each
//! such question is posted to the login approvals channel once it is the
//! only thing its login still needs (`only_approval_left`: the password, key
//! or other credentials the user's policy asks for were given), with the
//! user, protocol, target, address, security key and time, and Approve and
//! Reject buttons. Agents never use the browser approval; their logins are
//! never posted.
//!
//! The user tells an administrator the key their terminal shows; the
//! administrator compares it and presses a button. A press is accepted only
//! if all of these hold at the moment it arrives:
//!
//! 1. it is one of our login buttons on a message component, for the
//!    application this connection belongs to (`application_id`, as READY
//!    named it),
//! 2. pressed in a server (`guild_id`; Discord has no setting naming one
//!    server, so the press is pinned by the next two checks instead),
//! 3. in the login approvals channel in force now (`channel_id`),
//! 4. on the very message Warpgate posted for that login (`message.id`, in
//!    the channel recorded with it),
//! 5. by a Discord account an administrator linked to an enabled Warpgate
//!    user, and
//! 6. `check_login_decision` passes for that user and login.
//!
//! The decision is recorded through the same function as a decision in the
//! browser, on the very question the message shows and only while it is
//! pending, so two presses decide it once; an approval admits this one
//! connection (`ApprovalScope::Once`).
//!
//! Each question gets a `discord_login_posts` row (unique per question) that
//! is claimed before posting, so a restart or a second node does not post
//! twice. Once the question is decided (here or in the browser), cancelled
//! or expired, the message is rewritten with the result and without buttons.

use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set,
};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime, UtcOffset};
use tracing::{error, warn};
use uuid::Uuid;
use warpgate_common::auth::ApprovalKind;
use warpgate_common::chat_approval_policy::{
    ChatLogin, ChatLoginDecider, LoginRefusal, check_login_decision, check_login_request,
};
use warpgate_common::chat_text::fill;
use warpgate_common::{AdminPermission, ChatLanguage, UserId, UserSessionId, WarpgateError};
use warpgate_core::admin_permissions::user_admin_permission_set;
use warpgate_core::approvals::{ApprovalDecision, ApprovalScope, record_decision_on_row};
use warpgate_core::cluster::ClusterNotification;
use warpgate_core::logging::AuditEvent;
use warpgate_core::secret_masking::mask_str;
use warpgate_db_entities::SessionApprovalRequest::{
    self as Sar, ApprovalActor, ApprovalRequestStatus,
};
use warpgate_db_entities::{DiscordLoginPost, DiscordUserLink, User};

use crate::http::is_snowflake;
use crate::lang::{self, Msg};
use crate::notify::shown_text;
use crate::text::{inline, message};
use crate::{Bot, Settings};

const SCAN_LIMIT: u64 = 200;
const BATCH: u64 = 20;
pub(crate) const MAX_ATTEMPTS: i32 = 20;

/// A button on a login's message
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginAction {
    Approve,
    Reject,
}

impl LoginAction {
    const fn word(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
        }
    }
}

/// A login button's `custom_id`: `wg:login:approve:<uuid>` or
/// `wg:login:reject:<uuid>`, where `<uuid>` is the id of the message's
/// `discord_login_posts` row. At most 53 characters (Discord allows 100).
pub fn login_custom_id(action: LoginAction, post_id: Uuid) -> String {
    format!("wg:login:{}:{}", action.word(), post_id.hyphenated())
}

/// A login button's `custom_id`, if it is ours. Only the canonical form is
/// accepted, so one message has one custom id per button.
pub fn parse_login_custom_id(custom_id: &str) -> Option<(LoginAction, Uuid)> {
    let rest = custom_id.strip_prefix("wg:login:")?;
    let (word, id) = rest.split_once(':')?;
    let action = [LoginAction::Approve, LoginAction::Reject]
        .into_iter()
        .find(|a| a.word() == word)?;
    let parsed = Uuid::parse_str(id).ok()?;
    (parsed.hyphenated().to_string() == id).then_some((action, parsed))
}

/// Why a press of a login button was not accepted, besides what the policy
/// says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not for the application of this connection, or READY has not named
    /// it yet
    WrongApp,
    /// Not pressed in a server (a direct message), or without a valid server
    NotInGuild,
    WrongChannel,
    WrongMessage,
    NoSuchLogin,
    UnknownPresser,
    Login(LoginRefusal),
}

impl Refusal {
    /// The reason in the audit log
    pub const fn code(self) -> &'static str {
        match self {
            Self::WrongApp => "wrong_app",
            Self::NotInGuild => "not_in_guild",
            Self::WrongChannel => "wrong_channel",
            Self::WrongMessage => "wrong_message",
            Self::NoSuchLogin => "no_such_login",
            Self::UnknownPresser => "unknown_presser",
            Self::Login(LoginRefusal::Disabled) => "disabled",
            Self::Login(LoginRefusal::NotPending) => "not_pending",
            Self::Login(LoginRefusal::NotReady) => "not_ready",
            Self::Login(LoginRefusal::Agent) => "agent",
            Self::Login(LoginRefusal::UnlinkedDecider) => "unlinked",
            Self::Login(LoginRefusal::NoPermission) => "no_permission",
        }
    }

    /// The answer to the presser
    pub const fn message(self) -> Msg {
        match self {
            Self::WrongApp => Msg::RefusedWrongApp,
            Self::NotInGuild => Msg::RefusedNotInGuild,
            Self::WrongChannel => Msg::RefusedLoginWrongChannel,
            Self::WrongMessage => Msg::RefusedLoginWrongMessage,
            Self::NoSuchLogin => Msg::RefusedNoSuchLogin,
            Self::UnknownPresser => Msg::RefusedUnknownPresser,
            Self::Login(r) => lang::login_refusal(r),
        }
    }
}

/// Where a press came from, as the interaction says: the server, the
/// channel and the message the button is on. A value that is missing or
/// not a valid id is `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_field_names)] // Discord's names
pub struct Place {
    pub application_id: Option<String>,
    pub guild_id: Option<String>,
    pub channel_id: Option<String>,
    /// The channel as the interaction's `channel` object names it, when it
    /// does
    pub other_channel_id: Option<String>,
    /// The channel of the message the button is on, when the interaction
    /// names it
    pub message_channel_id: Option<String>,
    pub message_id: Option<String>,
}

fn snowflake_at(data: &Value, pointer: &str) -> Option<String> {
    crate::at(data, pointer)
        .as_str()
        .filter(|id| is_snowflake(id))
        .map(String::from)
}

impl Place {
    pub fn of(data: &Value) -> Self {
        Self {
            application_id: snowflake_at(data, "/application_id"),
            guild_id: snowflake_at(data, "/guild_id"),
            channel_id: snowflake_at(data, "/channel_id"),
            other_channel_id: snowflake_at(data, "/channel/id"),
            message_channel_id: snowflake_at(data, "/message/channel_id"),
            message_id: snowflake_at(data, "/message/id"),
        }
    }

    /// The channel pressed in: `channel_id`, or the `channel` object's id
    pub fn channel(&self) -> Option<&String> {
        self.channel_id.as_ref().or(self.other_channel_id.as_ref())
    }
}

/// Application, server and channel: for this connection's application,
/// pressed in a server, in the login approvals channel in force now. The
/// checks needing no lookup, in order.
pub fn check_place(
    place: &Place,
    our_app: Option<&str>,
    settings: Option<&Settings>,
) -> Result<(), Refusal> {
    let Some(channel) = settings.and_then(|s| s.login_approvals_channel.as_ref()) else {
        return Err(Refusal::Login(LoginRefusal::Disabled));
    };
    check_place_in(place, our_app, channel)
}

/// Application, server and channel, for a press that belongs in `channel`
/// (also the Cancel buttons, see [`crate::cancels`])
pub fn check_place_in(place: &Place, our_app: Option<&str>, channel: &str) -> Result<(), Refusal> {
    match (place.application_id.as_deref(), our_app) {
        (Some(theirs), Some(ours)) if theirs == ours => {}
        _ => return Err(Refusal::WrongApp),
    }
    if place.guild_id.is_none() {
        return Err(Refusal::NotInGuild);
    }
    // Every channel the interaction names is the one
    let named = [
        place.channel_id.as_ref(),
        place.other_channel_id.as_ref(),
        place.message_channel_id.as_ref(),
    ];
    if place.channel().map(String::as_str) != Some(channel)
        || named.iter().flatten().any(|c| c.as_str() != channel)
    {
        return Err(Refusal::WrongChannel);
    }
    Ok(())
}

/// Whether the press was on the message recorded for the login, in the
/// channel recorded with it.
pub fn check_message(place: &Place, post: Option<&DiscordLoginPost::Model>) -> Result<(), Refusal> {
    match post {
        Some(post)
            if post.message_id.is_some()
                && place.message_id == post.message_id
                && place.channel() == Some(&post.channel_id) =>
        {
            Ok(())
        }
        _ => Err(Refusal::WrongMessage),
    }
}

/// Whether the user logging in is an agent. A user that is gone is not.
async fn is_agent(db: &DatabaseConnection, user_id: UserId) -> Result<bool, sea_orm::DbErr> {
    Ok(User::Entity::find_by_id(user_id)
        .one(db)
        .await?
        .is_some_and(|u| u.is_agent))
}

/// The login side of the policy for a stored question, under the settings
/// in force now (`None`: integration off or invalid, so disabled).
pub fn chat_login(settings: Option<&Settings>, row: &Sar::Model, agent: bool) -> ChatLogin {
    ChatLogin {
        login_approval_enabled: settings.is_some_and(|s| s.login_approvals_channel.is_some()),
        pending: row.status == ApprovalRequestStatus::Pending,
        only_approval_left: row.only_approval_left,
        agent,
    }
}

/// The question the message was posted for, as it stands now: `None` when
/// it is gone or was asked again since (a reopened row is a new question).
pub async fn current_question(
    db: &DatabaseConnection,
    post: &DiscordLoginPost::Model,
) -> Result<Option<Sar::Model>, sea_orm::DbErr> {
    Ok(
        Sar::Entity::find_by_id((post.session_id, ApprovalKind::User, post.target.clone()))
            .one(db)
            .await?
            .filter(|row| row.started == post.started),
    )
}

/// Posts new questions, and shows how posted ones ended.
pub async fn run_once(bot: &Bot, s: &Settings) -> Result<(), sea_orm::DbErr> {
    scan(bot, s).await?;
    deliver_due(bot, s).await?;
    show_results(bot, s).await
}

/// Queues the questions that are ready (pending, nothing else left, not an
/// agent's, asked within the lifetime of a login) for the channel in force
/// now. Nothing while login approvals are switched off.
pub async fn scan(bot: &Bot, s: &Settings) -> Result<(), sea_orm::DbErr> {
    let Some(channel) = &s.login_approvals_channel else {
        return Ok(());
    };
    let now = OffsetDateTime::now_utc();
    let lifetime = Duration::try_from(*warpgate_core::TIMEOUT).unwrap_or(Duration::MINUTE * 10);
    let ready = Sar::Entity::find()
        .filter(Sar::Column::Kind.eq(ApprovalKind::User))
        .filter(Sar::Column::Status.eq(ApprovalRequestStatus::Pending))
        .filter(Sar::Column::OnlyApprovalLeft.eq(true))
        .filter(Sar::Column::Started.gt(now - lifetime))
        .order_by_asc(Sar::Column::Started)
        .limit(SCAN_LIMIT)
        .all(&bot.db)
        .await?;
    for row in ready {
        if is_agent(&bot.db, row.user_id).await? {
            continue;
        }
        DiscordLoginPost::Entity::insert(DiscordLoginPost::ActiveModel {
            id: Set(Uuid::new_v4()),
            session_id: Set(row.session_id),
            target: Set(row.target.clone()),
            started: Set(row.started),
            channel_id: Set(channel.clone()),
            message_id: Set(None),
            created: Set(now),
            next_attempt_at: Set(now),
            attempts: Set(0),
            finished_at: Set(None),
            gave_up_at: Set(None),
        })
        .on_conflict(
            OnConflict::columns([
                DiscordLoginPost::Column::SessionId,
                DiscordLoginPost::Column::Target,
                DiscordLoginPost::Column::Started,
            ])
            .do_nothing()
            .to_owned(),
        )
        .exec_without_returning(&bot.db)
        .await?;
    }
    Ok(())
}

/// A time as the message shows it, in UTC to the second
pub fn shown_time(time: OffsetDateTime) -> String {
    let t = time.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// The security key as the SSH terminal shows it: one character at a time,
/// separated by spaces
fn shown_key(key: &str) -> String {
    let spaced = mask_str(key)
        .chars()
        .take(32)
        .map(String::from)
        .collect::<Vec<_>>()
        .join(" ");
    inline(&spaced, 100)
}

/// How a question stands, for its message
enum Outcome {
    Pending,
    Approved,
    Rejected,
    /// Approved, then the approval was cancelled
    Cancelled,
    /// Cancelled or expired, or gone or asked again since
    Ended,
}

fn outcome(row: Option<&Sar::Model>) -> Outcome {
    match row.map(|r| r.status) {
        Some(ApprovalRequestStatus::Pending) => Outcome::Pending,
        Some(ApprovalRequestStatus::Approved) => Outcome::Approved,
        Some(ApprovalRequestStatus::Rejected) => Outcome::Rejected,
        Some(ApprovalRequestStatus::Cancelled) => Outcome::Cancelled,
        Some(ApprovalRequestStatus::TimedOut | ApprovalRequestStatus::Abandoned) | None => {
            Outcome::Ended
        }
    }
}

/// The message for a posted (or to be posted) question as it stands now:
/// the question with buttons while it is pending, the result once it is
/// not (with an empty list of components, which takes the buttons off when
/// the message is edited). Untrusted text (names, address) is masked, made
/// one line and inert. Returns whether the question is over.
pub async fn compose(
    bot: &Bot,
    l: ChatLanguage,
    post: &DiscordLoginPost::Model,
    row: Option<&Sar::Model>,
) -> Result<(Value, bool), sea_orm::DbErr> {
    let outcome = outcome(row);
    let title = match outcome {
        Outcome::Pending => Msg::LoginPendingTitle,
        Outcome::Approved => Msg::LoginApprovedTitle,
        Outcome::Rejected => Msg::LoginRejectedTitle,
        Outcome::Ended => Msg::LoginEndedTitle,
        Outcome::Cancelled => Msg::LoginCancelledTitle,
    };
    let mut lines = vec![title.text(l).to_string()];
    if let Some(row) = row {
        lines.push(fill(
            Msg::UserLine.text(l),
            &[("user", &shown_text(&row.username, 100))],
        ));
        lines.push(fill(
            Msg::ProtocolLine.text(l),
            &[("protocol", &shown_text(&row.protocol, 32))],
        ));
    }
    if !post.target.is_empty() {
        lines.push(fill(
            Msg::TargetLine.text(l),
            &[("target", &shown_text(&post.target, 100))],
        ));
    }
    if let Some(row) = row {
        let address = row.remote_address.as_deref().map_or_else(
            || Msg::UnknownAddress.text(l).to_string(),
            |a| shown_text(a, 64),
        );
        lines.push(fill(Msg::AddressLine.text(l), &[("address", &address)]));
        if let Some(key) = &row.identification_string {
            lines.push(fill(Msg::KeyLine.text(l), &[("key", &shown_key(key))]));
        }
    }
    lines.push(fill(
        Msg::RequestedAtLine.text(l),
        &[("time", &shown_time(post.started))],
    ));
    match (&outcome, row) {
        (Outcome::Approved | Outcome::Rejected | Outcome::Cancelled, Some(row)) => {
            let by = match row.resolved_by_user_id {
                Some(uid) => User::Entity::find_by_id(uid)
                    .one(&bot.db)
                    .await?
                    .map(|u| shown_text(&u.username, 100)),
                None => None,
            }
            .or_else(|| {
                row.resolved_by_username
                    .as_deref()
                    .map(|u| shown_text(u, 100))
            })
            .unwrap_or_else(|| Msg::UnknownDecider.text(l).into());
            lines.push(fill(Msg::DecidedBy.text(l), &[("by", &by)]));
            if matches!(outcome, Outcome::Cancelled) {
                lines.extend(crate::cancels::cancelled_lines(
                    l,
                    &warpgate_core::approval_cancel::login_approval_state(&bot.db, row).await?,
                ));
            }
        }
        (Outcome::Ended, _) => lines.push(Msg::LoginEndedLine.text(l).into()),
        _ => {}
    }
    let over = !matches!(outcome, Outcome::Pending);
    let components = if over {
        json!([])
    } else {
        lines.push(Msg::LoginHint.text(l).into());
        json!([{
            "type": 1,
            "components": [
                {"type": 2, "style": 3, "label": Msg::ApproveButton.text(l), "custom_id": login_custom_id(LoginAction::Approve, post.id)},
                {"type": 2, "style": 4, "label": Msg::RejectButton.text(l), "custom_id": login_custom_id(LoginAction::Reject, post.id)},
            ]
        }])
    };
    Ok((
        json!({
            "content": message(&lines),
            // Nothing pings, whatever the text says
            "allowed_mentions": {"parse": []},
            // SUPPRESS_EMBEDS: no link previews
            "flags": 4,
            "components": components,
        }),
        over,
    ))
}

async fn finish(bot: &Bot, id: Uuid) -> Result<(), sea_orm::DbErr> {
    DiscordLoginPost::Entity::update_many()
        .col_expr(
            DiscordLoginPost::Column::FinishedAt,
            Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(DiscordLoginPost::Column::Id.eq(id))
        .exec(&bot.db)
        .await?;
    Ok(())
}

/// Ends a message whose posting or update is not tried again (a permanent
/// error, or too many attempts), recorded as given up
async fn give_up(bot: &Bot, id: Uuid) -> Result<(), sea_orm::DbErr> {
    error!("Gave up on a Discord message of a login approval; it is not retried");
    let now = OffsetDateTime::now_utc();
    DiscordLoginPost::Entity::update_many()
        .col_expr(DiscordLoginPost::Column::FinishedAt, Expr::value(now))
        .col_expr(DiscordLoginPost::Column::GaveUpAt, Expr::value(now))
        .filter(DiscordLoginPost::Column::Id.eq(id))
        .exec(&bot.db)
        .await?;
    Ok(())
}

/// Whether Discord will refuse the same call again: a retry cannot help.
fn is_permanent(e: &crate::http::HttpError) -> bool {
    matches!(e, crate::http::HttpError::Refused(status) if status.is_client_error())
}

/// Posts the queued questions that are due, each only if it is still ready
/// and login approvals still go to the same channel.
pub async fn deliver_due(bot: &Bot, s: &Settings) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    let due = DiscordLoginPost::Entity::find()
        .filter(DiscordLoginPost::Column::MessageId.is_null())
        .filter(DiscordLoginPost::Column::FinishedAt.is_null())
        .filter(DiscordLoginPost::Column::NextAttemptAt.lte(now))
        .order_by_asc(DiscordLoginPost::Column::NextAttemptAt)
        .limit(BATCH)
        .all(&bot.db)
        .await?;
    for item in due {
        // Claim the row; the claim also schedules its retry. The attempt
        // count is the row's version.
        let retry_at = now + Duration::seconds(10 * 2i64.pow(item.attempts.clamp(0, 8) as u32));
        let claim = DiscordLoginPost::Entity::update_many()
            .col_expr(
                DiscordLoginPost::Column::NextAttemptAt,
                Expr::value(retry_at),
            )
            .col_expr(
                DiscordLoginPost::Column::Attempts,
                Expr::value(item.attempts + 1),
            )
            .filter(DiscordLoginPost::Column::Id.eq(item.id))
            .filter(DiscordLoginPost::Column::MessageId.is_null())
            .filter(DiscordLoginPost::Column::Attempts.eq(item.attempts))
            .exec(&bot.db)
            .await?;
        if claim.rows_affected != 1 {
            continue;
        }
        let same_place = s.login_approvals_channel.as_ref() == Some(&item.channel_id);
        let row = current_question(&bot.db, &item).await?;
        let ready = match &row {
            Some(row) => {
                let agent = is_agent(&bot.db, row.user_id).await?;
                check_login_request(chat_login(Some(s), row, agent)).is_ok()
            }
            None => false,
        };
        if !same_place || !ready {
            finish(bot, item.id).await?;
            continue;
        }
        let (body, _) = compose(bot, s.language, &item, row.as_ref()).await?;
        match bot.http.create_message(&item.channel_id, &body).await {
            Ok(message_id) => {
                DiscordLoginPost::Entity::update_many()
                    .col_expr(DiscordLoginPost::Column::MessageId, Expr::value(message_id))
                    .filter(DiscordLoginPost::Column::Id.eq(item.id))
                    .exec(&bot.db)
                    .await?;
            }
            Err(e) => {
                warn!(error = %e, "Discord post of a login approval will be retried");
                if is_permanent(&e) || item.attempts + 1 >= MAX_ATTEMPTS {
                    give_up(bot, item.id).await?;
                }
            }
        }
    }
    Ok(())
}

/// Rewrites posted messages whose question is over (decided anywhere,
/// cancelled, expired, gone): the result, and no buttons.
pub async fn show_results(bot: &Bot, s: &Settings) -> Result<(), sea_orm::DbErr> {
    let open = DiscordLoginPost::Entity::find()
        .filter(DiscordLoginPost::Column::MessageId.is_not_null())
        .filter(DiscordLoginPost::Column::FinishedAt.is_null())
        .order_by_asc(DiscordLoginPost::Column::Created)
        .limit(SCAN_LIMIT)
        .all(&bot.db)
        .await?;
    for post in open {
        let Some(message_id) = post.message_id.clone() else {
            continue;
        };
        let row = current_question(&bot.db, &post).await?;
        let (body, over) = compose(bot, s.language, &post, row.as_ref()).await?;
        if !over {
            continue;
        }
        match bot
            .http
            .edit_message(&post.channel_id, &message_id, &body)
            .await
        {
            Ok(()) => {
                finish(bot, post.id).await?;
                // Posted only if it was approved and can be cancelled
                if let Err(e) =
                    crate::cancels::queue(&bot.db, crate::cancels::Approval::Login(post.id)).await
                {
                    warn!(error = %e, "Could not queue the Cancel reply under a Discord login message");
                }
                bot.wake.notify_one();
            }
            Err(e) if is_permanent(&e) => {
                warn!(error = %e, "Could not show the result on a Discord login message; giving up");
                give_up(bot, post.id).await?;
            }
            Err(e) => {
                warn!(error = %e, "Could not show the result on a Discord login message; will retry");
            }
        }
    }
    Ok(())
}

/// Handles a press of a login's button (already acknowledged), see the
/// module documentation. Every refusal is logged as an audit event and
/// answered to the presser only.
pub async fn decide(
    bot: &Bot,
    data: &Value,
    settings: Option<&Settings>,
    action: LoginAction,
    post_id: Uuid,
) -> Result<String, WarpgateError> {
    let l = settings.map_or(ChatLanguage::En, |s| s.language);
    let place = Place::of(data);
    let discord_user_id = crate::interactions::clicker_id(data);
    let refuse = |refusal: Refusal, session_id: Option<UserSessionId>, user_id: Option<UserId>| {
        AuditEvent::ChatLoginDecisionRefused {
            post_id: Some(post_id),
            session_id,
            discord_guild_id: place.guild_id.clone(),
            discord_user_id: discord_user_id.clone(),
            user_id,
            reason: refusal.code().into(),
        }
        .emit();
        Ok(fill(
            Msg::NotDone.text(l),
            &[("reason", refusal.message().text(l))],
        ))
    };
    let our_app = bot.application_id.read().await.clone();
    if let Err(refusal) = check_place(&place, our_app.as_deref(), settings) {
        return refuse(refusal, None, None);
    }
    let post = DiscordLoginPost::Entity::find_by_id(post_id)
        .one(&bot.db)
        .await?;
    if let Err(refusal) = check_message(&place, post.as_ref()) {
        return refuse(refusal, post.as_ref().map(|p| p.session_id), None);
    }
    let Some(post) = post else {
        return refuse(Refusal::WrongMessage, None, None);
    };
    let session_id = Some(post.session_id);
    let Some(row) = current_question(&bot.db, &post).await? else {
        return refuse(Refusal::NoSuchLogin, session_id, None);
    };
    let (Some(guild_id), Some(presser)) = (place.guild_id.clone(), discord_user_id.clone()) else {
        return refuse(Refusal::UnknownPresser, session_id, None);
    };
    let link = DiscordUserLink::Entity::find()
        .filter(DiscordUserLink::Column::DiscordUserId.eq(presser.clone()))
        // A disabled account presses like an unlinked one
        .filter(DiscordUserLink::Column::UserId.in_subquery(User::Entity::enabled_ids()))
        .one(&bot.db)
        .await?;
    let approver = match &link {
        Some(link) => ChatLoginDecider {
            linked: true,
            may_approve_sessions: user_admin_permission_set(&bot.db, link.user_id)
                .await?
                .contains(AdminPermission::ApproveSessions),
        },
        None => ChatLoginDecider {
            linked: false,
            may_approve_sessions: false,
        },
    };
    let user_id = link.as_ref().map(|l| l.user_id);
    let agent = is_agent(&bot.db, row.user_id).await?;
    // The configuration in force at the moment of the press, not at start
    if let Err(refusal) = check_login_decision(chat_login(settings, &row, agent), approver) {
        return refuse(Refusal::Login(refusal), session_id, user_id);
    }
    let Some(user_id) = user_id else {
        return refuse(
            Refusal::Login(LoginRefusal::UnlinkedDecider),
            session_id,
            None,
        );
    };
    let username = User::Entity::find_by_id(user_id)
        .one(&bot.db)
        .await?
        .map(|u| u.username);
    let decision = match action {
        // This one connection only: remembering is not offered here
        LoginAction::Approve => ApprovalDecision::Approved(ApprovalScope::Once),
        LoginAction::Reject => ApprovalDecision::Rejected,
    };
    let actor = ApprovalActor { username, user_id };
    if !record_decision_on_row(&bot.db, &row, decision, actor).await? {
        // Decided, cancelled or expired in the meantime
        return refuse(
            Refusal::Login(LoginRefusal::NotPending),
            session_id,
            Some(user_id),
        );
    }
    let approved = action == LoginAction::Approve;
    AuditEvent::ChatLoginDecision {
        session_id: row.session_id,
        login_user_id: row.user_id,
        approved,
        discord_guild_id: guild_id,
        discord_user_id: presser,
        user_id,
    }
    .emit();
    // Delivered as a decision in the browser is: announced, and applied at
    // once when the login is held on this node (otherwise its node's sweep
    // picks it up)
    if let Some(services) = &bot.services {
        services
            .cluster
            .notify_global(ClusterNotification::SessionApprovalsChanged);
        if let Err(error) = services.apply_recorded_user_decision(&row.session_id).await {
            warn!(%error, session_id = %row.session_id, "Failed to deliver a login decision made in Discord");
        }
    }
    // Show the result on the message now rather than at the next scan
    bot.wake.notify_one();
    Ok(if approved {
        Msg::LoginApproved
    } else {
        Msg::LoginRejected
    }
    .text(l)
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_ids() {
        let id = Uuid::parse_str("0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b").unwrap();
        for action in [LoginAction::Approve, LoginAction::Reject] {
            let custom_id = login_custom_id(action, id);
            assert!(custom_id.len() <= 100);
            assert_eq!(parse_login_custom_id(&custom_id), Some((action, id)));
            // A login button is not a ticket button
            assert_eq!(crate::interactions::parse_custom_id(&custom_id), None);
        }
        for bad in [
            format!(
                "wg:login:approve:{}",
                id.hyphenated().to_string().to_uppercase()
            ),
            format!("wg:login:approve:{}", id.simple()),
            format!("wg:login:deny:{id}"),
            format!("wg:login:approve:{id}:x"),
            format!("wg:approve:{id}"),
            "wg:login:approve:".to_string(),
            String::new(),
        ] {
            assert_eq!(parse_login_custom_id(&bad), None, "{bad}");
        }
    }

    fn settings(channel: Option<&str>) -> Settings {
        let mut config = warpgate_common::DiscordConfig::default();
        config.enabled = true;
        config.channels.approvals = Some("100".into());
        config.channels.login_approvals = channel.map(String::from);
        config.posts.login_approvals = Some(channel.is_some());
        Settings::from_config(&config, None).unwrap()
    }

    fn place() -> Place {
        Place {
            application_id: Some("777".into()),
            guild_id: Some("900".into()),
            channel_id: Some("400".into()),
            other_channel_id: Some("400".into()),
            message_channel_id: Some("400".into()),
            message_id: Some("5001".into()),
        }
    }

    #[test]
    fn place_checks() {
        let s = settings(Some("400"));
        assert_eq!(check_place(&place(), Some("777"), Some(&s)), Ok(()));
        // Switched off, or the integration off or invalid
        assert_eq!(
            check_place(&place(), Some("777"), Some(&settings(None))),
            Err(Refusal::Login(LoginRefusal::Disabled))
        );
        assert_eq!(
            check_place(&place(), Some("777"), None),
            Err(Refusal::Login(LoginRefusal::Disabled))
        );
        // Another application, or READY has not named ours yet
        let other_app = Place {
            application_id: Some("778".into()),
            ..place()
        };
        assert_eq!(
            check_place(&other_app, Some("777"), Some(&s)),
            Err(Refusal::WrongApp)
        );
        let no_app = Place {
            application_id: None,
            ..place()
        };
        assert_eq!(
            check_place(&no_app, Some("777"), Some(&s)),
            Err(Refusal::WrongApp)
        );
        assert_eq!(
            check_place(&place(), None, Some(&s)),
            Err(Refusal::WrongApp)
        );
        // A direct message
        let dm = Place {
            guild_id: None,
            ..place()
        };
        assert_eq!(
            check_place(&dm, Some("777"), Some(&s)),
            Err(Refusal::NotInGuild)
        );
        // Another channel, however it is named
        for other in [
            Place {
                channel_id: Some("100".into()),
                ..place()
            },
            Place {
                channel_id: None,
                other_channel_id: None,
                ..place()
            },
            Place {
                other_channel_id: Some("100".into()),
                ..place()
            },
            Place {
                message_channel_id: Some("100".into()),
                ..place()
            },
        ] {
            assert_eq!(
                check_place(&other, Some("777"), Some(&s)),
                Err(Refusal::WrongChannel),
                "{other:?}"
            );
        }
        // The fields the interaction leaves out are not needed
        let lean = Place {
            other_channel_id: None,
            message_channel_id: None,
            ..place()
        };
        assert_eq!(check_place(&lean, Some("777"), Some(&s)), Ok(()));
        let object_only = Place {
            channel_id: None,
            message_channel_id: None,
            ..place()
        };
        assert_eq!(check_place(&object_only, Some("777"), Some(&s)), Ok(()));
        // The approvals channel works when login approvals go there
        let shared = settings(Some("100"));
        let there = Place {
            channel_id: Some("100".into()),
            other_channel_id: None,
            message_channel_id: None,
            ..place()
        };
        assert_eq!(check_place(&there, Some("777"), Some(&shared)), Ok(()));
    }

    #[test]
    fn message_checks() {
        let now = OffsetDateTime::now_utc();
        let post = DiscordLoginPost::Model {
            id: Uuid::new_v4(),
            session_id: UserSessionId(Uuid::new_v4()),
            target: String::new(),
            started: now,
            channel_id: "400".into(),
            message_id: Some("5001".into()),
            created: now,
            next_attempt_at: now,
            attempts: 1,
            finished_at: None,
            gave_up_at: None,
        };
        assert_eq!(check_message(&place(), Some(&post)), Ok(()));
        assert_eq!(check_message(&place(), None), Err(Refusal::WrongMessage));
        let other = Place {
            message_id: Some("5002".into()),
            ..place()
        };
        assert_eq!(
            check_message(&other, Some(&post)),
            Err(Refusal::WrongMessage)
        );
        let none = Place {
            message_id: None,
            ..place()
        };
        assert_eq!(
            check_message(&none, Some(&post)),
            Err(Refusal::WrongMessage)
        );
        // Recorded in another channel (the channel was changed since)
        let moved = DiscordLoginPost::Model {
            channel_id: "401".into(),
            ..post.clone()
        };
        assert_eq!(
            check_message(&place(), Some(&moved)),
            Err(Refusal::WrongMessage)
        );
        // Not posted yet
        let unposted = DiscordLoginPost::Model {
            message_id: None,
            ..post
        };
        assert_eq!(
            check_message(&none, Some(&unposted)),
            Err(Refusal::WrongMessage)
        );
    }

    #[test]
    fn keys_and_times_as_shown() {
        assert_eq!(shown_key("AB12"), "A B 1 2");
        let t = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        assert_eq!(shown_time(t), "2023-11-14 22:13:20 UTC");
    }
}
