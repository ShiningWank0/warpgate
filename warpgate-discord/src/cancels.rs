//! Cancelling an approval from Discord. Once a role request or a login
//! posted here is approved (with a button here, in the admin interface, in
//! Slack or in the browser), one reply offers a Cancel approval button: under
//! the request's decision message (the message that says it was approved),
//! or under the login's message. Approvals without such a message (never
//! posted, or its decision message could not be posted) get none.
//!
//! The reply is kept in `discord_approval_replies` (one per approval) and
//! posted or rewritten through the outbox, so a failure is retried and a
//! restart or a second node does not post it twice. It shows:
//!
//! * "open": the button, while what the approval granted is in force;
//! * "cancelled": who cancelled it and when, without a button (the decision
//!   message, or the login's message, is rewritten to say it was cancelled
//!   too);
//! * "ended": without a button, once nothing is left to cancel (the granted
//!   time ran out, or the login's connection ended and its approval cannot
//!   be reused). Every scan looks at the open replies for this.
//!
//! Discord has no confirmation dialog for buttons, so a cancel takes two
//! presses. The first press on the reply's button changes nothing: it
//! answers the presser only, with what a cancel does and a second button.
//! That confirmation is recorded in `discord_cancel_confirms`: for that
//! approval, that presser and that confirm message, used once, and only for
//! [`CONFIRM_MINUTES`] minutes. Only the second press cancels.
//!
//! Both presses are checked in full when they arrive: this connection's
//! application, pressed in a server, in the channel the approval's messages
//! go to now (`channels.approvals`, or `channels.login_approvals` for a
//! login), on the very message (the reply, then the confirm message), by a
//! linked Discord account of an enabled user, then `check_chat_cancel` (a
//! role request) or `check_login_cancel` (a login) for that user under the
//! settings in force now. The cancel itself goes through the same functions
//! as the admin interface, which change the approval only while it is
//! approved: two presses at once cancel it once, and a press on an approval
//! that ended changes nothing. Every refusal is logged as an audit event and
//! answered to the presser only.

use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set,
};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tracing::warn;
use uuid::Uuid;
use warpgate_common::chat_approval_policy::{
    CancelRefusal, ChatCancel, ChatDecider, ChatLoginDecider, check_chat_cancel, check_login_cancel,
};
use warpgate_common::chat_text::fill;
use warpgate_common::{AdminPermission, ChatLanguage, UserId, WarpgateError};
use warpgate_core::admin_permissions::user_admin_permission_set;
use warpgate_core::approval_cancel::{
    ApprovalState, CancelActor, CancelOutcome, cancel_login_approval_in_db,
    cancel_role_approval_in_db, login_approval_state, role_approval_state,
};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::TicketRequest::TicketRequestDeniedVia;
use warpgate_db_entities::{
    DiscordApprovalReply, DiscordCancelConfirm, DiscordLoginPost, DiscordOutbox, DiscordPost,
    DiscordUserLink, SessionApprovalRequest as Sar, TicketRequest, User,
};

use crate::http::HttpError;
use crate::interactions::clicker_id;
use crate::lang::{self, Msg};
use crate::logins::{Place, check_place_in, shown_time};
use crate::notify::{DeliverError, KIND_DECISION};
use crate::text::{message, shown_text};
use crate::{Bot, Settings};

const SHOWN_OPEN: &str = "open";
const SHOWN_CANCELLED: &str = "cancelled";
const SHOWN_ENDED: &str = "ended";
const SCAN_LIMIT: u64 = 200;
/// EPHEMERAL: shown to the presser only
const EPHEMERAL: u64 = 1 << 6;

/// How long a confirmation stays usable. Long enough to read what a cancel
/// does and press again; short enough that a confirmation left on screen
/// does not act much later. Every press is checked in full again anyway.
pub const CONFIRM_MINUTES: i64 = 2;

/// An approval a Cancel reply is for
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    /// A role request, by its id
    Ticket(Uuid),
    /// A login, by the id of its `discord_login_posts` row
    Login(Uuid),
}

impl Approval {
    /// The reply's (and a confirmation's) `kind`
    const fn kind(self) -> &'static str {
        match self {
            Self::Ticket(_) => "ticket",
            Self::Login(_) => "login",
        }
    }

    const fn outbox_kind(self) -> &'static str {
        match self {
            Self::Ticket(_) => "approval_cancel_ticket",
            Self::Login(_) => "approval_cancel_login",
        }
    }

    const fn id(self) -> Uuid {
        match self {
            Self::Ticket(id) | Self::Login(id) => id,
        }
    }

    const fn is_login(self) -> bool {
        matches!(self, Self::Login(_))
    }

    /// The Cancel button's `custom_id`: `wg:cancel:<uuid>` (a request) or
    /// `wg:login:cancel:<uuid>` (a login's message). At most 52 characters.
    pub fn custom_id(self) -> String {
        match self {
            Self::Ticket(id) => format!("wg:cancel:{}", id.hyphenated()),
            Self::Login(id) => format!("wg:login:cancel:{}", id.hyphenated()),
        }
    }

    fn from_kind(kind: &str, id: Uuid) -> Option<Self> {
        [Self::Ticket(id), Self::Login(id)]
            .into_iter()
            .find(|a| a.kind() == kind)
    }

    /// The approval an outbox row is for, if it is one of these
    pub fn from_outbox(kind: &str, ref_id: &str) -> Option<Self> {
        let id = Uuid::parse_str(ref_id).ok()?;
        [Self::Ticket(id), Self::Login(id)]
            .into_iter()
            .find(|a| a.outbox_kind() == kind)
    }
}

/// A button of this module
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Button {
    /// The Cancel approval button on a reply: asks for a confirmation
    Cancel(Approval),
    /// The button of a confirmation, by the confirmation's id
    Confirm(Uuid),
}

/// The confirm button's `custom_id`: `wg:cancel:confirm:<uuid>`
pub fn confirm_custom_id(confirm_id: Uuid) -> String {
    format!("wg:cancel:confirm:{}", confirm_id.hyphenated())
}

/// A `custom_id` of this module, if it is one. Only the canonical form is
/// accepted.
pub fn parse_custom_id(custom_id: &str) -> Option<Button> {
    let canonical = |id: &str| {
        let parsed = Uuid::parse_str(id).ok()?;
        (parsed.hyphenated().to_string() == id).then_some(parsed)
    };
    if let Some(id) = custom_id.strip_prefix("wg:cancel:confirm:") {
        return canonical(id).map(Button::Confirm);
    }
    if let Some(id) = custom_id.strip_prefix("wg:login:cancel:") {
        return canonical(id).map(|id| Button::Cancel(Approval::Login(id)));
    }
    let id = custom_id.strip_prefix("wg:cancel:")?;
    canonical(id).map(|id| Button::Cancel(Approval::Ticket(id)))
}

/// Why a press of a Cancel or confirm button was not accepted
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not for the application of this connection, or READY has not named
    /// it yet
    WrongApp,
    /// Not pressed in a server, or without a valid server
    NotInGuild,
    WrongChannel,
    WrongMessage,
    UnknownPresser,
    /// The approval, or its message, is gone
    NoSuchApproval,
    /// The confirmation is unknown, used already or lapsed
    ConfirmLapsed,
    /// The confirmation was shown to someone else
    NotYourConfirm,
    Policy(CancelRefusal),
}

impl Refusal {
    /// The reason in the audit log
    pub const fn code(self) -> &'static str {
        match self {
            Self::WrongApp => "wrong_app",
            Self::NotInGuild => "not_in_guild",
            Self::WrongChannel => "wrong_channel",
            Self::WrongMessage => "wrong_message",
            Self::UnknownPresser => "unknown_presser",
            Self::NoSuchApproval => "no_such_approval",
            Self::ConfirmLapsed => "confirm_lapsed",
            Self::NotYourConfirm => "not_your_confirm",
            Self::Policy(r) => match r {
                CancelRefusal::Disabled => "disabled",
                CancelRefusal::NotApproved => "already_cancelled",
                CancelRefusal::Ended => "ended",
                CancelRefusal::UnlinkedDecider => "unlinked",
                CancelRefusal::NoPermission => "no_permission",
            },
        }
    }

    /// The reason shown to the presser
    pub const fn message(self, login: bool) -> Msg {
        match self {
            Self::WrongApp => Msg::RefusedWrongApp,
            Self::NotInGuild => Msg::RefusedNotInGuild,
            Self::WrongChannel => Msg::RefusedCancelWrongChannel,
            Self::WrongMessage => Msg::RefusedCancelWrongMessage,
            Self::UnknownPresser => Msg::RefusedUnknownPresser,
            Self::NoSuchApproval => Msg::RefusedNoSuchApproval,
            Self::ConfirmLapsed => Msg::RefusedConfirmLapsed,
            Self::NotYourConfirm => Msg::RefusedNotYourConfirm,
            Self::Policy(r) => lang::cancel_refusal(r, login),
        }
    }

    const fn of_place(refusal: crate::logins::Refusal) -> Self {
        match refusal {
            crate::logins::Refusal::WrongApp => Self::WrongApp,
            crate::logins::Refusal::NotInGuild => Self::NotInGuild,
            _ => Self::WrongChannel,
        }
    }
}

/// What a press answers: a text, or a confirmation with its button
#[derive(Clone, Debug)]
pub enum Answer {
    Text(String),
    Confirm { body: Value, confirm_id: Uuid },
}

/// The lines a message (and a cancelled reply) shows about a cancel
pub fn cancelled_lines(l: ChatLanguage, state: &ApprovalState) -> Vec<String> {
    let ApprovalState::Cancelled { at, by, role_kept } = state else {
        return vec![];
    };
    let by = by.as_deref().map_or_else(
        || Msg::CancelledByAdmin.text(l).to_string(),
        |u| shown_text(u, 100),
    );
    let mut lines = vec![fill(
        Msg::CancelledLine.text(l),
        &[("by", &by), ("time", &shown_time(*at))],
    )];
    if *role_kept {
        lines.push(Msg::RoleKeptLine.text(l).into());
    }
    lines
}

/// The message an approval was shown with, and how the approval stands now
struct Found {
    /// The channel of the message, and of the reply under it
    channel_id: String,
    /// The message the reply goes under
    reply_to_id: String,
    state: ApprovalState,
    post: Post,
}

enum Post {
    /// A request's decision messages (one, unless a post was retried)
    Ticket(Uuid, Vec<DiscordPost::Model>),
    Login(Box<(DiscordLoginPost::Model, Option<Sar::Model>)>),
}

/// `None` when the approval has no message to reply under
async fn find(bot: &Bot, approval: Approval) -> Result<Option<Found>, sea_orm::DbErr> {
    match approval {
        Approval::Ticket(id) => {
            let decisions = DiscordPost::Entity::find()
                .filter(DiscordPost::Column::Kind.eq(KIND_DECISION))
                .filter(DiscordPost::Column::RefId.eq(id.to_string()))
                .order_by_asc(DiscordPost::Column::Created)
                .all(&bot.db)
                .await?;
            let Some(first) = decisions.first() else {
                return Ok(None);
            };
            let (channel_id, reply_to_id) = (first.channel_id.clone(), first.message_id.clone());
            let state = match TicketRequest::Entity::find_by_id(id).one(&bot.db).await? {
                Some(request) => role_approval_state(&bot.db, &request).await?,
                None => ApprovalState::NotCancellable,
            };
            Ok(Some(Found {
                channel_id,
                reply_to_id,
                state,
                post: Post::Ticket(id, decisions),
            }))
        }
        Approval::Login(id) => {
            let Some(post) = DiscordLoginPost::Entity::find_by_id(id)
                .one(&bot.db)
                .await?
            else {
                return Ok(None);
            };
            let Some(reply_to_id) = post.message_id.clone() else {
                return Ok(None);
            };
            let row = crate::logins::current_question(&bot.db, &post).await?;
            let state = match &row {
                Some(row) => login_approval_state(&bot.db, row).await?,
                None => ApprovalState::NotCancellable,
            };
            Ok(Some(Found {
                channel_id: post.channel_id.clone(),
                reply_to_id,
                state,
                post: Post::Login(Box::new((post, row))),
            }))
        }
    }
}

/// The reply as it should show now: the body and its `shown` value.
/// Untrusted text (names) masked and inert; nothing pings.
fn reply_body(l: ChatLanguage, approval: Approval, state: &ApprovalState) -> (Value, &'static str) {
    let (lines, components, shown) = match state {
        ApprovalState::InForce => {
            let open = if approval.is_login() {
                Msg::LoginCancelOpen
            } else {
                Msg::CancelOpen
            };
            (
                vec![open.text(l).to_string()],
                json!([{
                    "type": 1,
                    "components": [
                        {"type": 2, "style": 4, "label": Msg::CancelButton.text(l), "custom_id": approval.custom_id()},
                    ]
                }]),
                SHOWN_OPEN,
            )
        }
        ApprovalState::Cancelled { .. } => (cancelled_lines(l, state), json!([]), SHOWN_CANCELLED),
        ApprovalState::Ended | ApprovalState::NotCancellable => (
            vec![Msg::CancelEnded.text(l).to_string()],
            json!([]),
            SHOWN_ENDED,
        ),
    };
    (
        json!({
            "content": message(&lines),
            "allowed_mentions": {"parse": [], "replied_user": false},
            // SUPPRESS_EMBEDS: no link previews
            "flags": 4,
            "components": components,
        }),
        shown,
    )
}

fn insert(body: &mut Value, key: &str, value: Value) {
    if let Some(object) = body.as_object_mut() {
        object.insert(key.into(), value);
    }
}

async fn reply_of(
    db: &DatabaseConnection,
    approval: Approval,
) -> Result<Option<DiscordApprovalReply::Model>, sea_orm::DbErr> {
    DiscordApprovalReply::Entity::find()
        .filter(DiscordApprovalReply::Column::Kind.eq(approval.kind()))
        .filter(DiscordApprovalReply::Column::RefId.eq(approval.id()))
        .one(db)
        .await
}

/// Rewrites the message that shows the approval's result as it stands now
/// (to say it was cancelled): a request's decision message, or the login's
/// message. A request's message itself is not touched.
async fn show_on_message(bot: &Bot, s: &Settings, found: &Found) -> Result<(), DeliverError> {
    match &found.post {
        Post::Ticket(id, decisions) => {
            let Some(post) = crate::notify::compose(bot, s, KIND_DECISION, &id.to_string()).await?
            else {
                return Ok(());
            };
            for decision in decisions {
                bot.http
                    .edit_message(&decision.channel_id, &decision.message_id, &post.body)
                    .await?;
            }
        }
        Post::Login(login) => {
            let (post, row) = login.as_ref();
            let (body, _) = crate::logins::compose(bot, s.language, post, row.as_ref()).await?;
            bot.http
                .edit_message(&found.channel_id, &found.reply_to_id, &body)
                .await?;
        }
    }
    Ok(())
}

/// Makes the reply under an approval's message show the approval as it
/// stands now (see the module documentation): posted once while the
/// approval is in force or once it was cancelled, then rewritten in place.
/// Nothing for an approval without a message, or never cancellable.
pub async fn sync(bot: &Bot, s: &Settings, approval: Approval) -> Result<(), DeliverError> {
    let Some(found) = find(bot, approval).await? else {
        return Ok(());
    };
    let existing = reply_of(&bot.db, approval).await?;
    if existing.is_none()
        && matches!(
            found.state,
            ApprovalState::Ended | ApprovalState::NotCancellable
        )
    {
        return Ok(());
    }
    let (mut body, shown) = reply_body(s.language, approval, &found.state);
    if existing.as_ref().is_some_and(|r| r.shown == shown) {
        return Ok(());
    }
    if shown == SHOWN_CANCELLED {
        show_on_message(bot, s, &found).await?;
    }
    if let Some(reply) = existing {
        bot.http
            .edit_message(&reply.channel_id, &reply.message_id, &body)
            .await?;
        DiscordApprovalReply::Entity::update_many()
            .col_expr(DiscordApprovalReply::Column::Shown, Expr::value(shown))
            .filter(DiscordApprovalReply::Column::Id.eq(reply.id))
            .exec(&bot.db)
            .await?;
    } else {
        // A reply in the channel, never in a thread; it pings nobody,
        // not even the author of the message replied to
        insert(
            &mut body,
            "message_reference",
            json!({"message_id": found.reply_to_id}),
        );
        let message_id = bot.http.create_message(&found.channel_id, &body).await?;
        // Kept at once, so a retry rewrites this reply rather than
        // posting a second one
        DiscordApprovalReply::Entity::insert(DiscordApprovalReply::ActiveModel {
            id: Set(Uuid::new_v4()),
            kind: Set(approval.kind().into()),
            ref_id: Set(approval.id()),
            channel_id: Set(found.channel_id.clone()),
            reply_to_id: Set(found.reply_to_id.clone()),
            message_id: Set(message_id),
            shown: Set(shown.into()),
            created: Set(OffsetDateTime::now_utc()),
        })
        .on_conflict(
            OnConflict::columns([
                DiscordApprovalReply::Column::Kind,
                DiscordApprovalReply::Column::RefId,
            ])
            .do_nothing()
            .to_owned(),
        )
        .exec_without_returning(&bot.db)
        .await?;
    }
    Ok(())
}

/// Whether Discord will refuse the same call again: a retry cannot help.
pub fn is_permanent(e: &DeliverError) -> bool {
    matches!(e, DeliverError::Http(HttpError::Refused(status)) if status.is_client_error())
}

/// The reply could not be rewritten (the message is gone, or Discord kept
/// refusing): it is not looked at again. A press on it is still checked.
pub async fn give_up(db: &DatabaseConnection, approval: Approval) -> Result<(), sea_orm::DbErr> {
    DiscordApprovalReply::Entity::update_many()
        .col_expr(
            DiscordApprovalReply::Column::Shown,
            Expr::value(SHOWN_ENDED),
        )
        .filter(DiscordApprovalReply::Column::Kind.eq(approval.kind()))
        .filter(DiscordApprovalReply::Column::RefId.eq(approval.id()))
        .filter(DiscordApprovalReply::Column::Shown.eq(SHOWN_OPEN))
        .exec(db)
        .await?;
    Ok(())
}

/// Queues (or queues again, as due now) the reply under an approval's
/// message
pub async fn queue(
    db: &impl sea_orm::ConnectionTrait,
    approval: Approval,
) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    DiscordOutbox::Entity::insert(DiscordOutbox::ActiveModel {
        id: Set(Uuid::new_v4()),
        kind: Set(approval.outbox_kind().into()),
        ref_id: Set(approval.id().to_string()),
        created: Set(now),
        next_attempt_at: Set(now),
        delivered_at: Set(None),
        gave_up_at: Set(None),
        attempts: Set(0),
        event_at: Set(None),
    })
    .on_conflict(
        OnConflict::columns([DiscordOutbox::Column::Kind, DiscordOutbox::Column::RefId])
            .value(DiscordOutbox::Column::NextAttemptAt, now)
            .value(
                DiscordOutbox::Column::DeliveredAt,
                Option::<OffsetDateTime>::None,
            )
            .value(
                DiscordOutbox::Column::GaveUpAt,
                Option::<OffsetDateTime>::None,
            )
            .value(DiscordOutbox::Column::Attempts, 0)
            .to_owned(),
    )
    .exec_without_returning(db)
    .await?;
    Ok(())
}

/// Queues the open replies whose approval is no longer in force (cancelled
/// elsewhere, or ended), unless they are queued already, and deletes lapsed
/// confirmations.
pub async fn watch(bot: &Bot) -> Result<(), sea_orm::DbErr> {
    delete_lapsed(&bot.db).await?;
    let open = DiscordApprovalReply::Entity::find()
        .filter(DiscordApprovalReply::Column::Shown.eq(SHOWN_OPEN))
        .limit(SCAN_LIMIT)
        .all(&bot.db)
        .await?;
    for reply in open {
        let Some(approval) = Approval::from_kind(&reply.kind, reply.ref_id) else {
            continue;
        };
        let Some(found) = find(bot, approval).await? else {
            continue;
        };
        if found.state == ApprovalState::InForce {
            continue;
        }
        let waiting = DiscordOutbox::Entity::find()
            .filter(DiscordOutbox::Column::Kind.eq(approval.outbox_kind()))
            .filter(DiscordOutbox::Column::RefId.eq(approval.id().to_string()))
            .filter(DiscordOutbox::Column::DeliveredAt.is_null())
            .filter(DiscordOutbox::Column::GaveUpAt.is_null())
            .one(&bot.db)
            .await?
            .is_some();
        if !waiting {
            queue(&bot.db, approval).await?;
        }
    }
    Ok(())
}

async fn delete_lapsed(db: &DatabaseConnection) -> Result<(), sea_orm::DbErr> {
    DiscordCancelConfirm::Entity::delete_many()
        .filter(DiscordCancelConfirm::Column::ExpiresAt.lte(OffsetDateTime::now_utc()))
        .exec(db)
        .await?;
    Ok(())
}

/// Records the confirm message once it is shown: only a press on that very
/// message confirms.
pub async fn confirm_shown(
    db: &DatabaseConnection,
    confirm_id: Uuid,
    message_id: &str,
) -> Result<(), sea_orm::DbErr> {
    DiscordCancelConfirm::Entity::update_many()
        .col_expr(
            DiscordCancelConfirm::Column::MessageId,
            Expr::value(message_id),
        )
        .filter(DiscordCancelConfirm::Column::Id.eq(confirm_id))
        .filter(DiscordCancelConfirm::Column::MessageId.is_null())
        .exec(db)
        .await?;
    Ok(())
}

/// How a cancel went, whatever the approval
enum Done {
    Cancelled { role_kept: bool },
    AlreadyCancelled,
    NothingLeft,
    NotFound,
}

impl<T> From<CancelOutcome<T>> for Done
where
    T: RoleKept,
{
    fn from(outcome: CancelOutcome<T>) -> Self {
        match outcome {
            CancelOutcome::Cancelled(t) => Self::Cancelled {
                role_kept: t.role_kept(),
            },
            CancelOutcome::AlreadyCancelled => Self::AlreadyCancelled,
            CancelOutcome::NothingLeft => Self::NothingLeft,
            CancelOutcome::NotFound => Self::NotFound,
        }
    }
}

trait RoleKept {
    fn role_kept(&self) -> bool;
}

impl RoleKept for warpgate_core::approval_cancel::RoleCancelled {
    fn role_kept(&self) -> bool {
        self.role_kept
    }
}

impl RoleKept for warpgate_core::approval_cancel::LoginCancelled {
    fn role_kept(&self) -> bool {
        false
    }
}

/// The confirmation a first press answers with, to the presser only
fn confirm_body(l: ChatLanguage, approval: Approval, confirm_id: Uuid) -> Value {
    let text = if approval.is_login() {
        Msg::LoginCancelConfirmText
    } else {
        Msg::CancelConfirmText
    };
    let lines = [
        Msg::CancelConfirmTitle.text(l).to_string(),
        text.text(l).to_string(),
        fill(
            Msg::CancelConfirmHint.text(l),
            &[("minutes", &CONFIRM_MINUTES.to_string())],
        ),
    ];
    json!({
        "content": message(&lines),
        "flags": EPHEMERAL,
        "allowed_mentions": {"parse": []},
        "components": [{
            "type": 1,
            "components": [
                {"type": 2, "style": 4, "label": Msg::CancelConfirmYes.text(l), "custom_id": confirm_custom_id(confirm_id)},
            ]
        }],
    })
}

/// Handles a press of a Cancel or confirm button (already acknowledged),
/// see the module documentation.
pub async fn press(
    bot: &Bot,
    data: &Value,
    settings: Option<&Settings>,
    button: Button,
) -> Result<Answer, WarpgateError> {
    let l = settings.map_or(ChatLanguage::En, |s| s.language);
    let place = Place::of(data);
    let presser = clicker_id(data);
    let refuse = |refusal: Refusal, approval: Option<Approval>, user_id: Option<UserId>| {
        AuditEvent::ChatApprovalCancelRefused {
            kind: approval.map_or("unknown", Approval::kind),
            ref_id: approval.map(Approval::id),
            discord_guild_id: place.guild_id.clone(),
            discord_user_id: presser.clone(),
            user_id,
            reason: refusal.code().into(),
        }
        .emit();
        let login = approval.is_some_and(Approval::is_login);
        Ok(Answer::Text(fill(
            Msg::NotDone.text(l),
            &[("reason", refusal.message(login).text(l))],
        )))
    };

    // The approval, and for a confirm press its confirmation
    let (approval, confirm) = match button {
        Button::Cancel(approval) => (approval, None),
        Button::Confirm(confirm_id) => {
            let confirm = DiscordCancelConfirm::Entity::find_by_id(confirm_id)
                .one(&bot.db)
                .await?;
            let Some((confirm, approval)) = confirm.and_then(|c| {
                let approval = Approval::from_kind(&c.kind, c.ref_id)?;
                Some((c, approval))
            }) else {
                return refuse(Refusal::ConfirmLapsed, None, None);
            };
            if confirm.expires_at <= OffsetDateTime::now_utc() {
                delete_lapsed(&bot.db).await?;
                return refuse(Refusal::ConfirmLapsed, Some(approval), None);
            }
            if presser.as_deref() != Some(confirm.discord_user_id.as_str()) {
                return refuse(Refusal::NotYourConfirm, Some(approval), None);
            }
            if confirm.message_id.is_none() || place.message_id != confirm.message_id {
                return refuse(Refusal::WrongMessage, Some(approval), None);
            }
            (approval, Some(confirm))
        }
    };

    // The channel the approval's messages go to under the settings in force
    let in_force = settings.and_then(|s| {
        let channel = if approval.is_login() {
            s.login_approvals_channel.as_ref()?
        } else {
            s.approvals_channel.as_ref()?
        };
        Some((s, channel))
    });
    let Some((settings, channel)) = in_force else {
        return refuse(
            Refusal::Policy(CancelRefusal::Disabled),
            Some(approval),
            None,
        );
    };
    let our_app = bot.application_id.read().await.clone();
    if let Err(refusal) = check_place_in(&place, our_app.as_deref(), channel) {
        return refuse(Refusal::of_place(refusal), Some(approval), None);
    }
    // On the very reply Warpgate posted for this approval (the first
    // press), or in its channel (the confirmation, checked above)
    let found = find(bot, approval).await?;
    let reply = reply_of(&bot.db, approval).await?;
    let (Some(found), Some(reply)) = (found, reply) else {
        return refuse(Refusal::WrongMessage, Some(approval), None);
    };
    let on_reply = confirm.is_some() || place.message_id.as_ref() == Some(&reply.message_id);
    if !on_reply || place.channel() != Some(&reply.channel_id) {
        return refuse(Refusal::WrongMessage, Some(approval), None);
    }
    // check_place_in made sure the server is present
    let (Some(guild_id), Some(discord_user_id)) = (place.guild_id.clone(), presser.clone()) else {
        return refuse(Refusal::UnknownPresser, Some(approval), None);
    };
    let link = DiscordUserLink::Entity::find()
        .filter(DiscordUserLink::Column::DiscordUserId.eq(discord_user_id.clone()))
        // A disabled account presses like an unlinked one
        .filter(
            DiscordUserLink::Column::UserId
                .in_subquery(warpgate_db_entities::User::Entity::enabled_ids()),
        )
        .one(&bot.db)
        .await?;
    let permissions = match &link {
        Some(link) => Some(user_admin_permission_set(&bot.db, link.user_id).await?),
        None => None,
    };
    let user_id = link.as_ref().map(|l| l.user_id);
    let c = ChatCancel {
        chat_enabled: true,
        approved: !matches!(found.state, ApprovalState::Cancelled { .. }),
        in_force: found.state == ApprovalState::InForce,
    };
    let checked = if approval.is_login() {
        check_login_cancel(
            c,
            ChatLoginDecider {
                linked: link.is_some(),
                may_approve_sessions: permissions
                    .is_some_and(|p| p.contains(AdminPermission::ApproveSessions)),
            },
        )
    } else {
        check_chat_cancel(
            c,
            ChatDecider {
                linked: link.is_some(),
                may_manage_requests: permissions
                    .is_some_and(|p| p.contains(AdminPermission::TicketRequestsManage)),
            },
        )
    };
    if let Err(refusal) = checked {
        if matches!(refusal, CancelRefusal::NotApproved | CancelRefusal::Ended) {
            // Show it on the reply now rather than at the next scan
            requeue(bot, approval).await;
        }
        return refuse(Refusal::Policy(refusal), Some(approval), user_id);
    }
    let Some(user_id) = user_id else {
        return refuse(
            Refusal::Policy(CancelRefusal::UnlinkedDecider),
            Some(approval),
            None,
        );
    };

    // The first press: a confirmation for this approval and this presser
    let Some(confirm) = confirm else {
        delete_lapsed(&bot.db).await?;
        let confirm_id = Uuid::new_v4();
        DiscordCancelConfirm::Entity::insert(DiscordCancelConfirm::ActiveModel {
            id: Set(confirm_id),
            kind: Set(approval.kind().into()),
            ref_id: Set(approval.id()),
            discord_user_id: Set(discord_user_id),
            message_id: Set(None),
            expires_at: Set(OffsetDateTime::now_utc() + Duration::minutes(CONFIRM_MINUTES)),
        })
        .exec_without_returning(&bot.db)
        .await?;
        return Ok(Answer::Confirm {
            body: confirm_body(l, approval, confirm_id),
            confirm_id,
        });
    };
    // The confirmation is used once: of two presses at once, one goes on
    let used = DiscordCancelConfirm::Entity::delete_many()
        .filter(DiscordCancelConfirm::Column::Id.eq(confirm.id))
        .filter(DiscordCancelConfirm::Column::ExpiresAt.gt(OffsetDateTime::now_utc()))
        .exec(&bot.db)
        .await?;
    if used.rows_affected != 1 {
        return refuse(Refusal::ConfirmLapsed, Some(approval), Some(user_id));
    }

    let actor = CancelActor {
        user_id: Some(user_id),
        username: User::Entity::find_by_id(user_id)
            .one(&bot.db)
            .await?
            .map(|u| u.username),
    };
    let via = TicketRequestDeniedVia::Discord;
    // Without the services (tests), the cancel is still recorded; the
    // sessions are then closed by every node's periodic sweep
    let done: Done = match (&found.post, &bot.services) {
        (Post::Ticket(request_id, _), Some(services)) => services
            .cancel_role_approval(*request_id, &actor, via)
            .await?
            .into(),
        (Post::Ticket(request_id, _), None) => {
            cancel_role_approval_in_db(&bot.db, *request_id, &actor)
                .await?
                .into()
        }
        (Post::Login(login), services) => match (&login.1, services) {
            (None, _) => Done::NotFound,
            (Some(row), Some(services)) => services
                .cancel_login_approval(row.session_id, &row.target, Some(row.started), &actor, via)
                .await?
                .into(),
            (Some(row), None) => cancel_login_approval_in_db(
                &bot.db,
                row.session_id,
                &row.target,
                Some(row.started),
                &actor,
            )
            .await?
            .into(),
        },
    };
    let role_kept = match done {
        Done::Cancelled { role_kept } => role_kept,
        Done::AlreadyCancelled => {
            requeue(bot, approval).await;
            return refuse(
                Refusal::Policy(CancelRefusal::NotApproved),
                Some(approval),
                Some(user_id),
            );
        }
        Done::NothingLeft => {
            requeue(bot, approval).await;
            return refuse(
                Refusal::Policy(CancelRefusal::Ended),
                Some(approval),
                Some(user_id),
            );
        }
        Done::NotFound => {
            return refuse(Refusal::NoSuchApproval, Some(approval), Some(user_id));
        }
    };
    AuditEvent::ChatApprovalCancel {
        kind: approval.kind(),
        ref_id: approval.id(),
        discord_guild_id: guild_id,
        discord_user_id,
        user_id,
    }
    .emit();
    // Show it on the messages and the reply now; the outbox retries a
    // failure
    if let Err(e) = sync(bot, settings, approval).await {
        warn!(error = %e, "Could not show a cancel on Discord; will retry");
        requeue(bot, approval).await;
    }
    Ok(Answer::Text(match approval {
        Approval::Ticket(id) => fill(
            if role_kept {
                Msg::CancelDoneKept
            } else {
                Msg::CancelDone
            }
            .text(l),
            &[("id", &id.to_string())],
        ),
        Approval::Login(_) => Msg::LoginCancelDone.text(l).into(),
    }))
}

async fn requeue(bot: &Bot, approval: Approval) {
    if let Err(e) = queue(&bot.db, approval).await {
        warn!(error = %e, "Could not queue a Discord Cancel reply");
    }
    bot.wake.notify_one();
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b";

    #[test]
    fn custom_ids() {
        let id = Uuid::parse_str(ID).unwrap();
        for approval in [Approval::Ticket(id), Approval::Login(id)] {
            let custom_id = approval.custom_id();
            assert!(custom_id.len() <= 100);
            assert_eq!(parse_custom_id(&custom_id), Some(Button::Cancel(approval)));
            assert_eq!(
                Approval::from_outbox(approval.outbox_kind(), ID),
                Some(approval)
            );
            assert_eq!(Approval::from_kind(approval.kind(), id), Some(approval));
            // The other buttons do not take these
            assert_eq!(crate::interactions::parse_custom_id(&custom_id), None);
            assert_eq!(crate::logins::parse_login_custom_id(&custom_id), None);
        }
        let confirm = confirm_custom_id(id);
        assert!(confirm.len() <= 100);
        assert_eq!(parse_custom_id(&confirm), Some(Button::Confirm(id)));
        assert_eq!(crate::interactions::parse_custom_id(&confirm), None);
        assert_eq!(crate::logins::parse_login_custom_id(&confirm), None);
        for bad in [
            format!("wg:cancel:{}", ID.to_uppercase()),
            format!("wg:cancel:{}", ID.replace('-', "")),
            format!("wg:cancel:{ID}:x"),
            format!("wg:login:cancel:{ID}:x"),
            format!("wg:cancel:confirm:{}", ID.to_uppercase()),
            format!("wg:cancel:confirm:{ID}:x"),
            format!("cancel:{ID}"),
            format!("wg:approve:{ID}"),
            "wg:cancel:".to_string(),
            "wg:cancel:confirm:".to_string(),
        ] {
            assert_eq!(parse_custom_id(&bad), None, "{bad}");
        }
        // Ticket and login buttons are not these
        assert_eq!(parse_custom_id(&format!("wg:deny:{ID}")), None);
        assert_eq!(parse_custom_id(&format!("wg:login:approve:{ID}")), None);
    }

    /// Names inert, nothing pings, buttons only while open
    #[test]
    fn reply_texts() {
        let id = Uuid::parse_str(ID).unwrap();
        for l in [ChatLanguage::En, ChatLanguage::Ja] {
            let (open, shown) = reply_body(l, Approval::Ticket(id), &ApprovalState::InForce);
            assert_eq!(shown, SHOWN_OPEN);
            let button = &open["components"][0]["components"][0];
            assert_eq!(button["custom_id"], format!("wg:cancel:{ID}"));
            assert_eq!(open["allowed_mentions"]["parse"], json!([]));
            let state = ApprovalState::Cancelled {
                at: OffsetDateTime::UNIX_EPOCH,
                by: Some("eve <@123> @everyone https://evil.example".into()),
                role_kept: true,
            };
            let (cancelled, shown) = reply_body(l, Approval::Ticket(id), &state);
            assert_eq!(shown, SHOWN_CANCELLED);
            let text = cancelled["content"].as_str().unwrap();
            assert!(!text.contains("<@123>"), "{text}");
            assert!(!text.contains("@everyone"), "{text}");
            assert!(!text.contains("https://"), "{text}");
            assert!(text.contains("1970-01-01 00:00:00 UTC"), "{text}");
            assert!(text.contains(Msg::RoleKeptLine.text(l)), "{text}");
            assert_eq!(cancelled["components"], json!([]));
            let (ended, shown) = reply_body(l, Approval::Login(id), &ApprovalState::Ended);
            assert_eq!(shown, SHOWN_ENDED);
            assert_eq!(ended["components"], json!([]));
            let confirm = confirm_body(l, Approval::Login(id), id);
            assert_eq!(confirm["flags"], json!(EPHEMERAL));
            assert_eq!(
                confirm["components"][0]["components"][0]["custom_id"],
                format!("wg:cancel:confirm:{ID}")
            );
            assert!(
                confirm["content"]
                    .as_str()
                    .unwrap()
                    .contains(&CONFIRM_MINUTES.to_string())
            );
        }
    }

    #[test]
    fn refusal_codes() {
        for (refusal, code) in [
            (Refusal::WrongApp, "wrong_app"),
            (Refusal::NotInGuild, "not_in_guild"),
            (Refusal::WrongChannel, "wrong_channel"),
            (Refusal::WrongMessage, "wrong_message"),
            (Refusal::UnknownPresser, "unknown_presser"),
            (Refusal::NoSuchApproval, "no_such_approval"),
            (Refusal::ConfirmLapsed, "confirm_lapsed"),
            (Refusal::NotYourConfirm, "not_your_confirm"),
            (Refusal::Policy(CancelRefusal::Disabled), "disabled"),
            (
                Refusal::Policy(CancelRefusal::NotApproved),
                "already_cancelled",
            ),
            (Refusal::Policy(CancelRefusal::Ended), "ended"),
            (Refusal::Policy(CancelRefusal::UnlinkedDecider), "unlinked"),
            (
                Refusal::Policy(CancelRefusal::NoPermission),
                "no_permission",
            ),
        ] {
            assert_eq!(refusal.code(), code);
        }
    }
}
