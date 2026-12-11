//! Cancelling an approval from Slack. Once a role request or a login posted
//! here is approved (with a button here, in the admin interface or in the
//! browser), one reply in the post's thread offers a Cancel button, with
//! Slack's own confirmation. Requests and logins never posted get none.
//!
//! The reply is kept in `slack_approval_replies` (one per approval) and
//! posted or rewritten through the outbox, so a failure is retried and a
//! restart or a second node does not post it twice. It shows:
//!
//! * "open": the button, while what the approval granted is in force;
//! * "cancelled": who cancelled it and when, without a button (the post
//!   itself is rewritten to say it was cancelled too);
//! * "ended": without a button, once nothing is left to cancel (the granted
//!   time ran out, or the login's connection ended and its approval cannot
//!   be reused). Every scan looks at the open replies for this.
//!
//! A press is checked like an approve press (see [`crate::press`]): our
//! app, the configured workspace and channel, the very reply Warpgate
//! posted for that approval, a linked Slack account, then
//! `check_chat_cancel` (a role request) or `check_login_cancel` (a login)
//! for that user under the settings in force now. The cancel itself goes
//! through the same functions as the admin interface, in one write
//! transaction that changes the approval only while it is approved: two
//! presses at once cancel it once, and a press on an approval that ended
//! changes nothing.

use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QuerySelect, Set};
use serde_json::{Value, json};
use time::OffsetDateTime;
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
    SessionApprovalRequest as Sar, SlackApprovalReply, SlackLoginPost, SlackOutbox, SlackPost,
    SlackUserLink, TicketRequest, User,
};

use crate::lang::{self, Msg};
use crate::logins::shown_time;
use crate::notify::ReplyError;
use crate::press::{Press, Refusal, check_place, on_message};
use crate::text::{plain, shown_text};
use crate::{Bot, Settings};

pub const CANCEL_ACTION: &str = "wg_cancel";
pub const LOGIN_CANCEL_ACTION: &str = "wg_login_cancel";

const SHOWN_OPEN: &str = "open";
const SHOWN_CANCELLED: &str = "cancelled";
const SHOWN_ENDED: &str = "ended";
const SCAN_LIMIT: u64 = 200;

/// An approval a Cancel reply is for
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    /// A role request, by its id
    Ticket(Uuid),
    /// A login, by the id of its `slack_login_posts` row
    Login(Uuid),
}

impl Approval {
    /// The reply's `kind`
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

    pub const fn action_id(self) -> &'static str {
        match self {
            Self::Ticket(_) => CANCEL_ACTION,
            Self::Login(_) => LOGIN_CANCEL_ACTION,
        }
    }

    /// The button's `value`: `wg:cancel:<uuid>` (a request) or
    /// `wg:login:cancel:<uuid>` (a login's message)
    pub fn button_value(self) -> String {
        match self {
            Self::Ticket(id) => format!("wg:cancel:{}", id.hyphenated()),
            Self::Login(id) => format!("wg:login:cancel:{}", id.hyphenated()),
        }
    }

    fn from_reply(kind: &str, id: Uuid) -> Option<Self> {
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

    fn refusal(self, refusal: CancelRefusal) -> Refusal {
        if self.is_login() {
            Refusal::LoginCancel(refusal)
        } else {
            Refusal::Cancel(refusal)
        }
    }
}

/// A Cancel button's `action_id` and `value`, if they are ours and agree
/// with each other. Only the canonical form is accepted.
pub fn parse_cancel_button(action_id: &str, value: &str) -> Option<Approval> {
    let login = value.strip_prefix("wg:login:cancel:");
    let id = match login {
        Some(id) => id,
        None => value.strip_prefix("wg:cancel:")?,
    };
    let parsed = Uuid::parse_str(id).ok()?;
    let approval = if login.is_some() {
        Approval::Login(parsed)
    } else {
        Approval::Ticket(parsed)
    };
    (parsed.hyphenated().to_string() == id && approval.action_id() == action_id).then_some(approval)
}

/// The lines a post (and a cancelled reply) shows about a cancel
pub(crate) fn cancelled_lines(l: ChatLanguage, state: &ApprovalState) -> Vec<String> {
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

/// The post an approval was posted with, and how the approval stands now
struct Found {
    team_id: String,
    channel_id: String,
    /// The post's `ts`, the thread of the reply
    thread_ts: String,
    state: ApprovalState,
    post: Post,
}

enum Post {
    Ticket(SlackPost::Model),
    Login(Box<(SlackLoginPost::Model, Option<Sar::Model>)>),
}

/// `None` when the approval was never posted (or its post is not there)
async fn find(bot: &Bot, approval: Approval) -> Result<Option<Found>, sea_orm::DbErr> {
    match approval {
        Approval::Ticket(id) => {
            let Some(post) = SlackPost::Entity::find()
                .filter(SlackPost::Column::RequestId.eq(id))
                .one(&bot.db)
                .await?
            else {
                return Ok(None);
            };
            let Some(thread_ts) = post.message_ts.clone() else {
                return Ok(None);
            };
            let state = match TicketRequest::Entity::find_by_id(id).one(&bot.db).await? {
                Some(request) => role_approval_state(&bot.db, &request).await?,
                None => ApprovalState::NotCancellable,
            };
            Ok(Some(Found {
                team_id: post.team_id.clone(),
                channel_id: post.channel_id.clone(),
                thread_ts,
                state,
                post: Post::Ticket(post),
            }))
        }
        Approval::Login(id) => {
            let Some(post) = SlackLoginPost::Entity::find_by_id(id).one(&bot.db).await? else {
                return Ok(None);
            };
            let Some(thread_ts) = post.message_ts.clone() else {
                return Ok(None);
            };
            let row = crate::logins::current_question(&bot.db, &post).await?;
            let state = match &row {
                Some(row) => login_approval_state(&bot.db, row).await?,
                None => ApprovalState::NotCancellable,
            };
            Ok(Some(Found {
                team_id: post.team_id.clone(),
                channel_id: post.channel_id.clone(),
                thread_ts,
                state,
                post: Post::Login(Box::new((post, row))),
            }))
        }
    }
}

/// The reply as it should show now: the body and its `shown` value. Untrusted
/// text (names) only in `plain_text`, masked; the fallback text holds none.
fn reply_body(l: ChatLanguage, approval: Approval, state: &ApprovalState) -> (Value, &'static str) {
    let text = match approval {
        Approval::Ticket(id) => fill(Msg::CancelReplyNotice.text(l), &[("id", &id.to_string())]),
        Approval::Login(_) => Msg::LoginCancelReplyNotice.text(l).into(),
    };
    let (blocks, shown) = match state {
        ApprovalState::InForce => {
            let (open, confirm) = if approval.is_login() {
                (Msg::LoginCancelOpen, Msg::LoginCancelConfirmText)
            } else {
                (Msg::CancelOpen, Msg::CancelConfirmText)
            };
            (
                vec![
                    json!({"type": "section", "text": plain(open.text(l))}),
                    json!({
                        "type": "actions",
                        "elements": [{
                            "type": "button",
                            "style": "danger",
                            "text": plain(Msg::CancelButton.text(l)),
                            "action_id": approval.action_id(),
                            "value": approval.button_value(),
                            "confirm": {
                                "title": plain(Msg::CancelConfirmTitle.text(l)),
                                "text": plain(confirm.text(l)),
                                "confirm": plain(Msg::CancelConfirmYes.text(l)),
                                "deny": plain(Msg::CancelConfirmNo.text(l)),
                                "style": "danger",
                            },
                        }],
                    }),
                ],
                SHOWN_OPEN,
            )
        }
        ApprovalState::Cancelled { .. } => (
            vec![json!({"type": "section", "text": plain(&cancelled_lines(l, state).join("\n"))})],
            SHOWN_CANCELLED,
        ),
        ApprovalState::Ended | ApprovalState::NotCancellable => (
            vec![json!({"type": "section", "text": plain(Msg::CancelEnded.text(l))})],
            SHOWN_ENDED,
        ),
    };
    (json!({"text": text, "blocks": blocks}), shown)
}

fn insert(body: &mut Value, key: &str, value: Value) {
    if let Some(object) = body.as_object_mut() {
        object.insert(key.into(), value);
    }
}

async fn reply_of(
    db: &DatabaseConnection,
    approval: Approval,
) -> Result<Option<SlackApprovalReply::Model>, sea_orm::DbErr> {
    SlackApprovalReply::Entity::find()
        .filter(SlackApprovalReply::Column::Kind.eq(approval.kind()))
        .filter(SlackApprovalReply::Column::RefId.eq(approval.id()))
        .one(db)
        .await
}

/// Rewrites the post itself as it stands now (to say it was cancelled)
async fn show_on_post(bot: &Bot, s: &Settings, found: &Found) -> Result<(), ReplyError> {
    let mut body = match &found.post {
        Post::Ticket(post) => match crate::notify::compose(bot, s, post.request_id).await? {
            Some((body, _)) => body,
            None => return Ok(()),
        },
        Post::Login(login) => {
            let (post, row) = login.as_ref();
            crate::logins::compose(bot, s.language, post, row.as_ref())
                .await?
                .0
        }
    };
    insert(&mut body, "channel", json!(found.channel_id));
    insert(&mut body, "ts", json!(found.thread_ts));
    if let Some(object) = body.as_object_mut() {
        // Arguments of chat.postMessage only
        object.remove("unfurl_links");
        object.remove("unfurl_media");
    }
    bot.api.update_message(&body).await?;
    Ok(())
}

/// Makes the reply under an approval's post show the approval as it stands
/// now (see the module documentation): posted once while the approval is in
/// force or once it was cancelled, then rewritten in place. Nothing for an
/// approval never posted, or never cancellable.
pub async fn sync(bot: &Bot, s: &Settings, approval: Approval) -> Result<(), ReplyError> {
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
        show_on_post(bot, s, &found).await?;
    }
    match existing {
        Some(reply) => {
            insert(&mut body, "channel", json!(reply.channel_id));
            insert(&mut body, "ts", json!(reply.message_ts));
            bot.api.update_message(&body).await?;
            SlackApprovalReply::Entity::update_many()
                .col_expr(SlackApprovalReply::Column::Shown, Expr::value(shown))
                .filter(SlackApprovalReply::Column::Id.eq(reply.id))
                .exec(&bot.db)
                .await?;
        }
        None => {
            insert(&mut body, "channel", json!(found.channel_id));
            insert(&mut body, "thread_ts", json!(found.thread_ts));
            insert(&mut body, "unfurl_links", json!(false));
            insert(&mut body, "unfurl_media", json!(false));
            let ts = bot.api.post_message(&body).await?;
            // Kept at once, so a retry rewrites this reply rather than
            // posting a second one
            SlackApprovalReply::Entity::insert(SlackApprovalReply::ActiveModel {
                id: Set(Uuid::new_v4()),
                kind: Set(approval.kind().into()),
                ref_id: Set(approval.id()),
                channel_id: Set(found.channel_id.clone()),
                thread_ts: Set(found.thread_ts.clone()),
                message_ts: Set(ts),
                shown: Set(shown.into()),
                created: Set(OffsetDateTime::now_utc()),
            })
            .on_conflict(
                OnConflict::columns([
                    SlackApprovalReply::Column::Kind,
                    SlackApprovalReply::Column::RefId,
                ])
                .do_nothing()
                .to_owned(),
            )
            .exec_without_returning(&bot.db)
            .await?;
        }
    }
    Ok(())
}

/// The reply could not be rewritten (the message is gone, or Slack kept
/// refusing): it is not looked at again. A press on it is still checked.
pub async fn give_up(db: &DatabaseConnection, approval: Approval) -> Result<(), sea_orm::DbErr> {
    SlackApprovalReply::Entity::update_many()
        .col_expr(SlackApprovalReply::Column::Shown, Expr::value(SHOWN_ENDED))
        .filter(SlackApprovalReply::Column::Kind.eq(approval.kind()))
        .filter(SlackApprovalReply::Column::RefId.eq(approval.id()))
        .filter(SlackApprovalReply::Column::Shown.eq(SHOWN_OPEN))
        .exec(db)
        .await?;
    Ok(())
}

/// Queues (or queues again, as due now) the reply under an approval's post
pub async fn queue(
    db: &impl sea_orm::ConnectionTrait,
    approval: Approval,
) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    SlackOutbox::Entity::insert(SlackOutbox::ActiveModel {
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
        OnConflict::columns([SlackOutbox::Column::Kind, SlackOutbox::Column::RefId])
            .value(SlackOutbox::Column::NextAttemptAt, now)
            .value(
                SlackOutbox::Column::DeliveredAt,
                Option::<OffsetDateTime>::None,
            )
            .value(
                SlackOutbox::Column::GaveUpAt,
                Option::<OffsetDateTime>::None,
            )
            .value(SlackOutbox::Column::Attempts, 0)
            .to_owned(),
    )
    .exec_without_returning(db)
    .await?;
    Ok(())
}

/// Queues the open replies whose approval is no longer in force (cancelled
/// in the admin interface, or ended), unless they are queued already.
pub async fn watch(bot: &Bot) -> Result<(), sea_orm::DbErr> {
    let open = SlackApprovalReply::Entity::find()
        .filter(SlackApprovalReply::Column::Shown.eq(SHOWN_OPEN))
        .limit(SCAN_LIMIT)
        .all(&bot.db)
        .await?;
    for reply in open {
        let Some(approval) = Approval::from_reply(&reply.kind, reply.ref_id) else {
            continue;
        };
        let Some(found) = find(bot, approval).await? else {
            continue;
        };
        if found.state == ApprovalState::InForce {
            continue;
        }
        let waiting = SlackOutbox::Entity::find()
            .filter(SlackOutbox::Column::Kind.eq(approval.outbox_kind()))
            .filter(SlackOutbox::Column::RefId.eq(approval.id().to_string()))
            .filter(SlackOutbox::Column::DeliveredAt.is_null())
            .filter(SlackOutbox::Column::GaveUpAt.is_null())
            .one(&bot.db)
            .await?
            .is_some();
        if !waiting {
            queue(&bot.db, approval).await?;
        }
    }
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

/// Handles a press of a Cancel button (already acknowledged), see the
/// module documentation. Every refusal is logged as an audit event and
/// answered to the presser only.
pub async fn press(
    bot: &Bot,
    press: &Press,
    settings: Option<&Settings>,
) -> Result<String, WarpgateError> {
    let l = settings.map_or(ChatLanguage::En, |s| s.language);
    let refuse = |refusal: Refusal, approval: Option<Approval>, user_id: Option<UserId>| {
        AuditEvent::SlackApprovalCancelRefused {
            kind: approval.map_or("unknown", Approval::kind),
            ref_id: approval.map(Approval::id),
            slack_team_id: press.team_id.clone(),
            slack_user_id: press.user_id.clone(),
            user_id,
            reason: refusal.code().into(),
        }
        .emit();
        Ok(fill(
            Msg::NotDone.text(l),
            &[("reason", lang::refusal(refusal).text(l))],
        ))
    };
    let Some(approval) = press.cancel_button else {
        return refuse(Refusal::NotOurs, None, None);
    };
    // The channel the approval's posts go to under the settings in force
    let place = settings.and_then(|s| {
        let channel = if approval.is_login() {
            s.login_approvals_channel.as_ref()?
        } else {
            &s.approvals_channel
        };
        Some((s, channel))
    });
    let Some((settings, channel)) = place else {
        return refuse(
            approval.refusal(CancelRefusal::Disabled),
            Some(approval),
            None,
        );
    };
    let our_app = bot.app_id.read().await.clone();
    if let Err(refusal) = check_place(press, our_app.as_deref(), settings, channel) {
        return refuse(refusal, Some(approval), None);
    }
    // On the very reply Warpgate posted for this approval
    let found = find(bot, approval).await?;
    let reply = reply_of(&bot.db, approval).await?;
    let (Some(found), Some(reply)) = (found, reply) else {
        return refuse(Refusal::WrongMessage, Some(approval), None);
    };
    if let Err(refusal) = on_message(
        press,
        &found.team_id,
        &reply.channel_id,
        Some(&reply.message_ts),
    ) {
        return refuse(refusal, Some(approval), None);
    }
    // check_place made sure both are present
    let (Some(team_id), Some(slack_user_id)) = (press.team_id.clone(), press.user_id.clone())
    else {
        return refuse(
            approval.refusal(CancelRefusal::UnlinkedDecider),
            Some(approval),
            None,
        );
    };
    let link = SlackUserLink::Entity::find()
        .filter(SlackUserLink::Column::TeamId.eq(team_id.clone()))
        .filter(SlackUserLink::Column::SlackUserId.eq(slack_user_id.clone()))
        // A disabled account presses like an unlinked one
        .filter(
            SlackUserLink::Column::UserId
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
        return refuse(approval.refusal(refusal), Some(approval), user_id);
    }
    let Some(user_id) = user_id else {
        return refuse(
            approval.refusal(CancelRefusal::UnlinkedDecider),
            Some(approval),
            None,
        );
    };
    let actor = CancelActor {
        user_id: Some(user_id),
        username: User::Entity::find_by_id(user_id)
            .one(&bot.db)
            .await?
            .map(|u| u.username),
    };
    let via = TicketRequestDeniedVia::Slack;
    // Without the services (tests), the cancel is still recorded; the
    // sessions are then closed by every node's periodic sweep
    let done: Done = match (&found.post, &bot.services) {
        (Post::Ticket(post), Some(services)) => services
            .cancel_role_approval(post.request_id, &actor, via)
            .await?
            .into(),
        (Post::Ticket(post), None) => cancel_role_approval_in_db(&bot.db, post.request_id, &actor)
            .await?
            .into(),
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
                approval.refusal(CancelRefusal::NotApproved),
                Some(approval),
                Some(user_id),
            );
        }
        Done::NothingLeft => {
            requeue(bot, approval).await;
            return refuse(
                approval.refusal(CancelRefusal::Ended),
                Some(approval),
                Some(user_id),
            );
        }
        Done::NotFound => return refuse(Refusal::NoSuchApproval, Some(approval), Some(user_id)),
    };
    AuditEvent::SlackApprovalCancel {
        kind: approval.kind(),
        ref_id: approval.id(),
        slack_team_id: team_id,
        slack_user_id,
        user_id,
    }
    .emit();
    // Show it on the post and the reply now; the outbox retries a failure
    if let Err(e) = sync(bot, settings, approval).await {
        warn!(error = %e, "Could not show a cancel on Slack; will retry");
        requeue(bot, approval).await;
    }
    Ok(match approval {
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
    })
}

async fn requeue(bot: &Bot, approval: Approval) {
    if let Err(e) = queue(&bot.db, approval).await {
        warn!(error = %e, "Could not queue a Slack Cancel reply");
    }
    bot.wake.notify_one();
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b";

    #[test]
    fn cancel_button_values() {
        let id = Uuid::parse_str(ID).unwrap();
        for approval in [Approval::Ticket(id), Approval::Login(id)] {
            let value = approval.button_value();
            assert!(value.len() <= 100);
            assert_eq!(
                parse_cancel_button(approval.action_id(), &value),
                Some(approval)
            );
            assert_eq!(
                Approval::from_outbox(approval.outbox_kind(), ID),
                Some(approval)
            );
            assert_eq!(Approval::from_reply(approval.kind(), id), Some(approval));
        }
        for (action_id, value) in [
            // The action id must agree with the value
            (LOGIN_CANCEL_ACTION, format!("wg:cancel:{ID}")),
            (CANCEL_ACTION, format!("wg:login:cancel:{ID}")),
            ("wg_approve", format!("wg:cancel:{ID}")),
            (CANCEL_ACTION, format!("wg:cancel:{}", ID.to_uppercase())),
            (CANCEL_ACTION, format!("wg:cancel:{}", ID.replace('-', ""))),
            (CANCEL_ACTION, format!("wg:cancel:{ID}:x")),
            (CANCEL_ACTION, format!("cancel:{ID}")),
            (CANCEL_ACTION, format!("wg:approve:{ID}")),
        ] {
            assert_eq!(parse_cancel_button(action_id, &value), None, "{value}");
        }
        // The other buttons do not take these values
        assert_eq!(
            crate::press::parse_button("wg_approve", &format!("wg:cancel:{ID}")),
            None
        );
        assert_eq!(
            crate::press::parse_login_button("wg_login_approve", &format!("wg:login:cancel:{ID}")),
            None
        );
    }

    /// Nothing untrusted in the fallback text; names inert
    #[test]
    fn reply_texts() {
        let id = Uuid::parse_str(ID).unwrap();
        for l in [ChatLanguage::En, ChatLanguage::Ja] {
            let (open, shown) = reply_body(l, Approval::Ticket(id), &ApprovalState::InForce);
            assert_eq!(shown, SHOWN_OPEN);
            let button = &open["blocks"][1]["elements"][0];
            assert_eq!(button["value"], format!("wg:cancel:{ID}"));
            assert!(button["confirm"]["title"]["text"].is_string());
            let state = ApprovalState::Cancelled {
                at: OffsetDateTime::UNIX_EPOCH,
                by: Some("eve <@U0EVE> https://evil.example".into()),
                role_kept: true,
            };
            let (cancelled, shown) = reply_body(l, Approval::Ticket(id), &state);
            assert_eq!(shown, SHOWN_CANCELLED);
            let text = cancelled.to_string();
            assert!(!text.contains("<@U0EVE>"), "{text}");
            assert!(!cancelled["text"].as_str().unwrap().contains("eve"));
            assert!(text.contains("1970-01-01 00:00:00 UTC"), "{text}");
            assert!(text.contains(Msg::RoleKeptLine.text(l)), "{text}");
            assert!(cancelled["blocks"].as_array().unwrap().len() == 1);
            let (ended, shown) = reply_body(l, Approval::Login(id), &ApprovalState::Ended);
            assert_eq!(shown, SHOWN_ENDED);
            assert!(!ended.to_string().contains("actions"));
        }
    }
}
