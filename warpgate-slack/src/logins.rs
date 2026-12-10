//! Login approvals. A login can ask for a browser approval (the
//! `WebUserApproval` credential, for example the security key an SSH
//! terminal shows); Warpgate keeps the question in a
//! `session_approval_requests` row. With login approvals switched on, each
//! such question is posted to the login approvals channel once it is the
//! only thing its login still needs (`only_approval_left`: the password, key
//! or other credentials the user's policy asks for were given), with the
//! user, protocol, target, address, security key and time, and Approve and
//! Reject buttons. Agents never use the browser approval; their logins are
//! never posted.
//!
//! The user tells an administrator the key their terminal shows; the
//! administrator compares it and presses a button. A press is checked like
//! a ticket request's (see [`crate::press`]), then with
//! `check_login_decision`: a linked Slack account whose Warpgate user holds
//! the permission to approve sessions. The decision is recorded through the
//! same function as a decision in the browser, on the very question the
//! message shows and only while it is pending, so two presses decide it
//! once; an approval admits this one connection (`ApprovalScope::Once`).
//!
//! Like ticket requests, each question gets a `slack_login_posts` row
//! (unique per question) that is claimed before posting, so a restart or a
//! second node does not post twice. Once the question is decided (here or
//! in the browser), cancelled or expired, the message is rewritten with the
//! result and without buttons.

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
use warpgate_db_entities::SessionApprovalRequest::{
    self as Sar, ApprovalActor, ApprovalRequestStatus,
};
use warpgate_db_entities::{SlackLoginPost, SlackUserLink, User};

use crate::lang::{self, Msg};
use crate::notify::shown_text;
use crate::press::{
    LoginAction, Press, Refusal, check_login_message, check_login_origin, login_button_value,
};
use crate::text::{fields, plain};
use crate::{Bot, Settings};

const SCAN_LIMIT: u64 = 200;
const BATCH: u64 = 20;
const MAX_ATTEMPTS: i32 = 20;

/// Posts new questions, and shows how posted ones ended.
pub async fn run_once(bot: &Bot, s: &Settings) -> Result<(), sea_orm::DbErr> {
    scan(bot, s).await?;
    deliver_due(bot, s).await?;
    show_results(bot, s).await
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
    post: &SlackLoginPost::Model,
) -> Result<Option<Sar::Model>, sea_orm::DbErr> {
    Ok(
        Sar::Entity::find_by_id((post.session_id, ApprovalKind::User, post.target.clone()))
            .one(db)
            .await?
            .filter(|row| row.started == post.started),
    )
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
        SlackLoginPost::Entity::insert(SlackLoginPost::ActiveModel {
            id: Set(Uuid::new_v4()),
            session_id: Set(row.session_id),
            target: Set(row.target.clone()),
            started: Set(row.started),
            team_id: Set(s.team_id.clone()),
            channel_id: Set(channel.clone()),
            message_ts: Set(None),
            created: Set(now),
            next_attempt_at: Set(now),
            attempts: Set(0),
            finished_at: Set(None),
            gave_up_at: Set(None),
        })
        .on_conflict(
            OnConflict::columns([
                SlackLoginPost::Column::SessionId,
                SlackLoginPost::Column::Target,
                SlackLoginPost::Column::Started,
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
pub(crate) fn shown_time(time: OffsetDateTime) -> String {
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
    let key = shown_text(key, 32);
    key.chars().map(String::from).collect::<Vec<_>>().join(" ")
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
/// not. Untrusted text (names, address) only in `plain_text`, masked and
/// made one line; the fallback text holds none. Returns whether the
/// question is over.
pub async fn compose(
    bot: &Bot,
    l: ChatLanguage,
    post: &SlackLoginPost::Model,
    row: Option<&Sar::Model>,
) -> Result<(Value, bool), sea_orm::DbErr> {
    let outcome = outcome(row);
    let (title, notice) = match outcome {
        Outcome::Pending => (Msg::LoginPendingTitle, Msg::LoginPendingNotice),
        Outcome::Approved => (Msg::LoginApprovedTitle, Msg::LoginApprovedNotice),
        Outcome::Rejected => (Msg::LoginRejectedTitle, Msg::LoginRejectedNotice),
        Outcome::Ended => (Msg::LoginEndedTitle, Msg::LoginEndedNotice),
        Outcome::Cancelled => (Msg::LoginCancelledTitle, Msg::LoginCancelledNotice),
    };
    let mut lines = vec![];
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
            lines.push(fill(Msg::DecidedByLine.text(l), &[("by", &by)]));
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
    let mut blocks = vec![
        json!({"type": "header", "text": plain(title.text(l))}),
        fields(&lines),
    ];
    let over = !matches!(outcome, Outcome::Pending);
    if !over {
        blocks.push(json!({
            "type": "context",
            "elements": [plain(Msg::LoginHint.text(l))],
        }));
        blocks.push(json!({
            "type": "actions",
            "elements": [
                {"type": "button", "style": "primary", "text": plain(Msg::ApproveButton.text(l)),
                 "action_id": LoginAction::Approve.action_id(), "value": login_button_value(LoginAction::Approve, post.id)},
                {"type": "button", "style": "danger", "text": plain(Msg::RejectButton.text(l)),
                 "action_id": LoginAction::Reject.action_id(), "value": login_button_value(LoginAction::Reject, post.id)},
            ],
        }));
    }
    Ok((
        json!({
            // The fallback text (notifications) carries nothing untrusted
            "text": notice.text(l),
            "blocks": blocks,
            "unfurl_links": false,
            "unfurl_media": false,
        }),
        over,
    ))
}

fn insert(body: &mut Value, key: &str, value: Value) {
    if let Some(object) = body.as_object_mut() {
        object.insert(key.into(), value);
    }
}

async fn finish(bot: &Bot, id: Uuid) -> Result<(), sea_orm::DbErr> {
    SlackLoginPost::Entity::update_many()
        .col_expr(
            SlackLoginPost::Column::FinishedAt,
            Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(SlackLoginPost::Column::Id.eq(id))
        .exec(&bot.db)
        .await?;
    Ok(())
}

/// Ends a message whose posting or update is not tried again (a permanent
/// error, or too many attempts), recorded as given up
async fn give_up(bot: &Bot, id: Uuid) -> Result<(), sea_orm::DbErr> {
    error!("Gave up on a Slack message of a login approval; it is not retried");
    let now = OffsetDateTime::now_utc();
    SlackLoginPost::Entity::update_many()
        .col_expr(SlackLoginPost::Column::FinishedAt, Expr::value(now))
        .col_expr(SlackLoginPost::Column::GaveUpAt, Expr::value(now))
        .filter(SlackLoginPost::Column::Id.eq(id))
        .exec(&bot.db)
        .await?;
    Ok(())
}

/// Posts the queued questions that are due, each only if it is still ready
/// and login approvals still go to the same place.
pub async fn deliver_due(bot: &Bot, s: &Settings) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    let due = SlackLoginPost::Entity::find()
        .filter(SlackLoginPost::Column::MessageTs.is_null())
        .filter(SlackLoginPost::Column::FinishedAt.is_null())
        .filter(SlackLoginPost::Column::NextAttemptAt.lte(now))
        .order_by_asc(SlackLoginPost::Column::NextAttemptAt)
        .limit(BATCH)
        .all(&bot.db)
        .await?;
    for item in due {
        // Claim the row; the claim also schedules its retry. The attempt
        // count is the row's version.
        let retry_at = now + Duration::seconds(10 * 2i64.pow(item.attempts.clamp(0, 8) as u32));
        let claim = SlackLoginPost::Entity::update_many()
            .col_expr(SlackLoginPost::Column::NextAttemptAt, Expr::value(retry_at))
            .col_expr(
                SlackLoginPost::Column::Attempts,
                Expr::value(item.attempts + 1),
            )
            .filter(SlackLoginPost::Column::Id.eq(item.id))
            .filter(SlackLoginPost::Column::MessageTs.is_null())
            .filter(SlackLoginPost::Column::Attempts.eq(item.attempts))
            .exec(&bot.db)
            .await?;
        if claim.rows_affected != 1 {
            continue;
        }
        let same_place = s.login_approvals_channel.as_ref() == Some(&item.channel_id)
            && item.team_id == s.team_id;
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
        let (mut body, _) = compose(bot, s.language, &item, row.as_ref()).await?;
        insert(&mut body, "channel", json!(item.channel_id));
        match bot.api.post_message(&body).await {
            Ok(ts) => {
                SlackLoginPost::Entity::update_many()
                    .col_expr(SlackLoginPost::Column::MessageTs, Expr::value(ts))
                    .filter(SlackLoginPost::Column::Id.eq(item.id))
                    .exec(&bot.db)
                    .await?;
            }
            Err(e) => {
                warn!(error = %e, "Slack post of a login approval will be retried");
                if e.is_permanent() || item.attempts + 1 >= MAX_ATTEMPTS {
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
    let open = SlackLoginPost::Entity::find()
        .filter(SlackLoginPost::Column::MessageTs.is_not_null())
        .filter(SlackLoginPost::Column::FinishedAt.is_null())
        .order_by_asc(SlackLoginPost::Column::Created)
        .limit(SCAN_LIMIT)
        .all(&bot.db)
        .await?;
    for post in open {
        let Some(ts) = post.message_ts.clone() else {
            continue;
        };
        let row = current_question(&bot.db, &post).await?;
        let (mut body, over) = compose(bot, s.language, &post, row.as_ref()).await?;
        if !over {
            continue;
        }
        insert(&mut body, "channel", json!(post.channel_id));
        insert(&mut body, "ts", json!(ts));
        match bot.api.update_message(&body).await {
            Ok(()) => {
                finish(bot, post.id).await?;
                // Posted only if it was approved and can be cancelled
                if let Err(e) =
                    crate::cancels::queue(&bot.db, crate::cancels::Approval::Login(post.id)).await
                {
                    warn!(error = %e, "Could not queue the Cancel reply under a Slack login message");
                }
            }
            Err(e) if e.is_permanent() => {
                warn!(error = %e, "Could not show the result on a Slack login message; giving up");
                give_up(bot, post.id).await?;
            }
            Err(e) => {
                warn!(error = %e, "Could not show the result on a Slack login message; will retry");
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
    press: &Press,
    settings: Option<&Settings>,
) -> Result<String, WarpgateError> {
    let l = settings.map_or(ChatLanguage::En, |s| s.language);
    let refuse = |refusal: Refusal,
                  post_id: Option<Uuid>,
                  session_id: Option<UserSessionId>,
                  user_id: Option<UserId>| {
        AuditEvent::SlackLoginDecisionRefused {
            post_id,
            session_id,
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
    let our_app = bot.app_id.read().await.clone();
    let (action, post_id) = match check_login_origin(press, our_app.as_deref(), settings) {
        Ok(button) => button,
        Err(refusal) => return refuse(refusal, press.login_button.map(|b| b.1), None, None),
    };
    let post = SlackLoginPost::Entity::find_by_id(post_id)
        .one(&bot.db)
        .await?;
    if let Err(refusal) = check_login_message(press, post.as_ref()) {
        return refuse(refusal, Some(post_id), None, None);
    }
    let Some(post) = post else {
        return refuse(Refusal::WrongMessage, Some(post_id), None, None);
    };
    let session_id = Some(post.session_id);
    let Some(row) = current_question(&bot.db, &post).await? else {
        return refuse(Refusal::NoSuchLogin, Some(post_id), session_id, None);
    };
    // check_login_origin made sure both are present
    let (Some(team_id), Some(slack_user_id)) = (press.team_id.clone(), press.user_id.clone())
    else {
        return refuse(
            Refusal::Login(LoginRefusal::UnlinkedDecider),
            Some(post_id),
            session_id,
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
    if let Err(refusal) = check_login_decision(chat_login(settings, &row, agent), approver) {
        return refuse(Refusal::Login(refusal), Some(post_id), session_id, user_id);
    }
    let Some(user_id) = user_id else {
        return refuse(
            Refusal::Login(LoginRefusal::UnlinkedDecider),
            Some(post_id),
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
            Some(post_id),
            session_id,
            Some(user_id),
        );
    }
    let approved = action == LoginAction::Approve;
    AuditEvent::SlackLoginDecision {
        session_id: row.session_id,
        login_user_id: row.user_id,
        approved,
        slack_team_id: team_id,
        slack_user_id,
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
            warn!(%error, session_id = %row.session_id, "Failed to deliver a login decision made in Slack");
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
