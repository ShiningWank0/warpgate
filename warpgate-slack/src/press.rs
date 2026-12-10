//! Approve and Deny buttons of ticket requests (and, through the same checks,
//! the Approve and Reject buttons of logins, see [`crate::logins`]). A press
//! is accepted only if all of these hold at the moment it arrives, checked in
//! this order:
//!
//! 1. it is a `block_actions` payload with exactly one of our buttons, for
//!    the app this connection belongs to (`api_app_id`),
//! 2. from the configured workspace (`team.id`),
//! 3. in the configured channel (`container.channel_id`; for a login button,
//!    the login approvals channel),
//! 4. on the very message Warpgate posted for that request
//!    (`container.message_ts`),
//! 5. by a Slack account an administrator linked to a Warpgate user, and
//! 6. `check_chat_decision` (for a login, `check_login_decision`) passes for
//!    that user and request under the settings in force now.
//!
//! Then the request is decided through the same functions the admin
//! interface uses, which change a request only while it is still pending:
//! two presses at once decide it once. Every refusal is logged as an audit
//! event and answered to the presser only.
//!
//! The Cancel button under an approved request or login goes through the
//! same checks, on the reply it is in (see [`crate::cancels`]).
//!
//! Payload: <https://docs.slack.dev/reference/interaction-payloads/block_actions-payload>

use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{Value, json};
use tracing::warn;
use uuid::Uuid;
use warpgate_common::chat_approval_policy::{
    CancelRefusal, ChatDecider, ChatRefusal, ChatRequest, LoginRefusal, check_chat_decision,
    duration_for_policy,
};
use warpgate_common::chat_text::fill;
use warpgate_common::request_weight::RequestWeight;
use warpgate_common::slack_ids::{is_app_id, is_channel_id, is_team_id, is_user_id};
use warpgate_common::{AdminPermission, ChatLanguage, WarpgateError};
use warpgate_core::admin_permissions::user_admin_permission_set;
use warpgate_core::logging::AuditEvent;
use warpgate_core::ticket_requests::{approve_ticket_request, deny_ticket_request};
use warpgate_db_entities::TicketRequest::{TicketRequestDeniedVia, TicketRequestStatus};
use warpgate_db_entities::{SlackLoginPost, SlackPost, SlackUserLink, TicketRequest};

use crate::api::is_message_ts;
use crate::lang::{self, Msg};
use crate::{Bot, Settings, notify};

pub const APPROVE_ACTION: &str = "wg_approve";
pub const DENY_ACTION: &str = "wg_deny";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Approve,
    Deny,
}

impl Action {
    pub const fn action_id(self) -> &'static str {
        match self {
            Self::Approve => APPROVE_ACTION,
            Self::Deny => DENY_ACTION,
        }
    }
}

/// The button's `value`: `wg:approve:<uuid>:<shown>:<digest>` or
/// `wg:deny:<uuid>`. `<shown>` is the weight the message showed
/// ([`RequestWeight::code`]) and `<digest>` the digest of what it showed of
/// the role ([`warpgate_core::shown_role::ShownRole::digest`]), so an
/// approval is refused when the role is not what the message showed.
/// At most 82 characters (Slack allows 2000 in a button value).
pub fn button_value(
    action: Action,
    request_id: Uuid,
    shown: RequestWeight,
    digest: &str,
) -> String {
    match action {
        Action::Approve => format!(
            "wg:approve:{}:{}:{digest}",
            request_id.hyphenated(),
            shown.code()
        ),
        Action::Deny => format!("wg:deny:{}", request_id.hyphenated()),
    }
}

pub const LOGIN_APPROVE_ACTION: &str = "wg_login_approve";
pub const LOGIN_REJECT_ACTION: &str = "wg_login_reject";

/// A button on a login's message
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginAction {
    Approve,
    Reject,
}

impl LoginAction {
    pub const fn action_id(self) -> &'static str {
        match self {
            Self::Approve => LOGIN_APPROVE_ACTION,
            Self::Reject => LOGIN_REJECT_ACTION,
        }
    }

    const fn word(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
        }
    }
}

/// A login button's `value`: `wg:login:approve:<uuid>` or
/// `wg:login:reject:<uuid>`, where `<uuid>` is the id of the message's
/// `slack_login_posts` row.
pub fn login_button_value(action: LoginAction, post_id: Uuid) -> String {
    format!("wg:login:{}:{}", action.word(), post_id.hyphenated())
}

/// A login button's `action_id` and `value`, if they are ours and agree with
/// each other. Only the canonical form is accepted.
pub fn parse_login_button(action_id: &str, value: &str) -> Option<(LoginAction, Uuid)> {
    let rest = value.strip_prefix("wg:login:")?;
    let (word, id) = rest.split_once(':')?;
    let action = [LoginAction::Approve, LoginAction::Reject]
        .into_iter()
        .find(|a| a.word() == word)?;
    if action.action_id() != action_id {
        return None;
    }
    let parsed = Uuid::parse_str(id).ok()?;
    (parsed.hyphenated().to_string() == id).then_some((action, parsed))
}

/// What an approve button's message showed: its weight, and the digest of
/// what it showed of the role. A button posted before buttons carried them
/// showed no weight and has no digest; such a button approves nothing.
pub type Shown = (RequestWeight, Option<String>);

/// A button's `action_id` and `value`, if they are ours and agree with each
/// other, with what an approve button's message showed. Only the canonical
/// form is accepted.
pub fn parse_button(action_id: &str, value: &str) -> Option<(Action, Uuid, Shown)> {
    let rest = value.strip_prefix("wg:")?;
    let (word, rest) = rest.split_once(':')?;
    let action = match word {
        "approve" => Action::Approve,
        "deny" => Action::Deny,
        _ => return None,
    };
    if action.action_id() != action_id {
        return None;
    }
    let (id, shown) = match (action, rest.split_once(':')) {
        (_, None) => (rest, (RequestWeight::default(), None)),
        (Action::Approve, Some((id, rest))) => {
            let (code, digest) = match rest.split_once(':') {
                Some((code, digest)) if warpgate_core::shown_role::is_digest(digest) => {
                    (code, Some(digest.to_owned()))
                }
                Some(_) => return None,
                None => (rest, None),
            };
            let [digit] = code.as_bytes() else {
                return None;
            };
            (
                id,
                (RequestWeight::from_code(digit.checked_sub(b'0')?)?, digest),
            )
        }
        (Action::Deny, Some(_)) => return None,
    };
    let parsed = Uuid::parse_str(id).ok()?;
    (parsed.hyphenated().to_string() == id).then_some((action, parsed, shown))
}

/// Why a press was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not exactly one of our buttons.
    NotOurs,
    WrongApp,
    WrongWorkspace,
    WrongChannel,
    WrongMessage,
    NoSuchRequest,
    /// The approval itself refused: the role is no longer requestable, the
    /// requester no longer meets its requirement, or the request is for a
    /// target
    CannotApprove,
    /// The request stayed pending longer than the limit in force
    Expired,
    /// The role allows more now than the pressed message showed; the
    /// message is updated to show it
    HeavierThanShown,
    /// The role is not what the pressed message showed (its targets,
    /// commands, settings, heavy mark or description), or the button
    /// predates the digest; the message is updated to show it
    ChangedSinceShown,
    Policy(ChatRefusal),
    /// The login's approval request is gone, or was asked again since the
    /// message was posted
    NoSuchLogin,
    Login(LoginRefusal),
    /// The approval a Cancel button is for is gone
    NoSuchApproval,
    /// A Cancel press on a request's approval
    Cancel(CancelRefusal),
    /// A Cancel press on a login's approval
    LoginCancel(CancelRefusal),
}

impl Refusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotOurs => "not_ours",
            Self::WrongApp => "wrong_app",
            Self::WrongWorkspace => "wrong_workspace",
            Self::WrongChannel => "wrong_channel",
            Self::WrongMessage => "wrong_message",
            Self::NoSuchRequest => "no_such_request",
            Self::CannotApprove => "cannot_approve",
            Self::Expired => "expired",
            Self::HeavierThanShown => "heavier_than_shown",
            Self::ChangedSinceShown => "changed_since_shown",
            Self::Policy(r) => match r {
                ChatRefusal::Disabled => "disabled",
                ChatRefusal::Permanent => "permanent",
                ChatRefusal::NoDuration => "no_duration",
                ChatRefusal::NotPending => "not_pending",
                ChatRefusal::UnlinkedDecider => "unlinked",
                ChatRefusal::NoPermission => "no_permission",
            },
            Self::NoSuchLogin => "no_such_login",
            Self::Login(r) => match r {
                LoginRefusal::Disabled => "disabled",
                LoginRefusal::NotPending => "not_pending",
                LoginRefusal::NotReady => "not_ready",
                LoginRefusal::Agent => "agent",
                LoginRefusal::UnlinkedDecider => "unlinked",
                LoginRefusal::NoPermission => "no_permission",
            },
            Self::NoSuchApproval => "no_such_approval",
            Self::Cancel(r) | Self::LoginCancel(r) => match r {
                CancelRefusal::Disabled => "disabled",
                CancelRefusal::NotApproved => "already_cancelled",
                CancelRefusal::Ended => "ended",
                CancelRefusal::UnlinkedDecider => "unlinked",
                CancelRefusal::NoPermission => "no_permission",
            },
        }
    }
}

/// The request side of the chat policy for a stored request, under the
/// settings in force now (`None`: integration off or invalid, so disabled).
pub const fn chat_request(
    settings: Option<&Settings>,
    request: &TicketRequest::Model,
) -> ChatRequest {
    ChatRequest {
        chat_approval_enabled: settings.is_some(),
        permanent: request.permanent,
        duration_seconds: match request.requested_duration_seconds {
            Some(seconds) => duration_for_policy(seconds),
            None => None,
        },
        pending: matches!(request.status, TicketRequestStatus::Pending),
    }
}

/// The parts of a block_actions payload the checks look at, each validated
/// (`None` when missing or malformed).
#[derive(Debug, Default)]
pub struct Press {
    pub app_id: Option<String>,
    pub team_id: Option<String>,
    pub user_id: Option<String>,
    pub channel_id: Option<String>,
    /// `channel.id`, when Slack sent it; it must agree with the container.
    pub other_channel_id: Option<String>,
    pub message_ts: Option<String>,
    /// `message.ts`, when Slack sent it; it must agree with the container.
    pub other_message_ts: Option<String>,
    /// The container is a message in a channel, not ephemeral.
    pub in_channel_message: bool,
    pub button: Option<(Action, Uuid)>,
    /// A login's button (then `button` is `None`)
    pub login_button: Option<(LoginAction, Uuid)>,
    /// A Cancel button (then the other two are `None`)
    pub cancel_button: Option<crate::cancels::Approval>,
    /// The weight the pressed message showed (approve buttons)
    pub shown: RequestWeight,
    /// The digest of what the pressed message showed of the role (approve
    /// buttons posted since buttons carry it)
    pub shown_digest: Option<String>,
}

fn checked(value: &Value, pointer: &str, valid: fn(&str) -> bool) -> Option<String> {
    crate::at(value, pointer)
        .as_str()
        .filter(|s| valid(s))
        .map(String::from)
}

pub fn parse_press(payload: &Value) -> Press {
    let actions = crate::at(payload, "/actions").as_array();
    let pressed = match actions.map(Vec::as_slice) {
        Some([only]) if crate::at(only, "/type").as_str() == Some("button") => {
            match (
                crate::at(only, "/action_id").as_str(),
                crate::at(only, "/value").as_str(),
            ) {
                (Some(action_id), Some(value)) if value.len() <= 100 => Some((action_id, value)),
                _ => None,
            }
        }
        _ => None,
    };
    let button = pressed.and_then(|(action_id, value)| parse_button(action_id, value));
    let login_button = pressed.and_then(|(action_id, value)| parse_login_button(action_id, value));
    let cancel_button = pressed
        .and_then(|(action_id, value)| crate::cancels::parse_cancel_button(action_id, value));
    let (shown, shown_digest) = button
        .as_ref()
        .map_or_else(|| (RequestWeight::default(), None), |b| b.2.clone());
    let button = button.map(|(action, id, _)| (action, id));
    Press {
        app_id: checked(payload, "/api_app_id", is_app_id),
        team_id: checked(payload, "/team/id", is_team_id),
        user_id: checked(payload, "/user/id", is_user_id),
        channel_id: checked(payload, "/container/channel_id", is_channel_id),
        other_channel_id: crate::at(payload, "/channel/id").as_str().map(String::from),
        message_ts: checked(payload, "/container/message_ts", is_message_ts),
        other_message_ts: crate::at(payload, "/message/ts").as_str().map(String::from),
        in_channel_message: crate::at(payload, "/type").as_str() == Some("block_actions")
            && crate::at(payload, "/container/type").as_str() == Some("message")
            && crate::at(payload, "/container/is_ephemeral").as_bool() != Some(true),
        button,
        login_button,
        cancel_button,
        shown,
        shown_digest,
    }
}

/// The checks that need no database: app, workspace, channel. `settings`
/// `None` means the integration is off or invalid.
pub fn check_origin(
    press: &Press,
    our_app: Option<&str>,
    settings: Option<&Settings>,
) -> Result<(Action, Uuid), Refusal> {
    let Some(button) = press.button else {
        return Err(Refusal::NotOurs);
    };
    let Some(settings) = settings else {
        return Err(Refusal::Policy(ChatRefusal::Disabled));
    };
    check_place(press, our_app, settings, &settings.approvals_channel)?;
    Ok(button)
}

/// The same checks for a login's button, whose channel is the login
/// approvals channel. Login approvals switched off refuse as disabled.
pub fn check_login_origin(
    press: &Press,
    our_app: Option<&str>,
    settings: Option<&Settings>,
) -> Result<(LoginAction, Uuid), Refusal> {
    let Some(button) = press.login_button else {
        return Err(Refusal::NotOurs);
    };
    let Some((settings, channel)) =
        settings.and_then(|s| Some((s, s.login_approvals_channel.as_ref()?)))
    else {
        return Err(Refusal::Login(LoginRefusal::Disabled));
    };
    check_place(press, our_app, settings, channel)?;
    Ok(button)
}

/// App, workspace and channel
pub(crate) fn check_place(
    press: &Press,
    our_app: Option<&str>,
    settings: &Settings,
    channel: &str,
) -> Result<(), Refusal> {
    match (press.app_id.as_deref(), our_app) {
        (Some(theirs), Some(ours)) if theirs == ours => {}
        _ => return Err(Refusal::WrongApp),
    }
    if press.team_id.as_deref() != Some(settings.team_id.as_str()) {
        return Err(Refusal::WrongWorkspace);
    }
    if !press.in_channel_message
        || press.channel_id.as_deref() != Some(channel)
        || press
            .other_channel_id
            .as_ref()
            .is_some_and(|c| Some(c) != press.channel_id.as_ref())
    {
        return Err(Refusal::WrongChannel);
    }
    Ok(())
}

/// Whether the press was on the message recorded for the request.
pub fn check_message(press: &Press, post: Option<&SlackPost::Model>) -> Result<(), Refusal> {
    let Some(post) = post else {
        return Err(Refusal::WrongMessage);
    };
    on_message(
        press,
        &post.team_id,
        &post.channel_id,
        post.message_ts.as_ref(),
    )
}

/// Whether the press was on the message recorded for the login.
pub fn check_login_message(
    press: &Press,
    post: Option<&SlackLoginPost::Model>,
) -> Result<(), Refusal> {
    let Some(post) = post else {
        return Err(Refusal::WrongMessage);
    };
    on_message(
        press,
        &post.team_id,
        &post.channel_id,
        post.message_ts.as_ref(),
    )
}

pub(crate) fn on_message(
    press: &Press,
    team_id: &String,
    channel_id: &String,
    message_ts: Option<&String>,
) -> Result<(), Refusal> {
    let matches = press.message_ts.is_some()
        && message_ts == press.message_ts.as_ref()
        && Some(channel_id) == press.channel_id.as_ref()
        && Some(team_id) == press.team_id.as_ref()
        && press
            .other_message_ts
            .as_ref()
            .is_none_or(|ts| Some(ts) == press.message_ts.as_ref());
    if matches {
        Ok(())
    } else {
        Err(Refusal::WrongMessage)
    }
}

/// Handles one block_actions payload (already acknowledged). Never fails
/// loudly: whatever happens, the presser gets a short private answer when
/// Slack allows one.
pub async fn handle(bot: &Bot, payload: &Value) {
    let press = parse_press(payload);
    let settings = bot.settings().await;
    let decided = if press.cancel_button.is_some() {
        crate::cancels::press(bot, &press, settings.as_ref()).await
    } else if press.login_button.is_some() {
        crate::logins::decide(bot, &press, settings.as_ref()).await
    } else {
        decide(bot, &press, settings.as_ref()).await
    };
    let answer = match decided {
        Ok(answer) => answer,
        Err(e) => {
            warn!(error = %e, "Slack button press failed");
            Msg::CouldNotProcess
                .text(settings.as_ref().map_or(ChatLanguage::En, |s| s.language))
                .to_string()
        }
    };
    // Answer only within the configured workspace (the bot token's), to the
    // presser alone, in the channel the press came from
    let (Some(settings), Some(team), Some(user), Some(channel)) = (
        settings.as_ref(),
        press.team_id.as_ref(),
        press.user_id.as_ref(),
        press.channel_id.as_ref(),
    ) else {
        return;
    };
    if *team != settings.team_id {
        return;
    }
    if let Err(e) = bot
        .api
        .post_ephemeral(&json!({
            "channel": channel,
            "user": user,
            "text": answer,
            "parse": "none",
        }))
        .await
    {
        warn!(error = %e, "Could not answer a Slack button press");
    }
}

async fn decide(
    bot: &Bot,
    press: &Press,
    settings: Option<&Settings>,
) -> Result<String, warpgate_common::WarpgateError> {
    // The language in force at the moment of the press
    let l = settings.map_or(ChatLanguage::En, |s| s.language);
    let refuse = |refusal: Refusal, request_id: Option<Uuid>, user_id| {
        AuditEvent::SlackTicketDecisionRefused {
            request_id,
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
    let (action, request_id) = match check_origin(press, our_app.as_deref(), settings) {
        Ok(button) => button,
        Err(refusal) => return refuse(refusal, press.button.map(|b| b.1), None),
    };
    let post = SlackPost::Entity::find()
        .filter(SlackPost::Column::RequestId.eq(request_id))
        .one(&bot.db)
        .await?;
    if let Err(refusal) = check_message(press, post.as_ref()) {
        return refuse(refusal, Some(request_id), None);
    }
    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .one(&bot.db)
        .await?
    else {
        return refuse(Refusal::NoSuchRequest, Some(request_id), None);
    };
    // check_origin made sure both are present
    let (Some(team_id), Some(slack_user_id)) = (press.team_id.clone(), press.user_id.clone())
    else {
        return refuse(
            Refusal::Policy(ChatRefusal::UnlinkedDecider),
            Some(request_id),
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
    let decider = match &link {
        Some(link) => ChatDecider {
            linked: true,
            may_manage_requests: user_admin_permission_set(&bot.db, link.user_id)
                .await?
                .contains(AdminPermission::TicketRequestsManage),
        },
        None => ChatDecider {
            linked: false,
            may_manage_requests: false,
        },
    };
    let user_id = link.as_ref().map(|l| l.user_id);
    if let Err(refusal) = check_chat_decision(chat_request(settings, &request), decider) {
        return refuse(Refusal::Policy(refusal), Some(request_id), user_id);
    }
    let Some(user_id) = user_id else {
        return refuse(
            Refusal::Policy(ChatRefusal::UnlinkedDecider),
            Some(request_id),
            None,
        );
    };

    let decided = match action {
        Action::Approve => {
            // A button that predates the digest showed less than a post
            // shows now: it approves nothing
            let Some(digest) = press.shown_digest.as_deref() else {
                if let (Some(settings), Some(post)) = (settings, post.as_ref()) {
                    notify::refresh(bot, settings, post).await;
                }
                return refuse(Refusal::ChangedSinceShown, Some(request_id), Some(user_id));
            };
            match approve_ticket_request(
                &bot.db,
                &bot.config,
                request_id,
                Some(user_id),
                press.shown,
                Some(digest),
                TicketRequestDeniedVia::Slack,
            )
            .await
            {
                Ok(decided) => decided,
                Err(
                    e @ (WarpgateError::RequestHeavierThanShown
                    | WarpgateError::RequestChangedSinceShown),
                ) => {
                    // Show what changed; the next press on the message decides
                    if let (Some(settings), Some(post)) = (settings, post.as_ref()) {
                        notify::refresh(bot, settings, post).await;
                    }
                    let refusal = if matches!(e, WarpgateError::RequestHeavierThanShown) {
                        Refusal::HeavierThanShown
                    } else {
                        Refusal::ChangedSinceShown
                    };
                    return refuse(refusal, Some(request_id), Some(user_id));
                }
                Err(WarpgateError::InvalidRequest(_)) => {
                    return refuse(Refusal::CannotApprove, Some(request_id), Some(user_id));
                }
                Err(WarpgateError::RequestExpired) => {
                    return refuse(Refusal::Expired, Some(request_id), Some(user_id));
                }
                Err(e) => return Err(e),
            }
        }
        Action::Deny => {
            deny_ticket_request(
                &bot.db,
                request_id,
                Some(user_id),
                Some("Denied from Slack".into()),
                TicketRequestDeniedVia::Slack,
            )
            .await?
        }
    };
    let Some(decided) = decided else {
        // Someone else decided it in the meantime
        return refuse(
            Refusal::Policy(ChatRefusal::NotPending),
            Some(request_id),
            Some(user_id),
        );
    };
    let approved = decided.status == TicketRequestStatus::Approved;
    AuditEvent::SlackTicketDecision {
        request_id,
        approved,
        slack_team_id: team_id,
        slack_user_id,
        user_id,
    }
    .emit();
    // Show the decision on the message now rather than at the next scan
    bot.wake.notify_one();
    let answer = if approved { Msg::Approved } else { Msg::Denied };
    Ok(fill(answer.text(l), &[("id", &request_id.to_string())]))
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;

    use super::*;

    const ID: &str = "0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b";

    #[test]
    fn button_values() {
        let id = Uuid::parse_str(ID).unwrap();
        let none = RequestWeight::default();
        let digest = "0123456789abcdef0123456789abcdef";
        let value = button_value(Action::Approve, id, RequestWeight::ALL, digest);
        assert_eq!(value, format!("wg:approve:{ID}:7:{digest}"));
        assert!(value.len() <= 82);
        for code in 0..8 {
            let shown = RequestWeight::from_code(code).unwrap();
            assert_eq!(
                parse_button(
                    APPROVE_ACTION,
                    &button_value(Action::Approve, id, shown, digest)
                ),
                Some((Action::Approve, id, (shown, Some(digest.to_owned()))))
            );
        }
        // Posted before buttons carried the weight or the digest: no digest
        assert_eq!(
            parse_button(APPROVE_ACTION, &format!("wg:approve:{ID}")),
            Some((Action::Approve, id, (none, None)))
        );
        assert_eq!(
            parse_button(APPROVE_ACTION, &format!("wg:approve:{ID}:3")),
            Some((
                Action::Approve,
                id,
                (RequestWeight::from_code(3).unwrap(), None)
            ))
        );
        assert_eq!(
            button_value(Action::Deny, id, RequestWeight::ALL, digest),
            format!("wg:deny:{ID}")
        );
        assert_eq!(
            parse_button(DENY_ACTION, &button_value(Action::Deny, id, none, digest)),
            Some((Action::Deny, id, (none, None)))
        );
        for (action_id, value) in [
            // The action id must agree with the value
            (DENY_ACTION, format!("wg:approve:{ID}")),
            (APPROVE_ACTION, format!("wg:deny:{ID}")),
            ("other", format!("wg:approve:{ID}")),
            (APPROVE_ACTION, format!("wg:approve:{}", ID.to_uppercase())),
            (
                APPROVE_ACTION,
                format!("wg:approve:{}", ID.replace('-', "")),
            ),
            (APPROVE_ACTION, format!("wg:grant:{ID}")),
            (APPROVE_ACTION, format!("approve:{ID}")),
            (APPROVE_ACTION, format!("wg:approve:{ID}:8")),
            (APPROVE_ACTION, format!("wg:approve:{ID}:3:")),
            (
                APPROVE_ACTION,
                format!("wg:approve:{ID}:3:{}", &digest[1..]),
            ),
            (
                APPROVE_ACTION,
                format!("wg:approve:{ID}:3:{}", digest.to_uppercase()),
            ),
            (APPROVE_ACTION, format!("wg:approve:{ID}:3:{digest}:x")),
            (APPROVE_ACTION, format!("wg:approve:{ID}:x")),
            (APPROVE_ACTION, format!("wg:approve:{ID}:01")),
            (APPROVE_ACTION, format!("wg:approve:{ID}:")),
            (DENY_ACTION, format!("wg:deny:{ID}:0")),
            (APPROVE_ACTION, "wg:approve:".to_string()),
            (APPROVE_ACTION, String::new()),
        ] {
            assert_eq!(parse_button(action_id, &value), None, "{action_id} {value}");
        }
    }

    fn settings() -> Settings {
        Settings {
            team_id: "T0TEAM".into(),
            approvals_channel: "C0APPROVE".into(),
            login_approvals_channel: Some("C0LOGIN".into()),
            notices: Default::default(),
            admin_url: None,
            proxy: None,
            language: ChatLanguage::En,
        }
    }

    #[test]
    fn login_button_values() {
        let id = Uuid::parse_str(ID).unwrap();
        for action in [LoginAction::Approve, LoginAction::Reject] {
            let value = login_button_value(action, id);
            assert!(value.len() <= 100);
            assert_eq!(
                parse_login_button(action.action_id(), &value),
                Some((action, id))
            );
            // Never taken for a ticket request's button, and the other way round
            assert_eq!(parse_button(APPROVE_ACTION, &value), None);
            assert_eq!(parse_button(DENY_ACTION, &value), None);
        }
        assert_eq!(
            login_button_value(LoginAction::Approve, id),
            format!("wg:login:approve:{ID}")
        );
        for (action_id, value) in [
            (LOGIN_REJECT_ACTION, format!("wg:login:approve:{ID}")),
            (LOGIN_APPROVE_ACTION, format!("wg:login:reject:{ID}")),
            (APPROVE_ACTION, format!("wg:login:approve:{ID}")),
            (LOGIN_APPROVE_ACTION, format!("wg:approve:{ID}")),
            (
                LOGIN_APPROVE_ACTION,
                format!("wg:login:approve:{}", ID.to_uppercase()),
            ),
            (LOGIN_APPROVE_ACTION, format!("wg:login:approve:{ID}:7")),
            (LOGIN_APPROVE_ACTION, format!("wg:login:allow:{ID}")),
            (LOGIN_APPROVE_ACTION, "wg:login:approve:".to_string()),
        ] {
            assert_eq!(
                parse_login_button(action_id, &value),
                None,
                "{action_id} {value}"
            );
        }
    }

    fn login_payload() -> Value {
        let mut p = payload();
        p["container"]["channel_id"] = json!("C0LOGIN");
        p["channel"]["id"] = json!("C0LOGIN");
        p["actions"][0]["action_id"] = json!(LOGIN_APPROVE_ACTION);
        p["actions"][0]["value"] = json!(format!("wg:login:approve:{ID}"));
        p
    }

    #[test]
    fn login_origin_checks() {
        let id = Uuid::parse_str(ID).unwrap();
        let press = parse_press(&login_payload());
        assert_eq!(press.button, None);
        assert_eq!(
            check_login_origin(&press, Some("A0APP"), Some(&settings())),
            Ok((LoginAction::Approve, id))
        );
        // A login button is not a ticket button, and the other way round
        assert_eq!(
            check_origin(&press, Some("A0APP"), Some(&settings())),
            Err(Refusal::NotOurs)
        );
        assert_eq!(
            check_login_origin(&parse_press(&payload()), Some("A0APP"), Some(&settings())),
            Err(Refusal::NotOurs)
        );
        // Only in the login approvals channel
        let mut elsewhere = login_payload();
        elsewhere["container"]["channel_id"] = json!("C0APPROVE");
        elsewhere["channel"]["id"] = json!("C0APPROVE");
        assert_eq!(
            check_login_origin(&parse_press(&elsewhere), Some("A0APP"), Some(&settings())),
            Err(Refusal::WrongChannel)
        );
        // The same channel as ticket requests works when configured so
        let mut shared = settings();
        shared.login_approvals_channel = Some("C0APPROVE".into());
        assert_eq!(
            check_login_origin(&parse_press(&elsewhere), Some("A0APP"), Some(&shared)),
            Ok((LoginAction::Approve, id))
        );
        let mut other_app = login_payload();
        other_app["api_app_id"] = json!("A0OTHER");
        assert_eq!(
            check_login_origin(&parse_press(&other_app), Some("A0APP"), Some(&settings())),
            Err(Refusal::WrongApp)
        );
        let mut other_team = login_payload();
        other_team["team"]["id"] = json!("T0OTHER");
        assert_eq!(
            check_login_origin(&parse_press(&other_team), Some("A0APP"), Some(&settings())),
            Err(Refusal::WrongWorkspace)
        );
        // Switched off, or the integration off
        let mut off = settings();
        off.login_approvals_channel = None;
        assert_eq!(
            check_login_origin(&press, Some("A0APP"), Some(&off)),
            Err(Refusal::Login(LoginRefusal::Disabled))
        );
        assert_eq!(
            check_login_origin(&press, Some("A0APP"), None),
            Err(Refusal::Login(LoginRefusal::Disabled))
        );
    }

    fn payload() -> Value {
        json!({
            "type": "block_actions",
            "api_app_id": "A0APP",
            "team": {"id": "T0TEAM"},
            "user": {"id": "U0ALICE", "team_id": "T0TEAM"},
            "container": {"type": "message", "message_ts": "1700000000.000100", "channel_id": "C0APPROVE", "is_ephemeral": false},
            "channel": {"id": "C0APPROVE"},
            "message": {"ts": "1700000000.000100"},
            "actions": [{"type": "button", "action_id": APPROVE_ACTION, "value": format!("wg:approve:{ID}"), "block_id": "b"}],
        })
    }

    fn post() -> SlackPost::Model {
        let now = OffsetDateTime::now_utc();
        SlackPost::Model {
            id: Uuid::new_v4(),
            request_id: Uuid::parse_str(ID).unwrap(),
            team_id: "T0TEAM".into(),
            channel_id: "C0APPROVE".into(),
            message_ts: Some("1700000000.000100".into()),
            created: now,
            next_attempt_at: now,
            attempts: 1,
            finished_at: None,
            gave_up_at: None,
        }
    }

    fn origin(edit: impl FnOnce(&mut Value)) -> Result<(Action, Uuid), Refusal> {
        let mut p = payload();
        edit(&mut p);
        check_origin(&parse_press(&p), Some("A0APP"), Some(&settings()))
    }

    fn message(edit: impl FnOnce(&mut Value)) -> Result<(), Refusal> {
        let mut p = payload();
        edit(&mut p);
        check_message(&parse_press(&p), Some(&post()))
    }

    #[test]
    fn origin_checks() {
        assert_eq!(
            origin(|_| {}),
            Ok((Action::Approve, Uuid::parse_str(ID).unwrap()))
        );
        // Not exactly one of our buttons
        assert_eq!(origin(|p| p["actions"] = json!([])), Err(Refusal::NotOurs));
        assert_eq!(
            origin(|p| {
                let a = p["actions"][0].clone();
                p["actions"] = json!([a.clone(), a]);
            }),
            Err(Refusal::NotOurs)
        );
        assert_eq!(
            origin(|p| p["actions"][0]["type"] = json!("static_select")),
            Err(Refusal::NotOurs)
        );
        assert_eq!(
            origin(
                |p| p["actions"][0]["value"] = json!(format!("wg:approve:{ID}{}", "x".repeat(100)))
            ),
            Err(Refusal::NotOurs)
        );
        // Another app, or no app known yet
        assert_eq!(
            origin(|p| p["api_app_id"] = json!("A0OTHER")),
            Err(Refusal::WrongApp)
        );
        assert_eq!(
            check_origin(&parse_press(&payload()), None, Some(&settings())),
            Err(Refusal::WrongApp)
        );
        // Another workspace, or none (an org-wide install sends null)
        assert_eq!(
            origin(|p| p["team"]["id"] = json!("T0OTHER")),
            Err(Refusal::WrongWorkspace)
        );
        assert_eq!(
            origin(|p| p["team"] = Value::Null),
            Err(Refusal::WrongWorkspace)
        );
        // Another channel, an ephemeral message, a view, or disagreeing channel ids
        assert_eq!(
            origin(|p| p["container"]["channel_id"] = json!("C0OTHER")),
            Err(Refusal::WrongChannel)
        );
        assert_eq!(
            origin(|p| p["container"]["is_ephemeral"] = json!(true)),
            Err(Refusal::WrongChannel)
        );
        assert_eq!(
            origin(|p| p["container"] = json!({"type": "view", "view_id": "V1"})),
            Err(Refusal::WrongChannel)
        );
        assert_eq!(
            origin(|p| p["channel"]["id"] = json!("C0OTHER")),
            Err(Refusal::WrongChannel)
        );
        assert_eq!(
            origin(|p| p["type"] = json!("view_submission")),
            Err(Refusal::WrongChannel)
        );
        // Integration off or invalid now
        assert_eq!(
            check_origin(&parse_press(&payload()), Some("A0APP"), None),
            Err(Refusal::Policy(ChatRefusal::Disabled))
        );
    }

    #[test]
    fn message_checks() {
        assert_eq!(message(|_| {}), Ok(()));
        assert_eq!(
            message(|p| p["container"]["message_ts"] = json!("1700000000.000200")),
            Err(Refusal::WrongMessage)
        );
        assert_eq!(
            message(|p| p["message"]["ts"] = json!("1700000000.000200")),
            Err(Refusal::WrongMessage)
        );
        assert_eq!(
            message(|p| p["container"]["message_ts"] = Value::Null),
            Err(Refusal::WrongMessage)
        );
        let press = parse_press(&payload());
        assert_eq!(check_message(&press, None), Err(Refusal::WrongMessage));
        let mut unposted = post();
        unposted.message_ts = None;
        assert_eq!(
            check_message(&press, Some(&unposted)),
            Err(Refusal::WrongMessage)
        );
        let mut elsewhere = post();
        elsewhere.channel_id = "C0OLD".into();
        assert_eq!(
            check_message(&press, Some(&elsewhere)),
            Err(Refusal::WrongMessage)
        );
        let mut other_team = post();
        other_team.team_id = "T0OLD".into();
        assert_eq!(
            check_message(&press, Some(&other_team)),
            Err(Refusal::WrongMessage)
        );
    }

    #[test]
    fn malformed_ids_are_not_taken() {
        let mut p = payload();
        p["user"]["id"] = json!("<@U0ALICE>");
        p["team"]["id"] = json!("t0team");
        let press = parse_press(&p);
        assert_eq!(press.user_id, None);
        assert_eq!(press.team_id, None);
    }
}
