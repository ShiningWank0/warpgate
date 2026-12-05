//! Approve and Deny buttons. A press is accepted only if all of these hold
//! at the moment it arrives, checked in this order:
//!
//! 1. it is a `block_actions` payload with exactly one of our buttons, for
//!    the app this connection belongs to (`api_app_id`),
//! 2. from the configured workspace (`team.id`),
//! 3. in the configured channel (`container.channel_id`),
//! 4. on the very message Warpgate posted for that request
//!    (`container.message_ts`),
//! 5. by a Slack account an administrator linked to a Warpgate user, and
//! 6. `check_chat_decision` passes for that user and request under the
//!    settings in force now.
//!
//! Then the request is decided through the same functions the admin
//! interface uses, which change a request only while it is still pending:
//! two presses at once decide it once. Every refusal is logged as an audit
//! event and answered to the presser only.
//!
//! Payload: <https://docs.slack.dev/reference/interaction-payloads/block_actions-payload>

use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{Value, json};
use tracing::warn;
use uuid::Uuid;
use warpgate_common::AdminPermission;
use warpgate_common::chat_approval_policy::{
    ChatDecider, ChatRefusal, ChatRequest, check_chat_decision, duration_for_policy,
};
use warpgate_common::slack_ids::{is_app_id, is_channel_id, is_team_id, is_user_id};
use warpgate_core::admin_permissions::user_admin_permission_set;
use warpgate_core::logging::AuditEvent;
use warpgate_core::ticket_requests::{approve_ticket_request, deny_ticket_request};
use warpgate_db_entities::TicketRequest::TicketRequestStatus;
use warpgate_db_entities::{SlackPost, SlackUserLink, Target, TicketRequest};

use crate::api::is_message_ts;
use crate::{Bot, Settings};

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

    const fn word(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
        }
    }
}

/// The button's `value`: `wg:approve:<uuid>` or `wg:deny:<uuid>`.
pub fn button_value(action: Action, request_id: Uuid) -> String {
    format!("wg:{}:{}", action.word(), request_id.hyphenated())
}

/// A button's `action_id` and `value`, if they are ours and agree with each
/// other. Only the canonical form is accepted, so a request has one value.
pub fn parse_button(action_id: &str, value: &str) -> Option<(Action, Uuid)> {
    let rest = value.strip_prefix("wg:")?;
    let (word, id) = rest.split_once(':')?;
    let action = match word {
        "approve" => Action::Approve,
        "deny" => Action::Deny,
        _ => return None,
    };
    if action.action_id() != action_id {
        return None;
    }
    let parsed = Uuid::parse_str(id).ok()?;
    (parsed.hyphenated().to_string() == id).then_some((action, parsed))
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
    Policy(ChatRefusal),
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
            Self::Policy(r) => match r {
                ChatRefusal::Disabled => "disabled",
                ChatRefusal::TargetNotListed => "target_not_listed",
                ChatRefusal::Permanent => "permanent",
                ChatRefusal::RoleHoldersOnly => "role_holders_only",
                ChatRefusal::NoDuration => "no_duration",
                ChatRefusal::TooLong => "too_long",
                ChatRefusal::NotPending => "not_pending",
                ChatRefusal::UnlinkedDecider => "unlinked",
                ChatRefusal::NoPermission => "no_permission",
                ChatRefusal::OwnRequest => "own_request",
            },
        }
    }

    pub const fn text(self) -> &'static str {
        match self {
            Self::NotOurs => "this button is not one Warpgate handles",
            Self::WrongApp => "this button belongs to another app",
            Self::WrongWorkspace => "requests are decided in another workspace",
            Self::WrongChannel => "requests are decided in another channel",
            Self::WrongMessage => "this is not the message posted for the request",
            Self::NoSuchRequest => "the request no longer exists",
            Self::Policy(r) => refusal_text(r),
        }
    }
}

pub const fn refusal_text(refusal: ChatRefusal) -> &'static str {
    match refusal {
        ChatRefusal::Disabled => "chat approval is off",
        ChatRefusal::TargetNotListed => "this target is not enabled for chat approval",
        ChatRefusal::Permanent => "permanent access is decided in Warpgate only",
        ChatRefusal::RoleHoldersOnly => "this target is limited to role holders",
        ChatRefusal::NoDuration => "the request has no time limit",
        ChatRefusal::TooLong => "the requested duration is over the chat approval limit",
        ChatRefusal::NotPending => "the request was already decided",
        ChatRefusal::UnlinkedDecider => "your Slack account is not linked to a Warpgate user",
        ChatRefusal::NoPermission => "your Warpgate user may not decide requests",
        ChatRefusal::OwnRequest => "you cannot decide your own request",
    }
}

/// The request side of the chat policy for a stored request, under the
/// settings in force now (`None`: integration off or invalid, so disabled).
pub async fn chat_request(
    bot: &Bot,
    settings: Option<&Settings>,
    request: &TicketRequest::Model,
) -> Result<ChatRequest, sea_orm::DbErr> {
    let target = Target::Entity::find_by_id(request.target_id)
        .one(&bot.db)
        .await?;
    Ok(ChatRequest {
        chat_approval_enabled: settings.is_some_and(|s| !s.chat_targets.is_empty()),
        target_listed: target
            .as_ref()
            .is_some_and(|t| settings.is_some_and(|s| s.chat_targets.contains(&t.name))),
        permanent: request.permanent,
        // A missing target counts as limited, which refuses
        role_holders_only: target
            .as_ref()
            .is_none_or(|t| t.ticket_requests_role_holders_only),
        duration_seconds: request
            .requested_duration_seconds
            .and_then(duration_for_policy),
        max_duration_seconds: settings.map_or(0, |s| s.chat_max_duration_seconds),
        pending: request.status == TicketRequestStatus::Pending,
    })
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
}

fn checked(value: &Value, pointer: &str, valid: fn(&str) -> bool) -> Option<String> {
    crate::at(value, pointer)
        .as_str()
        .filter(|s| valid(s))
        .map(String::from)
}

pub fn parse_press(payload: &Value) -> Press {
    let actions = crate::at(payload, "/actions").as_array();
    let button = match actions.map(Vec::as_slice) {
        Some([only]) if crate::at(only, "/type").as_str() == Some("button") => {
            match (
                crate::at(only, "/action_id").as_str(),
                crate::at(only, "/value").as_str(),
            ) {
                (Some(action_id), Some(value)) if value.len() <= 100 => {
                    parse_button(action_id, value)
                }
                _ => None,
            }
        }
        _ => None,
    };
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
    match (press.app_id.as_deref(), our_app) {
        (Some(theirs), Some(ours)) if theirs == ours => {}
        _ => return Err(Refusal::WrongApp),
    }
    if press.team_id.as_deref() != Some(settings.team_id.as_str()) {
        return Err(Refusal::WrongWorkspace);
    }
    if !press.in_channel_message
        || press.channel_id.as_deref() != Some(settings.approvals_channel.as_str())
        || press
            .other_channel_id
            .as_ref()
            .is_some_and(|c| Some(c) != press.channel_id.as_ref())
    {
        return Err(Refusal::WrongChannel);
    }
    Ok(button)
}

/// Whether the press was on the message recorded for the request.
pub fn check_message(press: &Press, post: Option<&SlackPost::Model>) -> Result<(), Refusal> {
    let Some(post) = post else {
        return Err(Refusal::WrongMessage);
    };
    let matches = press.message_ts.is_some()
        && post.message_ts == press.message_ts
        && Some(&post.channel_id) == press.channel_id.as_ref()
        && Some(&post.team_id) == press.team_id.as_ref()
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
    let answer = match decide(bot, &press, settings.as_ref()).await {
        Ok(answer) => answer,
        Err(e) => {
            warn!(error = %e, "Slack button press failed");
            "Warpgate could not process this; decide in the admin interface.".to_string()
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
    let refuse = |refusal: Refusal, request_id: Option<Uuid>, user_id| {
        AuditEvent::SlackTicketDecisionRefused {
            request_id,
            slack_team_id: press.team_id.clone(),
            slack_user_id: press.user_id.clone(),
            user_id,
            reason: refusal.code().into(),
        }
        .emit();
        Ok(format!("Not done: {}.", refusal.text()))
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
        .one(&bot.db)
        .await?;
    let decider = match &link {
        Some(link) => ChatDecider {
            linked: true,
            may_manage_requests: user_admin_permission_set(&bot.db, link.user_id)
                .await?
                .contains(AdminPermission::TicketRequestsManage),
            is_requester: link.user_id == request.user_id,
        },
        None => ChatDecider {
            linked: false,
            may_manage_requests: false,
            is_requester: false,
        },
    };
    let user_id = link.as_ref().map(|l| l.user_id);
    if let Err(refusal) = check_chat_decision(chat_request(bot, settings, &request).await?, decider)
    {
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
            approve_ticket_request(&bot.db, request_id, Some(user_id), Some(false)).await?
        }
        Action::Deny => {
            deny_ticket_request(
                &bot.db,
                request_id,
                Some(user_id),
                Some("Denied from Slack".into()),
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
    Ok(if approved {
        format!("Approved request {request_id}.")
    } else {
        format!("Denied request {request_id}.")
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use time::OffsetDateTime;

    use super::*;

    const ID: &str = "0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b";

    #[test]
    fn button_values() {
        let id = Uuid::parse_str(ID).unwrap();
        assert_eq!(
            button_value(Action::Approve, id),
            format!("wg:approve:{ID}")
        );
        assert_eq!(
            parse_button(APPROVE_ACTION, &format!("wg:approve:{ID}")),
            Some((Action::Approve, id))
        );
        assert_eq!(
            parse_button(DENY_ACTION, &button_value(Action::Deny, id)),
            Some((Action::Deny, id))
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
            (APPROVE_ACTION, format!("wg:approve:{ID}:x")),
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
            chat_targets: HashSet::from(["db".to_string()]),
            chat_max_duration_seconds: 3600,
            admin_url: None,
            proxy: None,
        }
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
