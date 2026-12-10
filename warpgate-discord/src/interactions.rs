//! Approve and Deny buttons. A press is checked again in full when it
//! arrives (the request, the configuration and the presser's link and
//! permissions may have changed since the message was posted): it must be
//! in the approvals channel in force now, on the very message posted for
//! the request, and pass `check_chat_decision`. It is then decided through
//! the same functions the admin interface uses, which change a request only
//! while it is still pending: two presses at once decide it once.
//!
//! The Approve and Reject buttons of logins are handled in
//! [`crate::logins`], and the Cancel approval buttons (and their
//! confirmations) in [`crate::cancels`], with checks of their own.
//!
//! Interactions: <https://docs.discord.com/developers/interactions/receiving-and-responding>

use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{Value, json};
use tracing::warn;
use uuid::Uuid;
use warpgate_common::chat_approval_policy::{
    ChatDecider, ChatRefusal, ChatRequest, check_chat_decision, duration_for_policy,
};
use warpgate_common::chat_text::fill;
use warpgate_common::request_weight::RequestWeight;
use warpgate_common::{AdminPermission, ChatLanguage, UserId, WarpgateError};
use warpgate_core::admin_permissions::user_admin_permission_set;
use warpgate_core::logging::AuditEvent;
use warpgate_core::ticket_requests::{approve_ticket_request, deny_ticket_request};
use warpgate_db_entities::TicketRequest::{TicketRequestDeniedVia, TicketRequestStatus};
use warpgate_db_entities::{DiscordPost, DiscordUserLink, TicketRequest};

use crate::http::is_snowflake;
use crate::lang::{self, Msg};
use crate::logins::Place;
use crate::{Bot, Settings, cancels, logins, notify};

/// MESSAGE_COMPONENT
const INTERACTION_COMPONENT: u64 = 3;
/// DEFERRED_UPDATE_MESSAGE: acknowledge now, answer with a follow-up
const DEFER_UPDATE: u64 = 6;
/// CHANNEL_MESSAGE_WITH_SOURCE
const REPLY: u64 = 4;
const EPHEMERAL: u64 = 1 << 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Approve,
    Deny,
}

/// What an approve button's message showed: its weight, and the digest of
/// what it showed of the role. A button posted before buttons carried them
/// showed no weight and has no digest; such a button approves nothing.
pub type Shown = (RequestWeight, Option<String>);

/// `wg:approve:<uuid>:<shown>:<digest>` or `wg:deny:<uuid>`; anything else
/// is not ours. `<shown>` is the weight the message showed
/// ([`RequestWeight::code`]) and `<digest>` the digest of what it showed of
/// the role ([`warpgate_core::shown_role::ShownRole::digest`]). Older approve
/// buttons carry neither, or only the weight.
pub fn parse_custom_id(custom_id: &str) -> Option<(Action, Uuid, Shown)> {
    let rest = custom_id.strip_prefix("wg:")?;
    let (action, rest) = rest.split_once(':')?;
    let action = match action {
        "approve" => Action::Approve,
        "deny" => Action::Deny,
        _ => return None,
    };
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
    // Canonical form only, so one request has one custom id
    let parsed = Uuid::parse_str(id).ok()?;
    (parsed.hyphenated().to_string() == id).then_some((action, parsed, shown))
}

/// An approve button's custom id: at most 82 characters (Discord allows 100)
pub fn approve_custom_id(request_id: Uuid, shown: RequestWeight, digest: &str) -> String {
    format!(
        "wg:approve:{}:{}:{digest}",
        request_id.hyphenated(),
        shown.code()
    )
}

const fn refusal_code(refusal: ChatRefusal) -> &'static str {
    match refusal {
        ChatRefusal::Disabled => "disabled",
        ChatRefusal::Permanent => "permanent",
        ChatRefusal::NoDuration => "no_duration",
        ChatRefusal::NotPending => "not_pending",
        ChatRefusal::UnlinkedDecider => "unlinked",
        ChatRefusal::NoPermission => "no_permission",
    }
}

/// The request side of the chat policy for a stored request, under the
/// settings in force now (`None`: integration off or invalid, so disabled).
pub fn chat_request(settings: Option<&Settings>, request: &TicketRequest::Model) -> ChatRequest {
    ChatRequest {
        chat_approval_enabled: settings.is_some_and(|s| s.approvals_channel.is_some()),
        permanent: request.permanent,
        duration_seconds: match request.requested_duration_seconds {
            Some(seconds) => duration_for_policy(seconds),
            None => None,
        },
        pending: matches!(request.status, TicketRequestStatus::Pending),
    }
}

/// Why a ticket button was refused for where it was pressed
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceRefusal {
    /// Not in the approvals channel in force now
    WrongChannel,
    /// Not on a message posted for the request, in the channel recorded
    /// with it
    WrongMessage,
}

impl PlaceRefusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::WrongChannel => "wrong_channel",
            Self::WrongMessage => "wrong_message",
        }
    }

    pub const fn message(self) -> Msg {
        match self {
            Self::WrongChannel => Msg::RefusedWrongChannel,
            Self::WrongMessage => Msg::RefusedWrongMessage,
        }
    }
}

/// Whether a ticket button was pressed in the approvals channel: every
/// channel the interaction names is that one.
pub fn check_channel(place: &Place, channel: &str) -> Result<(), PlaceRefusal> {
    let named = [
        place.channel_id.as_deref(),
        place.other_channel_id.as_deref(),
        place.message_channel_id.as_deref(),
    ];
    if place.channel().map(String::as_str) != Some(channel)
        || named.iter().flatten().any(|c| *c != channel)
    {
        return Err(PlaceRefusal::WrongChannel);
    }
    Ok(())
}

/// Whether a ticket button was on a message posted for the request, in the
/// channel recorded with it. `posts` are the request's posted messages.
pub fn check_message(place: &Place, posts: &[DiscordPost::Model]) -> Result<(), PlaceRefusal> {
    let on_one = place.message_id.as_ref().is_some_and(|message| {
        posts
            .iter()
            .any(|p| &p.message_id == message && place.channel() == Some(&p.channel_id))
    });
    if on_one {
        Ok(())
    } else {
        Err(PlaceRefusal::WrongMessage)
    }
}

pub fn clicker_id(data: &Value) -> Option<String> {
    crate::at(data, "/member/user/id")
        .as_str()
        .or_else(|| crate::at(data, "/user/id").as_str())
        .filter(|id| is_snowflake(id))
        .map(String::from)
}

/// The button a press is for
#[derive(Clone, Debug)]
enum Button {
    Ticket(Action, Uuid, Shown),
    Login(logins::LoginAction, Uuid),
    Cancel(cancels::Button),
    NotOurs,
}

/// Handles one INTERACTION_CREATE. Never fails loudly: whatever happens, the
/// presser gets a short private answer when Discord allows one.
pub async fn handle(bot: &Bot, data: &Value) {
    let (Some(interaction_id), Some(token)) = (
        crate::at(data, "/id").as_str(),
        crate::at(data, "/token").as_str(),
    ) else {
        return;
    };
    if !is_snowflake(interaction_id) || token.is_empty() || token.len() > 500 {
        return;
    }
    // The language in force at the moment of the press
    let settings = bot.settings().await;
    let l = settings.as_ref().map_or(ChatLanguage::En, |s| s.language);
    let parsed = (crate::at(data, "/type").as_u64() == Some(INTERACTION_COMPONENT))
        .then(|| {
            crate::at(data, "/data/custom_id")
                .as_str()
                .and_then(parse_custom_id)
        })
        .flatten();
    let login = (crate::at(data, "/type").as_u64() == Some(INTERACTION_COMPONENT))
        .then(|| {
            crate::at(data, "/data/custom_id")
                .as_str()
                .and_then(logins::parse_login_custom_id)
        })
        .flatten();
    let cancel = (crate::at(data, "/type").as_u64() == Some(INTERACTION_COMPONENT))
        .then(|| {
            crate::at(data, "/data/custom_id")
                .as_str()
                .and_then(cancels::parse_custom_id)
        })
        .flatten();
    let button = match (parsed, login, cancel) {
        (Some((action, request_id, shown)), _, _) => Button::Ticket(action, request_id, shown),
        (None, Some((action, post_id)), _) => Button::Login(action, post_id),
        (None, None, Some(button)) => Button::Cancel(button),
        (None, None, None) => Button::NotOurs,
    };
    if matches!(button, Button::NotOurs) {
        let _ = bot
            .http
            .interaction_callback(
                interaction_id,
                token,
                &json!({"type": REPLY, "data": {"content": Msg::NotOurs.text(l), "flags": EPHEMERAL}}),
            )
            .await;
        return;
    }
    // Acknowledge within Discord's 3 seconds, then decide
    if bot
        .http
        .interaction_callback(interaction_id, token, &json!({"type": DEFER_UPDATE}))
        .await
        .is_err()
    {
        warn!("Could not acknowledge a Discord button press");
        return;
    }
    let decided = match button {
        Button::Ticket(action, request_id, shown) => {
            decide(bot, data, settings.as_ref(), action, request_id, shown)
                .await
                .map(cancels::Answer::Text)
        }
        Button::Login(action, post_id) => {
            logins::decide(bot, data, settings.as_ref(), action, post_id)
                .await
                .map(cancels::Answer::Text)
        }
        Button::Cancel(button) => cancels::press(bot, data, settings.as_ref(), button).await,
        Button::NotOurs => return,
    };
    let text = |answer: &str| json!({"content": answer, "flags": EPHEMERAL, "allowed_mentions": {"parse": []}});
    let (answer, confirm) = match decided {
        Ok(cancels::Answer::Text(answer)) => (text(&answer), None),
        Ok(cancels::Answer::Confirm { body, confirm_id }) => (body, Some(confirm_id)),
        Err(e) => {
            warn!(error = %e, "Discord button press failed");
            (text(Msg::CouldNotProcess.text(l)), None)
        }
    };
    let Some(application_id) = crate::at(data, "/application_id")
        .as_str()
        .filter(|a| is_snowflake(a))
    else {
        return;
    };
    let Ok(shown) = bot.http.followup(application_id, token, &answer).await else {
        warn!("Could not answer a Discord button press");
        return;
    };
    // A confirmation counts only on the message it was shown in
    if let (Some(confirm_id), Some(message_id)) = (confirm, shown)
        && let Err(e) = cancels::confirm_shown(&bot.db, confirm_id, &message_id).await
    {
        warn!(error = %e, "Could not record a Discord confirmation");
    }
}

async fn decide(
    bot: &Bot,
    data: &Value,
    settings: Option<&Settings>,
    action: Action,
    request_id: Uuid,
    (shown, shown_digest): Shown,
) -> Result<String, warpgate_common::WarpgateError> {
    let l = settings.map_or(ChatLanguage::En, |s| s.language);
    // No valid presser: nothing from the press is looked up or recorded
    // beyond the request id its canonical custom id named
    let Some(discord_user_id) = clicker_id(data) else {
        AuditEvent::ChatTicketDecisionRefused {
            request_id,
            discord_user_id: None,
            user_id: None,
            reason: "unknown_presser".into(),
        }
        .emit();
        return Ok(Msg::UnknownPresser.text(l).into());
    };
    let refuse = |refusal: ChatRefusal, user_id| {
        AuditEvent::ChatTicketDecisionRefused {
            request_id,
            discord_user_id: Some(discord_user_id.clone()),
            user_id,
            reason: refusal_code(refusal).into(),
        }
        .emit();
        Ok(fill(
            Msg::NotDone.text(l),
            &[("reason", lang::refusal(refusal).text(l))],
        ))
    };

    // Where it was pressed: in the approvals channel in force now, on the
    // very message posted for the request. With no approvals channel the
    // policy below refuses it as disabled.
    if let Some(channel) = settings.and_then(|s| s.approvals_channel.as_ref()) {
        let place = Place::of(data);
        let posts = DiscordPost::Entity::find()
            .filter(DiscordPost::Column::Kind.eq(notify::KIND_REQUEST))
            .filter(DiscordPost::Column::RefId.eq(request_id.to_string()))
            .all(&bot.db)
            .await?;
        let checked = check_channel(&place, channel).and_then(|()| check_message(&place, &posts));
        if let Err(refusal) = checked {
            AuditEvent::ChatTicketDecisionRefused {
                request_id,
                discord_user_id: Some(discord_user_id.clone()),
                user_id: None,
                reason: refusal.code().into(),
            }
            .emit();
            return Ok(fill(
                Msg::NotDone.text(l),
                &[("reason", refusal.message().text(l))],
            ));
        }
    }

    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .one(&bot.db)
        .await?
    else {
        AuditEvent::ChatTicketDecisionRefused {
            request_id,
            discord_user_id: Some(discord_user_id),
            user_id: None,
            reason: "no_such_request".into(),
        }
        .emit();
        return Ok(Msg::NoSuchRequest.text(l).into());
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
    // The configuration in force at the moment of the press, not at start
    if let Err(refusal) = check_chat_decision(chat_request(settings, &request), decider) {
        return refuse(refusal, user_id);
    }
    let Some(user_id) = user_id else {
        return refuse(ChatRefusal::UnlinkedDecider, None);
    };

    let decided = match action {
        Action::Approve => {
            let changed = || async {
                // Show the role as it is now; the next press on the message
                // decides
                if let Some(settings) = settings {
                    notify::refresh_request(bot, settings, request_id).await;
                }
            };
            // A button that predates the digest showed less than a message
            // shows now: it approves nothing
            let Some(digest) = shown_digest.as_deref() else {
                changed().await;
                return refused_changed(
                    request_id,
                    &discord_user_id,
                    user_id,
                    "changed_since_shown",
                    l,
                );
            };
            match approve_ticket_request(
                &bot.db,
                &bot.config,
                request_id,
                Some(user_id),
                shown,
                Some(digest),
                TicketRequestDeniedVia::Discord,
            )
            .await
            {
                Ok(decided) => decided,
                Err(WarpgateError::RequestHeavierThanShown) => {
                    changed().await;
                    return refused_changed(
                        request_id,
                        &discord_user_id,
                        user_id,
                        "heavier_than_shown",
                        l,
                    );
                }
                Err(WarpgateError::RequestChangedSinceShown) => {
                    changed().await;
                    return refused_changed(
                        request_id,
                        &discord_user_id,
                        user_id,
                        "changed_since_shown",
                        l,
                    );
                }
                Err(WarpgateError::InvalidRequest(_)) => {
                    // The role is no longer requestable, the requester no longer
                    // qualifies, or the request is for a target
                    AuditEvent::ChatTicketDecisionRefused {
                        request_id,
                        discord_user_id: Some(discord_user_id.clone()),
                        user_id: Some(user_id),
                        reason: "cannot_approve".into(),
                    }
                    .emit();
                    return Ok(fill(
                        Msg::NotDone.text(l),
                        &[("reason", Msg::RefusedCannotApprove.text(l))],
                    ));
                }
                Err(WarpgateError::RequestExpired) => {
                    // Pending longer than the limit in force; the sweep
                    // denies it
                    AuditEvent::ChatTicketDecisionRefused {
                        request_id,
                        discord_user_id: Some(discord_user_id.clone()),
                        user_id: Some(user_id),
                        reason: "expired".into(),
                    }
                    .emit();
                    return Ok(fill(
                        Msg::NotDone.text(l),
                        &[("reason", Msg::RefusedExpired.text(l))],
                    ));
                }
                Err(e) => return Err(e),
            }
        }
        Action::Deny => {
            deny_ticket_request(
                &bot.db,
                request_id,
                Some(user_id),
                Some("Denied from Discord".into()),
                TicketRequestDeniedVia::Discord,
            )
            .await?
        }
    };
    let Some(decided) = decided else {
        // Someone else decided it in the meantime
        return refuse(ChatRefusal::NotPending, Some(user_id));
    };
    let approved = decided.status == TicketRequestStatus::Approved;
    AuditEvent::ChatTicketDecision {
        request_id,
        approved,
        discord_user_id,
        user_id,
    }
    .emit();
    // Show the decision on the message now rather than at the next scan
    bot.wake.notify_one();
    let answer = if approved { Msg::Approved } else { Msg::Denied };
    Ok(fill(answer.text(l), &[("id", &request_id.to_string())]))
}

/// Refuses an approval because the message showed less than the request now
/// is; the message has just been refreshed.
#[allow(clippy::unnecessary_wraps)]
fn refused_changed(
    request_id: Uuid,
    discord_user_id: &str,
    user_id: UserId,
    reason: &str,
    l: ChatLanguage,
) -> Result<String, WarpgateError> {
    AuditEvent::ChatTicketDecisionRefused {
        request_id,
        discord_user_id: Some(discord_user_id.to_owned()),
        user_id: Some(user_id),
        reason: reason.into(),
    }
    .emit();
    let why = if reason == "heavier_than_shown" {
        Msg::RefusedHeavierThanShown
    } else {
        Msg::RefusedChangedSinceShown
    };
    Ok(fill(Msg::NotDone.text(l), &[("reason", why.text(l))]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_ids() {
        let id = "0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b";
        let uuid = Uuid::parse_str(id).unwrap();
        let digest = "0123456789abcdef0123456789abcdef";
        let none = RequestWeight::default();
        // Posted before buttons carried the weight or the digest: no digest
        assert_eq!(
            parse_custom_id(&format!("wg:approve:{id}")),
            Some((Action::Approve, uuid, (none, None)))
        );
        assert_eq!(
            parse_custom_id(&format!("wg:approve:{id}:3")),
            Some((
                Action::Approve,
                uuid,
                (RequestWeight::from_code(3).unwrap(), None)
            ))
        );
        for code in 0..8 {
            let shown = RequestWeight::from_code(code).unwrap();
            assert_eq!(
                parse_custom_id(&approve_custom_id(uuid, shown, digest)),
                Some((Action::Approve, uuid, (shown, Some(digest.to_owned()))))
            );
        }
        assert_eq!(
            approve_custom_id(uuid, RequestWeight::ALL, digest),
            format!("wg:approve:{id}:7:{digest}")
        );
        assert_eq!(
            parse_custom_id(&format!("wg:deny:{id}")).map(|p| p.0),
            Some(Action::Deny)
        );
        for bad in [
            format!("wg:approve:{}", id.to_uppercase()),
            format!("wg:approve:{}", id.replace('-', "")),
            format!("wg:grant:{id}"),
            format!("approve:{id}"),
            format!("wg:approve:{id}:x"),
            format!("wg:approve:{id}:8"),
            format!("wg:approve:{id}:"),
            format!("wg:approve:{id}:00"),
            format!("wg:approve:{id}:3:"),
            format!("wg:approve:{id}:3:{}", &digest[1..]),
            format!("wg:approve:{id}:3:{}", digest.to_uppercase()),
            format!("wg:approve:{id}:3:{digest}:x"),
            format!("wg:deny:{id}:0"),
            "wg:approve:".to_string(),
            String::new(),
        ] {
            assert_eq!(parse_custom_id(&bad), None, "{bad}");
        }
        // Within Discord's 100-character limit
        assert!(approve_custom_id(uuid, RequestWeight::ALL, digest).len() <= 100);
    }

    #[test]
    fn places() {
        let place = |channel: Option<&str>,
                     other: Option<&str>,
                     of_message: Option<&str>,
                     message: Option<&str>| Place {
            channel_id: channel.map(String::from),
            other_channel_id: other.map(String::from),
            message_channel_id: of_message.map(String::from),
            message_id: message.map(String::from),
            ..Place::default()
        };
        let here = place(Some("100"), Some("100"), Some("100"), Some("5000"));
        assert_eq!(check_channel(&here, "100"), Ok(()));
        // The channel object alone names it
        assert_eq!(
            check_channel(&place(None, Some("100"), None, None), "100"),
            Ok(())
        );
        for elsewhere in [
            place(Some("101"), None, None, None),
            place(Some("100"), Some("101"), None, None),
            place(Some("100"), None, Some("101"), None),
            place(None, None, Some("100"), None),
            place(None, None, None, None),
        ] {
            assert_eq!(
                check_channel(&elsewhere, "100"),
                Err(PlaceRefusal::WrongChannel),
                "{elsewhere:?}"
            );
        }

        let post = |channel: &str, message: &str| DiscordPost::Model {
            id: Uuid::new_v4(),
            kind: notify::KIND_REQUEST.into(),
            ref_id: Uuid::new_v4().to_string(),
            channel_id: channel.into(),
            message_id: message.into(),
            thread_id: None,
            created: time::OffsetDateTime::now_utc(),
        };
        assert_eq!(check_message(&here, &[post("100", "5000")]), Ok(()));
        // Any of the request's messages
        assert_eq!(
            check_message(&here, &[post("100", "5001"), post("100", "5000")]),
            Ok(())
        );
        for posts in [vec![], vec![post("100", "5001")], vec![post("101", "5000")]] {
            assert_eq!(
                check_message(&here, &posts),
                Err(PlaceRefusal::WrongMessage),
                "{posts:?}"
            );
        }
        assert_eq!(
            check_message(
                &place(Some("100"), None, None, None),
                &[post("100", "5000")]
            ),
            Err(PlaceRefusal::WrongMessage)
        );
        assert_eq!(PlaceRefusal::WrongChannel.code(), "wrong_channel");
        assert_eq!(PlaceRefusal::WrongMessage.code(), "wrong_message");
    }

    #[test]
    fn presser_ids() {
        assert_eq!(
            clicker_id(&json!({"member": {"user": {"id": "123"}}})),
            Some("123".into())
        );
        assert_eq!(
            clicker_id(&json!({"user": {"id": "456"}})),
            Some("456".into())
        );
        assert_eq!(clicker_id(&json!({"user": {"id": "x"}})), None);
        assert_eq!(clicker_id(&json!({})), None);
    }
}
