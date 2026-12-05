//! Approve and Deny buttons. A press is checked again in full when it
//! arrives (the request, the configuration and the presser's link and
//! permissions may have changed since the message was posted) with
//! `check_chat_decision`, then decided through the same functions the admin
//! interface uses, which change a request only while it is still pending:
//! two presses at once decide it once.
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
use warpgate_common::{AdminPermission, ChatLanguage};
use warpgate_core::admin_permissions::user_admin_permission_set;
use warpgate_core::logging::AuditEvent;
use warpgate_core::ticket_requests::{approve_ticket_request, deny_ticket_request};
use warpgate_db_entities::TicketRequest::TicketRequestStatus;
use warpgate_db_entities::{DiscordUserLink, Target, TicketRequest};

use crate::http::is_snowflake;
use crate::lang::{self, Msg};
use crate::{Bot, Settings};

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

/// `wg:approve:<uuid>` or `wg:deny:<uuid>`; anything else is not ours.
pub fn parse_custom_id(custom_id: &str) -> Option<(Action, Uuid)> {
    let rest = custom_id.strip_prefix("wg:")?;
    let (action, id) = rest.split_once(':')?;
    let action = match action {
        "approve" => Action::Approve,
        "deny" => Action::Deny,
        _ => return None,
    };
    // Canonical form only, so one request has one custom id
    let parsed = Uuid::parse_str(id).ok()?;
    (parsed.hyphenated().to_string() == id).then_some((action, parsed))
}

const fn refusal_code(refusal: ChatRefusal) -> &'static str {
    match refusal {
        ChatRefusal::Disabled => "disabled",
        ChatRefusal::TargetNotListed => "target_not_listed",
        ChatRefusal::Permanent => "permanent",
        ChatRefusal::RoleHoldersOnly => "role_holders_only",
        ChatRefusal::Elevated => "elevated",
        ChatRefusal::NoDuration => "no_duration",
        ChatRefusal::TooLong => "too_long",
        ChatRefusal::NotPending => "not_pending",
        ChatRefusal::UnlinkedDecider => "unlinked",
        ChatRefusal::NoPermission => "no_permission",
        ChatRefusal::OwnRequest => "own_request",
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
    let empty = Settings::disabled();
    let s = settings.unwrap_or(&empty);
    Ok(ChatRequest {
        chat_approval_enabled: settings.is_some() && !s.chat_targets.is_empty(),
        target_listed: target
            .as_ref()
            .is_some_and(|t| s.chat_targets.contains(&t.name)),
        permanent: request.permanent,
        // A missing target counts as limited, which refuses
        role_holders_only: target
            .as_ref()
            .is_none_or(|t| t.ticket_requests_role_holders_only),
        duration_seconds: request
            .requested_duration_seconds
            .and_then(duration_for_policy),
        max_duration_seconds: s.chat_max_duration_seconds,
        pending: request.status == TicketRequestStatus::Pending,
        elevated: request.operation_grant.is_some(),
        elevated_allowed: settings.is_some() && s.chat_elevated,
    })
}

fn clicker_id(data: &Value) -> Option<String> {
    crate::at(data, "/member/user/id")
        .as_str()
        .or_else(|| crate::at(data, "/user/id").as_str())
        .filter(|id| is_snowflake(id))
        .map(String::from)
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
    let Some((action, request_id)) = parsed else {
        let _ = bot
            .http
            .interaction_callback(
                interaction_id,
                token,
                &json!({"type": REPLY, "data": {"content": Msg::NotOurs.text(l), "flags": EPHEMERAL}}),
            )
            .await;
        return;
    };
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
    let answer = match decide(bot, data, settings.as_ref(), action, request_id).await {
        Ok(answer) => answer,
        Err(e) => {
            warn!(error = %e, "Discord button press failed");
            Msg::CouldNotProcess.text(l).to_string()
        }
    };
    if let Some(application_id) = crate::at(data, "/application_id")
        .as_str()
        .filter(|a| is_snowflake(a))
        && bot
            .http
            .followup(
                application_id,
                token,
                &json!({"content": answer, "flags": EPHEMERAL, "allowed_mentions": {"parse": []}}),
            )
            .await
            .is_err()
    {
        warn!("Could not answer a Discord button press");
    }
}

async fn decide(
    bot: &Bot,
    data: &Value,
    settings: Option<&Settings>,
    action: Action,
    request_id: Uuid,
) -> Result<String, warpgate_common::WarpgateError> {
    let l = settings.map_or(ChatLanguage::En, |s| s.language);
    let Some(discord_user_id) = clicker_id(data) else {
        return Ok(Msg::UnknownPresser.text(l).into());
    };
    let refuse = |refusal: ChatRefusal, user_id| {
        AuditEvent::ChatTicketDecisionRefused {
            request_id,
            discord_user_id: discord_user_id.clone(),
            user_id,
            reason: refusal_code(refusal).into(),
        }
        .emit();
        Ok(fill(
            Msg::NotDone.text(l),
            &[("reason", lang::refusal(refusal).text(l))],
        ))
    };

    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .one(&bot.db)
        .await?
    else {
        return Ok(Msg::NoSuchRequest.text(l).into());
    };
    let link = DiscordUserLink::Entity::find()
        .filter(DiscordUserLink::Column::DiscordUserId.eq(discord_user_id.clone()))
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
    // The configuration in force at the moment of the press, not at start
    if let Err(refusal) = check_chat_decision(chat_request(bot, settings, &request).await?, decider)
    {
        return refuse(refusal, user_id);
    }
    let Some(user_id) = user_id else {
        return refuse(ChatRefusal::UnlinkedDecider, None);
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
                Some("Denied from Discord".into()),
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
    let answer = if approved { Msg::Approved } else { Msg::Denied };
    Ok(fill(answer.text(l), &[("id", &request_id.to_string())]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_ids() {
        let id = "0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b";
        assert_eq!(
            parse_custom_id(&format!("wg:approve:{id}")),
            Some((Action::Approve, Uuid::parse_str(id).unwrap()))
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
            "wg:approve:".to_string(),
            String::new(),
        ] {
            assert_eq!(parse_custom_id(&bad), None, "{bad}");
        }
        // Within Discord's 100-character limit
        assert!(format!("wg:approve:{id}").len() <= 100);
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
