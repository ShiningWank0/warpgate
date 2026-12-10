//! Posting. A scan reads ticket requests created since a stored position
//! and gives each a `slack_posts` row (unique per request); delivery claims
//! a row before posting it, so a restart or a second node does not post
//! twice. Once a posted request is decided (here, in the admin interface or
//! anywhere else), its message is updated with `chat.update`: the result,
//! who decided, the deny reason, and no buttons.
//!
//! The role's targets and command lines follow in a reply in the message's
//! thread, in one or more parts. Its parts are kept in `slack_replies` and
//! rewritten in place when the role changes; the reply is queued in the
//! outbox, so a failure is retried on its own and never holds up the
//! message or its buttons.

use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set,
};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tracing::{error, warn};
use uuid::Uuid;
use warpgate_common::ChatLanguage;
use warpgate_common::chat_approval_policy::check_chat_request;
use warpgate_common::chat_text::fill;
use warpgate_core::secret_masking::mask_str;
use warpgate_core::shown_role::{self, POST_TARGETS, ReplyItem, ShownRole};
use warpgate_core::ticket_requests::{RequestSubject, request_subject, request_weight};
use warpgate_db_entities::TicketRequest::{TicketRequestDeniedVia, TicketRequestStatus};
use warpgate_db_entities::{
    Role, SlackCursor, SlackOutbox, SlackPost, SlackReply, TicketRequest, User,
};

use crate::api::ApiError;
use crate::lang::{self, Msg};
use crate::press::{Action, button_value, chat_request};
use crate::text::{admin_link, fields, inline, plain};
use crate::{Bot, Settings};

/// Rows committed late are still seen: each scan looks this far behind.
/// The uniqueness of `slack_posts.request_id` absorbs the overlap.
const LOOKBACK: Duration = Duration::seconds(60);
pub const SCAN_LIMIT: u64 = 200;
const BATCH: u64 = 20;
pub(crate) const MAX_ATTEMPTS: i32 = 20;
const CURSOR: &str = "requests_created";
const ENABLED_AT: &str = "enabled_at";

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error(transparent)]
    Db(#[from] sea_orm::DbErr),
}

/// A stored time, created as `now` the first time it is asked for.
async fn stored_time(
    bot: &Bot,
    name: &str,
    now: OffsetDateTime,
) -> Result<OffsetDateTime, sea_orm::DbErr> {
    SlackCursor::Entity::insert(SlackCursor::ActiveModel {
        name: Set(name.to_string()),
        position: Set(now),
    })
    .on_conflict(
        OnConflict::column(SlackCursor::Column::Name)
            .do_nothing()
            .to_owned(),
    )
    .exec_without_returning(&bot.db)
    .await?;
    Ok(SlackCursor::Entity::find_by_id(name.to_string())
        .one(&bot.db)
        .await?
        .map_or(now, |c| c.position))
}

/// Where the next scan starts: a look-back before the last position, but
/// never before the integration was first enabled, so enabling it does not
/// post old requests.
async fn scan_start(bot: &Bot, now: OffsetDateTime) -> Result<OffsetDateTime, sea_orm::DbErr> {
    let floor = stored_time(bot, ENABLED_AT, now).await?;
    let position = stored_time(bot, CURSOR, now).await?;
    Ok((position - LOOKBACK).max(floor))
}

async fn advance(bot: &Bot, to: OffsetDateTime) -> Result<(), sea_orm::DbErr> {
    SlackCursor::Entity::update_many()
        .col_expr(SlackCursor::Column::Position, Expr::value(to))
        .filter(SlackCursor::Column::Name.eq(CURSOR))
        .filter(SlackCursor::Column::Position.lt(to))
        .exec(&bot.db)
        .await?;
    Ok(())
}

pub async fn run_once(bot: &Bot) -> Result<(), NotifyError> {
    let Some(s) = bot.settings().await else {
        return Ok(());
    };
    scan(bot, &s).await?;
    deliver_due(bot, &s).await?;
    show_decisions(bot, &s).await?;
    crate::logins::run_once(bot, &s).await?;
    crate::cancels::watch(bot).await?;
    crate::notices::scan(bot, &s).await?;
    crate::notices::deliver_due(bot, &s).await?;
    Ok(())
}

/// Queues the requests created since the last scan for the channel in force
/// now.
pub async fn scan(bot: &Bot, s: &Settings) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    let since = scan_start(bot, now).await?;
    let mut offset = 0;
    loop {
        let page = TicketRequest::Entity::find()
            .filter(TicketRequest::Column::Created.gt(since))
            .filter(TicketRequest::Column::Created.lte(now))
            .order_by_asc(TicketRequest::Column::Created)
            .order_by_asc(TicketRequest::Column::Id)
            .offset(offset)
            .limit(SCAN_LIMIT)
            .all(&bot.db)
            .await?;
        let read = page.len() as u64;
        for r in page {
            SlackPost::Entity::insert(SlackPost::ActiveModel {
                id: Set(Uuid::new_v4()),
                request_id: Set(r.id),
                team_id: Set(s.team_id.clone()),
                channel_id: Set(s.approvals_channel.clone()),
                message_ts: Set(None),
                created: Set(now),
                next_attempt_at: Set(now),
                attempts: Set(0),
                finished_at: Set(None),
                gave_up_at: Set(None),
            })
            .on_conflict(
                OnConflict::column(SlackPost::Column::RequestId)
                    .do_nothing()
                    .to_owned(),
            )
            .exec_without_returning(&bot.db)
            .await?;
        }
        if read < SCAN_LIMIT {
            break;
        }
        offset += read;
    }
    advance(bot, now).await
}

fn duration_text(l: ChatLanguage, request: &TicketRequest::Model) -> String {
    if request.permanent {
        return Msg::Permanent.text(l).into();
    }
    match request.requested_duration_seconds {
        Some(s) if s % 60 == 0 => fill(Msg::Minutes.text(l), &[("n", &(s / 60).to_string())]),
        Some(s) => fill(Msg::Seconds.text(l), &[("n", &s.to_string())]),
        None => Msg::NotLimited.text(l).into(),
    }
}

/// Untrusted text as a post shows it: secrets masked, one line, bounded
pub(crate) fn shown_text(text: &str, max_chars: usize) -> String {
    inline(&mask_str(text), max_chars)
}

/// Target names as a post shows them: the first few, then how many more
fn target_names(l: ChatLanguage, names: &[String]) -> String {
    let mut shown: Vec<String> = names
        .iter()
        .take(POST_TARGETS)
        .map(|n| shown_text(n, 60))
        .collect();
    let more = names.len().saturating_sub(POST_TARGETS);
    if more > 0 {
        shown.push(fill(Msg::MoreTargets.text(l), &[("n", &more.to_string())]));
    }
    shown.join(", ")
}

/// What the post shows of the requested role, below the request's own
/// lines: its targets (new for the requester or already reachable), what
/// may run, and its description. The digest goes into the approve button.
pub(crate) struct RoleDetail {
    pub lines: Vec<String>,
    pub shown: ShownRole,
}

pub(crate) async fn role_detail(
    bot: &Bot,
    l: ChatLanguage,
    request: &TicketRequest::Model,
    role: &Role::Model,
) -> Result<RoleDetail, sea_orm::DbErr> {
    let shown = shown_role::load(&bot.db, role, request.user_id).await?;
    let (targets, new, reached) = (&shown.targets, shown.new_targets(), &shown.reachable);
    let mut lines = vec![];
    if targets.is_empty() {
        lines.push(Msg::NoTargetsLine.text(l).into());
    }
    if !new.is_empty() {
        lines.push(fill(
            Msg::NewTargetsLine.text(l),
            &[("targets", &target_names(l, &new))],
        ));
    }
    if !reached.is_empty() {
        lines.push(fill(
            Msg::ReachableTargetsLine.text(l),
            &[("targets", &target_names(l, reached))],
        ));
    }
    let what = if shown.any_command {
        Msg::AnyCommand.text(l).to_string()
    } else if shown.commands.is_empty() {
        Msg::NoCommands.text(l).to_string()
    } else {
        fill(
            Msg::RegisteredCommands.text(l),
            &[("n", &shown.commands.len().to_string())],
        )
    };
    let secrets = if shown.secrets_unmasked {
        Msg::NotMasked
    } else {
        Msg::Masked
    };
    lines.push(fill(
        Msg::RunsLine.text(l),
        &[("what", &what), ("secrets", secrets.text(l))],
    ));
    if !role.description.trim().is_empty() {
        lines.push(fill(
            Msg::RoleDescriptionLine.text(l),
            &[("text", &shown_text(&role.description, 200))],
        ));
    }
    Ok(RoleDetail { lines, shown })
}

/// The blocks of the reply under a request's post: every target of the
/// role, then the full command lines (or that any command may run). Every
/// text is masked and made one line; a block may hold several lines.
pub(crate) fn reply_blocks(l: ChatLanguage, shown: &ShownRole) -> Vec<String> {
    let mut blocks = vec![fill(
        Msg::ReplyTargetsTitle.text(l),
        &[("n", &shown.targets.len().to_string())],
    )];
    blocks.extend(
        shown
            .targets
            .iter()
            .map(|t| format!("• {}", shown_text(t, 200))),
    );
    if shown.any_command {
        blocks.push(Msg::ReplyAnyCommand.text(l).into());
        return blocks;
    }
    let items = shown_role::reply_items(shown);
    if items.is_empty() {
        blocks.push(Msg::ReplyNoCommands.text(l).into());
        return blocks;
    }
    blocks.push(Msg::ReplyCommandsTitle.text(l).into());
    for item in items {
        blocks.push(match item {
            ReplyItem::Command { name, line, params } => {
                let mut block =
                    format!("• {}: {}", shown_text(&name, 100), shown_text(&line, 1000));
                for param in params {
                    block.push_str("\n    ");
                    block.push_str(&shown_text(&param, 300));
                }
                block
            }
            ReplyItem::Broken { name } => format!(
                "• {}",
                fill(
                    Msg::ReplyBroken.text(l),
                    &[("name", &shown_text(&name, 100))]
                )
            ),
        });
    }
    blocks
}

/// Room kept in each reply for its title line
const REPLY_TITLE_CHARS: usize = 300;

/// Characters in a section's text: Slack allows 3000
/// (<https://docs.slack.dev/reference/block-kit/blocks/section-block>)
pub(crate) const REPLY_TEXT_CHARS: usize = 3000;

/// The replies under a request's post, in order, as `chat.postMessage`
/// bodies without channel and thread. Untrusted text only in `plain_text`;
/// the fallback text holds none.
pub(crate) fn reply_bodies(l: ChatLanguage, request_id: Uuid, shown: &ShownRole) -> Vec<Value> {
    let parts = shown_role::pack(
        &reply_blocks(l, shown),
        REPLY_TEXT_CHARS - REPLY_TITLE_CHARS,
    );
    let count = parts.len().to_string();
    let id = request_id.to_string();
    let role = shown_text(&shown.name, 100);
    parts
        .into_iter()
        .enumerate()
        .map(|(i, part)| {
            let n = (i + 1).to_string();
            let vars = [("id", id.as_str()), ("part", &n), ("parts", &count), ("role", &role)];
            json!({
                "text": fill(Msg::ReplyFallback.text(l), &vars),
                "blocks": [
                    {"type": "section", "text": plain(&format!("{}\n{part}", fill(Msg::ReplyTitle.text(l), &vars)))},
                ],
                "unfurl_links": false,
                "unfurl_media": false,
            })
        })
        .collect()
}

/// The digest an approve button carries when there is no role to show (a
/// request for a target, or a role that is gone): it matches no role, and
/// such a request cannot be approved anyway
const NO_ROLE_DIGEST: &str = "00000000000000000000000000000000";

/// The message for a request as it stands now: with buttons only while it
/// is pending and `check_chat_request` allows chat decisions, with the
/// result once it is decided. `None` if the request is gone.
pub async fn compose(
    bot: &Bot,
    s: &Settings,
    request_id: Uuid,
) -> Result<Option<(Value, bool)>, sea_orm::DbErr> {
    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .one(&bot.db)
        .await?
    else {
        return Ok(None);
    };
    let user = User::Entity::find_by_id(request.user_id)
        .one(&bot.db)
        .await?;
    let subject = request_subject(&bot.db, &request).await?;
    let weight = request_weight(&subject);
    // The language in force now: a message updated after a reload is
    // written in the new language
    let l = s.language;
    let mut who = user.as_ref().map_or_else(
        || Msg::DeletedUser.text(l).into(),
        |u| shown_text(&u.username, 100),
    );
    if user.as_ref().is_some_and(|u| u.is_agent) {
        who = fill(Msg::Agent.text(l), &[("user", &who)]);
    }
    let subject_line = match &subject {
        RequestSubject::Role(role) => fill(
            Msg::RoleLine.text(l),
            &[("role", &shown_text(&role.name, 100))],
        ),
        RequestSubject::Target(name) => fill(
            Msg::TargetLine.text(l),
            &[("target", &shown_text(name, 100))],
        ),
        RequestSubject::Gone if request.role_id.is_some() => {
            fill(Msg::RoleLine.text(l), &[("role", Msg::DeletedRole.text(l))])
        }
        RequestSubject::Gone => fill(
            Msg::TargetLine.text(l),
            &[("target", Msg::DeletedTarget.text(l))],
        ),
    };
    let detail = match &subject {
        RequestSubject::Role(role) => Some(role_detail(bot, l, &request, role).await?),
        _ => None,
    };
    let digest = detail
        .as_ref()
        .map_or_else(|| NO_ROLE_DIGEST.to_string(), |d| d.shown.digest());
    let id = request.id.to_string();

    let decided = request.status != TicketRequestStatus::Pending;
    let (title, notice) = match request.status {
        TicketRequestStatus::Pending => (Msg::PendingTitle, Msg::PendingNotice),
        TicketRequestStatus::Approved => (Msg::ApprovedTitle, Msg::ApprovedNotice),
        TicketRequestStatus::Denied => (Msg::DeniedTitle, Msg::DeniedNotice),
        TicketRequestStatus::Cancelled => (Msg::CancelledTitle, Msg::CancelledNotice),
    };
    let mut lines = vec![
        fill(Msg::RequesterLine.text(l), &[("who", &who)]),
        subject_line,
        fill(
            Msg::DurationLine.text(l),
            &[("duration", &duration_text(l, &request))],
        ),
        fill(
            Msg::ReasonLine.text(l),
            &[("reason", &shown_text(&request.description, 300))],
        ),
        fill(Msg::RequestLine.text(l), &[("id", &id)]),
    ];
    if decided {
        let by = match request.resolved_by_user_id {
            Some(uid) => User::Entity::find_by_id(uid)
                .one(&bot.db)
                .await?
                .map_or_else(
                    || Msg::DeletedDecider.text(l).into(),
                    |u| shown_text(&u.username, 100),
                ),
            None if request.denied_via == Some(TicketRequestDeniedVia::Expiry) => {
                Msg::AutomaticExpiry.text(l).into()
            }
            None => Msg::AutomaticApproval.text(l).into(),
        };
        lines.push(fill(Msg::DecidedByLine.text(l), &[("by", &by)]));
        // An expiry's fixed reason repeats the decider line, untranslated
        if let Some(reason) = request
            .deny_reason
            .as_ref()
            .filter(|_| request.denied_via != Some(TicketRequestDeniedVia::Expiry))
        {
            lines.push(fill(
                Msg::DenyReasonLine.text(l),
                &[("reason", &shown_text(reason, 300))],
            ));
        }
        if request.status == TicketRequestStatus::Cancelled {
            lines.extend(crate::cancels::cancelled_lines(
                l,
                &warpgate_core::approval_cancel::role_approval_state(&bot.db, &request).await?,
            ));
        }
    }
    let mut blocks = vec![];
    // Heavy access is said first, before anything else in the message
    let marker = weight.marker(l);
    if let Some(marker) = marker {
        blocks.push(json!({"type": "section", "text": plain(marker)}));
    }
    blocks.push(json!({"type": "header", "text": plain(title.text(l))}));
    blocks.push(fields(&lines));
    if let Some(detail) = &detail {
        blocks.push(fields(&detail.lines));
    }
    if !decided {
        match check_chat_request(chat_request(Some(s), &request)) {
            Ok(()) => blocks.push(json!({
                "type": "actions",
                "elements": [
                    {"type": "button", "style": "primary", "text": plain(Msg::ApproveButton.text(l)),
                     "action_id": Action::Approve.action_id(), "value": button_value(Action::Approve, request.id, weight, &digest)},
                    {"type": "button", "style": "danger", "text": plain(Msg::DenyButton.text(l)),
                     "action_id": Action::Deny.action_id(), "value": button_value(Action::Deny, request.id, weight, &digest)},
                ],
            })),
            Err(refusal) => blocks.push(json!({
                "type": "context",
                "elements": [plain(&fill(
                    Msg::DecideInAdmin.text(l),
                    &[("refusal", lang::policy_refusal(refusal).text(l))],
                ))],
            })),
        }
    }
    if let Some(base) = &s.admin_url {
        blocks.push(admin_link(
            &format!("{base}#/status/requests"),
            Msg::OpenInWarpgate.text(l),
        ));
    }
    // The fallback text (notifications) carries nothing untrusted
    let mut text = fill(notice.text(l), &[("id", &id)]);
    if let Some(marker) = marker {
        text = format!("{marker}\n{text}");
    }
    Ok(Some((
        json!({
            "text": text,
            "blocks": blocks,
            "unfurl_links": false,
            "unfurl_media": false,
        }),
        decided,
    )))
}

fn insert(body: &mut Value, key: &str, value: Value) {
    if let Some(object) = body.as_object_mut() {
        object.insert(key.into(), value);
    }
}

async fn finish(bot: &Bot, id: Uuid) -> Result<(), sea_orm::DbErr> {
    SlackPost::Entity::update_many()
        .col_expr(
            SlackPost::Column::FinishedAt,
            Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(SlackPost::Column::Id.eq(id))
        .exec(&bot.db)
        .await?;
    Ok(())
}

/// Ends a request's message whose posting or update is not tried again (a
/// permanent error, or too many attempts), recorded as given up
async fn give_up(bot: &Bot, id: Uuid) -> Result<(), sea_orm::DbErr> {
    error!("Gave up on the Slack message of a ticket request; it is not retried");
    let now = OffsetDateTime::now_utc();
    SlackPost::Entity::update_many()
        .col_expr(SlackPost::Column::FinishedAt, Expr::value(now))
        .col_expr(SlackPost::Column::GaveUpAt, Expr::value(now))
        .filter(SlackPost::Column::Id.eq(id))
        .exec(&bot.db)
        .await?;
    Ok(())
}

/// Posts the queued requests that are due.
pub async fn deliver_due(bot: &Bot, s: &Settings) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    let due = SlackPost::Entity::find()
        .filter(SlackPost::Column::MessageTs.is_null())
        .filter(SlackPost::Column::FinishedAt.is_null())
        .filter(SlackPost::Column::NextAttemptAt.lte(now))
        .order_by_asc(SlackPost::Column::NextAttemptAt)
        .limit(BATCH)
        .all(&bot.db)
        .await?;
    for item in due {
        // Claim the row; the claim also schedules its retry. The attempt
        // count is the row's version.
        let retry_at = now + Duration::seconds(10 * 2i64.pow(item.attempts.clamp(0, 8) as u32));
        let claim = SlackPost::Entity::update_many()
            .col_expr(SlackPost::Column::NextAttemptAt, Expr::value(retry_at))
            .col_expr(SlackPost::Column::Attempts, Expr::value(item.attempts + 1))
            .filter(SlackPost::Column::Id.eq(item.id))
            .filter(SlackPost::Column::MessageTs.is_null())
            .filter(SlackPost::Column::Attempts.eq(item.attempts))
            .exec(&bot.db)
            .await?;
        if claim.rows_affected != 1 {
            continue;
        }
        // Posted only to the channel and workspace in force now
        let same_place = item.channel_id == s.approvals_channel && item.team_id == s.team_id;
        if !same_place {
            finish(bot, item.id).await?;
            continue;
        }
        let Some((mut body, decided)) = compose(bot, s, item.request_id).await? else {
            finish(bot, item.id).await?;
            continue;
        };
        insert(&mut body, "channel", json!(item.channel_id));
        match bot.api.post_message(&body).await {
            Ok(ts) => {
                SlackPost::Entity::update_many()
                    .col_expr(SlackPost::Column::MessageTs, Expr::value(ts))
                    .filter(SlackPost::Column::Id.eq(item.id))
                    .exec(&bot.db)
                    .await?;
                // The message is posted: failing here must not post it again
                if let Err(e) = queue_reply(&bot.db, item.request_id).await {
                    warn!(error = %e, "Could not queue the reply under a Slack request message");
                }
                if decided {
                    finish(bot, item.id).await?;
                    queue_cancel_reply(bot, item.request_id).await;
                }
            }
            Err(e) => {
                warn!(error = %e, "Slack post of a ticket request will be retried");
                if e.is_permanent() || item.attempts + 1 >= MAX_ATTEMPTS {
                    give_up(bot, item.id).await?;
                }
            }
        }
    }
    Ok(())
}

/// Rewrites a posted request's message as it stands now, so that it shows
/// what changed (the marker of a role that became heavier) and its approve
/// button carries the new weight. A failure is logged; the next press is
/// checked again either way.
pub async fn refresh(bot: &Bot, s: &Settings, post: &SlackPost::Model) {
    let Some(ts) = post.message_ts.clone() else {
        return;
    };
    let body = match compose(bot, s, post.request_id).await {
        Ok(Some((mut body, _))) => {
            insert(&mut body, "channel", json!(post.channel_id));
            insert(&mut body, "ts", json!(ts));
            body
        }
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "Could not compose a Slack message again");
            return;
        }
    };
    if let Err(e) = bot.api.update_message(&body).await {
        warn!(error = %e, "Could not update a Slack message to show a change");
    }
    if let Err(e) = sync_replies(bot, s, post.request_id).await {
        warn!(error = %e, "Could not update the reply under a Slack message; will retry");
        if let Err(e) = queue_reply(&bot.db, post.request_id).await {
            warn!(error = %e, "Could not queue the reply under a Slack request message");
        }
    }
}

/// The outbox kind of the reply under a request's message; its `ref_id` is
/// the request id
pub const KIND_REPLY: &str = "ticket_request_reply";

/// Queues (or queues again, as due now) the reply under a request's message
pub async fn queue_reply(
    db: &impl sea_orm::ConnectionTrait,
    request_id: Uuid,
) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    SlackOutbox::Entity::insert(SlackOutbox::ActiveModel {
        id: Set(Uuid::new_v4()),
        kind: Set(KIND_REPLY.into()),
        ref_id: Set(request_id.to_string()),
        created: Set(now),
        next_attempt_at: Set(now),
        delivered_at: Set(None),
        gave_up_at: Set(None),
        attempts: Set(0),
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

#[derive(Debug, thiserror::Error)]
pub enum ReplyError {
    #[error(transparent)]
    Db(#[from] sea_orm::DbErr),
    #[error(transparent)]
    Api(#[from] ApiError),
}

impl ReplyError {
    pub fn is_permanent(&self) -> bool {
        matches!(self, Self::Api(e) if e.is_permanent())
    }
}

/// Makes the reply under a request's message show the role as it is now:
/// parts already posted are edited, missing ones posted in the message's
/// thread, surplus ones deleted. Every part posted is kept at once, so a
/// retry continues where it stopped. Nothing to do before the message is
/// posted, or for a request without a role.
pub async fn sync_replies(bot: &Bot, s: &Settings, request_id: Uuid) -> Result<(), ReplyError> {
    let Some(post) = SlackPost::Entity::find()
        .filter(SlackPost::Column::RequestId.eq(request_id))
        .one(&bot.db)
        .await?
    else {
        return Ok(());
    };
    let Some(thread_ts) = post.message_ts.clone() else {
        return Ok(());
    };
    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .one(&bot.db)
        .await?
    else {
        return Ok(());
    };
    let bodies = match request_subject(&bot.db, &request).await? {
        RequestSubject::Role(role) => {
            let shown = shown_role::load(&bot.db, &role, request.user_id).await?;
            reply_bodies(s.language, request_id, &shown)
        }
        _ => vec![],
    };
    let existing = SlackReply::Entity::find()
        .filter(SlackReply::Column::RequestId.eq(request_id))
        .order_by_asc(SlackReply::Column::Part)
        .all(&bot.db)
        .await?;
    for (i, body) in bodies.iter().enumerate() {
        let part = i32::try_from(i + 1).unwrap_or(i32::MAX);
        let mut body = body.clone();
        if let Some(reply) = existing.iter().find(|r| r.part == part) {
            if let Some(object) = body.as_object_mut() {
                // Arguments of chat.postMessage only
                object.remove("unfurl_links");
                object.remove("unfurl_media");
            }
            insert(&mut body, "channel", json!(reply.channel_id));
            insert(&mut body, "ts", json!(reply.message_ts));
            bot.api.update_message(&body).await?;
            continue;
        }
        insert(&mut body, "channel", json!(post.channel_id));
        insert(&mut body, "thread_ts", json!(thread_ts));
        let ts = bot.api.post_message(&body).await?;
        SlackReply::ActiveModel {
            id: Set(Uuid::new_v4()),
            request_id: Set(request_id),
            part: Set(part),
            channel_id: Set(post.channel_id.clone()),
            thread_ts: Set(thread_ts.clone()),
            message_ts: Set(ts),
            created: Set(OffsetDateTime::now_utc()),
        }
        .insert(&bot.db)
        .await?;
    }
    for reply in existing {
        if usize::try_from(reply.part).is_ok_and(|p| p > bodies.len()) {
            bot.api
                .delete_message(&reply.channel_id, &reply.message_ts)
                .await?;
            SlackReply::Entity::delete_by_id(reply.id)
                .exec(&bot.db)
                .await?;
        }
    }
    Ok(())
}

/// Queues the reply with the Cancel button under a decided request's
/// message: it is posted only if the request was approved and its approval
/// can be cancelled
async fn queue_cancel_reply(bot: &Bot, request_id: Uuid) {
    let approval = crate::cancels::Approval::Ticket(request_id);
    if let Err(e) = crate::cancels::queue(&bot.db, approval).await {
        warn!(error = %e, "Could not queue the Cancel reply under a Slack request message");
    }
}

/// Updates posted messages whose request was decided since.
pub async fn show_decisions(bot: &Bot, s: &Settings) -> Result<(), sea_orm::DbErr> {
    let open = SlackPost::Entity::find()
        .filter(SlackPost::Column::MessageTs.is_not_null())
        .filter(SlackPost::Column::FinishedAt.is_null())
        .inner_join(TicketRequest::Entity)
        .filter(TicketRequest::Column::Status.ne(TicketRequestStatus::Pending))
        .order_by_asc(SlackPost::Column::Created)
        .limit(BATCH)
        .all(&bot.db)
        .await?;
    for post in open {
        let Some(ts) = post.message_ts.clone() else {
            continue;
        };
        let Some((mut body, _)) = compose(bot, s, post.request_id).await? else {
            finish(bot, post.id).await?;
            continue;
        };
        insert(&mut body, "channel", json!(post.channel_id));
        insert(&mut body, "ts", json!(ts));
        match bot.api.update_message(&body).await {
            Ok(()) => {
                finish(bot, post.id).await?;
                queue_cancel_reply(bot, post.request_id).await;
            }
            Err(e) if e.is_permanent() => {
                warn!(error = %e, "Could not show a decision on its Slack message; giving up");
                give_up(bot, post.id).await?;
            }
            Err(e) => {
                warn!(error = %e, "Could not show a decision on its Slack message; will retry")
            }
        }
    }
    Ok(())
}
