//! Notifications. The scan reads Warpgate's own tables (requests, tickets,
//! the audit log, agent reports) from a stored position and queues one outbox
//! row per event; delivery posts queued rows. Both are idempotent: the outbox
//! is unique per event, and a row is claimed before it is posted, so a
//! restart or a second node does not post twice.

use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, Set,
};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tracing::{debug, warn};
use uuid::Uuid;
use warpgate_common::ChatLanguage;
use warpgate_common::agent_policy::ReportKind;
use warpgate_common::chat_approval_policy::check_chat_request;
use warpgate_common::chat_text::fill;
use warpgate_common::request_weight::RequestWeight;
use warpgate_core::ticket_requests::{RequestSubject, request_subject, request_weight};
use warpgate_db_entities::TicketRequest::TicketRequestStatus;
use warpgate_db_entities::{
    AgentReport, DiscordCursor, DiscordOutbox, DiscordPost, LogEntry, Ticket, TicketRequest, User,
};

use crate::interactions::{approve_custom_id, chat_request};
use crate::lang::{self, Msg};
use crate::text::{inline, message};
use crate::{Bot, Settings, http};

pub const KIND_REQUEST: &str = "ticket_request";
pub const KIND_DECISION: &str = "ticket_decision";
pub const KIND_EXPIRED: &str = "ticket_expired";
pub const KIND_ALERT: &str = "alert";
pub const KIND_REPORT: &str = "agent_report";

/// Rows committed late (a transaction that started before the last scan) are
/// still seen: each scan looks this far behind its position. The outbox's
/// uniqueness absorbs the overlap.
const LOOKBACK: Duration = Duration::seconds(60);
/// Rows per page of a scan; a scan reads as many pages as its window holds.
pub(crate) const SCAN_LIMIT: u64 = 200;
const DELIVERY_BATCH: u64 = 20;
const MAX_ATTEMPTS: i32 = 20;

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error(transparent)]
    Db(#[from] sea_orm::DbErr),
}

/// A stored time, created as `now` the first time it is asked for: a scan
/// first seen starts now, so enabling the integration does not replay
/// history.
async fn cursor(bot: &Bot, name: &str) -> Result<OffsetDateTime, sea_orm::DbErr> {
    if let Some(c) = DiscordCursor::Entity::find_by_id(name.to_string())
        .one(&bot.db)
        .await?
    {
        return Ok(c.position);
    }
    let now = OffsetDateTime::now_utc();
    DiscordCursor::Entity::insert(DiscordCursor::ActiveModel {
        name: Set(name.to_string()),
        position: Set(now),
    })
    .on_conflict(
        OnConflict::column(DiscordCursor::Column::Name)
            .do_nothing()
            .to_owned(),
    )
    .exec_without_returning(&bot.db)
    .await?;
    Ok(now)
}

async fn advance(bot: &Bot, name: &str, to: OffsetDateTime) -> Result<(), sea_orm::DbErr> {
    DiscordCursor::Entity::update_many()
        .col_expr(DiscordCursor::Column::Position, Expr::value(to))
        .filter(DiscordCursor::Column::Name.eq(name))
        .filter(DiscordCursor::Column::Position.lt(to))
        .exec(&bot.db)
        .await?;
    Ok(())
}

/// The stored time below which a kind posts nothing: the last time it was
/// seen switched off (or the integration off).
fn floor_name(name: &str) -> String {
    format!("{name}:off")
}

/// Where a scan starts: a look-back before its position, but never before
/// its kind was last seen switched off, so that switching a kind on posts
/// what happens from then on and not what happened while it was off.
async fn scan_start(bot: &Bot, name: &str) -> Result<OffsetDateTime, sea_orm::DbErr> {
    let position = cursor(bot, name).await?;
    let floor = cursor(bot, &floor_name(name)).await?;
    Ok((position - LOOKBACK).max(floor))
}

/// Sets a stored time to `now`, creating it if needed.
async fn set_now(bot: &Bot, name: &str, now: OffsetDateTime) -> Result<(), sea_orm::DbErr> {
    cursor(bot, name).await?;
    advance(bot, name, now).await
}

/// A kind seen switched off: its position and floor move to now.
async fn switched_off(bot: &Bot, name: &str, now: OffsetDateTime) -> Result<(), sea_orm::DbErr> {
    set_now(bot, name, now).await?;
    set_now(bot, &floor_name(name), now).await
}

/// The integration is off: every position and floor moves to now, so that
/// switching it on posts what happens from then on. Only rows a scan already
/// created are moved; nothing is created.
pub async fn integration_off(db: &sea_orm::DatabaseConnection) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    DiscordCursor::Entity::update_many()
        .col_expr(DiscordCursor::Column::Position, Expr::value(now))
        .filter(DiscordCursor::Column::Position.lt(now))
        .exec(db)
        .await?;
    Ok(())
}

pub async fn enqueue(
    db: &impl ConnectionTrait,
    kind: &str,
    ref_id: &str,
) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    DiscordOutbox::Entity::insert(DiscordOutbox::ActiveModel {
        id: Set(Uuid::new_v4()),
        kind: Set(kind.into()),
        ref_id: Set(ref_id.into()),
        created: Set(now),
        next_attempt_at: Set(now),
        delivered_at: Set(None),
        attempts: Set(0),
    })
    .on_conflict(
        OnConflict::columns([DiscordOutbox::Column::Kind, DiscordOutbox::Column::RefId])
            .do_nothing()
            .to_owned(),
    )
    .exec_without_returning(db)
    .await?;
    Ok(())
}

/// Every row of `select` whose `time` lies in `(since, until]`, read in
/// pages of [`SCAN_LIMIT`] ordered by `(time, id)` until a page comes back
/// short. However many rows share one window, the scan reads them all and
/// its position then moves to `until`, so it never gets stuck re-reading the
/// first page. Paging is by offset within the fixed window: a row committed
/// meanwhile can shift a page and be read twice, which the outbox absorbs,
/// but never be passed over.
async fn window<E>(
    db: &sea_orm::DatabaseConnection,
    select: sea_orm::Select<E>,
    time: E::Column,
    id: E::Column,
    since: OffsetDateTime,
    until: OffsetDateTime,
) -> Result<Vec<E::Model>, sea_orm::DbErr>
where
    E: EntityTrait,
{
    let mut rows = Vec::new();
    let mut offset = 0;
    loop {
        let page = select
            .clone()
            .filter(time.gt(since))
            .filter(time.lte(until))
            .order_by_asc(time)
            .order_by_asc(id)
            .offset(offset)
            .limit(SCAN_LIMIT)
            .all(db)
            .await?;
        let read = page.len() as u64;
        rows.extend(page);
        if read < SCAN_LIMIT {
            return Ok(rows);
        }
        offset += read;
    }
}

/// The scan of agent reports and the stored floor of each report kind
const REPORTS: &str = "reports";

fn report_floor(kind: ReportKind) -> String {
    format!("{REPORTS}.{}", kind.as_str())
}

/// Queues what happened since the last scan, under the settings in force now.
/// A kind switched off queues nothing and its position moves on, so
/// switching it on later does not replay what happened meanwhile.
pub async fn scan(bot: &Bot) -> Result<(), NotifyError> {
    let Some(s) = bot.settings().await else {
        return Ok(());
    };
    let now = OffsetDateTime::now_utc();

    // Approvals: on whenever the integration is enabled
    if s.approvals_channel.is_some() {
        let since = scan_start(bot, "requests_created").await?;
        for r in window(
            &bot.db,
            TicketRequest::Entity::find(),
            TicketRequest::Column::Created,
            TicketRequest::Column::Id,
            since,
            now,
        )
        .await?
        {
            enqueue(&bot.db, KIND_REQUEST, &r.id.to_string()).await?;
        }
        advance(bot, "requests_created", now).await?;

        let since = scan_start(bot, "requests_resolved").await?;
        for r in window(
            &bot.db,
            TicketRequest::Entity::find(),
            TicketRequest::Column::ResolvedAt,
            TicketRequest::Column::Id,
            since,
            now,
        )
        .await?
        {
            enqueue(&bot.db, KIND_DECISION, &r.id.to_string()).await?;
        }
        advance(bot, "requests_resolved", now).await?;

        // A ticket handed out for a request reached its expiry
        let since = scan_start(bot, "tickets_expired").await?;
        for t in window(
            &bot.db,
            Ticket::Entity::find(),
            Ticket::Column::Expiry,
            Ticket::Column::Id,
            since,
            now,
        )
        .await?
        {
            if let Some(r) = TicketRequest::Entity::find()
                .filter(TicketRequest::Column::TicketId.eq(t.id))
                .one(&bot.db)
                .await?
            {
                enqueue(&bot.db, KIND_EXPIRED, &r.id.to_string()).await?;
            }
        }
        advance(bot, "tickets_expired", now).await?;
    }

    if s.alerts_channel.is_some() && !s.alert_events.is_empty() {
        let since = scan_start(bot, "audit").await?;
        for entry in window(
            &bot.db,
            LogEntry::Entity::find().filter(LogEntry::Column::Target.eq("audit")),
            LogEntry::Column::Timestamp,
            LogEntry::Column::Id,
            since,
            now,
        )
        .await?
        {
            if crate::at(&entry.values, "/_type")
                .as_str()
                .is_some_and(|t| s.alert_events.contains(t))
            {
                enqueue(&bot.db, KIND_ALERT, &entry.id.to_string()).await?;
            }
        }
        advance(bot, "audit", now).await?;
    } else {
        switched_off(bot, "audit", now).await?;
    }

    // One scan for the three report kinds; each kind has its own floor
    let mut floors = vec![];
    for kind in ReportKind::ALL {
        let name = report_floor(kind);
        if report_channel(&s, kind).is_some() {
            floors.push((kind, cursor(bot, &name).await?));
        } else {
            set_now(bot, &name, now).await?;
        }
    }
    if let Some(earliest) = floors.iter().map(|(_, f)| *f).min() {
        let since = scan_start(bot, REPORTS).await?.max(earliest);
        for r in window(
            &bot.db,
            AgentReport::Entity::find(),
            AgentReport::Column::Created,
            AgentReport::Column::Id,
            since,
            now,
        )
        .await?
        {
            let after_floor = floors
                .iter()
                .any(|(k, f)| ReportKind::parse(&r.kind) == Some(*k) && r.created > *f);
            if after_floor {
                enqueue(&bot.db, KIND_REPORT, &r.id.to_string()).await?;
            }
        }
        advance(bot, REPORTS, now).await?;
    } else {
        switched_off(bot, REPORTS, now).await?;
    }
    Ok(())
}

fn report_channel(s: &Settings, kind: ReportKind) -> Option<&String> {
    match kind {
        ReportKind::PeriodicCheck => s.periodic_checks_channel.as_ref(),
        ReportKind::Vulnerability => s.vulnerabilities_channel.as_ref(),
        ReportKind::WorkLog => s.work_logs_channel.as_ref(),
    }
}

/// A message ready to post, and whether to open a thread under it.
pub(crate) struct Post {
    pub channel_id: String,
    pub body: Value,
    pub thread_name: Option<String>,
}

fn body(lines: &[String], components: Option<Value>) -> Value {
    let mut body = json!({
        "content": message(lines),
        // Nothing pings, whatever the text says
        "allowed_mentions": {"parse": []},
        // SUPPRESS_EMBEDS: no link previews
        "flags": 4,
    });
    if let Some(components) = components
        && let Some(object) = body.as_object_mut()
    {
        object.insert("components".into(), components);
    }
    body
}

fn link(s: &Settings, fragment: &str) -> Option<String> {
    s.admin_url
        .as_ref()
        .map(|base| format!("<{base}#{fragment}>"))
}

/// The requester, whether it is an agent, the subject line and the name of
/// what is asked for, and whether the request is heavy
async fn names(
    bot: &Bot,
    l: ChatLanguage,
    request: &TicketRequest::Model,
) -> Result<(String, bool, String, String, RequestWeight), sea_orm::DbErr> {
    let user = User::Entity::find_by_id(request.user_id)
        .one(&bot.db)
        .await?;
    let subject = request_subject(&bot.db, request).await?;
    let weight = request_weight(&subject);
    let (line, name) = match &subject {
        RequestSubject::Role(role) => {
            let name = inline(&role.name, 100);
            (fill(Msg::RoleLine.text(l), &[("role", &name)]), name)
        }
        RequestSubject::Target(target) => {
            let name = inline(target, 100);
            (fill(Msg::TargetLine.text(l), &[("target", &name)]), name)
        }
        RequestSubject::Gone if request.role_id.is_some() => {
            let name = Msg::DeletedRole.text(l).to_string();
            (fill(Msg::RoleLine.text(l), &[("role", &name)]), name)
        }
        RequestSubject::Gone => {
            let name = Msg::DeletedTarget.text(l).to_string();
            (fill(Msg::TargetLine.text(l), &[("target", &name)]), name)
        }
    };
    Ok((
        user.as_ref().map_or_else(
            || Msg::DeletedUser.text(l).into(),
            |u| inline(&u.username, 100),
        ),
        user.is_some_and(|u| u.is_agent),
        line,
        name,
        weight,
    ))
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

/// Rewrites a posted request's message as it stands now, so that it shows
/// what changed (the marker of a role that became heavier) and its approve
/// button carries the new weight. A failure is logged; the next press is
/// checked again either way.
pub(crate) async fn refresh_request(bot: &Bot, s: &Settings, request_id: Uuid) {
    let posts = match DiscordPost::Entity::find()
        .filter(DiscordPost::Column::Kind.eq(KIND_REQUEST))
        .filter(DiscordPost::Column::RefId.eq(request_id.to_string()))
        .all(&bot.db)
        .await
    {
        Ok(posts) => posts,
        Err(e) => {
            warn!(error = %e, "Could not find a Discord request message");
            return;
        }
    };
    let post = match compose(bot, s, KIND_REQUEST, &request_id.to_string()).await {
        Ok(Some(post)) => post,
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "Could not compose a Discord message again");
            return;
        }
    };
    let mut edit = post.body;
    if let Some(object) = edit.as_object_mut() {
        object.entry("components").or_insert_with(|| json!([]));
    }
    for p in posts {
        if bot
            .http
            .edit_message(&p.channel_id, &p.message_id, &edit)
            .await
            .is_err()
        {
            warn!("Could not update a Discord message to show a change");
        }
    }
}

/// The message for one outbox row, or `None` if there is nothing to post
/// (the object is gone, or its channel is not configured).
pub(crate) async fn compose(
    bot: &Bot,
    s: &Settings,
    kind: &str,
    ref_id: &str,
) -> Result<Option<Post>, sea_orm::DbErr> {
    let Ok(id) = Uuid::parse_str(ref_id) else {
        return Ok(None);
    };
    // The language in force now, also for a message posted after a reload
    let l = s.language;
    match kind {
        KIND_REQUEST | KIND_DECISION | KIND_EXPIRED => {
            let Some(channel_id) = s.approvals_channel.clone() else {
                return Ok(None);
            };
            let Some(request) = TicketRequest::Entity::find_by_id(id).one(&bot.db).await? else {
                return Ok(None);
            };
            let (user, is_agent, subject_line, target, weight) = names(bot, l, &request).await?;
            let who = if is_agent {
                fill(Msg::Agent.text(l), &[("user", &user)])
            } else {
                user
            };
            let id = request.id.to_string();
            let duration = duration_text(l, &request);
            let mut lines = vec![];
            let mut components = None;
            let mut thread_name = None;
            match kind {
                KIND_REQUEST => {
                    // Heavy access is said first, before anything else
                    if let Some(marker) = weight.marker(l) {
                        lines.push(format!("**{marker}**"));
                    }
                    lines.push(fill(Msg::RequestTitle.text(l), &[("who", &who)]));
                    lines.push(subject_line);
                    lines.push(fill(Msg::DurationLine.text(l), &[("duration", &duration)]));
                    lines.push(fill(
                        Msg::ReasonLine.text(l),
                        &[("reason", &inline(&request.description, 300))],
                    ));
                    lines.push(fill(Msg::RequestLine.text(l), &[("id", &id)]));
                    match check_chat_request(chat_request(Some(s), &request)) {
                        Ok(()) => {
                            components = Some(json!([{
                                "type": 1,
                                "components": [
                                    {"type": 2, "style": 3, "label": Msg::ApproveButton.text(l), "custom_id": approve_custom_id(request.id, weight)},
                                    {"type": 2, "style": 4, "label": Msg::DenyButton.text(l), "custom_id": format!("wg:deny:{}", request.id)},
                                ]
                            }]));
                        }
                        Err(refusal) => {
                            lines.push(fill(
                                Msg::DecideInAdmin.text(l),
                                &[("refusal", lang::refusal(refusal).text(l))],
                            ));
                        }
                    }
                    if let Some(l) = link(s, "/status/requests") {
                        lines.push(l);
                    }
                    if s.record_thread_comments {
                        thread_name = Some(fill(Msg::RequestThread.text(l), &[("id", &id)]));
                    }
                }
                KIND_DECISION => {
                    let title = match request.status {
                        TicketRequestStatus::Approved => Msg::ApprovedTitle,
                        TicketRequestStatus::Denied => Msg::DeniedTitle,
                        TicketRequestStatus::Pending => return Ok(None),
                    };
                    let by = match request.resolved_by_user_id {
                        Some(uid) => User::Entity::find_by_id(uid)
                            .one(&bot.db)
                            .await?
                            .map_or_else(
                                || Msg::DeletedDecider.text(l).into(),
                                |u| inline(&u.username, 100),
                            ),
                        None => Msg::AutomaticApproval.text(l).into(),
                    };
                    lines.push(fill(
                        title.text(l),
                        &[("who", &who), ("target", &target), ("duration", &duration)],
                    ));
                    lines.push(fill(Msg::DecidedBy.text(l), &[("by", &by)]));
                    if let Some(reason) = &request.deny_reason {
                        lines.push(fill(
                            Msg::ReasonLine.text(l),
                            &[("reason", &inline(reason, 300))],
                        ));
                    }
                    lines.push(fill(Msg::RequestLine.text(l), &[("id", &id)]));
                }
                _ => {
                    lines.push(fill(
                        Msg::ExpiredTitle.text(l),
                        &[("who", &who), ("target", &target)],
                    ));
                    lines.push(fill(Msg::RequestLine.text(l), &[("id", &id)]));
                }
            }
            Ok(Some(Post {
                channel_id,
                body: body(&lines, components),
                thread_name,
            }))
        }
        KIND_ALERT => {
            let Some(channel_id) = s.alerts_channel.clone() else {
                return Ok(None);
            };
            let Some(entry) = LogEntry::Entity::find_by_id(id).one(&bot.db).await? else {
                return Ok(None);
            };
            let event = crate::at(&entry.values, "/_type")
                .as_str()
                .unwrap_or(Msg::UnknownEvent.text(l));
            let mut lines = vec![
                fill(Msg::AlertTitle.text(l), &[("event", &inline(event, 64))]),
                inline(&entry.text, 200),
            ];
            if let Some(user) = entry
                .username
                .as_deref()
                .or(crate::at(&entry.values, "/username").as_str())
            {
                lines.push(fill(Msg::UserLine.text(l), &[("user", &inline(user, 100))]));
            }
            if let Some(target) = crate::at(&entry.values, "/target_name").as_str() {
                lines.push(fill(
                    Msg::TargetLine.text(l),
                    &[("target", &inline(target, 100))],
                ));
            }
            lines.push(fill(
                Msg::LogEntryLine.text(l),
                &[("id", &entry.id.to_string())],
            ));
            if let Some(l) = link(s, "/log") {
                lines.push(l);
            }
            Ok(Some(Post {
                channel_id,
                body: body(&lines, None),
                thread_name: None,
            }))
        }
        KIND_REPORT => {
            let Some(report) = AgentReport::Entity::find_by_id(id).one(&bot.db).await? else {
                return Ok(None);
            };
            // A kind switched off since it was queued posts nothing
            let Some(channel_id) =
                ReportKind::parse(&report.kind).and_then(|k| report_channel(s, k).cloned())
            else {
                return Ok(None);
            };
            // Title, severity and a link only: the body stays in Warpgate
            let mut lines = vec![
                fill(
                    Msg::ReportTitle.text(l),
                    &[
                        ("severity", &inline(&report.severity, 16)),
                        ("title", &inline(&report.title, 200)),
                    ],
                ),
                fill(
                    Msg::AgentLine.text(l),
                    &[("agent", &inline(&report.agent_username, 100))],
                ),
            ];
            if let Some(target) = &report.target_name {
                lines.push(fill(
                    Msg::TargetLine.text(l),
                    &[("target", &inline(target, 100))],
                ));
            }
            lines.push(fill(
                Msg::ReportLine.text(l),
                &[("id", &report.id.to_string())],
            ));
            if let Some(l) = link(s, &format!("/status/agent-reports/{}", report.id)) {
                lines.push(l);
            }
            Ok(Some(Post {
                channel_id,
                body: body(&lines, None),
                thread_name: s
                    .record_thread_comments
                    .then(|| fill(Msg::ReportThread.text(l), &[("id", &report.id.to_string())])),
            }))
        }
        _ => Ok(None),
    }
}

/// Posts due outbox rows.
pub async fn deliver_due(bot: &Bot) -> Result<(), NotifyError> {
    // Paused while the integration is off or its settings do not validate
    let Some(settings) = bot.settings().await else {
        return Ok(());
    };
    let now = OffsetDateTime::now_utc();
    let due = DiscordOutbox::Entity::find()
        .filter(DiscordOutbox::Column::DeliveredAt.is_null())
        .filter(DiscordOutbox::Column::NextAttemptAt.lte(now))
        .order_by_asc(DiscordOutbox::Column::NextAttemptAt)
        .limit(DELIVERY_BATCH)
        .all(&bot.db)
        .await?;
    for item in due {
        // Claim the row; the claim also schedules its retry
        let retry_at = now + Duration::seconds(10 * 2i64.pow(item.attempts.clamp(0, 8) as u32));
        let claim = DiscordOutbox::Entity::update_many()
            .col_expr(DiscordOutbox::Column::NextAttemptAt, Expr::value(retry_at))
            .col_expr(
                DiscordOutbox::Column::Attempts,
                Expr::value(item.attempts + 1),
            )
            .filter(DiscordOutbox::Column::Id.eq(item.id))
            .filter(DiscordOutbox::Column::DeliveredAt.is_null())
            // The attempt count is the row's version: an integer compares
            // exactly on every database, where a timestamp may not
            .filter(DiscordOutbox::Column::Attempts.eq(item.attempts))
            .exec(&bot.db)
            .await?;
        if claim.rows_affected != 1 {
            continue;
        }
        let done = match deliver(bot, &settings, &item).await {
            Ok(()) => true,
            Err(e) => {
                warn!(kind = %item.kind, error = %e, "Discord notification will be retried");
                item.attempts + 1 >= MAX_ATTEMPTS
            }
        };
        if done {
            DiscordOutbox::Entity::update_many()
                .col_expr(
                    DiscordOutbox::Column::DeliveredAt,
                    Expr::value(OffsetDateTime::now_utc()),
                )
                .filter(DiscordOutbox::Column::Id.eq(item.id))
                .exec(&bot.db)
                .await?;
        }
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
enum DeliverError {
    #[error(transparent)]
    Db(#[from] sea_orm::DbErr),
    #[error(transparent)]
    Http(#[from] http::HttpError),
}

async fn deliver(
    bot: &Bot,
    settings: &Settings,
    item: &DiscordOutbox::Model,
) -> Result<(), DeliverError> {
    let Some(post) = compose(bot, settings, &item.kind, &item.ref_id).await? else {
        debug!(kind = %item.kind, "Nothing to post");
        return Ok(());
    };
    let message_id = bot
        .http
        .create_message(&post.channel_id, &post.body)
        .await?;
    let thread_id = match &post.thread_name {
        Some(name) => match bot
            .http
            .start_thread(&post.channel_id, &message_id, name)
            .await
        {
            Ok(id) => Some(id),
            Err(e) => {
                warn!(error = %e, "Could not open a Discord thread; comments on this message are not recorded");
                None
            }
        },
        None => None,
    };
    DiscordPost::ActiveModel {
        id: Set(Uuid::new_v4()),
        kind: Set(item.kind.clone()),
        ref_id: Set(item.ref_id.clone()),
        channel_id: Set(post.channel_id),
        message_id: Set(message_id),
        thread_id: Set(thread_id),
        created: Set(OffsetDateTime::now_utc()),
    }
    .insert(&bot.db)
    .await?;

    // A decision takes the buttons off the request's message
    if item.kind == KIND_DECISION {
        let posts = DiscordPost::Entity::find()
            .filter(DiscordPost::Column::Kind.eq(KIND_REQUEST))
            .filter(DiscordPost::Column::RefId.eq(item.ref_id.clone()))
            .all(&bot.db)
            .await?;
        for p in posts {
            let _ = bot
                .http
                .edit_message(&p.channel_id, &p.message_id, &json!({"components": []}))
                .await;
        }
    }
    Ok(())
}
