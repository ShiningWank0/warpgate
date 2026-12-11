//! Output-only posts: security alerts (the configured audit events, each an
//! attempt Warpgate refused) and notices of agent reports, each kind to its
//! own channel. Like Discord's notifications, a scan reads Warpgate's own
//! tables from a stored position and queues one `slack_outbox` row per event
//! (unique per event); delivery claims a row before posting it, so a restart
//! or a second node does not post twice. These posts carry no buttons and
//! nothing is read back from Slack. A report notice carries the title,
//! severity, agent, target and a link, never the report's body.

use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set,
};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tracing::{debug, error, warn};
use uuid::Uuid;
use warpgate_common::agent_policy::ReportKind;
use warpgate_common::chat_text::fill;
use warpgate_db_entities::{AgentReport, LogEntry, SlackCursor, SlackOutbox};

use crate::lang::Msg;
use crate::text::{admin_link, fields, inline, plain, shown_text};
use crate::{Bot, Settings};

pub const KIND_ALERT: &str = "alert";
pub const KIND_REPORT: &str = "agent_report";

/// Rows committed late are still seen: each scan looks this far behind.
/// The outbox's uniqueness absorbs the overlap.
const LOOKBACK: Duration = Duration::seconds(60);
const SCAN_LIMIT: u64 = 200;
const BATCH: u64 = 20;
pub(crate) const MAX_ATTEMPTS: i32 = 20;
const AUDIT: &str = "audit";
const REPORTS: &str = "reports";

/// A stored time, created as `now` the first time it is asked for: a scan
/// first seen starts now.
async fn stored(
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

/// Moves a stored time forward to `to` (never back), creating it if needed.
async fn set(bot: &Bot, name: &str, to: OffsetDateTime) -> Result<(), sea_orm::DbErr> {
    stored(bot, name, to).await?;
    SlackCursor::Entity::update_many()
        .col_expr(SlackCursor::Column::Position, Expr::value(to))
        .filter(SlackCursor::Column::Name.eq(name))
        .filter(SlackCursor::Column::Position.lt(to))
        .exec(&bot.db)
        .await?;
    Ok(())
}

/// The stored time below which a kind posts nothing: the last time it was
/// seen switched off (or the integration off).
fn floor_name(name: &str) -> String {
    format!("{name}:off")
}

fn report_floor(kind: ReportKind) -> String {
    format!("{REPORTS}.{}", kind.as_str())
}

pub(crate) fn report_channel(s: &Settings, kind: ReportKind) -> Option<&String> {
    match kind {
        ReportKind::PeriodicCheck => s.notices.periodic_checks_channel.as_ref(),
        ReportKind::Vulnerability => s.notices.vulnerabilities_channel.as_ref(),
        ReportKind::WorkLog => s.notices.work_logs_channel.as_ref(),
    }
}

/// The rows of `select` whose `time` lies in `(since, until]`, read a page of
/// `SCAN_LIMIT` at a time ordered by `(time, id)`: only one page is held at once.
struct Window<E: EntityTrait> {
    select: sea_orm::Select<E>,
    time: E::Column,
    id: E::Column,
    since: OffsetDateTime,
    until: OffsetDateTime,
    offset: u64,
    done: bool,
}

fn window<E: EntityTrait>(
    select: sea_orm::Select<E>,
    time: E::Column,
    id: E::Column,
    since: OffsetDateTime,
    until: OffsetDateTime,
) -> Window<E> {
    Window {
        select,
        time,
        id,
        since,
        until,
        offset: 0,
        done: false,
    }
}

impl<E: EntityTrait> Window<E> {
    /// The next page, or `None` after a page came back short
    async fn next(
        &mut self,
        db: &sea_orm::DatabaseConnection,
    ) -> Result<Option<Vec<E::Model>>, sea_orm::DbErr> {
        if self.done {
            return Ok(None);
        }
        let page = self
            .select
            .clone()
            .filter(self.time.gt(self.since))
            .filter(self.time.lte(self.until))
            .order_by_asc(self.time)
            .order_by_asc(self.id)
            .offset(self.offset)
            .limit(SCAN_LIMIT)
            .all(db)
            .await?;
        let read = page.len() as u64;
        self.done = read < SCAN_LIMIT;
        self.offset += read;
        Ok(Some(page))
    }
}

/// Queues a post; `event_at` is when an alert's event happened
async fn enqueue(
    bot: &Bot,
    kind: &str,
    ref_id: &str,
    now: OffsetDateTime,
    event_at: Option<OffsetDateTime>,
) -> Result<(), sea_orm::DbErr> {
    SlackOutbox::Entity::insert(SlackOutbox::ActiveModel {
        id: Set(Uuid::new_v4()),
        kind: Set(kind.into()),
        ref_id: Set(ref_id.into()),
        created: Set(now),
        next_attempt_at: Set(now),
        delivered_at: Set(None),
        gave_up_at: Set(None),
        attempts: Set(0),
        event_at: Set(event_at),
    })
    .on_conflict(
        OnConflict::columns([SlackOutbox::Column::Kind, SlackOutbox::Column::RefId])
            .do_nothing()
            .to_owned(),
    )
    .exec_without_returning(&bot.db)
    .await?;
    Ok(())
}

/// Queues the alerts and report notices since the last scan, under the
/// settings in force now. A kind switched off queues nothing and its
/// position moves on, so switching it on later does not replay what
/// happened meanwhile. Alerts are found by when their log entry was stored,
/// so one stored late (it waited in the queue to the database) is still
/// posted, unless it happened while alerts were off.
pub async fn scan(bot: &Bot, s: &Settings) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();

    if s.notices.alerts_channel.is_some() && !s.notices.alert_events.is_empty() {
        let floor = stored(bot, &floor_name(AUDIT), now).await?;
        let since = (stored(bot, AUDIT, now).await? - LOOKBACK).max(floor);
        let mut pages = window(
            LogEntry::Entity::find()
                .filter(LogEntry::Column::Target.eq("audit"))
                // Logged while alerts were off: never posted, also when
                // stored after they were switched on
                .filter(LogEntry::Column::Timestamp.gt(floor)),
            LogEntry::Column::StoredAt,
            LogEntry::Column::Id,
            since,
            now,
        );
        while let Some(page) = pages.next(&bot.db).await? {
            for entry in page {
                if crate::at(&entry.values, "/_type")
                    .as_str()
                    .is_some_and(|t| s.notices.alert_events.contains(t))
                {
                    enqueue(
                        bot,
                        KIND_ALERT,
                        &entry.id.to_string(),
                        now,
                        Some(entry.timestamp),
                    )
                    .await?;
                }
            }
        }
        set(bot, AUDIT, now).await?;
    } else {
        set(bot, AUDIT, now).await?;
        set(bot, &floor_name(AUDIT), now).await?;
    }

    // One scan for the three report kinds; each kind has its own floor
    let mut floors = vec![];
    for kind in ReportKind::ALL {
        let name = report_floor(kind);
        if report_channel(s, kind).is_some() {
            floors.push((kind, stored(bot, &name, now).await?));
        } else {
            set(bot, &name, now).await?;
        }
    }
    if let Some(earliest) = floors.iter().map(|(_, f)| *f).min() {
        let since = (stored(bot, REPORTS, now).await? - LOOKBACK).max(earliest);
        let mut pages = window(
            AgentReport::Entity::find(),
            AgentReport::Column::Created,
            AgentReport::Column::Id,
            since,
            now,
        );
        while let Some(page) = pages.next(&bot.db).await? {
            for r in page {
                let after_floor = floors
                    .iter()
                    .any(|(k, f)| ReportKind::parse(&r.kind) == Some(*k) && r.created > *f);
                if after_floor {
                    enqueue(bot, KIND_REPORT, &r.id.to_string(), now, None).await?;
                }
            }
        }
    }
    set(bot, REPORTS, now).await
}

fn message(
    title: Msg,
    notice: Msg,
    id: &str,
    lines: &[String],
    link: Option<Value>,
    s: &Settings,
) -> Value {
    let l = s.language;
    let mut blocks = vec![
        json!({"type": "header", "text": plain(title.text(l))}),
        fields(lines),
    ];
    blocks.extend(link);
    json!({
        // The fallback text (notifications) carries nothing untrusted
        "text": fill(notice.text(l), &[("id", id)]),
        "blocks": blocks,
        "unfurl_links": false,
        "unfurl_media": false,
    })
}

/// The message for one outbox row and its channel, or `None` if there is
/// nothing to post (the object is gone, or its kind is switched off now).
pub(crate) async fn compose(
    bot: &Bot,
    s: &Settings,
    kind: &str,
    ref_id: &str,
) -> Result<Option<(String, Value)>, sea_orm::DbErr> {
    let Ok(id) = Uuid::parse_str(ref_id) else {
        return Ok(None);
    };
    let l = s.language;
    match kind {
        KIND_ALERT => {
            let Some(channel) = s.notices.alerts_channel.clone() else {
                return Ok(None);
            };
            let Some(entry) = LogEntry::Entity::find_by_id(id).one(&bot.db).await? else {
                return Ok(None);
            };
            let event = crate::at(&entry.values, "/_type")
                .as_str()
                .unwrap_or(Msg::UnknownEvent.text(l));
            let mut lines = vec![
                fill(Msg::EventLine.text(l), &[("event", &inline(event, 64))]),
                fill(
                    Msg::DetailLine.text(l),
                    &[("text", &shown_text(&entry.text, 200))],
                ),
            ];
            if let Some(user) = entry
                .username
                .as_deref()
                .or(crate::at(&entry.values, "/username").as_str())
            {
                lines.push(fill(
                    Msg::UserLine.text(l),
                    &[("user", &shown_text(user, 100))],
                ));
            }
            if let Some(target) = crate::at(&entry.values, "/target_name").as_str() {
                lines.push(fill(
                    Msg::TargetLine.text(l),
                    &[("target", &shown_text(target, 100))],
                ));
            }
            let id = entry.id.to_string();
            lines.push(fill(Msg::LogEntryLine.text(l), &[("id", &id)]));
            let link = s
                .admin_url
                .as_ref()
                .map(|base| admin_link(&format!("{base}#/log"), Msg::OpenInWarpgate.text(l)));
            Ok(Some((
                channel,
                message(Msg::AlertTitle, Msg::AlertNotice, &id, &lines, link, s),
            )))
        }
        KIND_REPORT => {
            let Some(report) = AgentReport::Entity::find_by_id(id).one(&bot.db).await? else {
                return Ok(None);
            };
            let Some(channel) =
                ReportKind::parse(&report.kind).and_then(|k| report_channel(s, k).cloned())
            else {
                return Ok(None);
            };
            // Title, severity, agent, target and a link only: the body stays
            // in Warpgate. An agent writes the title, so it is masked like
            // every other text a post shows
            let mut lines = vec![
                fill(
                    Msg::TitleLine.text(l),
                    &[("title", &shown_text(&report.title, 200))],
                ),
                fill(
                    Msg::SeverityLine.text(l),
                    &[("severity", &inline(&report.severity, 16))],
                ),
                fill(
                    Msg::AgentLine.text(l),
                    &[("agent", &shown_text(&report.agent_username, 100))],
                ),
            ];
            if let Some(target) = &report.target_name {
                lines.push(fill(
                    Msg::TargetLine.text(l),
                    &[("target", &shown_text(target, 100))],
                ));
            }
            let id = report.id.to_string();
            lines.push(fill(Msg::ReportLine.text(l), &[("id", &id)]));
            let link = s.admin_url.as_ref().map(|base| {
                admin_link(
                    &format!("{base}#/status/agent-reports/{id}"),
                    Msg::OpenInWarpgate.text(l),
                )
            });
            Ok(Some((
                channel,
                message(Msg::ReportTitle, Msg::ReportNotice, &id, &lines, link, s),
            )))
        }
        _ => Ok(None),
    }
}

/// Records a post that is not tried again (a permanent error, or too many
/// attempts): given up, not delivered
async fn give_up(bot: &Bot, item: &SlackOutbox::Model) -> Result<(), sea_orm::DbErr> {
    error!(kind = %item.kind, attempts = item.attempts + 1, "Gave up posting to Slack; it is not retried");
    SlackOutbox::Entity::update_many()
        .col_expr(
            SlackOutbox::Column::GaveUpAt,
            Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(SlackOutbox::Column::Id.eq(item.id))
        .exec(&bot.db)
        .await?;
    Ok(())
}

async fn delivered(bot: &Bot, id: Uuid) -> Result<(), sea_orm::DbErr> {
    SlackOutbox::Entity::update_many()
        .col_expr(
            SlackOutbox::Column::DeliveredAt,
            Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(SlackOutbox::Column::Id.eq(id))
        .exec(&bot.db)
        .await?;
    Ok(())
}

/// `due` with its alerts replaced, in their places, by the due alerts whose
/// events happened first: which rows are sent and how many stay as they
/// were, and alerts go out in the order their events happened. Ties: by
/// the outbox row's id. The query reads `idx_slack_outbox_alert_order`.
async fn alerts_in_event_order(
    bot: &Bot,
    due: Vec<SlackOutbox::Model>,
    now: OffsetDateTime,
) -> Result<Vec<SlackOutbox::Model>, sea_orm::DbErr> {
    let slots = due.iter().filter(|item| item.kind == KIND_ALERT).count();
    if slots == 0 {
        return Ok(due);
    }
    let mut first = SlackOutbox::Entity::find()
        .filter(SlackOutbox::Column::Kind.eq(KIND_ALERT))
        .filter(SlackOutbox::Column::DeliveredAt.is_null())
        .filter(SlackOutbox::Column::GaveUpAt.is_null())
        .filter(SlackOutbox::Column::NextAttemptAt.lte(now))
        .order_by_asc(SlackOutbox::Column::EventAt)
        .order_by_asc(SlackOutbox::Column::Id)
        .limit(slots as u64)
        .all(&bot.db)
        .await?
        .into_iter();
    // A slot left without an alert (another node sent it meanwhile) is
    // dropped
    Ok(due
        .into_iter()
        .filter_map(|item| {
            if item.kind == KIND_ALERT {
                first.next()
            } else {
                Some(item)
            }
        })
        .collect())
}

/// Posts the queued alerts and report notices that are due.
pub async fn deliver_due(bot: &Bot, s: &Settings) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    let due = SlackOutbox::Entity::find()
        .filter(SlackOutbox::Column::DeliveredAt.is_null())
        .filter(SlackOutbox::Column::GaveUpAt.is_null())
        .filter(SlackOutbox::Column::NextAttemptAt.lte(now))
        .order_by_asc(SlackOutbox::Column::NextAttemptAt)
        .limit(BATCH)
        .all(&bot.db)
        .await?;
    let due = alerts_in_event_order(bot, due, now).await?;
    for item in due {
        // Claim the row; the claim also schedules its retry. The attempt
        // count is the row's version.
        let retry_at = now + Duration::seconds(10 * 2i64.pow(item.attempts.clamp(0, 8) as u32));
        let claim = SlackOutbox::Entity::update_many()
            .col_expr(SlackOutbox::Column::NextAttemptAt, Expr::value(retry_at))
            .col_expr(
                SlackOutbox::Column::Attempts,
                Expr::value(item.attempts + 1),
            )
            .filter(SlackOutbox::Column::Id.eq(item.id))
            .filter(SlackOutbox::Column::DeliveredAt.is_null())
            .filter(SlackOutbox::Column::GaveUpAt.is_null())
            .filter(SlackOutbox::Column::Attempts.eq(item.attempts))
            .exec(&bot.db)
            .await?;
        if claim.rows_affected != 1 {
            continue;
        }
        if let Some(approval) = crate::cancels::Approval::from_outbox(&item.kind, &item.ref_id) {
            match crate::cancels::sync(bot, s, approval).await {
                Ok(()) => delivered(bot, item.id).await?,
                Err(e) => {
                    warn!(error = %e, "Slack Cancel reply will be retried");
                    if e.is_permanent() || item.attempts + 1 >= MAX_ATTEMPTS {
                        // The reply stays as it is; a press on it is
                        // checked again and changes nothing that ended
                        crate::cancels::give_up(&bot.db, approval).await?;
                        give_up(bot, &item).await?;
                    }
                }
            }
            continue;
        }
        if item.kind == crate::notify::KIND_REPLY {
            let Ok(request_id) = Uuid::parse_str(&item.ref_id) else {
                delivered(bot, item.id).await?;
                continue;
            };
            match crate::notify::sync_replies(bot, s, request_id).await {
                Ok(()) => delivered(bot, item.id).await?,
                Err(e) => {
                    warn!(error = %e, "Slack reply under a request message will be retried");
                    if e.is_permanent() || item.attempts + 1 >= MAX_ATTEMPTS {
                        give_up(bot, &item).await?;
                    }
                }
            }
            continue;
        }
        let Some((channel, mut body)) = compose(bot, s, &item.kind, &item.ref_id).await? else {
            debug!(kind = %item.kind, "Nothing to post");
            delivered(bot, item.id).await?;
            continue;
        };
        if let Some(object) = body.as_object_mut() {
            object.insert("channel".into(), json!(channel));
        }
        match bot.api.post_message(&body).await {
            Ok(_) => delivered(bot, item.id).await?,
            Err(e) => {
                warn!(kind = %item.kind, error = %e, "Slack post will be retried");
                if e.is_permanent() || item.attempts + 1 >= MAX_ATTEMPTS {
                    give_up(bot, &item).await?;
                }
            }
        }
    }
    Ok(())
}

/// The integration is off: every stored position and floor (also those of
/// the ticket request scan) moves to now, so that switching it on posts what
/// happens from then on. Only rows a scan already created are moved.
pub async fn integration_off(db: &DatabaseConnection) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    SlackCursor::Entity::update_many()
        .col_expr(SlackCursor::Column::Position, Expr::value(now))
        .filter(SlackCursor::Column::Position.lt(now))
        .exec(db)
        .await?;
    Ok(())
}
