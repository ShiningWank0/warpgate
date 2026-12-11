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
use tracing::{debug, error, warn};
use uuid::Uuid;
use warpgate_common::ChatLanguage;
use warpgate_common::agent_policy::ReportKind;
use warpgate_common::chat_approval_policy::check_chat_request;
use warpgate_common::chat_text::fill;
use warpgate_common::request_weight::RequestWeight;
use warpgate_core::approval_cancel::role_approval_state;
use warpgate_core::shown_role::{self, POST_TARGETS, ReplyItem, ShownRole};
use warpgate_core::ticket_requests::{RequestSubject, request_subject, request_weight};
use warpgate_db_entities::TicketRequest::{TicketRequestDeniedVia, TicketRequestStatus};
use warpgate_db_entities::{
    AgentReport, DiscordCursor, DiscordOutbox, DiscordPost, LogEntry, Role, Ticket, TicketRequest,
    User,
};

use crate::interactions::{approve_custom_id, chat_request};
use crate::lang::{self, Msg};
use crate::text::{inline, message, shown_text};
use crate::{Bot, Settings, http};

pub const KIND_REQUEST: &str = "ticket_request";
pub const KIND_DECISION: &str = "ticket_decision";
pub const KIND_EXPIRED: &str = "ticket_expired";
pub const KIND_ALERT: &str = "alert";
pub const KIND_REPORT: &str = "agent_report";
/// The reply with a role's targets and commands under a request's message.
/// Queued once the message is posted; each part posted is kept as a post of
/// kind `ticket_request_reply.<part>`.
pub const KIND_REPLY: &str = "ticket_request_reply";

fn reply_kind(part: usize) -> String {
    format!("{KIND_REPLY}.{part}")
}

/// Rows committed late (a transaction that started before the last scan) are
/// still seen: each scan looks this far behind its position. The outbox's
/// uniqueness absorbs the overlap.
const LOOKBACK: Duration = Duration::seconds(60);
/// Rows per page of a scan; a scan reads as many pages as its window holds.
pub(crate) const SCAN_LIMIT: u64 = 200;
const DELIVERY_BATCH: u64 = 20;
pub(crate) const MAX_ATTEMPTS: i32 = 20;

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
    enqueue_at(db, kind, ref_id, None).await
}

/// Queues a post; `event_at` is when an alert's event happened
async fn enqueue_at(
    db: &impl ConnectionTrait,
    kind: &str,
    ref_id: &str,
    event_at: Option<OffsetDateTime>,
) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    DiscordOutbox::Entity::insert(DiscordOutbox::ActiveModel {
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
        OnConflict::columns([DiscordOutbox::Column::Kind, DiscordOutbox::Column::RefId])
            .do_nothing()
            .to_owned(),
    )
    .exec_without_returning(db)
    .await?;
    Ok(())
}

/// Queues (or queues again, as due now) the reply under a request's message
pub async fn queue_reply(
    db: &impl ConnectionTrait,
    request_id: &str,
) -> Result<(), sea_orm::DbErr> {
    let now = OffsetDateTime::now_utc();
    DiscordOutbox::Entity::insert(DiscordOutbox::ActiveModel {
        id: Set(Uuid::new_v4()),
        kind: Set(KIND_REPLY.into()),
        ref_id: Set(request_id.into()),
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

/// The rows of `select` whose `time` lies in `(since, until]`, read a page of
/// [`SCAN_LIMIT`] at a time ordered by `(time, id)`: only one page is held at once.
/// However many rows share one window, the scan reads them all and its
/// position then moves to `until`, so it never gets stuck re-reading the
/// first page. Paging is by offset within the fixed window: a row committed
/// meanwhile can shift a page and be read twice, which the outbox absorbs,
/// but never be passed over.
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

/// The scan of agent reports and the stored floor of each report kind
const REPORTS: &str = "reports";

fn report_floor(kind: ReportKind) -> String {
    format!("{REPORTS}.{}", kind.as_str())
}

/// Queues what happened since the last scan, under the settings in force now.
/// A kind switched off queues nothing and its position moves on, so
/// switching it on later does not replay what happened meanwhile. Alerts are
/// found by when their log entry was stored, so one stored late (it waited
/// in the queue to the database) is still posted, unless it happened while
/// alerts were off.
pub async fn scan(bot: &Bot) -> Result<(), NotifyError> {
    let Some(s) = bot.settings().await else {
        return Ok(());
    };
    let now = OffsetDateTime::now_utc();

    // Approvals: on whenever the integration is enabled
    if s.approvals_channel.is_some() {
        let since = scan_start(bot, "requests_created").await?;
        let mut pages = window(
            TicketRequest::Entity::find(),
            TicketRequest::Column::Created,
            TicketRequest::Column::Id,
            since,
            now,
        );
        while let Some(page) = pages.next(&bot.db).await? {
            for r in page {
                enqueue(&bot.db, KIND_REQUEST, &r.id.to_string()).await?;
            }
        }
        advance(bot, "requests_created", now).await?;

        let since = scan_start(bot, "requests_resolved").await?;
        let mut pages = window(
            TicketRequest::Entity::find(),
            TicketRequest::Column::ResolvedAt,
            TicketRequest::Column::Id,
            since,
            now,
        );
        while let Some(page) = pages.next(&bot.db).await? {
            for r in page {
                enqueue(&bot.db, KIND_DECISION, &r.id.to_string()).await?;
            }
        }
        advance(bot, "requests_resolved", now).await?;

        // A ticket handed out for a request reached its expiry
        let since = scan_start(bot, "tickets_expired").await?;
        let mut pages = window(
            Ticket::Entity::find(),
            Ticket::Column::Expiry,
            Ticket::Column::Id,
            since,
            now,
        );
        while let Some(page) = pages.next(&bot.db).await? {
            for t in page {
                if let Some(r) = TicketRequest::Entity::find()
                    .filter(TicketRequest::Column::TicketId.eq(t.id))
                    .one(&bot.db)
                    .await?
                {
                    enqueue(&bot.db, KIND_EXPIRED, &r.id.to_string()).await?;
                }
            }
        }
        advance(bot, "tickets_expired", now).await?;
    }

    if s.alerts_channel.is_some() && !s.alert_events.is_empty() {
        let since = scan_start(bot, "audit").await?;
        let floor = cursor(bot, &floor_name("audit")).await?;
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
                    .is_some_and(|t| s.alert_events.contains(t))
                {
                    enqueue_at(
                        &bot.db,
                        KIND_ALERT,
                        &entry.id.to_string(),
                        Some(entry.timestamp),
                    )
                    .await?;
                }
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
                    enqueue(&bot.db, KIND_REPORT, &r.id.to_string()).await?;
                }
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

/// Target names as a message shows them: the first few, then how many more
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

/// What a request's message shows of the requested role, below the
/// request's own lines: its targets (new for the requester or already
/// reachable), what may run, and its description. The digest goes into the
/// approve button.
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

/// Characters in a message: Discord allows 2000
/// (<https://docs.discord.com/developers/resources/message>)
pub(crate) const REPLY_TEXT_CHARS: usize = 2000;

/// The replies under a request's message, in order: their texts
pub(crate) fn reply_texts(l: ChatLanguage, request_id: Uuid, shown: &ShownRole) -> Vec<String> {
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
            let vars = [
                ("id", id.as_str()),
                ("part", &n),
                ("parts", &count),
                ("role", &role),
            ];
            format!("{}\n{part}", fill(Msg::ReplyTitle.text(l), &vars))
        })
        .collect()
}

/// The body of one reply under the message `post_id`: a reply in the
/// channel, never in a thread (`message_reference`,
/// <https://docs.discord.com/developers/resources/message>). Nothing pings,
/// not even the author of the message replied to.
pub(crate) fn reply_body(post_id: &str, text: &str) -> Value {
    json!({
        "content": text,
        "allowed_mentions": {"parse": [], "replied_user": false},
        // SUPPRESS_EMBEDS: no link previews
        "flags": 4,
        "message_reference": {"message_id": post_id},
    })
}

/// Makes the replies under a request's message show the role as it is now:
/// parts already posted are edited, missing ones posted, surplus ones
/// deleted. Every part posted is kept at once, so a retry after a failure
/// continues where it stopped. Nothing to do for a request without a role.
pub(crate) async fn sync_replies(
    bot: &Bot,
    s: &Settings,
    post: &DiscordPost::Model,
) -> Result<(), DeliverError> {
    let Ok(request_id) = Uuid::parse_str(&post.ref_id) else {
        return Ok(());
    };
    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .one(&bot.db)
        .await?
    else {
        return Ok(());
    };
    let texts = match request_subject(&bot.db, &request).await? {
        RequestSubject::Role(role) => {
            let shown = shown_role::load(&bot.db, &role, request.user_id).await?;
            reply_texts(s.language, request_id, &shown)
        }
        _ => vec![],
    };
    let mut existing: Vec<(usize, DiscordPost::Model)> = DiscordPost::Entity::find()
        .filter(DiscordPost::Column::RefId.eq(post.ref_id.clone()))
        .filter(DiscordPost::Column::Kind.starts_with(format!("{KIND_REPLY}.")))
        .all(&bot.db)
        .await?
        .into_iter()
        .filter_map(|p| {
            let part = p
                .kind
                .strip_prefix(&format!("{KIND_REPLY}."))?
                .parse()
                .ok()?;
            Some((part, p))
        })
        .collect();
    existing.sort_by_key(|(part, _)| *part);
    for (i, text) in texts.iter().enumerate() {
        let part = i + 1;
        let body = reply_body(&post.message_id, text);
        if let Some((_, p)) = existing.iter().find(|(n, _)| *n == part) {
            bot.http
                .edit_message(
                    &p.channel_id,
                    &p.message_id,
                    &json!({"content": text, "allowed_mentions": {"parse": []}, "flags": 4}),
                )
                .await?;
            continue;
        }
        let message_id = bot.http.create_message(&post.channel_id, &body).await?;
        DiscordPost::ActiveModel {
            id: Set(Uuid::new_v4()),
            kind: Set(reply_kind(part)),
            ref_id: Set(post.ref_id.clone()),
            channel_id: Set(post.channel_id.clone()),
            message_id: Set(message_id),
            thread_id: Set(None),
            created: Set(OffsetDateTime::now_utc()),
        }
        .insert(&bot.db)
        .await?;
    }
    for (part, p) in existing {
        if part > texts.len() {
            bot.http
                .delete_message(&p.channel_id, &p.message_id)
                .await?;
            DiscordPost::Entity::delete_by_id(p.id)
                .exec(&bot.db)
                .await?;
        }
    }
    Ok(())
}

/// The digest an approve button carries when there is no role to show (a
/// request for a target, or a role that is gone): it matches no role, and
/// such a request cannot be approved anyway
const NO_ROLE_DIGEST: &str = "00000000000000000000000000000000";

/// The requester, whether it is an agent, the subject line and the name of
/// what is asked for, how heavy the request is, and the requested role
async fn names(
    bot: &Bot,
    l: ChatLanguage,
    request: &TicketRequest::Model,
) -> Result<
    (
        String,
        bool,
        String,
        String,
        RequestWeight,
        Option<Role::Model>,
    ),
    sea_orm::DbErr,
> {
    let user = User::Entity::find_by_id(request.user_id)
        .one(&bot.db)
        .await?;
    let subject = request_subject(&bot.db, request).await?;
    let weight = request_weight(&subject);
    let (line, name) = match &subject {
        RequestSubject::Role(role) => {
            let name = shown_text(&role.name, 100);
            (fill(Msg::RoleLine.text(l), &[("role", &name)]), name)
        }
        RequestSubject::Target(target) => {
            let name = shown_text(target, 100);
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
            |u| shown_text(&u.username, 100),
        ),
        user.is_some_and(|u| u.is_agent),
        line,
        name,
        weight,
        match subject {
            RequestSubject::Role(role) => Some(role),
            _ => None,
        },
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
        if let Err(e) = sync_replies(bot, s, &p).await {
            warn!(error = %e, "Could not update the reply under a Discord message; will retry");
            if let Err(e) = queue_reply(&bot.db, &p.ref_id).await {
                warn!(error = %e, "Could not queue the reply under a Discord request message");
            }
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
            let (user, is_agent, subject_line, target, weight, role) =
                names(bot, l, &request).await?;
            let detail = match &role {
                Some(role) => Some(role_detail(bot, l, &request, role).await?),
                None => None,
            };
            let digest = detail
                .as_ref()
                .map_or_else(|| NO_ROLE_DIGEST.to_string(), |d| d.shown.digest());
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
                        &[("reason", &shown_text(&request.description, 300))],
                    ));
                    if let Some(detail) = &detail {
                        lines.extend(detail.lines.iter().cloned());
                    }
                    lines.push(fill(Msg::RequestLine.text(l), &[("id", &id)]));
                    match check_chat_request(chat_request(Some(s), &request)) {
                        Ok(()) => {
                            components = Some(json!([{
                                "type": 1,
                                "components": [
                                    {"type": 2, "style": 3, "label": Msg::ApproveButton.text(l), "custom_id": approve_custom_id(request.id, weight, &digest)},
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
                        // Approved, then the approval was cancelled
                        TicketRequestStatus::Cancelled => Msg::CancelledTitle,
                        TicketRequestStatus::Denied => Msg::DeniedTitle,
                        TicketRequestStatus::Pending => return Ok(None),
                    };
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
                    lines.push(fill(
                        title.text(l),
                        &[("who", &who), ("target", &target), ("duration", &duration)],
                    ));
                    lines.push(fill(Msg::DecidedBy.text(l), &[("by", &by)]));
                    if request.status == TicketRequestStatus::Cancelled {
                        lines.extend(crate::cancels::cancelled_lines(
                            l,
                            &role_approval_state(&bot.db, &request).await?,
                        ));
                    }
                    // An expiry's fixed reason repeats the decider line,
                    // untranslated
                    if let Some(reason) = request
                        .deny_reason
                        .as_ref()
                        .filter(|_| request.denied_via != Some(TicketRequestDeniedVia::Expiry))
                    {
                        lines.push(fill(
                            Msg::ReasonLine.text(l),
                            &[("reason", &shown_text(reason, 300))],
                        ));
                    }
                    if let Some(detail) = &detail {
                        lines.extend(detail.lines.iter().cloned());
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
                shown_text(&entry.text, 200),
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
            // Title, severity and a link only: the body stays in Warpgate.
            // An agent writes the title, so it is masked like every other
            // text a message shows
            let mut lines = vec![
                fill(
                    Msg::ReportTitle.text(l),
                    &[
                        ("severity", &inline(&report.severity, 16)),
                        ("title", &shown_text(&report.title, 200)),
                    ],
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

/// How an outbox row ended
enum Done {
    Delivered,
    /// Not tried again (a permanent error, or too many attempts)
    GaveUp,
}

/// `due` with its alerts replaced, in their places, by the due alerts whose
/// events happened first: which rows are sent and how many stay as they
/// were, and alerts go out in the order their events happened. Ties: by
/// the outbox row's id. The query reads `idx_discord_outbox_alert_order`.
async fn alerts_in_event_order(
    bot: &Bot,
    due: Vec<DiscordOutbox::Model>,
    now: OffsetDateTime,
) -> Result<Vec<DiscordOutbox::Model>, sea_orm::DbErr> {
    let slots = due.iter().filter(|item| item.kind == KIND_ALERT).count();
    if slots == 0 {
        return Ok(due);
    }
    let mut first = DiscordOutbox::Entity::find()
        .filter(DiscordOutbox::Column::Kind.eq(KIND_ALERT))
        .filter(DiscordOutbox::Column::DeliveredAt.is_null())
        .filter(DiscordOutbox::Column::GaveUpAt.is_null())
        .filter(DiscordOutbox::Column::NextAttemptAt.lte(now))
        .order_by_asc(DiscordOutbox::Column::EventAt)
        .order_by_asc(DiscordOutbox::Column::Id)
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

/// Posts due outbox rows.
pub async fn deliver_due(bot: &Bot) -> Result<(), NotifyError> {
    // Paused while the integration is off or its settings do not validate
    let Some(settings) = bot.settings().await else {
        return Ok(());
    };
    let now = OffsetDateTime::now_utc();
    let due = DiscordOutbox::Entity::find()
        .filter(DiscordOutbox::Column::DeliveredAt.is_null())
        .filter(DiscordOutbox::Column::GaveUpAt.is_null())
        .filter(DiscordOutbox::Column::NextAttemptAt.lte(now))
        .order_by_asc(DiscordOutbox::Column::NextAttemptAt)
        .limit(DELIVERY_BATCH)
        .all(&bot.db)
        .await?;
    let due = alerts_in_event_order(bot, due, now).await?;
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
            .filter(DiscordOutbox::Column::GaveUpAt.is_null())
            // The attempt count is the row's version: an integer compares
            // exactly on every database, where a timestamp may not
            .filter(DiscordOutbox::Column::Attempts.eq(item.attempts))
            .exec(&bot.db)
            .await?;
        if claim.rows_affected != 1 {
            continue;
        }
        let done = if let Some(approval) =
            crate::cancels::Approval::from_outbox(&item.kind, &item.ref_id)
        {
            match crate::cancels::sync(bot, &settings, approval).await {
                Ok(()) => Some(Done::Delivered),
                Err(e) => {
                    warn!(error = %e, "Discord Cancel reply will be retried");
                    let over =
                        crate::cancels::is_permanent(&e) || item.attempts + 1 >= MAX_ATTEMPTS;
                    if over {
                        // The reply stays as it is; a press on it is checked
                        // again and changes nothing that ended
                        crate::cancels::give_up(&bot.db, approval).await?;
                    }
                    over.then_some(Done::GaveUp)
                }
            }
        } else {
            match deliver(bot, &settings, &item).await {
                Ok(()) => Some(Done::Delivered),
                Err(e) => {
                    warn!(kind = %item.kind, error = %e, "Discord notification will be retried");
                    (item.attempts + 1 >= MAX_ATTEMPTS).then_some(Done::GaveUp)
                }
            }
        };
        match done {
            None => {}
            Some(Done::Delivered) => {
                DiscordOutbox::Entity::update_many()
                    .col_expr(
                        DiscordOutbox::Column::DeliveredAt,
                        Expr::value(OffsetDateTime::now_utc()),
                    )
                    .filter(DiscordOutbox::Column::Id.eq(item.id))
                    .exec(&bot.db)
                    .await?;
            }
            Some(Done::GaveUp) => {
                error!(kind = %item.kind, attempts = item.attempts + 1, "Gave up posting to Discord; it is not retried");
                DiscordOutbox::Entity::update_many()
                    .col_expr(
                        DiscordOutbox::Column::GaveUpAt,
                        Expr::value(OffsetDateTime::now_utc()),
                    )
                    .filter(DiscordOutbox::Column::Id.eq(item.id))
                    .exec(&bot.db)
                    .await?;
            }
        }
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum DeliverError {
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
    if item.kind == KIND_REPLY {
        // Under each message posted for the request; none yet: nothing to do
        let posts = DiscordPost::Entity::find()
            .filter(DiscordPost::Column::Kind.eq(KIND_REQUEST))
            .filter(DiscordPost::Column::RefId.eq(item.ref_id.clone()))
            .all(&bot.db)
            .await?;
        for post in posts {
            sync_replies(bot, settings, &post).await?;
        }
        return Ok(());
    }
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

    // The role's targets and commands follow in a reply. Queued, so that it
    // is retried on its own and never holds up the message or its buttons
    if item.kind == KIND_REQUEST
        && let Err(e) = queue_reply(&bot.db, &item.ref_id).await
    {
        // The message is posted: failing here would post it again
        warn!(error = %e, "Could not queue the reply under a Discord request message");
    }

    // A decision takes the buttons off the request's message, and an
    // approval gets its Cancel reply under the decision message (posted only
    // if it can be cancelled)
    if item.kind == KIND_DECISION {
        if let Ok(request_id) = Uuid::parse_str(&item.ref_id)
            && let Err(e) =
                crate::cancels::queue(&bot.db, crate::cancels::Approval::Ticket(request_id)).await
        {
            warn!(error = %e, "Could not queue the Cancel reply under a Discord decision message");
        }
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
