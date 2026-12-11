use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex as SyncMutex, PoisonError};

use sea_orm::query::JsonValue;
use sea_orm::{ActiveModelTrait, DatabaseConnection, DbErr};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{Receiver, Sender, channel};
use tracing::{Subscriber, error};
use tracing_subscriber::Layer;
use tracing_subscriber::registry::LookupSpan;
use uuid::Uuid;
pub use warpgate_common::helpers::logging::format_related_ids;
use warpgate_db_entities::LogEntry;

use super::AuditEvent;
use super::layer::ValuesLogLayer;
use super::values::SerializedRecordValues;
use crate::background_tasks;

/// How many entries wait for the database at most. A typical entry takes
/// about 1 KB in memory.
pub const QUEUE_CAPACITY: usize = 10_000;

/// How many bytes the waiting entries may take at most, by [`entry_size`].
/// Whichever bound is reached first holds.
pub const QUEUE_MAX_BYTES: usize = 32 * 1024 * 1024;

/// What [`entry_size`] adds for an entry besides its text: the entry itself
/// and its place in the queue
const ENTRY_COST: usize = 512;

/// What [`entry_size`] adds for each node of an entry's values besides its
/// text: the node and its place in the map
const NODE_COST: usize = 64;

/// Entries that could not be stored in the database: not admitted to the
/// queue (it was full) or their insert failed. The other log outputs
/// (console, JSON, forwarding) still got them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotStored {
    pub count: u64,
    pub first: OffsetDateTime,
    pub last: OffsetDateTime,
}

/// An entry in the queue, with the bytes reserved for it
struct Queued {
    entry: LogEntry::ActiveModel,
    bytes: usize,
}

/// Entries wait here until [`install_database_logger`] or
/// [`flush_database_logger`] stores them, up to a number and a size; the
/// rest are not stored and are counted (see [`LogQueue::admit`]).
struct LogQueue {
    sender: Sender<Queued>,
    receiver: Mutex<Receiver<Queued>>,
    /// Bytes reserved for the entries in the queue, by [`entry_size`]
    bytes: AtomicUsize,
    max_bytes: usize,
    not_stored: SyncMutex<Option<NotStored>>,
    /// The `LogEntriesNotStored1` entry whose insert failed: inserted after
    /// the next stored entry, also by a writer started again
    line: SyncMutex<Option<LogEntry::ActiveModel>>,
    /// The writer panics at an entry with this text: a trigger that only
    /// the test owning this queue reaches
    #[cfg(test)]
    panic_at: Option<&'static str>,
}

impl LogQueue {
    fn new(capacity: usize, max_bytes: usize) -> Self {
        let (sender, receiver) = channel(capacity);
        Self {
            sender,
            receiver: Mutex::new(receiver),
            bytes: AtomicUsize::new(0),
            max_bytes,
            not_stored: SyncMutex::new(None),
            line: SyncMutex::new(None),
            #[cfg(test)]
            panic_at: None,
        }
    }

    /// Whether `entry` is admitted to the queue: the one place that decides.
    /// It is admitted if the queue has room for one more entry and for its
    /// size. An entry that is not admitted is dropped (the new one, not one
    /// that waits) and counted. Runs inside a log event: it never blocks,
    /// waits or logs.
    fn admit(&self, entry: LogEntry::ActiveModel) -> bool {
        let bytes = entry_size(&entry);
        // Reserved before the entry is queued, so entries logged at the same
        // time cannot pass the bound together
        let reserved = self
            .bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                held.checked_add(bytes).filter(|n| *n <= self.max_bytes)
            })
            .is_ok();
        if !reserved {
            self.count_not_stored();
            return false;
        }
        match self.sender.try_send(Queued { entry, bytes }) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                self.release(bytes);
                self.count_not_stored();
                false
            }
            // The receiver lives as long as the queue
            Err(TrySendError::Closed(_)) => {
                self.release(bytes);
                false
            }
        }
    }

    /// Takes the next entry out of the queue, if one waits, and releases its
    /// bytes, whatever then happens to it
    fn take(&self, receiver: &mut Receiver<Queued>) -> Option<LogEntry::ActiveModel> {
        let Queued { entry, bytes } = receiver.try_recv().ok()?;
        self.release(bytes);
        Some(entry)
    }

    fn release(&self, bytes: usize) {
        self.bytes.fetch_sub(bytes, Ordering::AcqRel);
    }

    /// Counts one entry that is not stored, at this time
    fn count_not_stored(&self) {
        let now = OffsetDateTime::now_utc();
        let mut not_stored = self
            .not_stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *not_stored = Some(match *not_stored {
            Some(n) => NotStored {
                count: n.count.saturating_add(1),
                first: n.first,
                last: now,
            },
            None => NotStored {
                count: 1,
                first: now,
                last: now,
            },
        });
    }

    fn not_stored(&self) -> Option<NotStored> {
        *self
            .not_stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn take_not_stored(&self) -> Option<NotStored> {
        self.not_stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn line(&self) -> std::sync::MutexGuard<'_, Option<LogEntry::ActiveModel>> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

static QUEUE: LazyLock<LogQueue> = LazyLock::new(|| LogQueue::new(QUEUE_CAPACITY, QUEUE_MAX_BYTES));

/// The bytes an entry is counted as in the queue: the length of each of its
/// texts, its values node by node (keys and texts by length, a fixed cost
/// per node), and a fixed cost for the entry. Cheap: it runs inside a log
/// event.
fn entry_size(entry: &LogEntry::ActiveModel) -> usize {
    fn text(value: &sea_orm::ActiveValue<String>) -> usize {
        value.try_as_ref().map_or(0, String::len)
    }
    fn optional(value: &sea_orm::ActiveValue<Option<String>>) -> usize {
        value
            .try_as_ref()
            .and_then(Option::as_ref)
            .map_or(0, String::len)
    }
    fn json(value: &JsonValue) -> usize {
        NODE_COST
            + match value {
                JsonValue::String(text) => text.len(),
                JsonValue::Array(items) => items.iter().map(json).sum(),
                JsonValue::Object(map) => map.iter().map(|(k, v)| k.len() + json(v)).sum(),
                JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => 0,
            }
    }
    ENTRY_COST
        + text(&entry.text)
        + text(&entry.target)
        + optional(&entry.username)
        + optional(&entry.related_users)
        + optional(&entry.related_access_roles)
        + optional(&entry.related_admin_roles)
        + entry.values.try_as_ref().map_or(0, json)
}

/// The entries not stored since the last `LogEntriesNotStored1` line, if any
pub fn not_stored() -> Option<NotStored> {
    QUEUE.not_stored()
}

thread_local! {
    /// Set while [`capture`] runs on this thread: the database layer puts
    /// the entry in [`CAPTURED`] instead of queueing it
    static CAPTURING: Cell<bool> = const { Cell::new(false) };
    static CAPTURED: RefCell<Option<LogEntry::ActiveModel>> = const { RefCell::new(None) };
}

/// Runs `emit`, which logs one event, and returns the database entry built
/// from it instead of queueing it. The other log outputs get the event as
/// usual.
fn capture(emit: impl FnOnce()) -> Option<LogEntry::ActiveModel> {
    CAPTURING.set(true);
    emit();
    CAPTURING.set(false);
    CAPTURED.take()
}

pub fn make_database_logger_layer<S>() -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    layer(&QUEUE)
}

fn layer<S>(queue: &'static LogQueue) -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    ValuesLogLayer::new(move |values, target| route(queue, values, target))
}

/// Where the database layer puts an event's entry: to [`capture`] if it
/// runs on this thread, else into `queue`
fn route(queue: &LogQueue, values: SerializedRecordValues, target: String) {
    let Some(entry) = values_to_log_entry_data(values, target) else {
        return;
    };
    if CAPTURING.get() {
        CAPTURED.set(Some(entry));
    } else {
        queue.admit(entry);
    }
}

#[cfg(all(test, feature = "sqlite"))]
thread_local! {
    /// The queue of the test running on this thread, if it set one
    static TEST_QUEUE: Cell<Option<&'static LogQueue>> = const { Cell::new(None) };
}

/// The database layer of the test binary's one global subscriber (see
/// `approvals::tests::audit_events`): an event goes to the queue the test on
/// its thread set, and nowhere when none did.
#[cfg(all(test, feature = "sqlite"))]
pub(crate) fn test_layer<S>() -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    ValuesLogLayer::new(|values, target| {
        if let Some(queue) = TEST_QUEUE.get() {
            route(queue, values, target);
        }
    })
}

/// Stores the queued entries as they come. If it stops (a panic), the stop
/// is recorded and shown, entries wait in the queue up to its capacity, and
/// it runs again only when an administrator starts it.
pub fn install_database_logger(database: DatabaseConnection) {
    tokio::spawn(async move {
        background_tasks::keep(background_tasks::LOG_WRITER, "log writer", || {
            write_entries(&QUEUE, database.clone())
        })
        .await;
    });
}

async fn write_entries(queue: &'static LogQueue, database: DatabaseConnection) {
    // A tokio lock is released (not poisoned) when the task stops, so a run
    // started again takes it
    let mut receiver = queue.receiver.lock().await;
    while let Some(Queued { entry, bytes }) = receiver.recv().await {
        queue.release(bytes);
        #[cfg(test)]
        if queue.panic_at.is_some() && entry.text.try_as_ref().map(String::as_str) == queue.panic_at
        {
            panic!("cannot store this entry");
        }
        // Not retried and not kept: counted, and the cause stays in the
        // server's log
        if let Err(error) = entry.insert(&database).await {
            error!(?error, "Failed to store log entry");
            queue.count_not_stored();
            continue;
        }
        if let Err(error) = store_line(queue, &database, receiver.is_empty()).await {
            error!(?error, "Failed to store log entry");
        }
    }
}

/// Called after an entry is stored. Stores the `LogEntriesNotStored1` line
/// whose insert failed before, if one waits; else, once storing has caught
/// up, one line for what was not stored so far. A line whose insert fails
/// waits for the next call.
async fn store_line(
    queue: &LogQueue,
    database: &DatabaseConnection,
    caught_up: bool,
) -> Result<(), DbErr> {
    let waiting = queue.line().take();
    let line = waiting.or_else(|| {
        caught_up
            .then(|| queue.take_not_stored())
            .flatten()
            .and_then(not_stored_line)
    });
    let Some(line) = line else {
        return Ok(());
    };
    if let Err(error) = line.clone().insert(database).await {
        *queue.line() = Some(line);
        return Err(error);
    }
    Ok(())
}

/// Logs `LogEntriesNotStored1` and returns its database entry, which the
/// writer stores itself: it is in the log outputs and the database once.
fn not_stored_line(not_stored: NotStored) -> Option<LogEntry::ActiveModel> {
    capture(|| {
        AuditEvent::LogEntriesNotStored {
            count: not_stored.count,
            first: not_stored.first,
            last: not_stored.last,
        }
        .emit();
    })
}

/// Stores the entries logged so far, for a command that exits without running
/// [`install_database_logger`], then the `LogEntriesNotStored1` line if
/// entries could not be stored.
pub async fn flush_database_logger(database: &DatabaseConnection) -> Result<(), DbErr> {
    flush(&QUEUE, database).await
}

async fn flush(queue: &LogQueue, database: &DatabaseConnection) -> Result<(), DbErr> {
    // The logger task holds the lock for good and stores the entries itself
    let Ok(mut receiver) = queue.receiver.try_lock() else {
        return Ok(());
    };
    while let Some(entry) = queue.take(&mut receiver) {
        entry.insert(database).await?;
    }
    store_line(queue, database, true).await
}

fn values_to_log_entry_data(
    mut values: SerializedRecordValues,
    target: String,
) -> Option<LogEntry::ActiveModel> {
    use sea_orm::ActiveValue::{NotSet, Set};

    let session_id = (*values)
        .remove("session")
        .and_then(|x| Uuid::parse_str(&x).ok());

    // include audit events even if they don't have a session ID
    if session_id.is_none() && target != "audit" {
        return None;
    }

    // In a session, username field = session user
    // outside it's the subject and session_username is the actor
    let username = (*values).remove("session_username").or_else(|| {
        (*values)
            .get("username")
            .cloned()
            .filter(|_| session_id.is_some())
    });
    let related_users = (*values).remove("related_users");
    let related_access_roles = (*values).remove("related_access_roles");
    let related_admin_roles = (*values).remove("related_admin_roles");
    let message = (*values).remove("message").unwrap_or_default();

    Some(LogEntry::ActiveModel {
        id: Set(Uuid::new_v4()),
        text: Set(message),
        target: Set(target),
        values: Set(values
            .into_values()
            .into_iter()
            .map(|(k, v)| (k, JsonValue::from(v)))
            .collect()),
        session_id: Set(session_id),
        username: Set(username),
        related_users: Set(related_users),
        related_access_roles: Set(related_access_roles),
        related_admin_roles: Set(related_admin_roles),
        timestamp: Set(OffsetDateTime::now_utc()),
        // Set when it is inserted
        stored_at: NotSet,
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use sea_orm::{EntityTrait, PaginatorTrait, QueryOrder};
    use time::format_description::well_known::Rfc3339;
    use tracing::info;

    use super::*;
    use crate::background_tasks::{self, forget, keep, start, stopped};
    use crate::resources::tests::db;

    /// A queue of this test's own, never the process-wide one
    fn queue(capacity: usize, panic_at: Option<&'static str>) -> &'static LogQueue {
        sized_queue(capacity, QUEUE_MAX_BYTES, panic_at)
    }

    fn sized_queue(
        capacity: usize,
        max_bytes: usize,
        panic_at: Option<&'static str>,
    ) -> &'static LogQueue {
        let mut queue = LogQueue::new(capacity, max_bytes);
        queue.panic_at = panic_at;
        Box::leak(Box::new(queue))
    }

    fn held(queue: &LogQueue) -> usize {
        queue.bytes.load(Ordering::Acquire)
    }

    async fn until(what: &str, done: impl Fn() -> bool) {
        for _ in 0..100 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("never {what}");
    }

    fn entry(message: &str) -> LogEntry::ActiveModel {
        let mut values = SerializedRecordValues::new();
        values.insert("message", message.into());
        values_to_log_entry_data(values, "audit".into()).unwrap()
    }

    /// Sends what this thread logs to `queue`, through the test binary's
    /// global subscriber, until dropped. No subscriber of the test's own:
    /// sqlx opens spans on this thread and closes them on its worker
    /// threads, which only works with one registry for all threads.
    struct Routed;

    fn route_to(queue: &'static LogQueue) -> Routed {
        crate::approvals::tests::audit_events();
        TEST_QUEUE.set(Some(queue));
        Routed
    }

    impl Drop for Routed {
        fn drop(&mut self) {
            TEST_QUEUE.set(None);
        }
    }

    /// The events the global subscriber's other output got that have
    /// `field` = `value`
    fn seen(field: &str, value: &str) -> Vec<HashMap<&'static str, String>> {
        crate::approvals::tests::audit_events()
            .lock()
            .unwrap()
            .iter()
            .filter(|values| values.get(field).map(String::as_str) == Some(value))
            .cloned()
            .collect()
    }

    async fn stored(db: &DatabaseConnection) -> Vec<LogEntry::Model> {
        LogEntry::Entity::find()
            .order_by_asc(LogEntry::Column::Timestamp)
            .all(db)
            .await
            .unwrap()
    }

    fn type_of(entry: &LogEntry::Model) -> &str {
        entry.values["_type"].as_str().unwrap_or_default()
    }

    async fn until_stored(db: &DatabaseConnection, n: usize) -> Vec<LogEntry::Model> {
        for _ in 0..100 {
            let stored = stored(db).await;
            if stored.len() >= n {
                return stored;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{n} entries never stored: {:?}", stored(db).await);
    }

    #[tokio::test]
    async fn flush_stores_every_queued_entry() {
        let db = db().await;
        let queue = queue(QUEUE_CAPACITY, None);
        for _ in 0..2000 {
            assert!(queue.admit(entry("event")));
        }
        assert!(held(queue) > 0);
        flush(queue, &db).await.unwrap();
        assert_eq!(LogEntry::Entity::find().count(&db).await.unwrap(), 2000);
        assert_eq!(held(queue), 0);
    }

    /// After storing the queue, `flush` writes the one line for what was not
    /// stored, in the database and in the other outputs once each.
    #[tokio::test]
    async fn flush_writes_the_not_stored_line() {
        let db = db().await;
        let queue = queue(2, None);
        let _routed = route_to(queue);
        for _ in 0..4 {
            info!(target: "audit", _type = "TestFlushed1", "an event");
        }
        let counted = queue.not_stored().unwrap();
        assert_eq!(counted.count, 2);

        flush(queue, &db).await.unwrap();
        let stored = stored(&db).await;
        let types: Vec<&str> = stored.iter().map(type_of).collect();
        assert_eq!(
            types,
            ["TestFlushed1", "TestFlushed1", "LogEntriesNotStored1"]
        );
        assert_eq!(stored[2].values["count"], "2");
        let first = counted.first.format(&Rfc3339).unwrap();
        assert_eq!(stored[2].values["first"], first);
        let lines: Vec<_> = seen("first", &first)
            .into_iter()
            .filter(|v| v.get("_type").map(String::as_str) == Some("LogEntriesNotStored1"))
            .collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(queue.not_stored(), None);

        // Nothing more to write the next time
        flush(queue, &db).await.unwrap();
        assert_eq!(self::stored(&db).await.len(), 3);
    }

    /// An entry is admitted only while the bytes held stay within the bound;
    /// one larger than the bound alone never is. Both are counted.
    #[tokio::test]
    async fn entries_over_the_byte_bound_are_counted() {
        let size = entry_size(&entry("event"));
        let queue = sized_queue(10, 2 * size, None);
        assert!(queue.admit(entry("event")));
        assert!(queue.admit(entry("event")));
        assert_eq!(held(queue), 2 * size);
        assert!(!queue.admit(entry("event")));
        assert_eq!(held(queue), 2 * size);
        assert_eq!(queue.not_stored().unwrap().count, 1);

        let small = sized_queue(10, size - 1, None);
        assert!(!small.admit(entry("event")));
        assert_eq!(held(small), 0);
        assert_eq!(small.not_stored().unwrap().count, 1);
    }

    /// The estimate grows with every text and value of the entry.
    #[test]
    fn the_size_counts_texts_and_values() {
        let base = entry_size(&entry("event"));
        assert!(base >= ENTRY_COST + "event".len() + "audit".len());
        let mut values = SerializedRecordValues::new();
        values.insert("message", "event".into());
        values.insert("detail", "x".repeat(4096));
        let larger = values_to_log_entry_data(values, "audit".into()).unwrap();
        assert!(entry_size(&larger) >= base + "detail".len() + 4096 + NODE_COST);
    }

    /// Entries logged at the same time on many threads never pass the bound
    /// together, and no reservation is lost.
    #[test]
    fn concurrent_entries_stay_within_the_byte_bound() {
        let size = entry_size(&entry("event"));
        let queue = sized_queue(QUEUE_CAPACITY, 10 * size, None);
        let admitted: usize = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| (0..100).filter(|_| queue.admit(entry("event"))).count()))
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).sum()
        });
        assert_eq!(admitted, 10);
        assert_eq!(held(queue), 10 * size);
        assert_eq!(queue.not_stored().unwrap().count, 790);
    }

    /// Refused by the count bound: the bytes reserved for it are given back.
    #[test]
    fn a_full_queue_gives_the_reserved_bytes_back() {
        let size = entry_size(&entry("event"));
        let queue = queue(1, None);
        assert!(queue.admit(entry("event")));
        assert!(!queue.admit(entry("event")));
        assert_eq!(held(queue), size);
    }

    /// An entry whose insert fails is counted, not retried and not kept; its
    /// bytes are given back; the line counts it once storing works again.
    #[tokio::test]
    async fn a_failed_insert_is_counted_in_the_line() {
        let db = db().await;
        let queue = queue(4, None);
        let _routed = route_to(queue);
        // The same entry twice: the second insert fails
        let twice = entry("twice");
        assert!(queue.admit(twice.clone()));
        assert!(queue.admit(twice));
        let writer = tokio::spawn(write_entries(queue, db.clone()));
        until("counted", || queue.not_stored().is_some()).await;
        assert_eq!(queue.not_stored().unwrap().count, 1);
        assert_eq!(held(queue), 0);
        assert_eq!(stored(&db).await.len(), 1);

        info!(target: "audit", _type = "TestAfterFailure1", "an event");
        let stored = until_stored(&db, 3).await;
        let types: Vec<&str> = stored.iter().map(type_of).collect();
        assert_eq!(types[2], "LogEntriesNotStored1");
        assert_eq!(stored[2].values["count"], "1");
        assert_eq!(queue.not_stored(), None);
        assert_eq!(held(queue), 0);
        writer.abort();
    }

    /// While the database stays down every insert fails and is counted;
    /// no line is made, and nothing but the count grows.
    #[tokio::test]
    async fn a_database_that_stays_down_only_grows_the_count() {
        use sea_orm::ConnectionTrait;
        let db = db().await;
        db.execute_unprepared("DROP TABLE log").await.unwrap();
        let queue = queue(4, None);
        let writer = tokio::spawn(write_entries(queue, db.clone()));
        for n in 1..=20 {
            while !queue.admit(entry("event")) {
                tokio::task::yield_now().await;
            }
            until("counted", || {
                queue.not_stored().is_some_and(|counted| counted.count == n)
            })
            .await;
        }
        assert!(queue.line().is_none());
        assert_eq!(held(queue), 0);
        writer.abort();
    }

    /// The new entry is the one not admitted; the waiting ones stay, and the
    /// drops are counted with the first and the last time.
    #[tokio::test]
    async fn a_full_queue_drops_new_entries_and_counts_them() {
        let queue = queue(2, None);
        assert!(queue.admit(entry("one")));
        assert!(queue.admit(entry("two")));
        assert_eq!(queue.not_stored(), None);
        assert!(!queue.admit(entry("three")));
        let first = queue.not_stored().unwrap();
        assert_eq!(first.count, 1);
        assert_eq!(first.first, first.last);
        assert!(!queue.admit(entry("four")));
        let second = queue.not_stored().unwrap();
        assert_eq!(second.count, 2);
        assert_eq!(second.first, first.first);
        assert!(second.last >= first.last);

        let mut receiver = queue.receiver.try_lock().unwrap();
        let texts: Vec<String> = std::iter::from_fn(|| queue.take(&mut receiver))
            .map(|e| e.text.unwrap())
            .collect();
        assert_eq!(texts, ["one", "two"]);
    }

    /// An entry the database queue drops still reaches the other outputs.
    #[tokio::test]
    async fn the_other_outputs_get_every_entry() {
        let queue = queue(2, None);
        let _routed = route_to(queue);
        let probe = Uuid::new_v4().to_string();
        for _ in 0..5 {
            info!(target: "audit", _type = "TestOutputs1", probe = %probe, "an event");
        }
        assert_eq!(seen("probe", &probe).len(), 5);
        assert_eq!(queue.not_stored().unwrap().count, 3);
    }

    /// Once the queue is worked off, one `LogEntriesNotStored1` line, in the
    /// database and in the other outputs once each; the count starts over.
    #[tokio::test]
    async fn the_not_stored_line_is_written_once_when_caught_up() {
        let db = db().await;
        let queue = queue(2, None);
        let _routed = route_to(queue);
        for _ in 0..4 {
            info!(target: "audit", _type = "TestBurst1", "an event");
        }
        let counted = queue.not_stored().unwrap();
        assert_eq!(counted.count, 2);

        let writer = tokio::spawn(write_entries(queue, db.clone()));
        let stored = until_stored(&db, 3).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let stored_again = self::stored(&db).await;
        assert_eq!(stored_again.len(), 3, "{stored_again:?}");
        let types: Vec<&str> = stored.iter().map(type_of).collect();
        assert_eq!(types, ["TestBurst1", "TestBurst1", "LogEntriesNotStored1"]);
        let line = &stored[2].values;
        assert_eq!(line["count"], "2");
        assert_eq!(line["first"], counted.first.format(&Rfc3339).unwrap());
        assert_eq!(line["last"], counted.last.format(&Rfc3339).unwrap());
        let first = counted.first.format(&Rfc3339).unwrap();
        let lines: Vec<_> = seen("first", &first)
            .into_iter()
            .filter(|v| v.get("_type").map(String::as_str) == Some("LogEntriesNotStored1"))
            .collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(queue.not_stored(), None);
        writer.abort();
    }

    /// A line whose insert failed is stored after the next stored entry,
    /// without being logged again.
    #[tokio::test]
    async fn a_line_not_inserted_is_stored_after_the_next_entry() {
        let db = db().await;
        let queue = queue(4, None);
        let _routed = route_to(queue);
        *queue.line() = Some(entry("kept line"));
        let writer = tokio::spawn(write_entries(queue, db.clone()));
        // Not before an entry is stored
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(stored(&db).await.is_empty());
        info!(target: "audit", _type = "TestNext1", "an event");
        let stored = until_stored(&db, 2).await;
        let mut texts: Vec<&str> = stored.iter().map(|e| e.text.as_str()).collect();
        texts.sort_unstable();
        assert_eq!(texts, ["an event", "kept line"]);
        assert!(queue.line().is_none());
        // Not logged again: no line of its own was made
        assert!(stored.iter().all(|e| type_of(e) != "LogEntriesNotStored1"));
        writer.abort();
    }

    /// The writer stops at a panic and stays stopped; the queue stays
    /// bounded meanwhile (its own stop record waits in it); started again,
    /// it stores what waits and then the one line.
    #[tokio::test]
    async fn a_stopped_writer_keeps_the_queue_bounded_until_started() {
        const TASK: &str = "test_log_writer";
        forget(TASK);
        let db = db().await;
        let queue = queue(3, Some("boom"));
        let _routed = route_to(queue);
        let kept = tokio::spawn(keep(TASK, "log writer", {
            let db = db.clone();
            move || write_entries(queue, db.clone())
        }));
        info!(target: "audit", _type = "TestBoom1", "boom");
        for _ in 0..100 {
            if stopped(TASK).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(stopped(TASK).is_some());
        assert_eq!(seen("task", TASK).len(), 1);

        for _ in 0..4 {
            info!(target: "audit", _type = "TestWhileStopped1", "an event");
        }
        // The stop record and two events wait; two are counted
        assert_eq!(queue.not_stored().unwrap().count, 2);
        assert!(stored(&db).await.is_empty());
        assert!(held(queue) > 0);

        start(TASK).unwrap();
        let stored = until_stored(&db, 4).await;
        let types: Vec<&str> = stored.iter().map(type_of).collect();
        assert_eq!(
            types,
            [
                "BackgroundTaskStopped1",
                "TestWhileStopped1",
                "TestWhileStopped1",
                "LogEntriesNotStored1"
            ]
        );
        assert_eq!(stored[3].values["count"], "2");
        assert_eq!(background_tasks::stopped(TASK), None);
        // The entry it stopped at and the ones stored since: all given back
        assert_eq!(held(queue), 0);
        kept.abort();
        let _ = kept.await;
        forget(TASK);
    }
}
