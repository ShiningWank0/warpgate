use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

use super::*;

/// One test at a time: the record of stops is global to the process.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

type Entries = Arc<Mutex<Vec<(Level, HashMap<String, String>)>>>;

/// Keeps the audit events logged on this thread.
struct Audit(Entries);

struct Fields<'a>(&'a mut HashMap<String, String>);

impl Visit for Fields<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().into(), value.into());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.0.insert(field.name().into(), format!("{value:?}"));
    }
}

impl Subscriber for Audit {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if event.metadata().target() != "audit" {
            return;
        }
        let mut fields = HashMap::new();
        event.record(&mut Fields(&mut fields));
        self.0
            .lock()
            .unwrap()
            .push((*event.metadata().level(), fields));
    }
}

fn audit() -> (Entries, tracing::subscriber::DefaultGuard) {
    let entries = Entries::default();
    let guard = tracing::subscriber::set_default(Audit(entries.clone()));
    (entries, guard)
}

fn stops(entries: &Entries) -> Vec<HashMap<String, String>> {
    entries
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, f)| f.get("_type").map(String::as_str) == Some("BackgroundTaskStopped1"))
        .map(|(level, f)| {
            assert_eq!(*level, Level::ERROR);
            f.clone()
        })
        .collect()
}

/// A clean record for `CLEANUP`, so that one failing test does not fail
/// the others. Called under [`ONE`].
fn fresh() {
    clear(CLEANUP);
    set_scrub(CLEANUP, vec![]);
    for task in OWN {
        forget(task);
    }
}

/// Names only these tests use, so that tasks of other tests in the process
/// do not count
const OWN: [&str; 5] = [
    "test_first",
    "test_second",
    "test_quiet",
    "test_done",
    "test_failed",
];

/// `list()` with only [`OWN`] tasks
fn own_list() -> Vec<(&'static str, bool)> {
    list()
        .into_iter()
        .filter(|(name, _)| OWN.contains(name))
        .map(|(name, stopped)| (name, stopped.is_some()))
        .collect()
}

/// Waits until `check` holds, for up to two seconds
async fn until(what: &str, check: impl Fn() -> bool) {
    for _ in 0..100 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("never: {what}");
}

#[inline(never)]
fn explode(message: &str) {
    panic!("{message}");
}

/// A panic is one ERROR entry with what (the token replaced), where and the
/// call path; the admin interface gets the same message on one line and the
/// place, never the backtrace; starting it again clears the stop.
#[tokio::test]
async fn a_panic_is_one_entry_with_what_where_and_the_call_path() {
    let _one = ONE.lock().await;
    fresh();
    let (entries, _guard) = audit();
    set_scrub(CLEANUP, vec![Secret::new("tok-123".to_string())]);

    let group = Group::new(CLEANUP);
    watch(&group, "test loop", async {
        explode("boom tok-123\nline two")
    })
    .await;

    let stops = stops(&entries);
    assert_eq!(stops.len(), 1, "{stops:?}");
    let entry = &stops[0];
    assert_eq!(entry["task"], "cleanup");
    assert_eq!(entry["part"], "test loop");
    assert_eq!(entry["error"], "boom [token]\nline two");
    // The path as the build records it: `\` between the parts on Windows
    assert!(
        entry["location"]
            .replace('\\', "/")
            .contains("warpgate-core/src/background_tasks/tests.rs:"),
        "{entry:?}"
    );
    assert!(entry["backtrace"].contains("explode"), "{entry:?}");
    assert!(!entry["backtrace"].contains("tok-123"));

    let stop = stopped(CLEANUP).unwrap();
    assert_eq!(stop.message, "boom [token] line two");
    assert_eq!(stop.location.as_deref(), Some(entry["location"].as_str()));

    assert_eq!(start("no-such-task"), Err(StartError::Unknown));
    assert_eq!(start(CLEANUP), Ok(CLEANUP));
    assert_eq!(stopped(CLEANUP), None);
    assert_eq!(start(CLEANUP), Err(StartError::NotStopped));
    set_scrub(CLEANUP, vec![]);
}

/// The message shown is cut to its length; the log keeps more.
#[tokio::test]
async fn a_long_message_is_cut_for_the_page() {
    let _one = ONE.lock().await;
    fresh();
    let (entries, _guard) = audit();
    let long = "x".repeat(SHOWN_MESSAGE * 3);
    let group = Group::new(CLEANUP);
    watch(&group, "test loop", async { explode(&long) }).await;
    assert_eq!(stops(&entries)[0]["error"], long);
    let shown = stopped(CLEANUP).unwrap().message;
    assert_eq!(shown.chars().count(), SHOWN_MESSAGE + 1);
    assert!(shown.ends_with('…'));
    start(CLEANUP).unwrap();
}

/// Tasks stopped on purpose (retired, or aborted) report nothing; a task
/// that ends on its own does, once for its group.
#[tokio::test]
async fn stopped_on_purpose_reports_nothing() {
    let _one = ONE.lock().await;
    fresh();
    let (entries, _guard) = audit();

    // Retired (settings changed, switched off), then the task returns
    let group = Group::new(CLEANUP);
    group.retire();
    watch(&group, "test loop", async {}).await;

    // Aborted while running
    let group = Arc::new(Group::new(CLEANUP));
    let task = tokio::spawn({
        let group = group.clone();
        async move {
            watch(&group, "test loop", std::future::pending::<()>()).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(stops(&entries).is_empty());
    assert_eq!(stopped(CLEANUP), None);

    // Ended on its own: one entry, even when the other task of the group
    // ends because of it
    let group = Group::new(CLEANUP);
    watch(&group, "first", async {}).await;
    watch(&group, "second", async {}).await;
    let stops = stops(&entries);
    assert_eq!(stops.len(), 1, "{stops:?}");
    assert_eq!(stops[0]["part"], "first");
    assert_eq!(stops[0]["error"], "ended without an error");
    assert_eq!(stopped(CLEANUP).unwrap().location, None);
    start(CLEANUP).unwrap();
}

/// A panic outside a watched task, even in a task spawned from one (one
/// button press), is not a stop.
#[tokio::test]
async fn other_panics_are_not_stops() {
    let _one = ONE.lock().await;
    fresh();
    let (entries, _guard) = audit();
    install_panic_hook();
    assert!(tokio::spawn(async { explode("elsewhere") }).await.is_err());

    let group = Arc::new(Group::new(CLEANUP));
    let watched = tokio::spawn({
        let group = group.clone();
        async move {
            watch(&group, "test loop", async {
                let press = tokio::spawn(async { explode("one press") });
                assert!(press.await.is_err());
                std::future::pending::<()>().await;
            })
            .await;
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(stops(&entries).is_empty());
    assert_eq!(stopped(CLEANUP), None);
    group.retire();
    watched.abort();
}

/// A kept task that stops is not made again until it is started.
#[tokio::test]
async fn a_kept_task_waits_to_be_started() {
    let _one = ONE.lock().await;
    fresh();
    let (_entries, _guard) = audit();
    let made = Arc::new(AtomicUsize::new(0));
    let kept = tokio::spawn({
        let made = made.clone();
        async move {
            keep(CLEANUP, "test loop", || {
                made.fetch_add(1, Ordering::SeqCst);
                async { explode("again") }
            })
            .await;
        }
    });
    let until = |n: usize| {
        let made = made.clone();
        async move {
            for _ in 0..100 {
                if made.load(Ordering::SeqCst) == n && stopped(CLEANUP).is_some() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("not made {n} times");
        }
    };
    until(1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(made.load(Ordering::SeqCst), 1);
    start(CLEANUP).unwrap();
    until(2).await;
    kept.abort();
    let _ = kept.await;
    let _ = start(CLEANUP);
}

/// A task is listed once it is kept, stopped ones first; a task only known
/// for its tokens is not; an unknown one cannot be started.
#[tokio::test]
async fn kept_tasks_are_listed_with_the_stopped_first() {
    let _one = ONE.lock().await;
    fresh();
    let (_entries, _guard) = audit();
    set_scrub("test_quiet", vec![]);
    let first = tokio::spawn(keep("test_first", "test loop", std::future::pending::<()>));
    until("first listed", || own_list() == [("test_first", false)]).await;
    let second = tokio::spawn(keep("test_second", "test loop", || async {
        explode("second")
    }));
    until("second stopped", || stopped("test_second").is_some()).await;
    assert_eq!(own_list(), [("test_second", true), ("test_first", false)]);
    assert_eq!(start("test_nothing"), Err(StartError::Unknown));
    assert_eq!(start("test_quiet"), Err(StartError::NotStopped));

    // Started again, it is back among the running in its first place
    assert_eq!(start("test_second"), Ok("test_second"));
    until("second running", || stopped("test_second").is_none()).await;
    assert_eq!(own_list(), [("test_first", false), ("test_second", false)]);

    first.abort();
    second.abort();
    let _ = first.await;
    let _ = second.await;
    fresh();
}

/// A loop whose work is done leaves no stop and no row.
#[tokio::test]
async fn a_done_task_leaves_the_list_quietly() {
    let _one = ONE.lock().await;
    fresh();
    let (entries, _guard) = audit();
    keep("test_done", "test loop", || async { End::Done }).await;
    assert!(stops(&entries).is_empty());
    assert_eq!(stopped("test_done"), None);
    assert!(own_list().is_empty());
    fresh();
}

/// A loop that cannot go on is a stop with its reason, and starting it
/// again runs it anew.
#[tokio::test]
async fn a_failed_task_is_a_stop_with_its_reason() {
    let _one = ONE.lock().await;
    fresh();
    let (entries, _guard) = audit();
    let made = Arc::new(AtomicUsize::new(0));
    let kept = tokio::spawn(keep("test_failed", "test watch", {
        let made = made.clone();
        move || {
            made.fetch_add(1, Ordering::SeqCst);
            async { End::Failed("could not watch it".into()) }
        }
    }));
    until("failed", || stopped("test_failed").is_some()).await;
    let stops = stops(&entries);
    assert_eq!(stops.len(), 1, "{stops:?}");
    assert_eq!(stops[0]["task"], "test_failed");
    assert_eq!(stops[0]["part"], "test watch");
    assert_eq!(stops[0]["error"], "could not watch it");
    assert_eq!(
        stopped("test_failed").map(|s| s.message),
        Some("could not watch it".into())
    );
    assert_eq!(made.load(Ordering::SeqCst), 1);

    start("test_failed").unwrap();
    until("made again", || {
        made.load(Ordering::SeqCst) == 2 && stopped("test_failed").is_some()
    })
    .await;
    kept.abort();
    let _ = kept.await;
    fresh();
}
