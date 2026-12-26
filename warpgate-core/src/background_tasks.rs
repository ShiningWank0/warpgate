//! Long-running background tasks whose stop is recorded and shown, and that
//! are not started again until an administrator says so.
//!
//! A task runs inside [`watch`]. If it panics (or returns, which none of
//! them does on purpose, or ends with [`End::Failed`]), one
//! `BackgroundTaskStopped1` audit event is
//! written at ERROR level with what went wrong (the panic message), where
//! (`file:line`) and the call path (a backtrace), and the task is marked
//! stopped in this node's registry. From then on its supervisor does not
//! start it again; [`start`] (the admin API's "Start again") clears the
//! mark.
//!
//! The panic hook installed here acts only on a panic inside a watched task
//! (it finds the task's slot, a `tokio::task_local!`); every other panic goes
//! to the hook that was there before, unchanged. A task spawned from inside
//! a watched one (one button press, for example) has no slot.
//!
//! Secrets: the location and the backtrace hold source paths and function
//! names only. The message is arbitrary text: the integration's own tokens
//! in force are replaced by `[token]` before anything is written, and the
//! log masks registered secret values in every field. What the admin
//! interface shows ([`Stopped`]) is the same text, masked the same way, on
//! one line and cut to [`SHOWN_MESSAGE`] characters; the full message and
//! the backtrace are in the log entry only.

use std::future::Future;
use std::panic::{AssertUnwindSafe, PanicHookInfo};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use futures::FutureExt;
use time::OffsetDateTime;
use tokio::sync::Notify;
use warpgate_common::Secret;

use crate::logging::AuditEvent;

/// The Slack integration (its supervisor and the tasks it starts)
pub const SLACK: &str = "slack";
/// The Discord integration (its supervisor and the tasks it starts)
pub const DISCORD: &str = "discord";
/// The loop that deletes logs, recordings and agent reports past retention
pub const CLEANUP: &str = "cleanup";
/// The writer of the log the admin interface shows
pub const LOG_WRITER: &str = "log_writer";
/// The removal of cluster nodes that stopped beating, and of their sessions
pub const NODE_REAPER: &str = "node_reaper";
/// This node's cluster heartbeat
pub const HEARTBEAT: &str = "heartbeat";
/// The cleanup of finished login states and of approval requests of dead
/// nodes
pub const AUTH_CLEANUP: &str = "auth_cleanup";
/// The hourly cleanup of expired login protection records
pub const LOGIN_PROTECTION: &str = "login_protection";
/// Telling the cluster that sessions on this node changed
pub const SESSION_CHANGES: &str = "session_changes";
/// Closing sessions of expired tickets, and of users who lost role access or
/// the "any command" they used
pub const TICKET_EXPIRY: &str = "ticket_expiry";
/// Delivering login approvals decided on other nodes
pub const APPROVALS: &str = "approvals";
/// Reading the masked secrets again
pub const MASKING_RELOAD: &str = "masking_reload";
/// Watching the configuration file
pub const CONFIG_WATCH: &str = "config_watch";
/// The scheduled GitOps sync
pub const GITOPS: &str = "gitops";
/// Encrypting stored credentials once the cluster allows it
pub const CREDENTIAL_ENCRYPTION: &str = "credential_encryption";

/// How much of the message the log entry keeps
const MAX_MESSAGE: usize = 2048;
/// How many frames of the backtrace the log entry keeps
const MAX_FRAMES: usize = 64;
/// How much of the message the admin interface shows
pub const SHOWN_MESSAGE: usize = 200;

/// Why a task is stopped, as the admin interface shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stopped {
    pub at: OffsetDateTime,
    /// `file:line` of the panic, if it was a panic
    pub location: Option<String>,
    /// The message with tokens replaced and secret values masked, on one
    /// line, at most [`SHOWN_MESSAGE`] characters
    pub message: String,
}

/// What the panic hook keeps for the watched task it happened in.
struct Captured {
    message: String,
    location: Option<String>,
    backtrace: String,
}

type Slot = Arc<Mutex<Option<Captured>>>;

tokio::task_local! {
    static SLOT: Slot;
}

/// Installs the panic hook (once). Panics outside watched tasks go to the
/// hook that was installed before.
pub fn install_panic_hook() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let caught = SLOT
                .try_with(|slot| {
                    let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
                    if slot.is_none() {
                        *slot = Some(capture(info));
                    }
                })
                .is_ok();
            if !caught {
                previous(info);
            }
        }));
    });
}

fn capture(info: &PanicHookInfo<'_>) -> Captured {
    let payload = info.payload();
    let message = payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "(no message)".to_string());
    Captured {
        message,
        location: info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line())),
        backtrace: cut_backtrace(&std::backtrace::Backtrace::force_capture().to_string()),
    }
}

/// The first [`MAX_FRAMES`] frames of a formatted backtrace.
fn cut_backtrace(text: &str) -> String {
    let mut frames = 0;
    let mut out = String::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        let starts_frame = trimmed
            .split_once(": ")
            .is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if starts_frame {
            frames += 1;
            if frames > MAX_FRAMES {
                out.push_str("      …\n");
                break;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn cut(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        None => text.to_string(),
        Some((end, _)) => format!("{}…", text.get(..end).unwrap_or_default()),
    }
}

/// On one line: every control character (a line break among them) becomes
/// a space.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[derive(Default)]
struct Entry {
    /// Shown in the admin interface: [`keep`] runs it on this node
    listed: bool,
    stopped: Option<Stopped>,
    /// Values replaced by `[token]` in what a stop of this task reports
    scrub: Vec<Secret<String>>,
}

struct Registry {
    /// In the order the tasks first appeared
    entries: Mutex<Vec<(&'static str, Entry)>>,
    /// Notified when a task is marked stopped or started again
    changed: Notify,
}

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| Registry {
        entries: Mutex::new(Vec::new()),
        changed: Notify::new(),
    })
}

fn entries() -> std::sync::MutexGuard<'static, Vec<(&'static str, Entry)>> {
    registry()
        .entries
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn with_entry<T>(task: &'static str, f: impl FnOnce(&mut Entry) -> T) -> T {
    let mut entries = entries();
    if let Some((_, entry)) = entries.iter_mut().find(|(name, _)| *name == task) {
        return f(entry);
    }
    entries.push((task, Entry::default()));
    let (_, entry) = entries.last_mut().unwrap_or_else(|| unreachable!());
    f(entry)
}

/// Why `task` is stopped on this node, or `None` while it is not.
pub fn stopped(task: &str) -> Option<Stopped> {
    entries()
        .iter()
        .find(|(name, _)| *name == task)
        .and_then(|(_, e)| e.stopped.clone())
}

/// The tasks this node runs, with why each is stopped: the stopped ones
/// first, then the others, each in the order they first ran.
pub fn list() -> Vec<(&'static str, Option<Stopped>)> {
    let mut list: Vec<_> = entries()
        .iter()
        .filter(|(_, e)| e.listed || e.stopped.is_some())
        .map(|(name, e)| (*name, e.stopped.clone()))
        .collect();
    list.sort_by_key(|(_, stopped)| stopped.is_none());
    list
}

/// Drops everything recorded for `task`, so a test starts from nothing.
#[cfg(test)]
pub(crate) fn forget(task: &str) {
    entries().retain(|(name, _)| *name != task);
}

/// Notified when a task is marked stopped or started again. Register it
/// (`enable`) before reading [`stopped`], so that a change meanwhile is not
/// missed.
pub fn changed() -> &'static Notify {
    &registry().changed
}

/// The values to replace by `[token]` when `task` reports a stop: the
/// integration's tokens in force.
pub fn set_scrub(task: &'static str, values: Vec<Secret<String>>) {
    with_entry(task, |e| e.scrub = values);
}

#[derive(Debug, PartialEq, Eq)]
pub enum StartError {
    /// No such task
    Unknown,
    /// The task is not stopped
    NotStopped,
}

/// Clears the stop of `task`, so that its supervisor starts it again.
pub fn start(task: &str) -> Result<&'static str, StartError> {
    let name = {
        let mut entries = entries();
        let (name, entry) = entries
            .iter_mut()
            .find(|(name, _)| *name == task)
            .ok_or(StartError::Unknown)?;
        entry.stopped.take().ok_or(StartError::NotStopped)?;
        *name
    };
    registry().changed.notify_waiters();
    Ok(name)
}

/// Clears the stop of `task` without a start request: the integration was
/// switched off, which is the state shown from then on.
pub fn clear(task: &'static str) {
    if with_entry(task, |e| e.stopped.take()).is_some() {
        registry().changed.notify_waiters();
    }
}

/// Waits until `task` is not stopped (at once if it is not).
pub async fn wait_until_started(task: &'static str) {
    loop {
        let notified = changed().notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if stopped(task).is_none() {
            return;
        }
        notified.await;
    }
}

/// Tasks started together. The first of them to stop reports for all;
/// after [`Group::retire`] (stopped on purpose: settings changed, switched
/// off, shut down) a task that returns reports nothing. A panic is always
/// reported.
pub struct Group {
    task: &'static str,
    settled: AtomicBool,
}

impl Group {
    pub const fn new(task: &'static str) -> Self {
        Self {
            task,
            settled: AtomicBool::new(false),
        }
    }

    /// The tasks are being stopped on purpose.
    pub fn retire(&self) {
        self.settled.store(true, Ordering::SeqCst);
    }
}

/// How a loop can end on its own, besides a panic.
#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// Its work is done: not a stop, and it is no longer listed
    Done,
    /// It cannot go on (it could not be set up again, say): a stop with
    /// this reason as its message
    Failed(String),
}

/// What a watched loop returns: `()` (returning at all is unexpected), `!`
/// (it never returns) or an [`End`].
pub trait Ending {
    fn end(self) -> Option<End>;
}

impl Ending for () {
    fn end(self) -> Option<End> {
        None
    }
}

/// A loop that never returns
impl Ending for ! {
    fn end(self) -> Option<End> {
        self
    }
}

impl Ending for End {
    fn end(self) -> Option<End> {
        Some(self)
    }
}

/// Runs `fut`, one of `group`'s tasks, named `part` in the log. Returns when
/// it ends; a stop is reported (see the module) and `group`'s task marked
/// stopped. Returns `true` when the loop said its work is done
/// ([`End::Done`]), which is not a stop. Dropping the returned future
/// (aborting its task) reports nothing.
pub async fn watch<F>(group: &Group, part: &'static str, fut: F) -> bool
where
    F: Future,
    F::Output: Ending,
{
    install_panic_hook();
    let slot: Slot = Arc::new(Mutex::new(None));
    let result = SLOT
        .scope(slot.clone(), AssertUnwindSafe(fut).catch_unwind())
        .await;
    let captured = if let Ok(ended) = result {
        match ended.end() {
            Some(End::Done) => {
                group.settled.store(true, Ordering::SeqCst);
                return true;
            }
            Some(End::Failed(reason)) => {
                group.settled.store(true, Ordering::SeqCst);
                Captured {
                    message: reason,
                    location: None,
                    backtrace: String::new(),
                }
            }
            None => {
                if group.settled.swap(true, Ordering::SeqCst) {
                    return false;
                }
                Captured {
                    message: "ended without an error".to_string(),
                    location: None,
                    backtrace: String::new(),
                }
            }
        }
    } else {
        group.settled.store(true, Ordering::SeqCst);
        slot.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| Captured {
                message: "(no message)".to_string(),
                location: None,
                backtrace: String::new(),
            })
    };
    report(group.task, part, captured);
    false
}

/// What the admin interface shows of a message: registered secret values
/// masked, on one line, cut to [`SHOWN_MESSAGE`] characters.
pub(crate) fn shown_text(message: String) -> String {
    cut(
        &one_line(&crate::secret_masking::mask_string(message)),
        SHOWN_MESSAGE,
    )
}

fn report(task: &'static str, part: &'static str, captured: Captured) {
    let scrub = with_entry(task, |e| e.scrub.clone());
    let mut message = captured.message;
    for value in &scrub {
        let value = value.expose_secret();
        if !value.is_empty() {
            message = message.replace(value.as_str(), "[token]");
        }
    }
    let message = cut(&message, MAX_MESSAGE);
    AuditEvent::BackgroundTaskStopped {
        task,
        part,
        location: captured.location.clone(),
        message: message.clone(),
        backtrace: captured.backtrace,
    }
    .emit();
    let shown = shown_text(message);
    with_entry(task, |e| {
        e.stopped = Some(Stopped {
            at: OffsetDateTime::now_utc(),
            location: captured.location,
            message: shown,
        });
    });
    registry().changed.notify_waiters();
}

/// Runs the task `make` returns under [`watch`] for as long as Warpgate
/// runs, and lists it in the admin interface. When it stops, waits for
/// [`start`] before making it again: it is never started again on its own.
/// When it says its work is done ([`End::Done`]), returns and is no longer
/// listed.
pub async fn keep<F, Fut>(task: &'static str, part: &'static str, make: F)
where
    F: Fn() -> Fut,
    Fut: Future,
    Fut::Output: Ending,
{
    with_entry(task, |e| e.listed = true);
    loop {
        let group = Group::new(task);
        if watch(&group, part, make()).await {
            with_entry(task, |e| e.listed = false);
            return;
        }
        wait_until_started(task).await;
    }
}

#[cfg(test)]
mod tests;
