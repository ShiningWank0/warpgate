use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use futures::future::BoxFuture;
use futures::{Stream, StreamExt};
use notify::{RecommendedWatcher, RecursiveMode, Watcher, recommended_watcher};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;
use tracing::{debug, error, info, warn};
use warpgate_common::{ListenEndpoint, WarpgateError};
use warpgate_core::{ListenerState, ListenerStatus, ListenerStatusRegistry, TlsCertificateInfo};
use warpgate_tls::{
    RustlsSetupError, TlsCertificateAndPrivateKey, TlsCertificateBundle, TlsPrivateKey,
};

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TlsPathPair {
    pub certificate: PathBuf,
    pub key: PathBuf,
}

impl TlsPathPair {
    pub fn new(base: &Path, certificate: &str, key: &str) -> Option<Self> {
        if certificate.is_empty() || key.is_empty() {
            return None;
        }
        Some(Self {
            certificate: base.join(certificate),
            key: base.join(key),
        })
    }
}

/// The desired state of a single protocol listener, derived from the current
/// config. When any field changes, the listener is restarted.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ListenerParams {
    pub enabled: bool,
    pub endpoint: ListenEndpoint,
    pub proxy_protocol: bool,
    /// TLS pairs the listener serves (main + SNI). Empty for non-TLS protocols.
    pub tls: Vec<TlsPathPair>,
}

/// Builds the protocol server on the given endpoint, handed the pre-loaded and
/// validated TLS material (empty for non-TLS protocols). Called afresh on every
/// (re)start. Two phases: the outer future *binds* the socket — an error here is
/// non-fatal (the supervisor retries with a backoff) — and the inner future
/// *drives the accept loop* — an error there restarts the listener.
///
/// The inner future must own the listen socket, not hand it to a spawned task:
/// the supervisor drops that future and binds the same address again at once,
/// so the socket has to be closed by the time the drop finishes.
pub type ServerFactory = Arc<
    dyn Fn(
            ListenEndpoint,
            bool,
            Vec<TlsCertificateAndPrivateKey>,
        ) -> BoxFuture<'static, Result<BoxFuture<'static, Result<()>>>>
        + Send
        + Sync,
>;

/// Extracts a listener's desired state from the current config value.
pub type ConfigSelector<C> = Arc<dyn Fn(&C) -> ListenerParams + Send + Sync>;

/// Fork: swaps a running listener's TLS material in place, without closing
/// its socket. Must change nothing when it returns an error
pub type TlsReloader = Arc<dyn Fn(Vec<TlsCertificateAndPrivateKey>) -> Result<()> + Send + Sync>;

/// First wait before retrying a failed bind; doubles per failure up to
/// [`BIND_RETRY_MAX`].
const BIND_RETRY_INITIAL: Duration = Duration::from_secs(1);
const BIND_RETRY_MAX: Duration = Duration::from_secs(30);

/// What a (re)start attempt ended in.
enum Attempt {
    Bound,
    BindFailed(anyhow::Error),
    Disabled,
    /// The new TLS material did not validate, so nothing was changed.
    TlsRejected,
    /// Fork: the listener kept its socket. The new TLS material was swapped
    /// in, or was what it already serves
    Kept,
}

/// Set while the listener is down after a failed bind.
struct BindRetry {
    failures: u32,
    at: Instant,
}

impl BindRetry {
    fn delay(failures: u32) -> Duration {
        let doublings = failures.saturating_sub(1).min(16);
        BIND_RETRY_INITIAL
            .saturating_mul(1 << doublings)
            .min(BIND_RETRY_MAX)
    }

    fn schedule(failures: u32) -> (Self, Duration) {
        let delay = Self::delay(failures);
        (
            Self {
                failures,
                at: Instant::now() + delay,
            },
            delay,
        )
    }
}

/// Supervises one protocol listener, keeping it in sync with the live config:
///
/// * restarts it when its endpoint / enabled flag / TLS paths change;
/// * restarts it when a watched TLS cert/key file changes on disk — but only
///   after the new material loads and the key matches the certificate. A
///   running listener with a [`TlsReloader`] gets the new material swapped
///   in instead, keeping its socket, and nothing happens when the content is
///   what it already serves;
/// * if the listener fails to bind (e.g. the port is taken), keeps the rest of
///   the process running and retries the bind with a backoff (and on the next
///   config or cert change).
pub struct ListenerSupervisor<C> {
    name: &'static str,
    factory: ServerFactory,
    selector: ConfigSelector<C>,
    status_registry: ListenerStatusRegistry,
    /// Fork: set for listeners that can swap their TLS material in place
    tls_reloader: Option<TlsReloader>,
}

impl<C: Send + 'static> ListenerSupervisor<C> {
    pub fn new(
        name: &'static str,
        factory: ServerFactory,
        selector: ConfigSelector<C>,
        status_registry: ListenerStatusRegistry,
    ) -> Self {
        Self {
            name,
            factory,
            selector,
            status_registry,
            tls_reloader: None,
        }
    }

    /// Fork: certificate file changes of the running listener go to
    /// `reloader` instead of restarting it
    #[must_use]
    pub fn with_tls_reloader(mut self, reloader: TlsReloader) -> Self {
        self.tls_reloader = Some(reloader);
        self
    }

    async fn report_status(
        &self,
        state: ListenerState,
        endpoint: &ListenEndpoint,
        error: Option<String>,
        certificates: Vec<TlsCertificateInfo>,
    ) {
        self.status_registry.lock().await.insert(
            self.name.to_string(),
            ListenerStatus {
                name: self.name.to_string(),
                state,
                address: endpoint.address().to_string(),
                error,
                certificates,
            },
        );
    }

    /// Drive the listener off a stream of config values. Runs until the stream
    /// ends (i.e. for the process lifetime in production).
    pub async fn run(self, mut config_stream: impl Stream<Item = C> + Unpin) {
        let (watcher_tx, mut watcher_rx) = mpsc::channel::<notify::Result<notify::Event>>(16);
        let mut watcher = match recommended_watcher(move |res| {
            let _ = watcher_tx.blocking_send(res);
        }) {
            Ok(watcher) => Some(watcher),
            Err(error) => {
                error!(name = self.name, %error, "Failed to create a certificate file watcher; certificate changes will not be picked up automatically");
                None
            }
        };

        let mut task: Option<JoinHandle<Result<()>>> = None;
        let mut applied: Option<ListenerParams> = None;
        let mut desired: Option<ListenerParams> = None;
        let mut watched_dirs: HashSet<PathBuf> = HashSet::new();
        let mut retry: Option<BindRetry> = None;
        // Fork: digest of the TLS material the running listener serves
        let mut served: Option<[u8; 32]> = None;

        loop {
            let retry_at = retry.as_ref().map(|retry| retry.at);
            tokio::select! {
                maybe_config = config_stream.next() => {
                    let Some(config) = maybe_config else {
                        break;
                    };
                    let new_desired = (self.selector)(&config);
                    self.update_watches(&new_desired, watcher.as_mut(), &mut watched_dirs);
                    if let Some(attempt) = self.maybe_restart_with_new_params(&new_desired, &mut task, &mut applied, &mut served).await {
                        self.track_retry(attempt, &mut retry);
                    }
                    desired = Some(new_desired);
                }
                Some(event) = watcher_rx.recv() => {
                    let Some(new_desired) = desired.clone() else {
                        continue;
                    };
                    if let Some(attempt) = self.on_watch_event(&event, &new_desired, &mut task, &mut applied, &mut served).await {
                        self.track_retry(attempt, &mut retry);
                    }
                }
                () = sleep_until_retry(retry_at), if retry_at.is_some() && task.is_none() => {
                    if let Some(params) = applied.clone() {
                        let attempt = self.restart_with_new_params(&params, &mut task, &mut applied, &mut served).await;
                        self.track_retry(attempt, &mut retry);
                    } else {
                        retry = None;
                    }
                }
                result = wait_task(&mut task), if task.is_some() => {
                    task = None;
                    match result {
                        Ok(Ok(())) => warn!(name = self.name, "Accept loop stopped; restarting listener"),
                        Ok(Err(error)) => error!(name = self.name, %error, "Accept loop failed; restarting listener"),
                        Err(join_error) if join_error.is_panic() => error!(name = self.name, %join_error, "Accept loop panicked; restarting listener"),
                        Err(_) => {}
                    }
                    // The socket had bound successfully, so this is a transient
                    // accept-loop failure: restart. Back off briefly to avoid a
                    // tight crash loop; a *bind* failure during the restart is
                    // then retried by the retry timer above.
                    // ponytail: fixed 1s backoff, not exponential — rare event.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if let Some(params) = applied.clone() {
                        let attempt = self.restart_with_new_params(&params, &mut task, &mut applied, &mut served).await;
                        self.track_retry(attempt, &mut retry);
                    }
                }
            }
        }
    }

    /// Schedule, push back, or clear the bind retry after an attempt. Logs the
    /// first failure as an error, then only when the failure count reaches a
    /// power of two (so a listener that stays down logs a handful of lines,
    /// not one per retry); the status registry always has the latest error.
    fn track_retry(&self, attempt: Attempt, retry: &mut Option<BindRetry>) {
        match attempt {
            Attempt::Bound => {
                if let Some(previous) = retry.take() {
                    info!(
                        name = self.name,
                        failures = previous.failures,
                        "Listener bound after failed attempts"
                    );
                }
            }
            Attempt::Disabled => *retry = None,
            Attempt::BindFailed(error) => {
                let failures = retry.as_ref().map_or(0, |retry| retry.failures) + 1;
                let (next, delay) = BindRetry::schedule(failures);
                if failures == 1 {
                    error!(name = self.name, %error, ?delay, "Listener failed to bind; will retry");
                } else if failures.is_power_of_two() {
                    warn!(name = self.name, %error, failures, ?delay, "Listener still failing to bind; will retry");
                } else {
                    debug!(name = self.name, %error, failures, ?delay, "Listener failed to bind; will retry");
                }
                *retry = Some(next);
            }
            // Nothing was attempted. While waiting to retry a bind, count it
            // as a failure so an invalid certificate can't make the retry
            // timer fire back to back.
            Attempt::TlsRejected => {
                if let Some(previous) = retry.as_ref() {
                    *retry = Some(BindRetry::schedule(previous.failures + 1).0);
                }
            }
            // Only a running listener keeps its socket, and no retry is
            // scheduled while one runs
            Attempt::Kept => {}
        }
    }

    /// Fork: a watched file changed. A running listener that can swap its
    /// TLS material in place does so; otherwise it is restarted as before.
    /// Such a listener also reads its files again when the watcher may have
    /// missed a change. `None` when the event is not about its files
    async fn on_watch_event(
        &self,
        event: &notify::Result<notify::Event>,
        desired: &ListenerParams,
        task: &mut Option<JoinHandle<Result<()>>>,
        applied: &mut Option<ListenerParams>,
        served: &mut Option<[u8; 32]>,
    ) -> Option<Attempt> {
        let reloader = self
            .tls_reloader
            .as_ref()
            .filter(|_| task.is_some() && applied.as_ref() == Some(desired));
        if Self::event_touches(event, desired) {
            info!(name = self.name, "Certificate or key file changed on disk");
        } else if reloader.is_none() || !Self::watch_lost_track(event) {
            return None;
        }
        Some(match reloader {
            Some(reloader) => self.reload_tls(reloader, desired, served).await,
            None => {
                self.restart_with_new_params(desired, task, applied, served)
                    .await
            }
        })
    }

    /// Fork: swaps the TLS material on disk into the running listener. Its
    /// socket is never closed: material that can't be loaded or built is
    /// refused and the current certificate stays in use
    async fn reload_tls(
        &self,
        reloader: &TlsReloader,
        desired: &ListenerParams,
        served: &mut Option<[u8; 32]>,
    ) -> Attempt {
        let loaded = match validate_tls(&desired.tls).await {
            Ok(loaded) => loaded,
            // A key that doesn't match its certificate is also what a
            // replacement looks like after one file and before the other
            Err(error @ WarpgateError::TlsSetup(RustlsSetupError::MismatchedCertificateAndKey)) => {
                warn!(name = self.name, %error, "New TLS certificate/key is invalid; keeping the current listener");
                return Attempt::TlsRejected;
            }
            Err(error) => {
                error!(name = self.name, %error, "New TLS certificate/key is invalid; keeping the current listener");
                return Attempt::TlsRejected;
            }
        };
        let digest = material_digest(&loaded);
        if *served == Some(digest) {
            debug!(
                name = self.name,
                "TLS certificate unchanged; nothing to reload"
            );
            return Attempt::Kept;
        }
        let certificates = certificate_info(&loaded);
        // Building the configs runs elsewhere, so a panic there can't stop
        // this supervisor
        let reloader = reloader.clone();
        match tokio::task::spawn_blocking(move || reloader(loaded)).await {
            Ok(Ok(())) => {
                *served = Some(digest);
                // Before the log line, so the status is current once it shows
                self.report_status(
                    ListenerState::Listening,
                    &desired.endpoint,
                    None,
                    certificates,
                )
                .await;
                info!(
                    name = self.name,
                    "TLS certificate reloaded without rebinding"
                );
                Attempt::Kept
            }
            Ok(Err(error)) => {
                error!(name = self.name, %error, "New TLS certificate could not be applied; keeping the current one");
                Attempt::TlsRejected
            }
            Err(error) => {
                error!(name = self.name, %error, "New TLS certificate could not be applied; keeping the current one");
                Attempt::TlsRejected
            }
        }
    }

    /// Start, stop, or restart the listener to match `desired`. `force` bypasses
    /// the "params unchanged" check — used for cert file changes, where the paths
    /// are the same but the file contents are not.
    async fn maybe_restart_with_new_params(
        &self,
        desired: &ListenerParams,
        task: &mut Option<JoinHandle<Result<()>>>,
        applied: &mut Option<ListenerParams>,
        served: &mut Option<[u8; 32]>,
    ) -> Option<Attempt> {
        let unchanged = applied.as_ref() == Some(desired);
        // A stopped/paused listener (task is None) always needs a (re)start attempt.
        if unchanged && task.is_some() {
            return None;
        }
        Some(
            self.restart_with_new_params(desired, task, applied, served)
                .await,
        )
    }

    async fn restart_with_new_params(
        &self,
        desired: &ListenerParams,
        task: &mut Option<JoinHandle<Result<()>>>,
        applied: &mut Option<ListenerParams>,
        served: &mut Option<[u8; 32]>,
    ) -> Attempt {
        if !desired.enabled {
            if let Some(handle) = task.take() {
                abort_and_wait(handle).await;
                info!(name = self.name, "Listener disabled by config");
            }
            *applied = Some(desired.clone());
            *served = None;
            self.report_status(ListenerState::Disabled, &desired.endpoint, None, Vec::new())
                .await;
            return Attempt::Disabled;
        }

        // Only swap in the new TLS material once it loads and the key matches the
        // certificate — an operator may replace cert and key one file at a time.
        // The loaded material is handed to the server so it serves exactly what
        // was validated (no re-read, no room for a mismatch to slip in).
        let tls = if desired.tls.is_empty() {
            Vec::new()
        } else {
            match validate_tls(&desired.tls).await {
                Ok(loaded) => loaded,
                Err(error) => {
                    error!(name = self.name, %error, "New TLS certificate/key is invalid; keeping the current listener");
                    // The current listener keeps serving its previously-reported status.
                    return Attempt::TlsRejected;
                }
            }
        };

        // Retrying the same params while down: `track_retry` does the logging.
        let retrying = task.is_none() && applied.as_ref() == Some(desired);
        if let Some(handle) = task.take() {
            abort_and_wait(handle).await;
        }
        *applied = Some(desired.clone());

        let certificates = certificate_info(&tls);
        let digest = material_digest(&tls);

        if retrying {
            debug!(name = self.name, endpoint = ?desired.endpoint, "Binding listener");
        } else {
            info!(name = self.name, endpoint = ?desired.endpoint, "Binding listener");
        }
        // Phase 1: bind. A bind failure is non-fatal — leave the listener stopped
        // (`task` = None); `run` retries it after a backoff.
        match self.bind(desired, tls).await {
            // Phase 2: drive the accept loop in its own task. If it ends, the task
            // branch of `run` restarts the listener.
            Ok(accept_loop) => {
                *task = Some(tokio::spawn(accept_loop));
                *served = Some(digest);
                self.report_status(
                    ListenerState::Listening,
                    &desired.endpoint,
                    None,
                    certificates,
                )
                .await;
                Attempt::Bound
            }
            Err(error) => {
                *served = None;
                self.report_status(
                    ListenerState::BindFailed,
                    &desired.endpoint,
                    Some(error.to_string()),
                    certificates,
                )
                .await;
                Attempt::BindFailed(error)
            }
        }
    }

    /// Fork: runs the factory in a task of its own, so that a panic in it is
    /// a failed bind, retried like any other, rather than the end of this
    /// supervisor
    async fn bind(
        &self,
        desired: &ListenerParams,
        tls: Vec<TlsCertificateAndPrivateKey>,
    ) -> Result<BoxFuture<'static, Result<()>>> {
        let factory = self.factory.clone();
        let endpoint = desired.endpoint.clone();
        let proxy_protocol = desired.proxy_protocol;
        tokio::spawn(async move { factory(endpoint, proxy_protocol, tls).await })
            .await
            .unwrap_or_else(|error| Err(anyhow::anyhow!("listener setup panicked: {error}")))
    }

    /// Watch the parent directories of the desired cert/key files (robust to
    /// atomic write-rename rotation), adding/removing watches as paths change.
    fn update_watches(
        &self,
        desired: &ListenerParams,
        watcher: Option<&mut RecommendedWatcher>,
        watched_dirs: &mut HashSet<PathBuf>,
    ) {
        let Some(watcher) = watcher else {
            return;
        };

        let mut wanted = HashSet::new();
        for pair in &desired.tls {
            if let Some(dir) = pair.certificate.parent() {
                wanted.insert(dir.to_path_buf());
            }
            if let Some(dir) = pair.key.parent() {
                wanted.insert(dir.to_path_buf());
            }
        }

        for dir in watched_dirs.iter() {
            if !wanted.contains(dir) {
                let _ = watcher.unwatch(dir);
            }
        }
        for dir in &wanted {
            if !watched_dirs.contains(dir)
                && let Err(error) = watcher.watch(dir, RecursiveMode::NonRecursive)
            {
                warn!(name = self.name, ?dir, %error, "Failed to watch certificate directory");
            }
        }

        *watched_dirs = wanted;
    }

    /// Fork: the watcher failed or dropped events, so a change to the
    /// listener's files may have gone unseen
    fn watch_lost_track(event: &notify::Result<notify::Event>) -> bool {
        match event {
            Ok(event) => event.need_rescan(),
            Err(_) => true,
        }
    }

    /// Whether a filesystem event affects one of the listener's cert/key files.
    /// Matched by file name to be robust across absolute/relative/symlinked paths
    /// (we only watch the specific parent directories of those files).
    fn event_touches(event: &notify::Result<notify::Event>, desired: &ListenerParams) -> bool {
        let Ok(event) = event else {
            return false;
        };
        if !(event.kind.is_modify() || event.kind.is_create() || event.kind.is_remove()) {
            return false;
        }
        let names: HashSet<&OsStr> = desired
            .tls
            .iter()
            .flat_map(|pair| [pair.certificate.file_name(), pair.key.file_name()])
            .flatten()
            .collect();
        event
            .paths
            .iter()
            .any(|path| path.file_name().is_some_and(|name| names.contains(name)))
    }
}

/// Abort the accept-loop task and wait for it to actually stop before returning,
/// so its listen socket is closed before we rebind the same port — otherwise the
/// new bind races the old socket's close and can hit `EADDRINUSE`. This relies
/// on the accept-loop future owning its socket (see [`ServerFactory`]); the
/// JoinHandle resolves only after the future is dropped. The listening socket itself leaves no
/// `TIME_WAIT`, but connections it accepted do once closed server-side;
/// `ListenEndpoint` binds with `SO_REUSEADDR` so those don't block the rebind.
///
/// This only stops *accepting*: in-flight sessions/connections are spawned as
/// independent tasks (SSH/MySQL/Postgres session tasks; poem detaches each
/// connection and doesn't cancel them on server drop), so they finish in the
/// background rather than being killed on an endpoint or certificate change.
async fn abort_and_wait(handle: JoinHandle<Result<()>>) {
    handle.abort();
    let _ = handle.await;
}

/// Sleep until the scheduled bind retry, or never resolve if there is none
/// (the select branch is guarded, so the pending arm is never awaited).
async fn sleep_until_retry(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Await the running listener task, or never resolve if there is none. The
/// select branch is guarded by `task.is_some()`, so the pending arm is only a
/// type-level placeholder and is never actually awaited.
async fn wait_task(task: &mut Option<JoinHandle<Result<()>>>) -> Result<Result<()>, JoinError> {
    match task.as_mut() {
        Some(handle) => handle.await,
        None => std::future::pending().await,
    }
}

/// What the status page shows of each certificate
fn certificate_info(tls: &[TlsCertificateAndPrivateKey]) -> Vec<TlsCertificateInfo> {
    tls.iter()
        .map(|pair| TlsCertificateInfo {
            domains: pair.certificate.sni_names().unwrap_or_default(),
            expiry: pair.certificate.not_after(),
        })
        .collect()
}

/// Fork: SHA-256 over every pair's certificate and key bytes, each prefixed
/// with its length. Kept instead of the bytes, so no second copy of a private
/// key stays in memory
fn material_digest(tls: &[TlsCertificateAndPrivateKey]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for pair in tls {
        for bytes in [pair.certificate.bytes(), pair.private_key.bytes()] {
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
    }
    hasher.finalize().into()
}

/// Load every cert/key pair and verify each key matches its certificate,
/// returning the loaded material in the same order as `pairs`. On failure the
/// returned [`TlsState`] classifies whether the material could not be loaded or
/// loaded but did not match.
pub async fn validate_tls(
    pairs: &[TlsPathPair],
) -> Result<Vec<TlsCertificateAndPrivateKey>, WarpgateError> {
    let mut loaded = Vec::with_capacity(pairs.len());
    for pair in pairs {
        // Keep the typed `WarpgateError::TlsSetup(RustlsSetupError::…)` (via `?`'s
        // `#[from]`) so callers can distinguish a load failure from a cert/key
        // mismatch — don't route through anyhow context, which would erase it.
        let certificate = TlsCertificateBundle::from_file(&pair.certificate).await?;
        let private_key = TlsPrivateKey::from_file(&pair.key).await?;
        let pair_material = TlsCertificateAndPrivateKey {
            certificate,
            private_key,
        };
        pair_material.verify_key_matches_certificate()?;
        loaded.push(pair_material);
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use anyhow::Context;
    use futures::FutureExt;
    use tempfile::tempdir;
    use tokio::sync::mpsc::unbounded_channel;
    use tokio::sync::{oneshot, watch};
    use tokio::time::timeout;
    use tokio_stream::wrappers::WatchStream;

    use super::*;

    fn endpoint(port: u16) -> ListenEndpoint {
        ListenEndpoint::from(SocketAddr::from(([127, 0, 0, 1], port)))
    }

    fn params(port: u16, enabled: bool) -> ListenerParams {
        ListenerParams {
            enabled,
            endpoint: endpoint(port),
            proxy_protocol: false,
            tls: vec![],
        }
    }

    fn registry() -> ListenerStatusRegistry {
        Default::default()
    }

    /// Factory that reports each start on a channel and either fails
    /// immediately or runs forever, controlled by a shared flag. Each start
    /// comes with a receiver that resolves once that accept loop is dropped.
    fn counting_factory(
        starts: tokio::sync::mpsc::UnboundedSender<(ListenEndpoint, oneshot::Receiver<()>)>,
        fail: Arc<AtomicBool>,
    ) -> ServerFactory {
        Arc::new(move |endpoint: ListenEndpoint, _proxy_protocol, _tls| {
            let (alive, stopped) = oneshot::channel::<()>();
            let _ = starts.send((endpoint, stopped));
            let fail = fail.clone();
            async move {
                if fail.load(Ordering::SeqCst) {
                    anyhow::bail!("simulated bind failure");
                }
                // Bind ok; the accept loop pends forever (listener stays up).
                Ok(async move {
                    let _alive = alive;
                    std::future::pending::<()>().await;
                    Ok(())
                }
                .boxed())
            }
            .boxed()
        })
    }

    async fn next_start<T>(starts: &mut tokio::sync::mpsc::UnboundedReceiver<T>) -> T {
        timeout(Duration::from_secs(5), starts.recv())
            .await
            .expect("timed out waiting for a listener start")
            .expect("start channel closed")
    }

    async fn expect_no_start<T>(starts: &mut tokio::sync::mpsc::UnboundedReceiver<T>) {
        assert!(
            timeout(Duration::from_millis(300), starts.recv())
                .await
                .is_err(),
            "unexpected listener (re)start"
        );
    }

    #[tokio::test]
    async fn starts_restarts_and_stops_on_config_changes() {
        let (starts_tx, mut starts_rx) = unbounded_channel();
        let fail = Arc::new(AtomicBool::new(false));
        let factory = counting_factory(starts_tx, fail);
        let selector: ConfigSelector<ListenerParams> = Arc::new(|p: &ListenerParams| p.clone());

        let (cfg_tx, cfg_rx) = watch::channel(params(2201, true));
        let supervisor = ListenerSupervisor::new("test", factory, selector, registry());
        let handle = tokio::spawn(supervisor.run(WatchStream::new(cfg_rx)));

        // Initial config → starts on port 2201.
        assert_eq!(next_start(&mut starts_rx).await.0.port(), 2201);

        // Unrelated no-op resend (same value) → no restart.
        cfg_tx.send(params(2201, true)).unwrap();
        expect_no_start(&mut starts_rx).await;

        // Endpoint change → restart on the new port.
        cfg_tx.send(params(2202, true)).unwrap();
        let (endpoint, stopped) = next_start(&mut starts_rx).await;
        assert_eq!(endpoint.port(), 2202);

        // Disable → the running accept loop is dropped, no new start.
        cfg_tx.send(params(2202, false)).unwrap();
        assert!(
            timeout(Duration::from_secs(5), stopped).await.is_ok(),
            "disabled listener kept running"
        );
        expect_no_start(&mut starts_rx).await;

        // Re-enable → start again.
        cfg_tx.send(params(2202, true)).unwrap();
        assert_eq!(next_start(&mut starts_rx).await.0.port(), 2202);

        handle.abort();
    }

    #[tokio::test]
    async fn pauses_on_failure_and_retries_on_next_change() {
        let (starts_tx, mut starts_rx) = unbounded_channel();
        let fail = Arc::new(AtomicBool::new(true));
        let factory = counting_factory(starts_tx, fail.clone());
        let selector: ConfigSelector<ListenerParams> = Arc::new(|p: &ListenerParams| p.clone());

        let (cfg_tx, cfg_rx) = watch::channel(params(2301, true));
        let supervisor = ListenerSupervisor::new("test", factory, selector, registry());
        let handle = tokio::spawn(supervisor.run(WatchStream::new(cfg_rx)));

        // First attempt starts but the factory fails → listener pauses.
        assert_eq!(next_start(&mut starts_rx).await.0.port(), 2301);

        // A later change (even to a different port) retries.
        fail.store(false, Ordering::SeqCst);
        cfg_tx.send(params(2302, true)).unwrap();
        assert_eq!(next_start(&mut starts_rx).await.0.port(), 2302);

        handle.abort();
    }

    // Uses the real 1s restart backoff; well within `next_start`'s 5s timeout.
    #[tokio::test]
    async fn restarts_on_accept_loop_failure() {
        use std::sync::atomic::AtomicUsize;

        let (starts_tx, mut starts_rx) = unbounded_channel();
        // Bind always succeeds; the first accept loop dies immediately, the rest pend.
        let accept_calls = Arc::new(AtomicUsize::new(0));
        let factory: ServerFactory = {
            let starts = starts_tx.clone();
            let accept_calls = accept_calls.clone();
            Arc::new(move |endpoint: ListenEndpoint, _proxy_protocol, _tls| {
                let _ = starts.send(endpoint);
                let accept_calls = accept_calls.clone();
                async move {
                    Ok(async move {
                        if accept_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                            anyhow::bail!("accept loop died");
                        }
                        std::future::pending::<()>().await;
                        Ok(())
                    }
                    .boxed())
                }
                .boxed()
            })
        };
        let selector: ConfigSelector<ListenerParams> = Arc::new(|p: &ListenerParams| p.clone());

        let (_cfg_tx, cfg_rx) = watch::channel(params(2401, true));
        let supervisor = ListenerSupervisor::new("test", factory, selector, registry());
        let handle = tokio::spawn(supervisor.run(WatchStream::new(cfg_rx)));

        // Initial bind, then the accept loop dies and the listener auto-restarts
        // (no config change) after the backoff — a second bind on the same port.
        assert_eq!(next_start(&mut starts_rx).await.port(), 2401);
        assert_eq!(next_start(&mut starts_rx).await.port(), 2401);

        handle.abort();
    }

    #[tokio::test]
    async fn reloads_only_matching_cert_key_pairs() {
        let dir = tempdir().unwrap();
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");

        // Write a matching self-signed pair.
        let a = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(&cert_path, a.cert.pem()).unwrap();
        std::fs::write(&key_path, a.signing_key.serialize_pem()).unwrap();

        let tls = vec![TlsPathPair {
            certificate: cert_path.clone(),
            key: key_path.clone(),
        }];

        // A matching pair validates.
        validate_tls(&tls).await.unwrap();

        // Replacing only the certificate (with a different key's cert) must not
        // validate — this is the one-file-at-a-time replacement window.
        let b = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(&cert_path, b.cert.pem()).unwrap();
        let err = validate_tls(&tls).await.unwrap_err();
        assert!(
            matches!(
                err,
                WarpgateError::TlsSetup(
                    warpgate_tls::RustlsSetupError::MismatchedCertificateAndKey
                ),
            ),
            "wrong error"
        );

        // Once the matching key lands, it validates again.
        std::fs::write(&key_path, b.signing_key.serialize_pem()).unwrap();
        validate_tls(&tls).await.unwrap();
    }

    #[test]
    fn event_touches_matches_cert_and_key_by_name() {
        let desired = ListenerParams {
            enabled: true,
            endpoint: endpoint(8443),
            proxy_protocol: false,
            tls: vec![TlsPathPair {
                certificate: "/etc/warpgate/tls.crt".into(),
                key: "/etc/warpgate/tls.key".into(),
            }],
        };

        let hit = notify::Event::new(notify::EventKind::Modify(notify::event::ModifyKind::Any))
            .add_path("/some/other/dir/tls.key".into());
        assert!(ListenerSupervisor::<ListenerParams>::event_touches(
            &Ok(hit),
            &desired
        ));

        let miss = notify::Event::new(notify::EventKind::Modify(notify::event::ModifyKind::Any))
            .add_path("/etc/warpgate/unrelated.pem".into());
        assert!(!ListenerSupervisor::<ListenerParams>::event_touches(
            &Ok(miss),
            &desired
        ));
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    async fn listener_state(registry: &ListenerStatusRegistry) -> Option<ListenerState> {
        registry.lock().await.get("test").map(|status| status.state)
    }

    async fn wait_for_state(registry: &ListenerStatusRegistry, state: ListenerState) {
        timeout(Duration::from_secs(10), async {
            while listener_state(registry).await != Some(state) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("listener never reached {state:?}"));
    }

    /// Replace a cert/key pair the way an ACME client would (write aside,
    /// then rename into place), returning the new certificate's DER.
    fn rotate_certificate(cert_path: &Path, key_path: &Path) -> Vec<u8> {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        for (path, contents) in [
            (key_path, generated.signing_key.serialize_pem()),
            (cert_path, generated.cert.pem()),
        ] {
            let staged = path.with_extension("new");
            std::fs::write(&staged, contents).unwrap();
            std::fs::rename(&staged, path).unwrap();
        }
        generated.cert.der().to_vec()
    }

    /// A TLS listener built like the HTTP and Kubernetes ones: a poem server
    /// over `extracting_mtls_acceptor`, i.e. a `ConcurrentAcceptor`. Counts
    /// failed binds.
    fn https_factory(bind_failures: Arc<std::sync::atomic::AtomicUsize>) -> ServerFactory {
        use warpgate_common_http::mtls_acceptor::{Verified, extracting_mtls_acceptor};

        Arc::new(move |endpoint: ListenEndpoint, proxy_protocol, tls| {
            let bind_failures = bind_failures.clone();
            async move {
                let pair: TlsCertificateAndPrivateKey =
                    tls.into_iter().next().context("no certificate")?;
                let config = Arc::new(
                    rustls::ServerConfig::builder_with_provider(Arc::new(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .with_safe_default_protocol_versions()?
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(
                        warpgate_tls::ResolveServerCert(Arc::new(pair.into())),
                    )),
                );
                let tcp = endpoint.poem_acceptor().await.inspect_err(|_| {
                    bind_failures.fetch_add(1, Ordering::SeqCst);
                })?;
                let acceptor = extracting_mtls_acceptor(
                    "test",
                    tcp,
                    proxy_protocol,
                    move |_| {
                        let config = config.clone();
                        Box::pin(async move { Ok(config) })
                    },
                    |_, remote_addr| async move {
                        Ok::<_, anyhow::Error>(Verified::Ordinary(remote_addr))
                    },
                );
                Ok(async move {
                    poem::Server::new_with_acceptor(acceptor)
                        .run(poem::endpoint::make_sync(|_| "ok"))
                        .await?;
                    Ok(())
                }
                .boxed())
            }
            .boxed()
        })
    }

    type ClientTls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

    async fn connect_https(address: SocketAddr) -> Option<ClientTls> {
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(warpgate_tls::DummyTlsVerifier))
        .with_no_client_auth();
        let stream = tokio::net::TcpStream::connect(address).await.ok()?;
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                stream,
            )
            .await
            .ok()
    }

    async fn wait_for_certificate(address: SocketAddr, expected: &[u8]) -> bool {
        timeout(Duration::from_secs(10), async {
            loop {
                if let Some(tls) = connect_https(address).await
                    && tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|chain| chain.first())
                        .is_some_and(|served| served.as_ref() == expected)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .is_ok()
    }

    /// Send one HTTP/1.1 request on an open connection and read the reply.
    async fn get_ok(tls: &mut ClientTls) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), async {
            let mut buffer = [0u8; 1024];
            while !response.ends_with(b"\r\n\r\nok") {
                let read = tls.read(&mut buffer).await.unwrap();
                assert!(read > 0, "connection closed");
                response.extend_from_slice(&buffer[..read]);
            }
        })
        .await
        .expect("no reply on the open connection");
        assert!(response.starts_with(b"HTTP/1.1 200"));
    }

    /// Every certificate replacement restarts the listener on the same port.
    /// Each restart must bind on the first try and serve the new certificate,
    /// and a connection opened before the replacements keeps working.
    ///
    /// One worker thread makes the restart deterministic: the task that wakes
    /// the supervisor runs it before anything else that was woken at the same
    /// time, so a listen socket that was only scheduled to close (rather than
    /// closed) when the old server stopped is still open at the rebind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn rebinds_on_every_certificate_change() {
        let dir = tempdir().unwrap();
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        let mut expected = rotate_certificate(&cert_path, &key_path);

        let address = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let params = ListenerParams {
            enabled: true,
            endpoint: address.into(),
            proxy_protocol: false,
            tls: vec![TlsPathPair {
                certificate: cert_path.clone(),
                key: key_path.clone(),
            }],
        };
        let bind_failures = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let selector: ConfigSelector<ListenerParams> = Arc::new(|p: &ListenerParams| p.clone());
        let registry = registry();
        let (_cfg_tx, cfg_rx) = watch::channel(params);
        let supervisor = ListenerSupervisor::new(
            "test",
            https_factory(bind_failures.clone()),
            selector,
            registry.clone(),
        );
        let handle = tokio::spawn(supervisor.run(WatchStream::new(cfg_rx)));

        assert!(wait_for_certificate(address, &expected).await);
        let mut kept = connect_https(address).await.unwrap();
        get_ok(&mut kept).await;

        for round in 1..=10 {
            expected = rotate_certificate(&cert_path, &key_path);
            let served = wait_for_certificate(address, &expected).await;
            let failures = bind_failures.load(Ordering::SeqCst);
            assert!(
                served && failures == 0,
                "replacement {round}: new certificate served: {served}, failed binds: {failures}, state: {:?}",
                listener_state(&registry).await,
            );
        }

        get_ok(&mut kept).await;
        handle.abort();
    }

    #[tokio::test]
    async fn retries_a_failed_bind_until_the_port_frees_up() {
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = blocker.local_addr().unwrap();

        let (starts_tx, mut starts_rx) = unbounded_channel();
        let factory: ServerFactory = Arc::new(move |endpoint: ListenEndpoint, _, _| {
            let _ = starts_tx.send(());
            async move {
                let acceptor = endpoint.poem_acceptor().await?;
                Ok(async move {
                    let _acceptor = acceptor;
                    std::future::pending::<()>().await;
                    Ok(())
                }
                .boxed())
            }
            .boxed()
        });
        let selector: ConfigSelector<ListenerParams> = Arc::new(|p: &ListenerParams| p.clone());
        let registry = registry();
        let (_cfg_tx, cfg_rx) = watch::channel(params(address.port(), true));
        let supervisor = ListenerSupervisor::new("test", factory, selector, registry.clone());
        let handle = tokio::spawn(supervisor.run(WatchStream::new(cfg_rx)));

        // The port is taken: the first bind and a retry (with no config or
        // certificate change in between) both fail.
        next_start(&mut starts_rx).await;
        next_start(&mut starts_rx).await;
        assert_eq!(
            listener_state(&registry).await,
            Some(ListenerState::BindFailed)
        );

        // Once the port is free, a later retry brings the listener up.
        drop(blocker);
        wait_for_state(&registry, ListenerState::Listening).await;
        tokio::net::TcpStream::connect(address)
            .await
            .expect("listener is not accepting");

        handle.abort();
    }

    /// Fork: a factory that panics, before or after it returns its future,
    /// leaves the listener down and is retried like a failed bind
    #[tokio::test]
    async fn a_panicking_factory_is_retried() {
        use std::sync::atomic::AtomicUsize;

        for panic_in_future in [false, true] {
            let (starts_tx, mut starts_rx) = unbounded_channel();
            let calls = Arc::new(AtomicUsize::new(0));
            let factory: ServerFactory = Arc::new(move |_, _, _| {
                let _ = starts_tx.send(());
                let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
                if first && !panic_in_future {
                    panic!("simulated panic in the factory");
                }
                async move {
                    if first {
                        panic!("simulated panic in the factory's future");
                    }
                    Ok(async move {
                        std::future::pending::<()>().await;
                        Ok(())
                    }
                    .boxed())
                }
                .boxed()
            });
            let selector: ConfigSelector<ListenerParams> = Arc::new(|p: &ListenerParams| p.clone());
            let registry = registry();
            let (_cfg_tx, cfg_rx) = watch::channel(params(free_port(), true));
            let supervisor = ListenerSupervisor::new("test", factory, selector, registry.clone());
            let handle = tokio::spawn(supervisor.run(WatchStream::new(cfg_rx)));

            next_start(&mut starts_rx).await;
            // The retry after the first failure, 1 s later
            next_start(&mut starts_rx).await;
            wait_for_state(&registry, ListenerState::Listening).await;
            handle.abort();
        }
    }

    #[test]
    fn bind_retry_backs_off_up_to_the_cap() {
        let delays: Vec<u64> = (1..=8)
            .map(|failures| BindRetry::delay(failures).as_secs())
            .collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 30, 30, 30]);
        assert_eq!(BindRetry::delay(u32::MAX), BIND_RETRY_MAX);
    }

    /// Fork: listeners that swap their certificates in place. Each test
    /// waits for the swap that a replacement must cause; events are handled
    /// in the order they come, so once it happened, every earlier event has
    /// been handled too and the counts are final
    mod tls_reload {
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU8, AtomicUsize};

        use tokio::sync::mpsc::UnboundedReceiver;
        use warpgate_common_http::cluster_tls::{
            ClusterAwareTlsConfigs, ClusterTlsSlot, PeerRegistry, cluster_aware_tls_acceptor,
        };

        use super::*;

        struct NoPeers;

        impl PeerRegistry for NoPeers {
            async fn node_for_pin(&self, _: String) -> Option<warpgate_common::NodeId> {
                None
            }
        }

        /// What one call of the test reloader did
        #[derive(Debug, PartialEq, Eq)]
        enum ReloadCall {
            /// Swapped in configs serving this leaf certificate (DER)
            Swapped(Vec<u8>),
            Failed,
            Panicked,
        }

        const RELOAD: u8 = 0;
        const FAIL: u8 = 1;
        const PANIC: u8 = 2;

        /// A TLS listener built like the HTTP ones: a poem server over
        /// `cluster_aware_tls_acceptor`, whose configs sit in a
        /// `ClusterTlsSlot` that `reloader` replaces
        struct Reloadable {
            factory: ServerFactory,
            reloader: TlsReloader,
            /// One item per factory call (an attempt to open the socket):
            /// the leaf certificate it was handed
            starts: UnboundedReceiver<Vec<u8>>,
            /// One item per reloader call
            reloads: UnboundedReceiver<ReloadCall>,
            /// What every reloader call does: [`RELOAD`], [`FAIL`] or [`PANIC`]
            mode: Arc<AtomicU8>,
        }

        fn leaf(tls: &[TlsCertificateAndPrivateKey]) -> Vec<u8> {
            tls.first()
                .and_then(|pair| pair.certificate.certificates().first())
                .map(|der| der.as_ref().to_vec())
                .unwrap_or_default()
        }

        fn reloadable() -> Reloadable {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let (ca_cert, ca_key) = warpgate_ca::issue_ca_root_certificate().unwrap();
            let identity = warpgate_ca::ClusterTlsIdentity::issue(&ca_cert, &ca_key).unwrap();
            let configs = Arc::new(move |tls| {
                ClusterAwareTlsConfigs::new(tls, &identity, || Box::pin(async { Ok(false) }))
            });
            let running = Arc::new(std::sync::Mutex::new(None::<ClusterTlsSlot>));
            let (starts_tx, starts) = unbounded_channel();
            let (reloads_tx, reloads) = unbounded_channel();
            let mode = Arc::new(AtomicU8::new(RELOAD));

            let factory: ServerFactory = {
                let configs = configs.clone();
                let running = running.clone();
                Arc::new(move |endpoint: ListenEndpoint, proxy_protocol, tls| {
                    let _ = starts_tx.send(leaf(&tls));
                    let configs = configs.clone();
                    let running = running.clone();
                    async move {
                        let slot = ClusterTlsSlot::new(configs(tls)?);
                        let tcp = endpoint.poem_acceptor().await?;
                        *running.lock().unwrap() = Some(slot.clone());
                        let acceptor = cluster_aware_tls_acceptor(
                            tcp,
                            proxy_protocol,
                            slot,
                            Arc::new(NoPeers),
                        );
                        Ok(async move {
                            poem::Server::new_with_acceptor(acceptor)
                                .run(poem::endpoint::make_sync(|_| "ok"))
                                .await?;
                            Ok(())
                        }
                        .boxed())
                    }
                    .boxed()
                })
            };
            let reloader: TlsReloader = {
                let mode = mode.clone();
                Arc::new(move |tls: Vec<TlsCertificateAndPrivateKey>| {
                    match mode.load(Ordering::SeqCst) {
                        FAIL => {
                            let _ = reloads_tx.send(ReloadCall::Failed);
                            anyhow::bail!("simulated failure to build the configs");
                        }
                        PANIC => {
                            let _ = reloads_tx.send(ReloadCall::Panicked);
                            panic!("simulated panic while building the configs");
                        }
                        _ => {}
                    }
                    let slot = running
                        .lock()
                        .unwrap()
                        .clone()
                        .context("listener is not running")?;
                    let swapped = leaf(&tls);
                    slot.replace(configs(tls)?);
                    let _ = reloads_tx.send(ReloadCall::Swapped(swapped));
                    Ok(())
                })
            };
            Reloadable {
                factory,
                reloader,
                starts,
                reloads,
                mode,
            }
        }

        struct TlsFiles {
            _dir: tempfile::TempDir,
            cert: PathBuf,
            key: PathBuf,
        }

        /// A directory with a certificate and its key, and the certificate's DER
        fn tls_files() -> (TlsFiles, Vec<u8>) {
            let dir = tempdir().unwrap();
            let cert = dir.path().join("tls.crt");
            let key = dir.path().join("tls.key");
            let der = rotate_certificate(&cert, &key);
            (
                TlsFiles {
                    _dir: dir,
                    cert,
                    key,
                },
                der,
            )
        }

        fn tls_params(address: SocketAddr, files: &TlsFiles) -> ListenerParams {
            ListenerParams {
                enabled: true,
                endpoint: address.into(),
                proxy_protocol: false,
                tls: vec![TlsPathPair {
                    certificate: files.cert.clone(),
                    key: files.key.clone(),
                }],
            }
        }

        /// Write aside, then rename into place
        fn place(path: &Path, contents: impl AsRef<[u8]>) {
            let staged = path.with_extension("new");
            std::fs::write(&staged, contents).unwrap();
            std::fs::rename(&staged, path).unwrap();
        }

        fn supervise(
            listener: &Reloadable,
            params: ListenerParams,
            registry: &ListenerStatusRegistry,
        ) -> (watch::Sender<ListenerParams>, JoinHandle<()>) {
            let selector: ConfigSelector<ListenerParams> = Arc::new(|p: &ListenerParams| p.clone());
            let (cfg_tx, cfg_rx) = watch::channel(params);
            let supervisor = ListenerSupervisor::new(
                "test",
                listener.factory.clone(),
                selector,
                registry.clone(),
            )
            .with_tls_reloader(listener.reloader.clone());
            (
                cfg_tx,
                tokio::spawn(supervisor.run(WatchStream::new(cfg_rx))),
            )
        }

        async fn next_reload(reloads: &mut UnboundedReceiver<ReloadCall>) -> ReloadCall {
            timeout(Duration::from_secs(20), reloads.recv())
                .await
                .expect("timed out waiting for a reloader call")
                .expect("reload channel closed")
        }

        /// Skips calls for an earlier replacement, which may come late
        async fn wait_for_swap(reloads: &mut UnboundedReceiver<ReloadCall>, expected: &[u8]) {
            loop {
                if next_reload(reloads).await == ReloadCall::Swapped(expected.to_vec()) {
                    return;
                }
            }
        }

        async fn served_certificate(address: SocketAddr) -> Option<Vec<u8>> {
            let tls = connect_https(address).await?;
            tls.get_ref()
                .1
                .peer_certificates()?
                .first()
                .map(|der| der.as_ref().to_vec())
        }

        /// Ten replacements while a client keeps connecting: the socket is
        /// opened once, each replacement is swapped in once, no connection
        /// attempt fails, and a connection opened before keeps working.
        ///
        /// Without the swap, every replacement closes and reopens the socket:
        /// the factory runs again, which `starts` shows, and a client that
        /// connects between the close and the reopen is refused
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn replacements_are_swapped_in_without_refusing_a_connection() {
            let (files, mut expected) = tls_files();
            let address = SocketAddr::from(([127, 0, 0, 1], free_port()));
            let mut listener = reloadable();
            let registry = registry();
            let (_cfg_tx, handle) = supervise(&listener, tls_params(address, &files), &registry);
            assert_eq!(next_start(&mut listener.starts).await, expected);
            assert!(wait_for_certificate(address, &expected).await);
            let mut kept = connect_https(address).await.unwrap();
            get_ok(&mut kept).await;

            let stop = Arc::new(AtomicBool::new(false));
            let attempts = Arc::new(AtomicUsize::new(0));
            let failures = Arc::new(AtomicUsize::new(0));
            let client = tokio::spawn({
                let stop = stop.clone();
                let attempts = attempts.clone();
                let failures = failures.clone();
                async move {
                    while !stop.load(Ordering::SeqCst) {
                        let connected = timeout(Duration::from_secs(5), connect_https(address))
                            .await
                            .ok()
                            .flatten();
                        if connected.is_none() {
                            failures.fetch_add(1, Ordering::SeqCst);
                        }
                        attempts.fetch_add(1, Ordering::SeqCst);
                    }
                }
            });

            for round in 1..=10 {
                let attempts_before = attempts.load(Ordering::SeqCst);
                expected = rotate_certificate(&files.cert, &files.key);
                assert_eq!(
                    next_reload(&mut listener.reloads).await,
                    ReloadCall::Swapped(expected.clone()),
                    "replacement {round}"
                );
                assert_eq!(
                    served_certificate(address).await,
                    Some(expected.clone()),
                    "replacement {round}"
                );
                // The client kept connecting across the replacement
                timeout(Duration::from_secs(20), async {
                    while attempts.load(Ordering::SeqCst) < attempts_before + 2 {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("the client stopped connecting");
            }
            stop.store(true, Ordering::SeqCst);
            client.await.unwrap();

            assert_eq!(
                failures.load(Ordering::SeqCst),
                0,
                "failed connection attempts out of {}",
                attempts.load(Ordering::SeqCst)
            );
            assert!(
                listener.starts.try_recv().is_err(),
                "the socket was opened again"
            );
            assert!(
                listener.reloads.try_recv().is_err(),
                "more swaps than replacements"
            );
            assert_eq!(
                listener_state(&registry).await,
                Some(ListenerState::Listening)
            );
            get_ok(&mut kept).await;
            handle.abort();
        }

        /// A key without its certificate, then a certificate that doesn't
        /// match it, are not swapped in: the listener keeps serving the
        /// current certificate, and swaps once the matching pair is in place
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn incomplete_or_mismatched_pairs_are_not_swapped_in() {
            let (files, current) = tls_files();
            let address = SocketAddr::from(([127, 0, 0, 1], free_port()));
            let mut listener = reloadable();
            let registry = registry();
            let (_cfg_tx, handle) = supervise(&listener, tls_params(address, &files), &registry);
            next_start(&mut listener.starts).await;
            assert!(wait_for_certificate(address, &current).await);

            let replacement =
                rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            let other = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            place(&files.key, replacement.signing_key.serialize_pem());
            assert_eq!(served_certificate(address).await, Some(current.clone()));
            place(&files.cert, other.cert.pem());
            assert_eq!(served_certificate(address).await, Some(current.clone()));
            place(&files.cert, replacement.cert.pem());

            let expected = replacement.cert.der().to_vec();
            assert_eq!(
                next_reload(&mut listener.reloads).await,
                ReloadCall::Swapped(expected.clone())
            );
            assert_eq!(served_certificate(address).await, Some(expected));
            assert!(listener.reloads.try_recv().is_err());
            assert!(listener.starts.try_recv().is_err());
            assert_eq!(
                listener_state(&registry).await,
                Some(ListenerState::Listening)
            );
            handle.abort();
        }

        /// Shared by the failure and panic tests: while every reloader call
        /// does `mode`, a replacement leaves the listener serving the current
        /// certificate on the same socket; afterwards the next replacement
        /// is swapped in
        async fn reloader_trouble_keeps_the_listener(mode: u8, call: ReloadCall) {
            let (files, current) = tls_files();
            let address = SocketAddr::from(([127, 0, 0, 1], free_port()));
            let mut listener = reloadable();
            let registry = registry();
            let (_cfg_tx, handle) = supervise(&listener, tls_params(address, &files), &registry);
            next_start(&mut listener.starts).await;
            assert!(wait_for_certificate(address, &current).await);
            let mut kept = connect_https(address).await.unwrap();

            listener.mode.store(mode, Ordering::SeqCst);
            rotate_certificate(&files.cert, &files.key);
            assert_eq!(next_reload(&mut listener.reloads).await, call);
            assert_eq!(served_certificate(address).await, Some(current));
            get_ok(&mut kept).await;

            listener.mode.store(RELOAD, Ordering::SeqCst);
            let expected = rotate_certificate(&files.cert, &files.key);
            wait_for_swap(&mut listener.reloads, &expected).await;
            assert_eq!(served_certificate(address).await, Some(expected));
            assert!(
                listener.starts.try_recv().is_err(),
                "the socket was opened again"
            );
            get_ok(&mut kept).await;
            handle.abort();
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_failed_swap_keeps_the_current_certificate() {
            reloader_trouble_keeps_the_listener(FAIL, ReloadCall::Failed).await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_panic_in_the_reloader_stops_neither_supervisor_nor_listener() {
            reloader_trouble_keeps_the_listener(PANIC, ReloadCall::Panicked).await;
        }

        /// Rewriting the same content, touching and chmod-ing the files
        /// change nothing: the one swap is the real replacement's
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn unchanged_content_is_not_swapped_in() {
            let (files, current) = tls_files();
            let address = SocketAddr::from(([127, 0, 0, 1], free_port()));
            let mut listener = reloadable();
            let registry = registry();
            let (_cfg_tx, handle) = supervise(&listener, tls_params(address, &files), &registry);
            next_start(&mut listener.starts).await;
            assert!(wait_for_certificate(address, &current).await);

            let cert = std::fs::read(&files.cert).unwrap();
            let key = std::fs::read(&files.key).unwrap();
            place(&files.key, &key);
            place(&files.cert, &cert);
            std::fs::write(&files.cert, &cert).unwrap();
            std::fs::File::options()
                .write(true)
                .open(&files.key)
                .unwrap()
                .set_modified(std::time::SystemTime::now())
                .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&files.cert, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }

            let expected = rotate_certificate(&files.cert, &files.key);
            assert_eq!(
                next_reload(&mut listener.reloads).await,
                ReloadCall::Swapped(expected)
            );
            assert!(listener.reloads.try_recv().is_err());
            assert!(listener.starts.try_recv().is_err());
            handle.abort();
        }

        /// While the listener is down, a replacement is tried with a bind,
        /// as before, and never handed to the reloader
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_listener_that_is_down_is_restarted_not_swapped() {
            let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = blocker.local_addr().unwrap();
            let (files, current) = tls_files();
            let mut listener = reloadable();
            let registry = registry();
            let (_cfg_tx, handle) = supervise(&listener, tls_params(address, &files), &registry);
            assert_eq!(next_start(&mut listener.starts).await, current);
            wait_for_state(&registry, ListenerState::BindFailed).await;

            let expected = rotate_certificate(&files.cert, &files.key);
            while next_start(&mut listener.starts).await != expected {}
            drop(blocker);
            assert!(wait_for_certificate(address, &expected).await);
            assert!(
                listener.reloads.try_recv().is_err(),
                "a listener that was down got a swap"
            );
            handle.abort();
        }

        /// A new port or new certificate paths in the config still close
        /// and reopen the socket
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn config_changes_still_rebind() {
            let (files, current) = tls_files();
            let address = SocketAddr::from(([127, 0, 0, 1], free_port()));
            let mut listener = reloadable();
            let registry = registry();
            let (cfg_tx, handle) = supervise(&listener, tls_params(address, &files), &registry);
            next_start(&mut listener.starts).await;
            assert!(wait_for_certificate(address, &current).await);

            let moved = SocketAddr::from(([127, 0, 0, 1], free_port()));
            cfg_tx.send(tls_params(moved, &files)).unwrap();
            assert_eq!(next_start(&mut listener.starts).await, current);
            assert!(wait_for_certificate(moved, &current).await);

            let (other_files, other) = tls_files();
            cfg_tx.send(tls_params(moved, &other_files)).unwrap();
            assert_eq!(next_start(&mut listener.starts).await, other);
            assert!(wait_for_certificate(moved, &other).await);
            assert!(listener.reloads.try_recv().is_err());
            handle.abort();
        }

        /// A supervisor that is not running, for driving its handlers
        /// directly with made-up watcher events
        fn idle_supervisor(
            listener: &Reloadable,
            reloads: bool,
        ) -> ListenerSupervisor<ListenerParams> {
            let supervisor = ListenerSupervisor::new(
                "test",
                listener.factory.clone(),
                Arc::new(|p: &ListenerParams| p.clone()),
                registry(),
            );
            if reloads {
                supervisor.with_tls_reloader(listener.reloader.clone())
            } else {
                supervisor
            }
        }

        fn rescan() -> notify::Result<notify::Event> {
            Ok(notify::Event::new(notify::EventKind::Other).set_flag(notify::event::Flag::Rescan))
        }

        /// When the watcher dropped events or failed, a listener that swaps
        /// its certificates reads the files again and swaps in what changed.
        /// Other listeners, and one that is down, ignore such events as before
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn missed_events_make_a_running_listener_read_its_files_again() {
            let (files, current) = tls_files();
            let address = SocketAddr::from(([127, 0, 0, 1], free_port()));
            let params = tls_params(address, &files);
            let mut listener = reloadable();
            let supervisor = idle_supervisor(&listener, true);
            let (mut task, mut applied, mut served) = (None, None, None);
            assert!(matches!(
                supervisor
                    .restart_with_new_params(&params, &mut task, &mut applied, &mut served)
                    .await,
                Attempt::Bound
            ));
            assert_eq!(next_start(&mut listener.starts).await, current);

            // Nothing changed: read, compared, left alone
            assert!(matches!(
                supervisor
                    .on_watch_event(&rescan(), &params, &mut task, &mut applied, &mut served)
                    .await,
                Some(Attempt::Kept)
            ));
            assert!(listener.reloads.try_recv().is_err());

            for event in [
                rescan(),
                Err(notify::Error::generic("simulated watcher failure")),
            ] {
                let expected = rotate_certificate(&files.cert, &files.key);
                assert!(matches!(
                    supervisor
                        .on_watch_event(&event, &params, &mut task, &mut applied, &mut served)
                        .await,
                    Some(Attempt::Kept)
                ));
                assert_eq!(
                    listener.reloads.try_recv().unwrap(),
                    ReloadCall::Swapped(expected.clone())
                );
                assert_eq!(served_certificate(address).await, Some(expected));
            }

            // Down: no swap and no restart
            let mut stopped = None;
            assert!(
                supervisor
                    .on_watch_event(&rescan(), &params, &mut stopped, &mut applied, &mut served)
                    .await
                    .is_none()
            );
            // Without a reloader: no restart
            let plain = idle_supervisor(&listener, false);
            assert!(
                plain
                    .on_watch_event(&rescan(), &params, &mut task, &mut applied, &mut served)
                    .await
                    .is_none()
            );
            assert!(listener.starts.try_recv().is_err());
            assert!(listener.reloads.try_recv().is_err());
            abort_and_wait(task.unwrap()).await;
        }

        /// Collects the level and message of the supervisor's events
        #[derive(Clone, Default)]
        struct Captured(Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>);

        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Captured {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if event.metadata().target() != "warpgate::listener_supervisor" {
                    return;
                }
                struct Message(String);
                impl tracing::field::Visit for Message {
                    fn record_debug(
                        &mut self,
                        field: &tracing::field::Field,
                        value: &dyn std::fmt::Debug,
                    ) {
                        if field.name() == "message" {
                            self.0 = format!("{value:?}");
                        }
                    }
                }
                let mut message = Message(String::new());
                event.record(&mut message);
                self.0
                    .lock()
                    .unwrap()
                    .push((*event.metadata().level(), message.0));
            }
        }

        impl Captured {
            fn take(&self) -> Vec<(tracing::Level, String)> {
                std::mem::take(&mut self.0.lock().unwrap())
            }
        }

        const INVALID: &str = "New TLS certificate/key is invalid; keeping the current listener";

        /// A key that doesn't match the certificate is logged at WARN; a file
        /// that can't be read stays an ERROR. The message is the same
        #[tokio::test]
        async fn a_mismatched_pair_is_a_warning_and_an_unreadable_one_an_error() {
            use tracing_subscriber::layer::SubscriberExt;

            let captured = Captured::default();
            let _guard = tracing::subscriber::set_default(
                tracing_subscriber::registry().with(captured.clone()),
            );
            let (files, _) = tls_files();
            let address = SocketAddr::from(([127, 0, 0, 1], free_port()));
            let params = tls_params(address, &files);
            let listener = reloadable();
            let supervisor = idle_supervisor(&listener, true);
            let (mut task, mut applied, mut served) = (None, None, None);
            supervisor
                .restart_with_new_params(&params, &mut task, &mut applied, &mut served)
                .await;
            captured.take();

            let replacement =
                rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            place(&files.key, replacement.signing_key.serialize_pem());
            assert!(matches!(
                supervisor
                    .reload_tls(&listener.reloader, &params, &mut served)
                    .await,
                Attempt::TlsRejected
            ));
            assert_eq!(
                captured.take(),
                [(tracing::Level::WARN, INVALID.to_string())]
            );

            place(&files.key, "not a key");
            assert!(matches!(
                supervisor
                    .reload_tls(&listener.reloader, &params, &mut served)
                    .await,
                Attempt::TlsRejected
            ));
            assert_eq!(
                captured.take(),
                [(tracing::Level::ERROR, INVALID.to_string())]
            );
            abort_and_wait(task.unwrap()).await;
        }
    }
}
