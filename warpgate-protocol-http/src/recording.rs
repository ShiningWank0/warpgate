//! Recordings of HTTP target sessions: one `data.ndjson` line per request.
//!
//! Each target session gets one recording on each node that serves it,
//! started by its first request and checked again every
//! [`RECORDER_CHECK_INTERVAL`] (as the Kubernetes API recording does). A
//! request whose recording cannot start encrypted is refused.
//!
//! A line holds the request (its method, its path and query, its headers
//! and the start of its body, 64 KiB at most:
//! [`warpgate_common::http_capture::MAX_CAPTURED_BODY`]) and the
//! response's status, `Content-Type` and length. The body is forwarded as it
//! arrives; the recording keeps a copy of its start only. Response bodies and
//! WebSocket frames are not recorded: a WebSocket is one line, its upgrade
//! request.
//!
//! Registered secret values are masked in every recorded field. The value
//! of `warpgate-ticket` in the query, and the values of the `Cookie`,
//! `Authorization` and Warpgate's own (`X-Warpgate-*`) headers, are not
//! recorded at all.
//!
//! Every recorded request holds one of [`MAX_PENDING_LINES`] line slots on
//! each node from before it is sent to the target until its line is
//! written, and at most [`MAX_CAPTURING_REQUESTS`] of them also keep a copy
//! of their body. A request that finds no free slot it needs is refused
//! with 503 before it reaches the target, so every request sent is
//! recorded and unwritten lines never pile up past a fixed number.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use data_encoding::BASE64;
use futures::Stream;
use http::{HeaderMap, StatusCode, Uri};
use poem::Request;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{error, warn};
use url::form_urlencoded;
use warpgate_common::TargetSessionId;
use warpgate_common::http_capture::{BodyCapture, as_text};
use warpgate_core::recordings::{
    self, NDJsonRecordingWriter, Recorder, RecordingWriterOpener, SessionRecordings,
};
use warpgate_core::secret_masking;
use warpgate_db_entities::Recording::RecordingKind;

/// Most requests on one node that keep a copy of their body at once:
/// 64 copies of at most 64 KiB, 4 MiB in all
pub const MAX_CAPTURING_REQUESTS: usize = 64;

/// Most requests on one node whose line is not written yet
pub const MAX_PENDING_LINES: usize = 256;

/// How often a target session rechecks whether its recording should run. A
/// page's burst of requests then makes one lookup, not one each
const RECORDER_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// What replaces the value of `warpgate-ticket` in a recorded query
const TICKET_REPLACEMENT: &str = "[MASKED]";

/// One recorded request, as stored in a `data.ndjson` line
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct HttpRecordingItem {
    /// When the request arrived
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
    pub method: String,
    /// The path and the query
    pub path: String,
    /// In the order the client sent them; a header sent twice is listed twice
    pub request_headers: Vec<RecordedHeader>,
    /// Absent for a request without a body
    pub request_body: Option<RecordedBody>,
    /// Absent when no response came from the target
    pub response_status: Option<u16>,
    pub response_content_type: Option<String>,
    /// The response's `Content-Length`, absent when it has none
    pub response_length: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RecordedHeader {
    pub name: String,
    /// Absent for a header whose value is not recorded
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// The start of a request body: as text when it is UTF-8, else as base64
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RecordedBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
    /// Only the start of the body is recorded
    pub truncated: bool,
    /// The length of the whole body
    pub length: u64,
}

/// What the target answered
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    status: u16,
    content_type: Option<String>,
    length: Option<u64>,
}

impl ResponseHead {
    pub fn of(status: StatusCode, headers: &HeaderMap) -> Self {
        Self {
            status: status.as_u16(),
            content_type: headers
                .get(http::header::CONTENT_TYPE)
                .map(|value| masked_text(value.as_bytes())),
            length: content_length(headers),
        }
    }
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse().ok())
}

/// Text from the request or the response, with registered values masked.
/// Bytes that are not UTF-8 become U+FFFD.
fn masked_text(bytes: &[u8]) -> String {
    secret_masking::mask_string(String::from_utf8_lossy(bytes).into_owned())
}

/// The path and query as recorded: the value of `warpgate-ticket` replaced,
/// and registered values masked. The other bytes of the query are kept as
/// they were sent.
pub fn recorded_path(uri: &Uri) -> String {
    let path = uri.path();
    let Some(query) = uri.query() else {
        return masked_text(path.as_bytes());
    };
    let query = query
        .split('&')
        .map(
            |segment| match form_urlencoded::parse(segment.as_bytes()).next() {
                Some((key, _)) if key == "warpgate-ticket" => match segment.split_once('=') {
                    Some((name, _)) => format!("{name}={TICKET_REPLACEMENT}"),
                    None => segment.to_owned(),
                },
                _ => segment.to_owned(),
            },
        )
        .collect::<Vec<_>>()
        .join("&");
    masked_text(format!("{path}?{query}").as_bytes())
}

/// Headers whose value is never recorded: the client's credentials for the
/// target and Warpgate's own (a ticket, a token)
fn value_withheld(name: &http::HeaderName) -> bool {
    name == http::header::COOKIE
        || name == http::header::AUTHORIZATION
        || name.as_str().starts_with("x-warpgate-")
}

pub fn recorded_headers(headers: &HeaderMap) -> Vec<RecordedHeader> {
    headers
        .iter()
        .map(|(name, value)| RecordedHeader {
            name: name.as_str().to_owned(),
            value: (!value_withheld(name)).then(|| masked_text(value.as_bytes())),
        })
        .collect()
}

/// The recorded start of a body. `complete`: the body ended there, so a
/// value at its very end is masked whole. Otherwise its end may be the start
/// of a value that was cut off, and that end is left out.
fn recorded_body(capture: &BodyCapture, complete: bool) -> RecordedBody {
    let cut = capture.truncated() || !complete;
    let masked = if cut {
        secret_masking::mask_start_bytes(capture.kept())
    } else {
        secret_masking::mask_bytes(capture.kept()).into_owned()
    };
    let (text, base64) = match as_text(&masked, cut) {
        Some(text) => (Some(text.to_owned()), None),
        None => (None, Some(BASE64.encode(&masked))),
    };
    RecordedBody {
        text,
        base64,
        truncated: capture.truncated(),
        length: capture.total(),
    }
}

/// The recording of one target session
pub struct HttpRecorder {
    writer: NDJsonRecordingWriter,
}

impl HttpRecorder {
    pub async fn record(&self, item: &HttpRecordingItem) -> recordings::Result<()> {
        self.writer.write_json_line(item).await.map(drop)
    }
}

impl Recorder for HttpRecorder {
    fn kind() -> RecordingKind {
        RecordingKind::Http
    }

    async fn new(opener: &RecordingWriterOpener) -> recordings::Result<Self> {
        Ok(Self {
            writer: opener.open_ndjson_data().await?,
        })
    }
}

#[derive(Serialize, Debug)]
#[serde(tag = "type")]
enum HttpRecordingMetadata {
    #[serde(rename = "http")]
    Requests,
}

/// The slots of recorded requests, shared by every HTTP target on this
/// node: one for each line not written yet, and one for each request that
/// keeps a copy of its body
#[derive(Clone)]
pub struct CaptureSlots {
    lines: Arc<Semaphore>,
    bodies: Arc<Semaphore>,
}

impl CaptureSlots {
    pub fn new(lines: usize, bodies: usize) -> Self {
        Self {
            lines: Arc::new(Semaphore::new(lines)),
            bodies: Arc::new(Semaphore::new(bodies)),
        }
    }

    /// The node's [`MAX_PENDING_LINES`] line slots and
    /// [`MAX_CAPTURING_REQUESTS`] body slots
    pub fn shared() -> &'static Self {
        static SHARED: LazyLock<CaptureSlots> =
            LazyLock::new(|| CaptureSlots::new(MAX_PENDING_LINES, MAX_CAPTURING_REQUESTS));
        &SHARED
    }

    /// A line slot, and a body slot too when `has_body`; `None` when one of
    /// them is not free
    fn try_take(&self, has_body: bool) -> Option<Slots> {
        let line = self.lines.clone().try_acquire_owned().ok()?;
        let body = if has_body {
            Some(self.bodies.clone().try_acquire_owned().ok()?)
        } else {
            None
        };
        Some(Slots {
            _line: line,
            _body: body,
        })
    }
}

/// The slots one request holds until its line is written
struct Slots {
    _line: OwnedSemaphorePermit,
    _body: Option<OwnedSemaphorePermit>,
}

#[derive(Default)]
struct RecorderState {
    /// `None` while recording is disabled or failed to start
    recorder: Option<Arc<HttpRecorder>>,
    /// `None` before the first check and after the writer closed
    checked: Option<Instant>,
}

/// The recording of one target session on this node. Ends when the last
/// reference is dropped: when the user session's entry on this node is
/// removed and its last request is done.
pub struct TargetRecording {
    id: TargetSessionId,
    state: tokio::sync::Mutex<RecorderState>,
}

impl TargetRecording {
    pub fn new(id: TargetSessionId) -> Self {
        Self {
            id,
            state: tokio::sync::Mutex::default(),
        }
    }

    /// `None` if recording is disabled or could not start. The answer is
    /// rechecked every [`RECORDER_CHECK_INTERVAL`]. Fails when a new
    /// recording cannot start and that refuses the request (recordings
    /// encrypted); that is not remembered, so every later request tries
    /// again.
    async fn recorder(
        &self,
        recordings: &SessionRecordings,
    ) -> Result<Option<Arc<HttpRecorder>>, recordings::Error> {
        // Held across the start, so concurrent requests share one recording
        let mut state = self.state.lock().await;
        if state
            .checked
            .is_some_and(|at| at.elapsed() < RECORDER_CHECK_INTERVAL)
        {
            return Ok(state.recorder.clone());
        }
        let recorder = match &state.recorder {
            Some(recorder) => recordings
                .enabled()
                .await
                .inspect_err(|error| warn!("Failed to read the recording settings: {error}"))
                // A failed read does not stop the recording
                .unwrap_or(true)
                .then(|| recorder.clone()),
            None => match recordings
                .start::<HttpRecorder, _>(&self.id, HttpRecordingMetadata::Requests)
                .await
            {
                Ok(recorder) => recorder.map(Arc::new),
                Err(error) if recordings.refuses_session(&error).await => {
                    *state = RecorderState::default();
                    return Err(error);
                }
                Err(error) => {
                    warn!("Failed to start recording: {error}");
                    None
                }
            },
        };
        *state = RecorderState {
            recorder: recorder.clone(),
            checked: Some(Instant::now()),
        };
        Ok(recorder)
    }

    /// A closed writer cannot be reopened, so the next request starts a new
    /// recording unless a concurrent one already did
    async fn forget(&self, recorder: &Arc<HttpRecorder>) {
        let mut state = self.state.lock().await;
        if state
            .recorder
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, recorder))
        {
            *state = RecorderState::default();
        }
    }

    /// Starts the record of one request, before it is sent to the target.
    /// `None` while recording is off. Refuses the request (500) when its
    /// recording cannot start encrypted, and (503) a request that finds no
    /// free line slot, or with a body, no free body slot.
    pub async fn begin(
        self: &Arc<Self>,
        req: &Request,
        has_body: bool,
        recordings: &SessionRecordings,
        slots: &CaptureSlots,
    ) -> poem::Result<Option<Arc<Exchange>>> {
        let recorder = match self.recorder(recordings).await {
            Ok(Some(recorder)) => recorder,
            Ok(None) => return Ok(None),
            Err(error) => {
                error!("Session recording failed, refusing the request: {error}");
                return Err(poem::Error::from_status(StatusCode::INTERNAL_SERVER_ERROR));
            }
        };
        let Some(slots) = slots.try_take(has_body) else {
            warn!("Every slot of the recording is taken, refusing the request");
            return Err(poem::Error::from_status(StatusCode::SERVICE_UNAVAILABLE));
        };
        let item = HttpRecordingItem {
            timestamp: OffsetDateTime::now_utc(),
            method: req.method().as_str().to_owned(),
            path: recorded_path(req.uri()),
            request_headers: recorded_headers(req.headers()),
            request_body: None,
            response_status: None,
            response_content_type: None,
            response_length: None,
        };
        Ok(Some(Arc::new(Exchange {
            pending: Mutex::new(Pending {
                item: Some(item),
                body: has_body.then(BodyCapture::new),
                expected_length: content_length(req.headers()),
                body_ended: !has_body,
                body_complete: !has_body,
                response: Answer::Waiting,
                slots: Some(slots),
            }),
            recording: self.clone(),
            recorder,
        })))
    }
}

/// The recordings of one user session's target sessions on this node
#[derive(Default)]
pub struct TargetRecordings {
    by_target: Mutex<HashMap<TargetSessionId, Arc<TargetRecording>>>,
}

impl TargetRecordings {
    pub fn for_target(&self, id: TargetSessionId) -> Arc<TargetRecording> {
        self.by_target
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(id)
            .or_insert_with(|| Arc::new(TargetRecording::new(id)))
            .clone()
    }
}

/// Whether the target answered a request
enum Answer {
    Waiting,
    /// No response will come
    None,
    Came(ResponseHead),
}

struct Pending {
    /// The request; taken once the line is written
    item: Option<HttpRecordingItem>,
    /// `None` for a request without a body
    body: Option<BodyCapture>,
    expected_length: Option<u64>,
    /// The body was read to its end or dropped
    body_ended: bool,
    /// The body was read to its end
    body_complete: bool,
    response: Answer,
    /// Held until the line is written; taken with the line
    slots: Option<Slots>,
}

/// A line ready to be written: the body and the response are both known
struct Ready {
    item: HttpRecordingItem,
    body: Option<(BodyCapture, bool)>,
    response: Option<ResponseHead>,
    slots: Option<Slots>,
}

impl Ready {
    fn into_item(self) -> (HttpRecordingItem, Option<Slots>) {
        let mut item = self.item;
        item.request_body = self
            .body
            .map(|(capture, complete)| recorded_body(&capture, complete));
        if let Some(response) = self.response {
            item.response_status = Some(response.status);
            item.response_content_type = response.content_type;
            item.response_length = response.length;
        }
        (item, self.slots)
    }
}

/// One request being recorded. Its line is written once both its body has
/// ended (or was dropped) and its response came (or will not come),
/// whichever is last.
pub struct Exchange {
    pending: Mutex<Pending>,
    recording: Arc<TargetRecording>,
    recorder: Arc<HttpRecorder>,
}

impl Exchange {
    fn pending(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push_body(&self, chunk: &[u8]) {
        if let Some(body) = &mut self.pending().body {
            body.push(chunk);
        }
    }

    fn end_body(&self, complete: bool) -> Option<Ready> {
        let mut pending = self.pending();
        if pending.body_ended {
            return None;
        }
        pending.body_ended = true;
        pending.body_complete = complete;
        Self::take_ready(&mut pending)
    }

    fn respond(&self, response: Option<ResponseHead>) -> Option<Ready> {
        let mut pending = self.pending();
        if !matches!(pending.response, Answer::Waiting) {
            return None;
        }
        pending.response = response.map_or(Answer::None, Answer::Came);
        Self::take_ready(&mut pending)
    }

    fn take_ready(pending: &mut Pending) -> Option<Ready> {
        if !pending.body_ended || matches!(pending.response, Answer::Waiting) {
            return None;
        }
        let item = pending.item.take()?;
        let body = pending.body.take().map(|capture| {
            let complete =
                pending.body_complete || pending.expected_length == Some(capture.total());
            (capture, complete)
        });
        Some(Ready {
            item,
            body,
            response: match std::mem::replace(&mut pending.response, Answer::None) {
                Answer::Came(response) => Some(response),
                Answer::Waiting | Answer::None => None,
            },
            slots: pending.slots.take(),
        })
    }

    async fn write(&self, ready: Ready) {
        let (item, slots) = ready.into_item();
        if let Err(error) = self.recorder.record(&item).await {
            warn!("Failed to record an HTTP request: {error}");
            if matches!(error, recordings::Error::Closed) {
                self.recording.forget(&self.recorder).await;
            }
        }
        drop(slots);
    }

    /// For a line completed where nothing can wait for the write (a drop).
    /// The write holds the request's slots until it is done, so such writes
    /// are never more than the line slots.
    fn spawn_write(self: &Arc<Self>, ready: Ready) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            warn!("No runtime to record an HTTP request");
            return;
        };
        let this = self.clone();
        runtime.spawn(async move { this.write(ready).await });
    }
}

/// The response side of an [`Exchange`]. Dropped without
/// [`Self::respond`], the request is recorded without a response.
pub struct ResponseRecord {
    exchange: Option<Arc<Exchange>>,
}

impl ResponseRecord {
    pub const fn new(exchange: Option<Arc<Exchange>>) -> Self {
        Self { exchange }
    }

    /// `None`: no response came. Writes the line if the body has ended.
    pub async fn respond(mut self, response: Option<ResponseHead>) {
        if let Some(exchange) = self.exchange.take()
            && let Some(ready) = exchange.respond(response)
        {
            exchange.write(ready).await;
        }
    }
}

impl Drop for ResponseRecord {
    fn drop(&mut self) {
        if let Some(exchange) = self.exchange.take()
            && let Some(ready) = exchange.respond(None)
        {
            exchange.spawn_write(ready);
        }
    }
}

/// A request body on its way to the target, copied into its [`Exchange`]
/// as it passes. Its end, or its drop, ends the recorded body.
pub struct RecordedBodyStream<S> {
    inner: S,
    exchange: Arc<Exchange>,
}

impl<S> RecordedBodyStream<S> {
    pub const fn new(inner: S, exchange: Arc<Exchange>) -> Self {
        Self { inner, exchange }
    }
}

impl<S, B, E> Stream for RecordedBodyStream<S>
where
    S: Stream<Item = Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
{
    type Item = Result<B, E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let item = ready!(Pin::new(&mut self.inner).poll_next(cx));
        match &item {
            Some(Ok(chunk)) => self.exchange.push_body(chunk.as_ref()),
            Some(Err(_)) => {}
            None => {
                if let Some(ready) = self.exchange.end_body(true) {
                    self.exchange.spawn_write(ready);
                }
            }
        }
        Poll::Ready(item)
    }
}

impl<S> Drop for RecordedBodyStream<S> {
    fn drop(&mut self) {
        if let Some(ready) = self.exchange.end_body(false) {
            self.exchange.spawn_write(ready);
        }
    }
}

#[cfg(test)]
mod tests;
