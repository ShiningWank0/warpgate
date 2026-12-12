//! Each failure test first asserts that the failure it injects actually fired,
//! so a pass is not vacuous.

use std::path::{Path, PathBuf};

use poem::http::{Method, StatusCode};
use poem::listener::{Acceptor, Listener, TcpListener};
use poem::{Request, Response};
use sea_orm::ActiveValue::Set;
use sea_orm::{ConnectionTrait, Database, EntityTrait, IntoActiveModel};
use tokio::io::AsyncReadExt;
use warpgate_aws::{S3Credentials, S3Storage, S3StorageConfig, StaticCredentials};
use warpgate_common::{NodeId, TargetId};
use warpgate_db_entities::Parameters::{
    self, ConfigMigrationValues, RecordingsStorageConfig, set_config_migration_values,
};
use warpgate_db_migrations::migrate_database;
use warpgate_tls::TlsCryptoLevel;

use super::storage::{RecordingSink, RemoteUpload};
use super::*;

/// A recording made of two files, like a terminal recording's data + index.
struct TwoFiles {
    data: RawRecordingWriter,
    index: RawRecordingWriter,
}

impl Recorder for TwoFiles {
    fn kind() -> RecordingKind {
        RecordingKind::Terminal
    }

    async fn new(opener: &RecordingWriterOpener) -> Result<Self> {
        Ok(Self {
            data: opener.open(RecordingFile::NDJsonData).await?,
            index: opener.open(RecordingFile::Index).await?,
        })
    }
}

/// Just enough of the S3 multipart API, with a failure knob per call.
#[derive(Default)]
struct FakeS3 {
    fail_create: Option<&'static str>,
    fail_part: Option<(&'static str, u32)>,
    fail_complete: Option<&'static str>,
    created: Vec<String>,
    failed_creates: Vec<String>,
    failed_parts: Vec<String>,
    /// (key, part number, body length) of every accepted part.
    parts: Vec<(String, u32, usize)>,
    /// (key, part number, body) of every accepted part.
    part_bodies: Vec<(String, u32, Vec<u8>)>,
    failed_completes: Vec<String>,
    completed: Vec<String>,
    aborted: Vec<String>,
    /// (key suffix, body) of objects that HEAD and GET can read.
    objects: Vec<(String, Vec<u8>)>,
}

impl FakeS3 {
    fn handle(
        &mut self,
        method: &Method,
        path: &str,
        query: &str,
        range: Option<&str>,
        body: Vec<u8>,
    ) -> Response {
        let len = body.len();
        let part = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("partNumber="))
            .and_then(|n| n.parse::<u32>().ok());
        let ok = |body: &str| Response::builder().body(body.to_string());
        let fail = || {
            Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body("<Error><Code>InvalidRequest</Code><Message>injected</Message></Error>")
        };
        match (method, part) {
            (&Method::POST, _) if query.split('&').any(|q| q.starts_with("uploads")) => {
                if self.fail_create.is_some_and(|f| path.ends_with(f)) {
                    self.failed_creates.push(path.into());
                    return fail();
                }
                self.created.push(path.into());
                ok(
                    "<InitiateMultipartUploadResult><UploadId>u</UploadId></InitiateMultipartUploadResult>",
                )
            }
            (&Method::PUT, Some(n)) => {
                if self
                    .fail_part
                    .is_some_and(|(f, fail_n)| path.ends_with(f) && n == fail_n)
                {
                    self.failed_parts.push(path.into());
                    return fail();
                }
                self.parts.push((path.into(), n, len));
                self.part_bodies.push((path.into(), n, body));
                Response::builder()
                    .header("ETag", format!("\"{n}\""))
                    .body("")
            }
            (&Method::POST, _) => {
                if self.fail_complete.is_some_and(|f| path.ends_with(f)) {
                    self.failed_completes.push(path.into());
                    return fail();
                }
                self.completed.push(path.into());
                ok(
                    "<CompleteMultipartUploadResult><ETag>\"e\"</ETag></CompleteMultipartUploadResult>",
                )
            }
            (&Method::HEAD | &Method::GET, None) => {
                let Some((_, body)) = self.objects.iter().find(|(key, _)| path.ends_with(key))
                else {
                    return Response::builder().status(StatusCode::NOT_FOUND).body("");
                };
                if method == Method::HEAD {
                    return Response::builder()
                        .header("Content-Length", body.len())
                        .body(());
                }
                let start = range
                    .and_then(|r| r.strip_prefix("bytes="))
                    .and_then(|r| r.strip_suffix('-'))
                    .and_then(|r| r.parse::<usize>().ok())
                    .unwrap_or(0);
                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(
                        "Content-Range",
                        format!("bytes {start}-{}/{}", body.len() - 1, body.len()),
                    )
                    .body(body[start..].to_vec())
            }
            (&Method::DELETE, _) => {
                self.aborted.push(path.into());
                Response::builder().status(StatusCode::NO_CONTENT).body("")
            }
            _ => fail(),
        }
    }

    fn completed(&self, file: &str) -> bool {
        self.completed.iter().any(|key| key.ends_with(file))
    }
}

const NODE_ID: NodeId = NodeId(Uuid::from_u128(1));

struct Harness {
    db: DatabaseConnection,
    recordings: SessionRecordings,
    root: PathBuf,
    session_id: TargetSessionId,
    s3: Arc<std::sync::Mutex<FakeS3>>,
    s3_config: Option<S3StorageConfig>,
}

impl Harness {
    async fn new(s3: Option<FakeS3>) -> Self {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let root = std::env::temp_dir().join(format!("wg-recordings-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();

        let use_s3 = s3.is_some();
        let s3 = Arc::new(std::sync::Mutex::new(s3.unwrap_or_default()));
        let s3_config = if use_s3 {
            Some(S3StorageConfig {
                bucket: "recordings".into(),
                region: "us-east-1".into(),
                endpoint: Some(format!("http://{}", serve(s3.clone()).await)),
                path_style: true,
                prefix: String::new(),
                credentials: S3Credentials::Static(StaticCredentials {
                    access_key_id: "test".into(),
                    secret_access_key: Some(String::from("test").into()),
                }),
                scratch_path: Some(root.join("scratch").to_string_lossy().into_owned()),
                serve_through_warpgate: false,
            })
        } else {
            None
        };

        let mut parameters = Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        parameters.recordings_enable = Set(true);
        if let Some(config) = &s3_config {
            parameters.recordings_storage =
                Set(serde_json::to_string(&RecordingsStorageConfig::S3(config.clone())).unwrap());
        }
        parameters.update(&db).await.unwrap();

        let params = GlobalParams::new(root.join("warpgate.yaml"), false).unwrap();
        let recordings = SessionRecordings::new(db.clone(), &params, NODE_ID);

        let session_id = TargetSessionId(Uuid::new_v4());
        warpgate_db_entities::TargetSession::ActiveModel {
            id: Set(session_id),
            user_session_id: Set(warpgate_common::UserSessionId(Uuid::new_v4())),
            target_snapshot: Set("{}".into()),
            target_id: Set(TargetId(Uuid::new_v4())),
            started: Set(OffsetDateTime::now_utc()),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();

        Self {
            db,
            recordings,
            root,
            session_id,
            s3,
            s3_config,
        }
    }

    async fn wait_for_writers(&self, remaining: usize) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.recordings.shutdown_tracker.len() != remaining {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    async fn recording(&self) -> Recording::Model {
        Recording::Entity::find()
            .one(&self.db)
            .await
            .unwrap()
            .unwrap()
    }

    async fn ended(&self) -> Option<OffsetDateTime> {
        self.recording().await.ended
    }

    async fn scratch(&self, file: RecordingFile) -> PathBuf {
        let recording = self.recording().await;
        self.root
            .join("scratch")
            .join(recording.session_id.to_string())
            .join(recording.name)
            .join(file.filename())
    }

    fn s3(&self) -> std::sync::MutexGuard<'_, FakeS3> {
        self.s3.lock().unwrap()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn serve(s3: Arc<std::sync::Mutex<FakeS3>>) -> std::net::SocketAddr {
    let acceptor = TcpListener::bind("127.0.0.1:0")
        .into_acceptor()
        .await
        .unwrap();
    let address = acceptor
        .local_addr()
        .into_iter()
        .find_map(|address| address.0.as_socket_addr().copied())
        .unwrap();
    let app = poem::endpoint::make(move |mut request: Request| {
        let s3 = s3.clone();
        async move {
            let body = request.take_body().into_vec().await.unwrap_or_default();
            let uri = request.uri();
            let range = request.headers().get("range").and_then(|v| v.to_str().ok());
            s3.lock().unwrap().handle(
                request.method(),
                uri.path(),
                uri.query().unwrap_or_default(),
                range,
                body,
            )
        }
    });
    tokio::spawn(poem::Server::new_with_acceptor(acceptor).run(app));
    address
}

fn exists(path: &Path) -> bool {
    path.try_exists().unwrap()
}

/// Readers switch a recording to S3 as soon as it is ended, so a file that
/// finishes first must not end it while another is still uploading.
#[tokio::test]
async fn a_recording_ends_only_after_its_last_file_is_finalized() {
    let h = Harness::new(None).await;

    let recording: TwoFiles = h
        .recordings
        .start(&h.session_id, ())
        .await
        .unwrap()
        .unwrap();
    h.wait_for_writers(2).await;

    drop(recording.index);
    h.wait_for_writers(1).await;
    assert_eq!(h.ended().await, None, "ended while data.ndjson was open");

    drop(recording.data);
    h.wait_for_writers(0).await;
    assert!(h.ended().await.is_some(), "never ended");
}

/// A storage config that fails to load must not fail `start` while recording
/// is off
#[tokio::test]
async fn a_disabled_recording_does_not_load_its_storage() {
    let h = Harness::new(None).await;
    let mut parameters = Parameters::Entity::get(&h.db)
        .await
        .unwrap()
        .into_active_model();
    parameters.recordings_enable = Set(false);
    parameters.recordings_storage = Set("not a storage config".into());
    parameters.update(&h.db).await.unwrap();

    assert!(!h.recordings.enabled().await.unwrap());
    let recording: Option<TwoFiles> = h.recordings.start(&h.session_id, ()).await.unwrap();
    assert!(recording.is_none());
}

/// index.ndjson fails to complete on S3. The recording is rightly not ended,
/// so readers are sent to the local scratch; data.ndjson's scratch must
/// therefore still be there.
#[tokio::test]
async fn a_failed_finalize_keeps_the_other_files_scratch() {
    let h = Harness::new(Some(FakeS3 {
        fail_complete: Some("index.ndjson"),
        ..Default::default()
    }))
    .await;

    let recording: TwoFiles = h
        .recordings
        .start(&h.session_id, ())
        .await
        .unwrap()
        .unwrap();
    recording.data.write(b"data\n").await.unwrap();
    recording.index.write(b"index\n").await.unwrap();
    drop(recording);
    h.wait_for_writers(0).await;

    assert!(
        h.s3().completed("data.ndjson"),
        "data.ndjson was never finalized"
    );
    assert_eq!(
        h.s3().failed_completes.len(),
        1,
        "the index completion failure never fired"
    );
    let recording = h.recording().await;
    assert_eq!(
        recording.ended, None,
        "ended with index.ndjson missing on S3"
    );

    let access = h
        .recordings
        .access(&recording, RecordingFile::NDJsonData)
        .await
        .unwrap();
    assert!(
        access.open_read().await.is_ok(),
        "the reader for a not-ended recording is pointed at a scratch file that no longer exists",
    );
}

/// data.ndjson is already uploaded when index.ndjson fails to open; ending the
/// recording then would point readers at an index that does not exist.
#[tokio::test]
async fn a_recorder_that_fails_to_open_all_files_does_not_end() {
    let h = Harness::new(Some(FakeS3 {
        fail_create: Some("index.ndjson"),
        ..Default::default()
    }))
    .await;

    let started = h.recordings.start::<TwoFiles, _>(&h.session_id, ()).await;
    assert!(
        started.is_err(),
        "index.ndjson opened despite the injected failure"
    );
    let failed_creates = h.s3().failed_creates.clone();
    assert!(
        matches!(failed_creates.as_slice(), [key] if key.ends_with("index.ndjson")),
        "start failed, but not on the injected index.ndjson create"
    );
    h.wait_for_writers(0).await;

    assert!(
        h.s3().completed("data.ndjson"),
        "data.ndjson was never finalized"
    );
    let index_on_s3 = h.s3().completed("index.ndjson");
    let ended = h.ended().await;
    assert!(
        ended.is_none(),
        "ended={ended:?} while index.ndjson on S3={index_on_s3}; data scratch exists={}",
        exists(&h.scratch(RecordingFile::NDJsonData).await),
    );
}

/// The scratch write fails, so the upload is missing what was written.
#[tokio::test]
async fn a_failed_local_write_does_not_end() {
    let h = Harness::new(Some(FakeS3::default())).await;
    let model = Recording::ActiveModel {
        id: Set(Uuid::new_v4()),
        started: Set(OffsetDateTime::now_utc()),
        session_id: Set(h.session_id),
        name: Set("broken".into()),
        kind: Set(RecordingKind::Terminal),
        metadata: Set("{}".into()),
        generation: Set(RECORDING_GENERATION),
        ..Default::default()
    }
    .insert(&h.db)
    .await
    .unwrap();

    let scratch = h.scratch(RecordingFile::NDJsonData).await;
    std::fs::create_dir_all(scratch.parent().unwrap()).unwrap();
    std::fs::write(&scratch, b"").unwrap();
    let s3 = S3Storage::new(h.s3_config.as_ref().unwrap(), TlsCryptoLevel::Normal)
        .await
        .unwrap();
    let sink = RecordingSink::Remote {
        // Read-only, so writing to it fails.
        scratch: tokio::fs::File::open(&scratch).await.unwrap(),
        scratch_path: scratch.clone(),
        upload: Some(RemoteUpload::S3(
            s3.start_multipart("broken/data.ndjson").await.unwrap(),
        )),
    };
    let writer = RawRecordingWriter::new(
        sink,
        "data.ndjson",
        None,
        WriterShutdown {
            token: h.recordings.shutdown.clone(),
            tracker: h.recordings.shutdown_tracker.clone(),
        },
        RecordingCompletion::new(h.db.clone(), model.id)
            .register_writer()
            .await,
        &encryption::Protection::plain_for_tests(),
    )
    .await
    .unwrap();
    let written = b"first\n".len() + b"second\n".len();
    writer.write(b"first\n").await.unwrap();
    writer.write(b"second\n").await.unwrap();
    drop(writer);
    h.wait_for_writers(0).await;

    assert!(
        h.s3().completed("data.ndjson"),
        "data.ndjson was never finalized"
    );
    let uploaded: usize = h.s3().parts.iter().map(|(_, _, len)| len).sum();
    assert!(uploaded < written, "the local write never failed");
    let ended = h.ended().await;
    assert!(
        ended.is_none(),
        "ended={ended:?} with {uploaded} of {written} written bytes on S3"
    );
    assert!(
        exists(&scratch),
        "the scratch of a not-ended recording is gone"
    );
}

/// S3 accepts a multipart upload with a gap in its part numbers, so a lost
/// part would otherwise complete into a silently truncated object.
#[tokio::test]
async fn a_failed_s3_part_does_not_end() {
    let h = Harness::new(Some(FakeS3 {
        fail_part: Some(("data.ndjson", 1)),
        ..Default::default()
    }))
    .await;

    let recording: TwoFiles = h
        .recordings
        .start(&h.session_id, ())
        .await
        .unwrap()
        .unwrap();
    let data = vec![b'x'; 6 * 1024 * 1024];
    recording.data.write(&data).await.unwrap();
    drop(recording);
    h.wait_for_writers(0).await;

    assert_eq!(h.s3().failed_parts.len(), 1, "no part failed");
    let completed = h.s3().completed("data.ndjson");
    let uploaded: usize = h
        .s3()
        .parts
        .iter()
        .filter(|(key, _, _)| key.ends_with("data.ndjson"))
        .map(|(_, _, len)| len)
        .sum();
    let ended = h.ended().await;
    assert!(
        !completed && ended.is_none(),
        "data.ndjson completed={completed} with {uploaded} of {} bytes, ended={ended:?}",
        data.len(),
    );
    let aborted = h.s3().aborted.clone();
    assert!(
        matches!(aborted.as_slice(), [key] if key.ends_with("data.ndjson")),
        "expected exactly one abort, of data.ndjson"
    );

    let mut scratch = Vec::new();
    h.recordings
        .access(&h.recording().await, RecordingFile::NDJsonData)
        .await
        .unwrap()
        .open_read()
        .await
        .unwrap()
        .read_to_end(&mut scratch)
        .await
        .unwrap();
    assert_eq!(scratch.len(), data.len(), "the scratch is not complete");
}

/// Both files are uploaded but storing `ended` fails, so the recording is
/// still read from its scratch, which must therefore still be there.
#[tokio::test]
async fn a_failed_ended_update_keeps_the_scratch() {
    let h = Harness::new(Some(FakeS3::default())).await;

    let recording: TwoFiles = h
        .recordings
        .start(&h.session_id, ())
        .await
        .unwrap()
        .unwrap();
    recording.data.write(b"data\n").await.unwrap();
    recording.index.write(b"index\n").await.unwrap();
    drop(recording.index);
    h.wait_for_writers(1).await;

    h.db.execute_unprepared("ALTER TABLE recordings RENAME TO recordings_hidden")
        .await
        .unwrap();
    assert!(
        Recording::Entity::find().one(&h.db).await.is_err(),
        "the recordings table is still reachable"
    );
    drop(recording.data);
    h.wait_for_writers(0).await;
    h.db.execute_unprepared("ALTER TABLE recordings_hidden RENAME TO recordings")
        .await
        .unwrap();

    assert!(
        h.s3().completed("data.ndjson") && h.s3().completed("index.ndjson"),
        "a file was never finalized"
    );
    assert_eq!(h.ended().await, None);
    for file in [RecordingFile::NDJsonData, RecordingFile::Index] {
        let path = h.scratch(file).await;
        assert!(
            exists(&path),
            "a scratch file of the unended recording is gone"
        );
    }
}

/// Opens its data file, then never finishes opening the rest.
struct Stalls;

impl Recorder for Stalls {
    fn kind() -> RecordingKind {
        RecordingKind::Terminal
    }

    async fn new(opener: &RecordingWriterOpener) -> Result<Self> {
        let _data = opener.open(RecordingFile::NDJsonData).await?;
        std::future::pending().await
    }
}

/// A start abandoned half-way (e.g. its session went away) is as incomplete
/// as one that failed.
#[tokio::test]
async fn a_recorder_cancelled_while_opening_its_files_does_not_end() {
    let h = Harness::new(Some(FakeS3::default())).await;

    let constructed = tokio::select! {
        _ = h.recordings.start::<Stalls, _>(&h.session_id, ()) => true,
        () = h.wait_for_writers(1) => false,
    };
    assert!(!constructed, "construction finished");
    h.wait_for_writers(0).await;

    assert!(
        h.s3().completed("data.ndjson"),
        "data.ndjson was never finalized"
    );
    assert_eq!(h.ended().await, None);
    assert!(exists(&h.scratch(RecordingFile::NDJsonData).await));
}

#[tokio::test]
async fn s3_reads_from_an_offset_and_reports_the_size() {
    let h = Harness::new(Some(FakeS3::default())).await;
    h.s3.lock()
        .unwrap()
        .objects
        .push(("rec.bin".into(), b"0123456789".to_vec()));
    let s3 = S3Storage::new(h.s3_config.as_ref().unwrap(), TlsCryptoLevel::Normal)
        .await
        .unwrap();

    assert_eq!(s3.len("rec.bin").await.unwrap(), 10);
    let mut body = Vec::new();
    s3.get_reader_from("rec.bin", 4)
        .await
        .unwrap()
        .read_to_end(&mut body)
        .await
        .unwrap();
    assert_eq!(body, b"456789");
}

/// The file `name` inside a directory named `folder`, anywhere under `root`
fn find_file(root: &Path, folder: &str, name: &str) -> PathBuf {
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.file_name().is_some_and(|n| n == name)
                && dir.file_name().is_some_and(|n| n == folder)
            {
                return path;
            }
        }
    }
    panic!("{name} of {folder} not found under {}", root.display());
}

/// A failure inside the recording's terminal emulator ends keyframe snapshots
/// for that recording with one gap event. Every write still succeeds, and the
/// data stream holds every byte.
#[tokio::test]
async fn a_screen_failure_stops_snapshots_and_keeps_every_byte() {
    let events = crate::approvals::tests::audit_events();
    for fail_on_resize in [false, true] {
        let h = Harness::new(None).await;
        let recorder: TerminalRecorder = h
            .recordings
            .start(&h.session_id, ())
            .await
            .unwrap()
            .unwrap();
        let recording_id = recorder.recording_id().to_string();

        recorder.write_pty_resize(80, 24).await.unwrap();
        recorder
            .write(TerminalRecordingStreamId::Output, b"before\r\n")
            .await
            .unwrap();
        recorder.fail_screen_next_call().await;
        if fail_on_resize {
            recorder.write_pty_resize(100, 30).await.unwrap();
        } else {
            recorder
                .write(TerminalRecordingStreamId::Output, b"during")
                .await
                .unwrap();
        }
        assert!(recorder.screen_failed().await);
        recorder
            .write(TerminalRecordingStreamId::Input, b"typed")
            .await
            .unwrap();
        recorder
            .write(TerminalRecordingStreamId::Error, b"after")
            .await
            .unwrap();
        recorder.write_pty_resize(120, 40).await.unwrap();
        recorder
            .write(TerminalRecordingStreamId::Output, b"end")
            .await
            .unwrap();
        assert!(recorder.screen_failed().await);
        drop(recorder);
        h.wait_for_writers(0).await;

        let gaps = events
            .lock()
            .unwrap()
            .iter()
            .filter(|values| {
                values.get("recording_id") == Some(&recording_id)
                    && values.get("_type").map(String::as_str)
                        == Some("TerminalRecordingSnapshotGap1")
            })
            .count();
        assert_eq!(gaps, 1);

        let recording = h.recording().await;
        let path = find_file(
            &h.root,
            &recording.name,
            RecordingFile::NDJsonData.filename(),
        );
        let items: Vec<TerminalRecordingItem> = std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();

        let mut data = Vec::new();
        let mut resizes = 0;
        let mut snapshots_after_failure = 0;
        let mut snapshots = 0;
        for item in &items {
            match item {
                TerminalRecordingItem::Data {
                    stream, data: d, ..
                } => {
                    data.push((format!("{stream:?}"), d.to_vec()));
                }
                TerminalRecordingItem::PtyResize { .. } => resizes += 1,
                TerminalRecordingItem::Snapshot { .. } => {
                    snapshots += 1;
                    if data.len() > 1 {
                        snapshots_after_failure += 1;
                    }
                }
            }
        }
        let mut expected = vec![("Output".to_owned(), b"before\r\n".to_vec())];
        if !fail_on_resize {
            expected.push(("Output".to_owned(), b"during".to_vec()));
        }
        expected.extend([
            ("Input".to_owned(), b"typed".to_vec()),
            ("Error".to_owned(), b"after".to_vec()),
            ("Output".to_owned(), b"end".to_vec()),
        ]);
        assert_eq!(data, expected);
        assert_eq!(resizes, if fail_on_resize { 3 } else { 2 });
        assert_eq!(snapshots, 1, "only the keyframe before the failure");
        assert_eq!(snapshots_after_failure, 0);
    }
}

/// Recordings encrypted to registered keys. Keys are made inside the tests.
mod encrypted {
    use std::collections::HashSet;

    use warpgate_db_entities::RecordingKey;

    use super::*;
    use crate::recordings::encryption::test_keys::{Identity, identity, stored};
    use crate::recordings::encryption::{EncryptionError, RecordingEncryption, fingerprint};
    use crate::recordings::segments::read::read_archive;

    const WINDOW: usize = 16;

    async fn set_keys(h: &Harness, keys: &[&Identity]) {
        RecordingKey::Entity::delete_many()
            .exec(&h.db)
            .await
            .unwrap();
        for (i, id) in keys.iter().enumerate() {
            stored(id, &format!("key {i}"))
                .into_active_model()
                .insert(&h.db)
                .await
                .unwrap();
        }
    }

    async fn set_encryption(h: &Harness, on: bool) {
        let mut parameters = Parameters::Entity::get(&h.db)
            .await
            .unwrap()
            .into_active_model();
        parameters.recordings_encryption_enable = Set(on);
        parameters.update(&h.db).await.unwrap();
    }

    /// Pseudo-random items, each with a marker, some larger than a 64 KiB
    /// chunk
    fn items(seed: u64, count: usize) -> Vec<Vec<u8>> {
        // xorshift64: enough for test data
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        (0..count)
            .map(|i| {
                let len = if i % 5 == 0 {
                    60_000 + (next() % 80_000) as usize
                } else {
                    (next() % 3_000) as usize
                };
                let mut item = format!("MARKER-{seed}-{i}:").into_bytes();
                item.extend((0..len).map(|_| next() as u8));
                item
            })
            .collect()
    }

    fn files_under(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files = vec![];
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if let Ok(bytes) = std::fs::read(&path) {
                    files.push((path, bytes));
                }
            }
        }
        files
    }

    /// No 16-byte run of `plain` appears in `stored`
    fn assert_none_of(plain: &[u8], stored: &[u8], what: &str) {
        let windows: HashSet<&[u8]> = plain.windows(WINDOW).collect();
        if let Some(at) = stored.windows(WINDOW).position(|w| windows.contains(w)) {
            panic!("plaintext in {what} at byte {at}");
        }
    }

    fn assert_no_plaintext_on_disk(h: &Harness, plain: &[&[u8]]) {
        for (path, bytes) in files_under(&h.root) {
            if path.extension().is_some_and(|e| e == "yaml") {
                continue;
            }
            for plain in plain {
                assert_none_of(plain, &bytes, &path.display().to_string());
            }
        }
    }

    async fn write_all(writer: &RawRecordingWriter, items: &[Vec<u8>]) {
        for item in items {
            writer.write(item).await.unwrap();
        }
    }

    /// Lets the writer tasks catch up with the queue
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    /// Round trip and no plaintext on disk, on local storage and on the S3
    /// scratch and uploaded parts: every file decrypts with either key to
    /// exactly the bytes written, and no 16-byte run of them is ever stored
    #[tokio::test]
    async fn every_file_decrypts_to_what_was_written_and_nothing_else_is_stored() {
        for s3 in [None, Some(FakeS3::default())] {
            let remote = s3.is_some();
            let h = Harness::new(s3).await;
            let (one, two) = (identity(), identity());
            set_keys(&h, &[&one, &two]).await;
            set_encryption(&h, true).await;

            let recording: TwoFiles = h
                .recordings
                .start(&h.session_id, ())
                .await
                .unwrap()
                .unwrap();
            let data = items(1, 80);
            let index = items(2, 15);
            write_all(&recording.data, &data).await;
            write_all(&recording.index, &index).await;
            let (data, index) = (data.concat(), index.concat());

            // During the session, with a segment already closed at the size
            // cap
            settle().await;
            assert_no_plaintext_on_disk(&h, &[&data, &index]);

            let model = h.recording().await;
            let described = RecordingEncryption::parse(model.encryption.as_deref()).unwrap();
            assert_eq!(
                described.fingerprints,
                vec![
                    fingerprint(&one.to_public().to_string()),
                    fingerprint(&two.to_public().to_string())
                ]
            );

            drop(recording);
            h.wait_for_writers(0).await;
            assert!(h.ended().await.is_some());
            assert_no_plaintext_on_disk(&h, &[&data, &index]);

            for (file, plain) in [
                (RecordingFile::NDJsonData, &data),
                (RecordingFile::Index, &index),
            ] {
                let stored = if remote {
                    let s3 = h.s3();
                    let mut parts: Vec<_> = s3
                        .part_bodies
                        .iter()
                        .filter(|(key, _, _)| key.ends_with(file.filename()))
                        .collect();
                    parts.sort_by_key(|(_, n, _)| *n);
                    parts
                        .into_iter()
                        .flat_map(|(_, _, body)| body.clone())
                        .collect()
                } else {
                    std::fs::read(find_file(&h.root, &model.name, file.filename())).unwrap()
                };
                assert_none_of(plain, &stored, "the stored file");
                for id in [&one, &two] {
                    let (decrypted, error) = read_archive(&stored, id);
                    assert_eq!(error, None);
                    assert!(decrypted == *plain, "{} differs", file.filename());
                }
                assert!(read_archive(&stored, &identity()).1.is_some());
            }
        }
    }

    /// The terminal recorder's masked output (base64 inside JSON lines) is
    /// encrypted like any other item
    #[tokio::test]
    async fn a_terminal_recording_keeps_its_text_off_the_disk() {
        let h = Harness::new(None).await;
        let one = identity();
        set_keys(&h, &[&one]).await;
        set_encryption(&h, true).await;
        let recorder: TerminalRecorder = h
            .recordings
            .start(&h.session_id, ())
            .await
            .unwrap()
            .unwrap();
        let text = b"the quick brown fox [MASKED] jumps over the lazy dog\r\n";
        recorder.write_pty_resize(80, 24).await.unwrap();
        for _ in 0..3000 {
            recorder
                .write(TerminalRecordingStreamId::Output, text)
                .await
                .unwrap();
        }
        settle().await;
        let encoded = data_encoding::BASE64.encode(text);
        let check = |what: &str| {
            for (path, bytes) in files_under(&h.root) {
                for needle in [&text[..20], &encoded.as_bytes()[..20], b"\"time\""] {
                    assert!(
                        !bytes.windows(needle.len()).any(|w| w == needle),
                        "{what}: {} holds plaintext",
                        path.display()
                    );
                }
            }
        };
        check("during the session");
        drop(recorder);
        h.wait_for_writers(0).await;
        check("after the end");

        let model = h.recording().await;
        let stored = std::fs::read(find_file(
            &h.root,
            &model.name,
            RecordingFile::NDJsonData.filename(),
        ))
        .unwrap();
        let (plain, error) = read_archive(&stored, &one);
        assert_eq!(error, None);
        let outputs = String::from_utf8(plain)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<TerminalRecordingItem>(line).unwrap())
            .filter(|item| matches!(item, TerminalRecordingItem::Data { .. }))
            .count();
        assert_eq!(outputs, 3000);
    }

    /// With encryption on and no usable key, `start` fails before anything
    /// is created, so the session is refused
    #[tokio::test]
    async fn a_recording_without_a_usable_key_is_refused() {
        let h = Harness::new(None).await;
        set_encryption(&h, true).await;
        let refused = |result: Result<Option<TwoFiles>>| match result {
            Err(Error::Encryption(error)) => error,
            Err(other) => panic!("unexpected error {other}"),
            Ok(_) => panic!("not refused"),
        };

        assert!(matches!(
            refused(h.recordings.start(&h.session_id, ()).await),
            EncryptionError::NoKey
        ));

        let (one, two, three) = (identity(), identity(), identity());
        let mut broken = stored(&one, "broken");
        broken.public_key = broken.public_key.to_uppercase();
        broken.into_active_model().insert(&h.db).await.unwrap();
        assert!(matches!(
            refused(h.recordings.start(&h.session_id, ()).await),
            EncryptionError::InvalidKey
        ));

        set_keys(&h, &[&one, &two, &three]).await;
        assert!(matches!(
            refused(h.recordings.start(&h.session_id, ()).await),
            EncryptionError::TooManyKeys
        ));

        assert!(
            Recording::Entity::find()
                .one(&h.db)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            files_under(&h.root)
                .iter()
                .all(|(path, _)| path.extension().is_some_and(|e| e == "yaml")),
            "a refused recording left files"
        );
    }

    /// The scan is not vacuous: it finds the items of a plain recording
    #[tokio::test]
    #[should_panic(expected = "plaintext in")]
    async fn the_scan_finds_plaintext_when_unencrypted() {
        let h = Harness::new(None).await;
        let recording: TwoFiles = h
            .recordings
            .start(&h.session_id, ())
            .await
            .unwrap()
            .unwrap();
        let data = items(4, 5);
        write_all(&recording.data, &data).await;
        drop(recording);
        h.wait_for_writers(0).await;
        assert_no_plaintext_on_disk(&h, &[&data.concat()]);
    }

    /// With keys registered and encryption off, recordings are plain
    #[tokio::test]
    async fn encryption_off_records_as_before() {
        let h = Harness::new(None).await;
        set_keys(&h, &[&identity()]).await;
        let recording: TwoFiles = h
            .recordings
            .start(&h.session_id, ())
            .await
            .unwrap()
            .unwrap();
        recording.data.write(b"plain\n").await.unwrap();
        drop(recording);
        h.wait_for_writers(0).await;
        let model = h.recording().await;
        assert_eq!(model.encryption, None);
        let stored = std::fs::read(find_file(
            &h.root,
            &model.name,
            RecordingFile::NDJsonData.filename(),
        ))
        .unwrap();
        assert_eq!(stored, b"plain\n");
    }

    /// A sink that cannot take the first entry refuses the recording at start
    #[tokio::test]
    async fn a_sink_that_cannot_be_written_fails_the_start() {
        let h = Harness::new(Some(FakeS3::default())).await;
        let model = Recording::ActiveModel {
            id: Set(Uuid::new_v4()),
            started: Set(OffsetDateTime::now_utc()),
            session_id: Set(h.session_id),
            name: Set("broken".into()),
            kind: Set(RecordingKind::Terminal),
            metadata: Set("{}".into()),
            generation: Set(RECORDING_GENERATION),
            ..Default::default()
        }
        .insert(&h.db)
        .await
        .unwrap();
        let scratch = h.root.join("read-only-scratch");
        std::fs::write(&scratch, b"").unwrap();
        let sink = RecordingSink::Remote {
            // Read-only, so writing to it fails.
            scratch: tokio::fs::File::open(&scratch).await.unwrap(),
            scratch_path: scratch.clone(),
            upload: None,
        };
        let one = identity();
        let protection = encryption::Protection::resolve(true, &[stored(&one, "one")]).unwrap();
        let result = RawRecordingWriter::new(
            sink,
            "data.ndjson",
            None,
            WriterShutdown {
                token: h.recordings.shutdown.clone(),
                tracker: h.recordings.shutdown_tracker.clone(),
            },
            RecordingCompletion::new(h.db.clone(), model.id)
                .register_writer()
                .await,
            &protection,
        )
        .await;
        assert!(result.is_err());
        assert_eq!(std::fs::read(&scratch).unwrap(), b"");
    }

    /// What a service stop does (SIGTERM or SIGINT make `run` call
    /// `SessionRecordings::shutdown`): every open file gets its last segment,
    /// so nothing written before the stop is lost, even the part that was
    /// still held in memory
    #[tokio::test]
    async fn a_graceful_shutdown_finishes_every_file() {
        let h = Harness::new(None).await;
        let one = identity();
        set_keys(&h, &[&one]).await;
        set_encryption(&h, true).await;
        let recording: TwoFiles = h
            .recordings
            .start(&h.session_id, ())
            .await
            .unwrap()
            .unwrap();
        let data = items(3, 12);
        write_all(&recording.data, &data).await;
        recording.index.write(b"short index\n").await.unwrap();
        settle().await;
        let model = h.recording().await;
        let path = |file: RecordingFile| find_file(&h.root, &model.name, file.filename());
        // The index's only segment is open: only the archive's first entry,
        // which holds no data, is on disk yet
        let (held, error) = read_archive(&std::fs::read(path(RecordingFile::Index)).unwrap(), &one);
        assert!(held.is_empty() && error.is_some());

        // The session is still open while the gateway stops
        h.recordings.shutdown().await;

        for (file, plain) in [
            (RecordingFile::NDJsonData, data.concat()),
            (RecordingFile::Index, b"short index\n".to_vec()),
        ] {
            let (decrypted, error) = read_archive(&std::fs::read(path(file)).unwrap(), &one);
            assert_eq!(error, None, "{} not finished", file.filename());
            assert!(decrypted == plain, "{} lost data", file.filename());
        }
        assert!(matches!(
            recording.data.write(b"after").await,
            Err(Error::Closed)
        ));
    }

    /// Each recording keeps the keys it started with; a later one uses the
    /// keys registered then
    #[tokio::test]
    async fn a_key_change_applies_to_recordings_started_later() {
        let h = Harness::new(None).await;
        let (old, new) = (identity(), identity());
        set_keys(&h, &[&old]).await;
        set_encryption(&h, true).await;
        let first: TwoFiles = h
            .recordings
            .start(&h.session_id, ())
            .await
            .unwrap()
            .unwrap();
        set_keys(&h, &[&new]).await;
        let second: TwoFiles = h
            .recordings
            .start(&h.session_id, ())
            .await
            .unwrap()
            .unwrap();
        first.data.write(b"first\n").await.unwrap();
        second.data.write(b"second\n").await.unwrap();
        drop((first, second));
        h.wait_for_writers(0).await;

        let mut seen = 0;
        for model in Recording::Entity::find().all(&h.db).await.unwrap() {
            let described = RecordingEncryption::parse(model.encryption.as_deref()).unwrap();
            let stored = std::fs::read(find_file(
                &h.root,
                &model.name,
                RecordingFile::NDJsonData.filename(),
            ))
            .unwrap();
            let (opens, other) =
                if described.fingerprints == [fingerprint(&old.to_public().to_string())] {
                    (&old, &new)
                } else {
                    (&new, &old)
                };
            let (plain, error) = read_archive(&stored, opens);
            assert_eq!(error, None);
            assert!(plain == b"first\n" || plain == b"second\n");
            assert_eq!(plain == b"first\n", std::ptr::eq(opens, &old));
            assert!(read_archive(&stored, other).1.is_some());
            seen += 1;
        }
        assert_eq!(seen, 2);
    }

    /// Live viewers get the plaintext from memory while only ciphertext is
    /// stored
    #[tokio::test]
    async fn live_chunks_come_from_memory() {
        let h = Harness::new(None).await;
        set_keys(&h, &[&identity()]).await;
        set_encryption(&h, true).await;
        let recording: TwoFiles = h
            .recordings
            .start(&h.session_id, ())
            .await
            .unwrap()
            .unwrap();
        recording.data.write(b"before join\n").await.unwrap();
        let model = h.recording().await;
        let mut live = h.recordings.subscribe_live(&model.id).await.unwrap();
        recording.data.write(b"after join\n").await.unwrap();
        let chunk = live.recv().await.unwrap();
        assert_eq!(&chunk.data[..], b"after join\n");
        assert_eq!(
            chunk.offset,
            (b"before join\n".len() + b"after join\n".len()) as u64
        );
    }
}
