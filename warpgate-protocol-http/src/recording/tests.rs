use std::path::{Path, PathBuf};

use futures::StreamExt;
use http::Method;
use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, EntityTrait, IntoActiveModel};
use uuid::Uuid;
use warpgate_common::http_capture::MAX_CAPTURED_BODY;
use warpgate_common::{GlobalParams, NodeId, TargetId, UserSessionId};
use warpgate_db_entities::Parameters::{self, ConfigMigrationValues, set_config_migration_values};
use warpgate_db_entities::{MaskedSecret, MaskedSecretValue, Recording};
use warpgate_db_migrations::migrate_database;

use super::*;

fn request(method: Method, uri: &'static str, headers: &[(&'static str, &'static str)]) -> Request {
    let mut builder = Request::builder().method(method).uri(Uri::from_static(uri));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.finish()
}

#[test]
fn the_ticket_in_the_query_is_not_recorded() {
    assert_eq!(recorded_path(&Uri::from_static("/a/b")), "/a/b");
    assert_eq!(
        recorded_path(&Uri::from_static(
            "/a?q=1&warpgate-ticket=secret-ticket&r=%20x"
        )),
        "/a?q=1&warpgate-ticket=[MASKED]&r=%20x"
    );
    assert_eq!(
        recorded_path(&Uri::from_static("/?warpgate%2Dticket=secret-ticket")),
        "/?warpgate%2Dticket=[MASKED]"
    );
    assert_eq!(
        recorded_path(&Uri::from_static("/?warpgate-target=app&flag")),
        "/?warpgate-target=app&flag"
    );
}

#[test]
fn credential_headers_are_recorded_by_name_only() {
    let req = request(
        Method::GET,
        "/",
        &[
            ("cookie", "session=abc"),
            ("authorization", "Basic dXNlcjpwYXNz"),
            ("x-warpgate-ticket", "secret-ticket"),
            ("accept", "text/html"),
            ("x-custom", "one"),
            ("x-custom", "two"),
        ],
    );
    let headers = recorded_headers(req.headers());
    let header = |name: &str, value: Option<&str>| RecordedHeader {
        name: name.into(),
        value: value.map(Into::into),
    };
    assert_eq!(
        headers,
        [
            header("cookie", None),
            header("authorization", None),
            header("x-warpgate-ticket", None),
            header("accept", Some("text/html")),
            header("x-custom", Some("one")),
            header("x-custom", Some("two")),
        ]
    );
}

#[test]
fn a_body_is_text_or_base64_and_a_long_one_is_cut() {
    let mut capture = BodyCapture::new();
    capture.push(b"a=1&b=2");
    assert_eq!(
        recorded_body(&capture, true),
        RecordedBody {
            text: Some("a=1&b=2".into()),
            base64: None,
            truncated: false,
            length: 7,
        }
    );

    let mut capture = BodyCapture::new();
    capture.push(b"\x89PNG\r\n\x1a\n");
    let body = recorded_body(&capture, true);
    assert_eq!(body.text, None);
    assert_eq!(body.base64.as_deref(), Some("iVBORw0KGgo="));

    let mut capture = BodyCapture::new();
    let long = "あ".repeat(30_000);
    capture.push(long.as_bytes());
    let body = recorded_body(&capture, true);
    assert!(body.truncated);
    assert_eq!(body.length, long.len() as u64);
    // Cut inside a character: the text keeps the whole characters before it
    let text = body.text.unwrap();
    assert_eq!(text.len(), MAX_CAPTURED_BODY / 3 * 3);
    assert!(text.chars().all(|c| c == 'あ'));
}

#[test]
fn a_line_has_its_fields() {
    let item = HttpRecordingItem {
        timestamp: OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
        method: "POST".into(),
        path: "/login?next=%2F".into(),
        request_headers: vec![
            RecordedHeader {
                name: "cookie".into(),
                value: None,
            },
            RecordedHeader {
                name: "content-type".into(),
                value: Some("application/x-www-form-urlencoded".into()),
            },
        ],
        request_body: Some(RecordedBody {
            text: Some("user=me".into()),
            base64: None,
            truncated: false,
            length: 7,
        }),
        response_status: Some(302),
        response_content_type: Some("text/html".into()),
        response_length: Some(0),
    };
    let line = serde_json::to_value(&item).unwrap();
    assert_eq!(
        line,
        serde_json::json!({
            "timestamp": "2023-11-14T22:13:20Z",
            "method": "POST",
            "path": "/login?next=%2F",
            "request_headers": [
                {"name": "cookie"},
                {"name": "content-type", "value": "application/x-www-form-urlencoded"},
            ],
            "request_body": {"text": "user=me", "truncated": false, "length": 7},
            "response_status": 302,
            "response_content_type": "text/html",
            "response_length": 0,
        })
    );
    let read: HttpRecordingItem = serde_json::from_value(line).unwrap();
    assert_eq!(read, item);
}

const NODE_ID: NodeId = NodeId(Uuid::from_u128(7));

struct Harness {
    db: DatabaseConnection,
    recordings: SessionRecordings,
    root: PathBuf,
    target: Arc<TargetRecording>,
}

impl Harness {
    async fn new(encrypted: bool) -> Self {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let root = std::env::temp_dir().join(format!("wg-http-recording-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();

        let mut parameters = Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        parameters.recordings_enable = Set(true);
        parameters.recordings_encryption_enable = Set(encrypted);
        parameters.update(&db).await.unwrap();

        let params = GlobalParams::new(root.join("warpgate.yaml"), false).unwrap();
        let recordings = SessionRecordings::new(db.clone(), &params, NODE_ID);

        let session_id = TargetSessionId(Uuid::new_v4());
        warpgate_db_entities::TargetSession::ActiveModel {
            id: Set(session_id),
            user_session_id: Set(UserSessionId(Uuid::new_v4())),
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
            target: Arc::new(TargetRecording::new(session_id)),
        }
    }

    async fn recording_rows(&self) -> Vec<Recording::Model> {
        Recording::Entity::find().all(&self.db).await.unwrap()
    }

    /// The harness without its target recording, whose writer then closes
    /// once its last line is written
    fn ended(self) -> Self {
        Self {
            target: Arc::new(TargetRecording::new(TargetSessionId(Uuid::new_v4()))),
            ..self
        }
    }

    /// The lines of the recording's `data.ndjson`, once it has ended
    async fn lines(&self) -> Vec<serde_json::Value> {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if self
                    .recording_rows()
                    .await
                    .iter()
                    .all(|r| r.ended.is_some())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let file = find(&self.root, "data.ndjson").unwrap();
        std::fs::read_to_string(file)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

fn find(dir: &Path, name: &str) -> Option<PathBuf> {
    for entry in std::fs::read_dir(dir).ok()? {
        let path = entry.ok()?.path();
        if path.is_dir() {
            if let Some(found) = find(&path, name) {
                return Some(found);
            }
        } else if path.file_name().is_some_and(|n| n == name) {
            return Some(path);
        }
    }
    None
}

#[tokio::test]
async fn a_request_is_refused_when_its_encrypted_recording_cannot_start() {
    // Encryption on, and no key registered
    let harness = Harness::new(true).await;
    let req = request(Method::GET, "/", &[]);
    let error = harness
        .target
        .begin(&req, false, &harness.recordings, &CaptureSlots::new(4, 4))
        .await
        .err()
        .unwrap();
    assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    // Tried again on the next request, and refused again
    let error = harness
        .target
        .begin(&req, false, &harness.recordings, &CaptureSlots::new(4, 4))
        .await
        .err()
        .unwrap();
    assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(harness.recording_rows().await.is_empty());
}

#[tokio::test]
async fn a_request_with_a_body_is_refused_while_every_body_slot_is_taken() {
    let harness = Harness::new(false).await;
    let slots = CaptureSlots::new(4, 1);
    let req = request(Method::POST, "/upload", &[("content-length", "3")]);

    let first = harness
        .target
        .begin(&req, true, &harness.recordings, &slots)
        .await
        .unwrap()
        .unwrap();
    let error = harness
        .target
        .begin(&req, true, &harness.recordings, &slots)
        .await
        .err()
        .unwrap();
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    // A request without a body needs no body slot
    let without_body = harness
        .target
        .begin(
            &request(Method::GET, "/", &[]),
            false,
            &harness.recordings,
            &slots,
        )
        .await
        .unwrap()
        .unwrap();
    ResponseRecord::new(Some(without_body)).respond(None).await;

    // The slot is free again once the first request's line is written
    let body = RecordedBodyStream::new(
        futures::stream::iter([Ok::<_, std::io::Error>(b"abc".to_vec())]),
        first.clone(),
    );
    let _: Vec<_> = body.collect().await;
    ResponseRecord::new(Some(first))
        .respond(Some(ResponseHead::of(StatusCode::OK, &HeaderMap::new())))
        .await;
    let again = harness
        .target
        .begin(&req, true, &harness.recordings, &slots)
        .await
        .unwrap();
    assert!(again.is_some());
}

#[tokio::test]
async fn a_request_is_refused_while_every_line_slot_is_taken() {
    let harness = Harness::new(false).await;
    let slots = CaptureSlots::new(1, 4);
    let get = request(Method::GET, "/", &[]);

    let first = harness
        .target
        .begin(&get, false, &harness.recordings, &slots)
        .await
        .unwrap()
        .unwrap();
    for (req, has_body) in [
        (request(Method::GET, "/", &[]), false),
        (
            request(Method::POST, "/upload", &[("content-length", "3")]),
            true,
        ),
    ] {
        let error = harness
            .target
            .begin(&req, has_body, &harness.recordings, &slots)
            .await
            .err()
            .unwrap();
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    // The slot is free again once the first request's line is written
    ResponseRecord::new(Some(first)).respond(None).await;
    let again = harness
        .target
        .begin(&get, false, &harness.recordings, &slots)
        .await
        .unwrap();
    assert!(again.is_some());
}

#[tokio::test]
async fn a_dropped_request_is_recorded_while_every_body_slot_is_taken() {
    let harness = Harness::new(false).await;
    let slots = CaptureSlots::new(4, 1);

    let with_body = harness
        .target
        .begin(
            &request(Method::POST, "/upload", &[("content-length", "3")]),
            true,
            &harness.recordings,
            &slots,
        )
        .await
        .unwrap()
        .unwrap();
    // Sent to the target, then the client went away before the response
    let dropped = harness
        .target
        .begin(
            &request(Method::GET, "/dropped", &[]),
            false,
            &harness.recordings,
            &slots,
        )
        .await
        .unwrap();
    drop(ResponseRecord::new(dropped));
    drop(with_body);

    let lines = harness.ended().lines().await;
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["path"], "/dropped");
    assert!(lines[0]["response_status"].is_null());
}

#[tokio::test]
async fn requests_are_recorded_one_line_each() {
    let harness = Harness::new(false).await;
    let slots = CaptureSlots::new(4, 4);

    // A form post: the body passes in two chunks, then the response comes
    let req = request(
        Method::POST,
        "/login?warpgate-ticket=secret-ticket",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", "17"),
            ("cookie", "app=1"),
        ],
    );
    let exchange = harness
        .target
        .begin(&req, true, &harness.recordings, &slots)
        .await
        .unwrap()
        .unwrap();
    let body = RecordedBodyStream::new(
        futures::stream::iter([
            Ok::<_, std::io::Error>(b"user=me&".to_vec()),
            Ok(b"pass=word".to_vec()),
        ]),
        exchange.clone(),
    );
    let forwarded: Vec<_> = body.map(Result::unwrap).collect().await;
    assert_eq!(forwarded.concat(), b"user=me&pass=word");
    let mut headers = HeaderMap::new();
    headers.insert(http::header::CONTENT_TYPE, "text/html".parse().unwrap());
    headers.insert(http::header::CONTENT_LENGTH, "12".parse().unwrap());
    ResponseRecord::new(Some(exchange))
        .respond(Some(ResponseHead::of(StatusCode::FOUND, &headers)))
        .await;

    // A request that got no response, recorded when its record is dropped
    let exchange = harness
        .target
        .begin(
            &request(Method::GET, "/gone", &[]),
            false,
            &harness.recordings,
            &slots,
        )
        .await
        .unwrap();
    drop(ResponseRecord::new(exchange));

    // The response comes before the body has ended: the line waits for it
    let exchange = harness
        .target
        .begin(
            &request(Method::PUT, "/file", &[("transfer-encoding", "chunked")]),
            true,
            &harness.recordings,
            &slots,
        )
        .await
        .unwrap()
        .unwrap();
    let mut body = RecordedBodyStream::new(
        futures::stream::iter([Ok::<_, std::io::Error>(vec![0xff, 0x00]), Ok(vec![0x01])]),
        exchange.clone(),
    );
    assert!(body.next().await.is_some());
    ResponseRecord::new(Some(exchange))
        .respond(Some(ResponseHead::of(
            StatusCode::CREATED,
            &HeaderMap::new(),
        )))
        .await;
    assert!(body.next().await.is_some());
    assert!(body.next().await.is_none());
    drop(body);

    // The writer closes with the last reference
    let Harness {
        db,
        recordings,
        root,
        target,
    } = harness;
    drop(target);
    let harness = Harness {
        db,
        recordings,
        root,
        target: Arc::new(TargetRecording::new(TargetSessionId(Uuid::new_v4()))),
    };
    let mut lines = harness.lines().await;
    assert_eq!(lines.len(), 3);
    for line in &mut lines {
        assert!(line.as_object_mut().unwrap().remove("timestamp").is_some());
    }
    lines.sort_by_key(|line| line["path"].as_str().unwrap().to_owned());
    assert_eq!(
        lines,
        [
            serde_json::json!({
                "method": "PUT",
                "path": "/file",
                "request_headers": [{"name": "transfer-encoding", "value": "chunked"}],
                "request_body": {"base64": "/wAB", "truncated": false, "length": 3},
                "response_status": 201,
                "response_content_type": null,
                "response_length": null,
            }),
            serde_json::json!({
                "method": "GET",
                "path": "/gone",
                "request_headers": [],
                "request_body": null,
                "response_status": null,
                "response_content_type": null,
                "response_length": null,
            }),
            serde_json::json!({
                "method": "POST",
                "path": "/login?warpgate-ticket=[MASKED]",
                "request_headers": [
                    {"name": "content-type", "value": "application/x-www-form-urlencoded"},
                    {"name": "content-length", "value": "17"},
                    {"name": "cookie"},
                ],
                "request_body": {"text": "user=me&pass=word", "truncated": false, "length": 17},
                "response_status": 302,
                "response_content_type": "text/html",
                "response_length": 12,
            }),
        ]
    );
    let rows = harness.recording_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, RecordingKind::Http);
}

/// The only test here that loads registered secret values: the registry is
/// shared by the whole process
#[tokio::test]
async fn registered_values_are_masked_as_sent_in_urls_and_json() {
    const VALUE: &str = "Http rec/secret\"1";
    let harness = Harness::new(false).await;
    let now = OffsetDateTime::now_utc();
    let secret = MaskedSecret::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set("http-rec-test".into()),
        replacement: Set(None),
        created: Set(now),
        updated: Set(now),
    }
    .insert(&harness.db)
    .await
    .unwrap();
    MaskedSecretValue::ActiveModel {
        id: Set(Uuid::new_v4()),
        secret_id: Set(secret.id),
        value: Set(VALUE.into()),
        created: Set(now),
    }
    .insert(&harness.db)
    .await
    .unwrap();
    secret_masking::reload(&harness.db).await.unwrap();

    // In the query, as encodeURIComponent writes it
    assert_eq!(
        recorded_path(&Uri::from_static("/s?q=Http%20rec%2Fsecret%221&x=1")),
        "/s?q=[HTTP-REC-TEST]&x=1"
    );
    // In a header
    let req = request(Method::GET, "/", &[("x-token", "Http rec/secret\"1")]);
    assert_eq!(
        recorded_headers(req.headers())[0].value.as_deref(),
        Some("[HTTP-REC-TEST]")
    );
    // In a form body and in a JSON body
    let mut capture = BodyCapture::new();
    capture.push(b"user=me&pass=Http+rec%2Fsecret%221");
    assert_eq!(
        recorded_body(&capture, true).text.as_deref(),
        Some("user=me&pass=[HTTP-REC-TEST]")
    );
    let mut capture = BodyCapture::new();
    capture.push(br#"{"password":"Http rec/secret\"1"}"#);
    assert_eq!(
        recorded_body(&capture, true).text.as_deref(),
        Some(r#"{"password":"[HTTP-REC-TEST]"}"#)
    );
    // A body cut off inside the value leaves out the start of the value
    let mut capture = BodyCapture::with_limit(15);
    capture.push(b"pass=Http rec/secret");
    let body = recorded_body(&capture, true);
    assert!(body.truncated);
    assert_eq!(body.text.as_deref(), Some("pass="));
}
