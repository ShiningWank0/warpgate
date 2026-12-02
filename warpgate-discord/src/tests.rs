//! The bot against a local mock of Discord's REST API and Gateway. Nothing
//! here talks to Discord.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use poem::listener::{Acceptor, Listener, TcpListener as PoemListener};
use poem::web::{Data, Json, Path};
use poem::{EndpointExt, Route, handler, patch, post};
use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, EntityTrait, Set};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, mpsc};
use tokio_tungstenite::tungstenite::Message;
use url::Url;
use uuid::Uuid;
use warpgate_common::{Secret, TargetId, UserId};
use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
use warpgate_db_entities::Target::TargetKind;
use warpgate_db_entities::TicketRequest::TicketRequestStatus;
use warpgate_db_entities::{
    AdminRole, DiscordComment, DiscordPost, DiscordUserLink, Target, TicketRequest, User,
    UserAdminRoleAssignment,
};

use crate::{Bot, Settings, http, notify};

type Calls = Arc<Mutex<Vec<(String, String, Value)>>>;

const TOKEN: &str = "test-bot-token";
const CHANNEL: &str = "100";
const APPROVER: &str = "111";
const OUTSIDER: &str = "222";
const REQUESTER: &str = "333";

#[handler]
async fn create_message(
    Path(channel): Path<String>,
    Json(body): Json<Value>,
    calls: Data<&Calls>,
) -> Json<Value> {
    let mut calls = calls.lock().await;
    calls.push(("POST".into(), format!("channels/{channel}/messages"), body));
    Json(json!({"id": format!("{}", 5000 + calls.len())}))
}

#[handler]
async fn edit_message(
    Path((channel, message)): Path<(String, String)>,
    Json(body): Json<Value>,
    calls: Data<&Calls>,
) -> Json<Value> {
    calls.lock().await.push((
        "PATCH".into(),
        format!("channels/{channel}/messages/{message}"),
        body,
    ));
    Json(json!({}))
}

#[handler]
async fn start_thread(
    Path((channel, message)): Path<(String, String)>,
    Json(body): Json<Value>,
    calls: Data<&Calls>,
) -> Json<Value> {
    calls.lock().await.push((
        "POST".into(),
        format!("channels/{channel}/messages/{message}/threads"),
        body,
    ));
    // A thread started from a message has the message's id
    Json(json!({"id": message}))
}

#[handler]
async fn callback(
    Path((id, token)): Path<(String, String)>,
    Json(body): Json<Value>,
    calls: Data<&Calls>,
) -> poem::http::StatusCode {
    calls.lock().await.push((
        "POST".into(),
        format!("interactions/{id}/{token}/callback"),
        body,
    ));
    poem::http::StatusCode::NO_CONTENT
}

#[handler]
async fn followup(
    Path((app, token)): Path<(String, String)>,
    Json(body): Json<Value>,
    calls: Data<&Calls>,
) -> Json<Value> {
    calls
        .lock()
        .await
        .push(("POST".into(), format!("webhooks/{app}/{token}"), body));
    Json(json!({"id": "1"}))
}

async fn mock_rest() -> (Url, Calls) {
    let calls: Calls = Arc::default();
    let acceptor = PoemListener::bind("127.0.0.1:0")
        .into_acceptor()
        .await
        .unwrap();
    let addr = acceptor.local_addr()[0].as_socket_addr().copied().unwrap();
    let app = Route::new()
        .at("/api/v10/channels/:c/messages", post(create_message))
        .at("/api/v10/channels/:c/messages/:m", patch(edit_message))
        .at(
            "/api/v10/channels/:c/messages/:m/threads",
            post(start_thread),
        )
        .at("/api/v10/interactions/:i/:t/callback", post(callback))
        .at("/api/v10/webhooks/:a/:t", post(followup))
        .data(calls.clone());
    tokio::spawn(poem::Server::new_with_acceptor(acceptor).run(app));
    (
        Url::parse(&format!("http://{addr}/api/v10/")).unwrap(),
        calls,
    )
}

/// A Gateway that says Hello, checks Identify, sends READY and then whatever
/// the test pushes. Returns the URL, the Identify payload it got and the
/// sender for events.
async fn mock_gateway() -> (String, Arc<Mutex<Option<Value>>>, mpsc::Sender<Value>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let identify = Arc::new(Mutex::new(None));
    let (tx, mut rx) = mpsc::channel::<Value>(16);
    let seen = identify.clone();
    let resume_url = url.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        ws.send(Message::text(
            json!({"op": 10, "d": {"heartbeat_interval": 45000}}).to_string(),
        ))
        .await
        .unwrap();
        let mut seq = 0;
        loop {
            tokio::select! {
                message = ws.next() => {
                    let Some(Ok(Message::Text(text))) = message else { return };
                    let value: Value = serde_json::from_str(&text).unwrap();
                    match value["op"].as_u64() {
                        Some(2) => {
                            *seen.lock().await = Some(value["d"].clone());
                            seq += 1;
                            ws.send(Message::text(json!({
                                "op": 0, "s": seq, "t": "READY",
                                "d": {"session_id": "s1", "resume_gateway_url": resume_url, "user": {"id": "999"}}
                            }).to_string())).await.unwrap();
                        }
                        Some(1) => {
                            ws.send(Message::text(json!({"op": 11}).to_string())).await.unwrap();
                        }
                        _ => {}
                    }
                }
                event = rx.recv() => {
                    let Some(event) = event else { return };
                    seq += 1;
                    let mut event = event;
                    event["s"] = json!(seq);
                    ws.send(Message::text(event.to_string())).await.unwrap();
                }
            }
        }
    });
    (url, identify, tx)
}

async fn db() -> DatabaseConnection {
    set_config_migration_values(ConfigMigrationValues::default());
    let db = Database::connect("sqlite::memory:").await.unwrap();
    warpgate_db_migrations::migrate_database(&db).await.unwrap();
    db
}

async fn user(db: &DatabaseConnection, name: &str, is_agent: bool) -> UserId {
    let id = UserId(Uuid::new_v4());
    User::ActiveModel {
        id: Set(id),
        username: Set(name.into()),
        description: Set(String::new()),
        credential_policy: Set(Value::Null),
        rate_limit_bytes_per_second: Set(None),
        ldap_server_id: Set(None),
        ldap_object_uuid: Set(None),
        allowed_ip_ranges: Set(Value::Null),
        provider: Set(None),
        is_agent: Set(is_agent),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

async fn grant_request_management(db: &DatabaseConnection, user_id: UserId) {
    let role = Uuid::new_v4();
    AdminRole::ActiveModel {
        id: Set(role),
        name: Set(format!("deciders-{role}")),
        description: Set(String::new()),
        builtin: Set(false),
        targets_create: Set(false),
        targets_edit: Set(false),
        targets_delete: Set(false),
        users_create: Set(false),
        users_edit: Set(false),
        users_delete: Set(false),
        access_roles_create: Set(false),
        access_roles_edit: Set(false),
        access_roles_delete: Set(false),
        access_roles_assign: Set(false),
        sessions_view: Set(false),
        sessions_terminate: Set(false),
        approve_sessions: Set(false),
        recordings_view: Set(false),
        tickets_create: Set(false),
        tickets_delete: Set(false),
        config_edit: Set(false),
        admin_roles_manage: Set(false),
        ticket_requests_manage: Set(true),
    }
    .insert(db)
    .await
    .unwrap();
    UserAdminRoleAssignment::ActiveModel {
        user_id: Set(user_id),
        admin_role_id: Set(role),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn link(db: &DatabaseConnection, discord: &str, user_id: UserId) {
    DiscordUserLink::ActiveModel {
        id: Set(Uuid::new_v4()),
        discord_user_id: Set(discord.into()),
        user_id: Set(user_id),
        created: Set(OffsetDateTime::now_utc()),
        created_by_user_id: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn target(db: &DatabaseConnection, name: &str) -> TargetId {
    target_with(db, name, false).await
}

async fn target_with(db: &DatabaseConnection, name: &str, role_holders_only: bool) -> TargetId {
    let id = TargetId(Uuid::new_v4());
    Target::ActiveModel {
        id: Set(id),
        name: Set(name.into()),
        description: Set(String::new()),
        kind: Set(TargetKind::Ssh),
        options: Set(json!({})),
        rate_limit_bytes_per_second: Set(None),
        group_id: Set(None),
        ticket_max_duration_seconds: Set(None),
        ticket_requests_disabled: Set(false),
        ticket_require_approval: Set(true),
        ticket_max_uses: Set(None),
        require_approval: Set(false),
        provider: Set(None),
        ticket_requests_role_holders_only: Set(role_holders_only),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

async fn request(
    db: &DatabaseConnection,
    user_id: UserId,
    target_id: TargetId,
    seconds: i64,
    permanent: bool,
) -> Uuid {
    let id = Uuid::new_v4();
    TicketRequest::ActiveModel {
        id: Set(id),
        user_id: Set(user_id),
        target_id: Set(target_id),
        requested_duration_seconds: Set((!permanent).then_some(seconds)),
        permanent: Set(permanent),
        description: Set("check disk @everyone **now** https://example.invalid".into()),
        status: Set(TicketRequestStatus::Pending),
        resolved_by_user_id: Set(None),
        ticket_id: Set(None),
        created: Set(OffsetDateTime::now_utc()),
        resolved_at: Set(None),
        deny_reason: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

fn settings() -> Settings {
    Settings {
        approvals_channel: Some(CHANNEL.into()),
        alerts_channel: None,
        periodic_checks_channel: None,
        vulnerabilities_channel: None,
        work_logs_channel: None,
        chat_targets: HashSet::from(["db-replica".to_string(), "db-limited".to_string()]),
        chat_max_duration_seconds: 3600,
        alert_events: HashSet::new(),
        record_thread_comments: true,
        admin_url: Some("https://gateway.example.invalid/@warpgate/admin".into()),
    }
}

fn press(interaction: &str, presser: &str, action: &str, request_id: Uuid) -> Value {
    json!({
        "op": 0, "t": "INTERACTION_CREATE",
        "d": {
            "id": interaction,
            "application_id": "777",
            "type": 3,
            "token": format!("tok{interaction}"),
            "member": {"user": {"id": presser}},
            "data": {"custom_id": format!("wg:{action}:{request_id}"), "component_type": 2},
            "message": {"id": "1", "channel_id": CHANNEL},
        }
    })
}

async fn followup_text(calls: &Calls, interaction: &str) -> String {
    for _ in 0..100 {
        if let Some((_, _, body)) = calls
            .lock()
            .await
            .iter()
            .find(|(_, path, _)| path == &format!("webhooks/777/tok{interaction}"))
        {
            return body["content"].as_str().unwrap().to_string();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no answer to interaction {interaction}");
}

#[tokio::test]
async fn notifications_buttons_and_comments_against_a_mock_discord() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let bot = Arc::new(Bot {
        db: db.clone(),
        http: http::DiscordHttp::new(Secret::new(TOKEN.into()), rest).unwrap(),
        settings: settings(),
        bot_user_id: RwLock::new(None),
    });

    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, APPROVER, approver).await;
    let human = user(&db, "bob", false).await;
    grant_request_management(&db, human).await;
    link(&db, REQUESTER, human).await;
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    let unlisted = target(&db, "prod-db").await;
    let limited = target_with(&db, "db-limited", true).await;

    // Positions start now: nothing from before is posted
    notify::scan(&bot).await.unwrap();
    let eligible = request(&db, agent, listed, 600, false).await;
    let too_long = request(&db, agent, listed, 7200, false).await;
    let elsewhere = request(&db, agent, unlisted, 600, false).await;
    let own = request(&db, human, listed, 600, false).await;
    let holders_only = request(&db, agent, limited, 600, false).await;
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();

    let posted: Vec<Value> = calls
        .lock()
        .await
        .iter()
        .filter(|(m, p, _)| m == "POST" && p == "channels/100/messages")
        .map(|(_, _, b)| b.clone())
        .collect();
    assert_eq!(posted.len(), 5);
    for body in &posted {
        assert_eq!(body["allowed_mentions"], json!({"parse": []}));
        let content = body["content"].as_str().unwrap();
        assert!(!content.contains("@everyone"), "{content}");
        assert!(!content.contains("**now**"), "{content}");
        assert!(!content.contains("https://example.invalid"), "{content}");
    }
    let with_buttons: Vec<&Value> = posted
        .iter()
        .filter(|b| b.get("components").is_some())
        .collect();
    // The eligible one and the human's own request (anyone else linked may decide it)
    assert_eq!(with_buttons.len(), 2);
    for (id, reason) in [
        (too_long, "over the chat approval limit"),
        (elsewhere, "not enabled for chat approval"),
        (holders_only, "limited to role holders"),
    ] {
        let body = posted
            .iter()
            .find(|b| b["content"].as_str().unwrap().contains(&id.to_string()))
            .unwrap();
        assert!(body.get("components").is_none());
        assert!(body["content"].as_str().unwrap().contains(reason));
    }
    // A thread under each request, and a record of what was posted
    assert_eq!(DiscordPost::Entity::find().all(&db).await.unwrap().len(), 5);
    let threads = calls
        .lock()
        .await
        .iter()
        .filter(|(_, p, _)| p.ends_with("/threads"))
        .count();
    assert_eq!(threads, 5);
    // Posting again does nothing
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
    assert_eq!(DiscordPost::Entity::find().all(&db).await.unwrap().len(), 5);

    let (gateway_url, identify, events) = mock_gateway().await;
    crate::start(bot.clone(), Secret::new(TOKEN.into()), Some(gateway_url));
    for _ in 0..100 {
        if bot.bot_user_id.read().await.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let identify = identify.lock().await.clone().unwrap();
    assert_eq!(identify["token"], TOKEN);
    assert_eq!(
        identify["intents"].as_u64().unwrap(),
        (1 << 0) | (1 << 9) | (1 << 15)
    );

    // Not linked: refused, nothing changes
    events
        .send(press("9001", OUTSIDER, "approve", eligible))
        .await
        .unwrap();
    assert!(followup_text(&calls, "9001").await.contains("not linked"));
    // The requester's own linked account cannot decide its own request
    events
        .send(press("9002", REQUESTER, "approve", own))
        .await
        .unwrap();
    assert!(
        followup_text(&calls, "9002")
            .await
            .contains("your own request")
    );
    // Not eligible for chat at all
    events
        .send(press("9003", APPROVER, "approve", too_long))
        .await
        .unwrap();
    assert!(
        followup_text(&calls, "9003")
            .await
            .contains("over the chat approval limit")
    );
    events
        .send(press("9004", APPROVER, "approve", elsewhere))
        .await
        .unwrap();
    assert!(followup_text(&calls, "9004").await.contains("not enabled"));
    events
        .send(press("9007", APPROVER, "approve", holders_only))
        .await
        .unwrap();
    assert!(
        followup_text(&calls, "9007")
            .await
            .contains("limited to role holders")
    );

    // Two presses at once decide the request once
    events
        .send(press("9005", APPROVER, "approve", eligible))
        .await
        .unwrap();
    events
        .send(press("9006", APPROVER, "deny", eligible))
        .await
        .unwrap();
    let answers = [
        followup_text(&calls, "9005").await,
        followup_text(&calls, "9006").await,
    ];
    let decided = answers
        .iter()
        .filter(|a| a.starts_with("Approved") || a.starts_with("Denied"))
        .count();
    assert_eq!(decided, 1, "{answers:?}");
    let stored = TicketRequest::Entity::find_by_id(eligible)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(stored.status, TicketRequestStatus::Pending);
    assert_eq!(stored.resolved_by_user_id, Some(approver));
    // Every press was acknowledged within Discord's deadline with a deferred update
    let callbacks = calls
        .lock()
        .await
        .iter()
        .filter(|(_, p, _)| p.ends_with("/callback"))
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(callbacks.len(), 7);
    assert!(callbacks.iter().all(|(_, _, b)| b["type"] == 6));
    for id in [too_long, elsewhere, own, holders_only] {
        let r = TicketRequest::Entity::find_by_id(id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.status, TicketRequestStatus::Pending);
    }

    // Comments in a request's thread are kept; the bot's own and other channels are not
    let thread = DiscordPost::Entity::find()
        .all(&db)
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.ref_id == eligible.to_string())
        .unwrap()
        .thread_id
        .unwrap();
    for (id, channel, author, bot_flag) in [
        ("8001", thread.as_str(), APPROVER, false),
        ("8002", thread.as_str(), "999", false),
        ("8003", thread.as_str(), "444", true),
        ("8004", "424242", APPROVER, false),
    ] {
        events
            .send(json!({
                "op": 0, "t": "MESSAGE_CREATE",
                "d": {"id": id, "channel_id": channel, "author": {"id": author, "bot": bot_flag},
                      "content": "looked at it\u{0}, fine", "timestamp": "2026-12-01T10:00:00+00:00"}
            }))
            .await
            .unwrap();
    }
    let mut comments = vec![];
    for _ in 0..100 {
        comments = DiscordComment::Entity::find().all(&db).await.unwrap();
        if !comments.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let comments = DiscordComment::Entity::find().all(&db).await.unwrap();
    assert_eq!(comments.len(), 1, "{comments:?}");
    assert_eq!(comments[0].content, "looked at it, fine");
    assert_eq!(comments[0].author_user_id, Some(approver));
    assert_eq!(comments[0].ref_id, eligible.to_string());

    // The decision is posted and the request's buttons removed
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
    let calls = calls.lock().await;
    assert!(
        calls
            .iter()
            .any(|(m, _, b)| m == "PATCH" && b["components"] == json!([]))
    );
    assert!(calls.iter().any(|(_, _, b)| {
        b["content"]
            .as_str()
            .is_some_and(|c| c.contains("Decided by alice"))
    }));
    // The bot token never appears in anything sent as content
    assert!(calls.iter().all(|(_, _, b)| !b.to_string().contains(TOKEN)));
}

#[test]
fn settings_are_checked() {
    let mut config = warpgate_common::DiscordConfig::default();
    assert!(!config.enabled);
    assert!(config.chat_approval.targets.is_empty());
    assert!(
        config
            .alert_events
            .iter()
            .any(|e| e == "AgentRequestRefused1")
    );
    let s = Settings::from_config(&config, Some("gw.example.invalid")).unwrap();
    assert_eq!(
        s.admin_url.as_deref(),
        Some("https://gw.example.invalid/@warpgate/admin")
    );
    assert_eq!(s.intents(), 1);
    config.channels.approvals = Some("general".into());
    assert!(Settings::from_config(&config, None).is_err());
    config.channels.approvals = Some("123".into());
    config.admin_url = Some("http://insecure.example.invalid".into());
    assert!(Settings::from_config(&config, None).is_err());
    config.admin_url = None;
    config.chat_approval.max_duration = Duration::from_secs(8 * 24 * 3600);
    assert!(Settings::from_config(&config, None).is_err());
}
