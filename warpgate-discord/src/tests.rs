//! The bot against a local mock of Discord's REST API and Gateway. Nothing
//! here talks to Discord.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use poem::listener::{Acceptor, Listener, TcpListener as PoemListener};
use poem::web::{Data, Json, Path};
use poem::{EndpointExt, Route, get, handler, patch, post};
use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, EntityTrait, Set};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, mpsc};
use tokio_tungstenite::tungstenite::Message;
use url::Url;
use uuid::Uuid;
use warpgate_common::{
    ChatLanguage, DiscordConfig, RoleId, Secret, UserId, WarpgateConfig, WarpgateConfigStore,
};
use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
use warpgate_db_entities::TicketRequest::TicketRequestStatus;
use warpgate_db_entities::{
    AdminRole, AgentReport, ChatIntegrationSettings, DiscordComment, DiscordOutbox, DiscordPost,
    DiscordUserLink, LogEntry, RequestableRole, Role, TicketRequest, User, UserAdminRoleAssignment,
};

use crate::net::{Net, ProxyAddr, TestNet};
use crate::{Bot, Settings, http, notify};

type Calls = Arc<Mutex<Vec<(String, String, Value)>>>;

const TOKEN: &str = "test-bot-token";
const CHANNEL: &str = "100";
const APPROVER: &str = "111";
const OUTSIDER: &str = "222";
const REQUESTER: &str = "333";
const BYSTANDER: &str = "555";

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

/// The Gateway URL Discord hands out, as the real one looks
#[handler]
async fn gateway_bot() -> Json<Value> {
    Json(json!({"url": format!("wss://{GATEWAY_HOST}"), "shards": 1}))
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
        .at("/api/v10/gateway/bot", get(gateway_bot))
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
    let (url, identify, tx, _) = mock_gateway_resuming_at(None).await;
    (url, identify, tx)
}

/// [`mock_gateway`] that hands out `resume_url` in READY (its own URL when
/// `None`) and also returns the Resume payloads it got.
async fn mock_gateway_resuming_at(
    resume_url: Option<String>,
) -> (
    String,
    Arc<Mutex<Option<Value>>>,
    mpsc::Sender<Value>,
    Arc<Mutex<Vec<Value>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let identify = Arc::new(Mutex::new(None));
    let resumes = Arc::new(Mutex::new(vec![]));
    let (tx, mut rx) = mpsc::channel::<Value>(16);
    let seen = identify.clone();
    let resumed = resumes.clone();
    let resume_url = resume_url.unwrap_or_else(|| url.clone());
    tokio::spawn(async move {
        // One connection at a time; when it closes, the next is accepted
        loop {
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
                        let Some(Ok(Message::Text(text))) = message else { break };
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
                            Some(6) => resumed.lock().await.push(value["d"].clone()),
                            _ => {}
                        }
                    }
                    event = rx.recv() => {
                        let Some(event) = event else { return };
                        seq += 1;
                        let mut event = event;
                        event["s"] = json!(seq);
                        if ws.send(Message::text(event.to_string())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });
    (url, identify, tx, resumes)
}

async fn db() -> DatabaseConnection {
    set_config_migration_values(ConfigMigrationValues::default());
    let db = Database::connect("sqlite::memory:").await.unwrap();
    warpgate_db_migrations::migrate_database(&db).await.unwrap();
    db
}

async fn set_account_disabled(db: &DatabaseConnection, user: UserId, disabled: bool) {
    use sea_orm::{ColumnTrait, QueryFilter};

    User::Entity::update_many()
        .col_expr(
            User::Column::Disabled,
            sea_orm::sea_query::Expr::value(disabled),
        )
        .filter(User::Column::Id.eq(user))
        .exec(db)
        .await
        .unwrap();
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
        disabled: Set(false),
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

/// A requestable role `name`, with ticket requests switched on
async fn target(db: &DatabaseConnection, name: &str) -> RoleId {
    heavy_target(db, name, false, false).await
}

/// A requestable role that may allow any command or show secrets unmasked
async fn heavy_target(
    db: &DatabaseConnection,
    name: &str,
    any_command: bool,
    secrets_unmasked: bool,
) -> RoleId {
    let id = RoleId(Uuid::new_v4());
    Role::ActiveModel {
        id: Set(id),
        name: Set(name.into()),
        description: Set(String::new()),
        is_default: Set(false),
        provider: Set(None),
        any_command: Set(any_command),
        secrets_unmasked: Set(secrets_unmasked),
        marked_heavy: Set(false),
    }
    .insert(db)
    .await
    .unwrap();
    RequestableRole::ActiveModel {
        role_id: Set(id),
        max_duration_seconds: Set(None),
        requestable_by_role_id: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    let mut parameters: warpgate_db_entities::Parameters::ActiveModel =
        warpgate_db_entities::Parameters::Entity::get(db)
            .await
            .unwrap()
            .into();
    parameters.ticket_self_service_enabled = Set(true);
    parameters.update(db).await.unwrap();
    id
}

async fn request(
    db: &DatabaseConnection,
    user_id: UserId,
    role_id: RoleId,
    seconds: i64,
    permanent: bool,
) -> Uuid {
    let id = Uuid::new_v4();
    TicketRequest::ActiveModel {
        id: Set(id),
        user_id: Set(user_id),
        target_id: Set(None),
        role_id: Set(Some(role_id)),
        requested_duration_seconds: Set((!permanent).then_some(seconds)),
        permanent: Set(permanent),
        description: Set("check disk @everyone **now** https://example.invalid".into()),
        status: Set(TicketRequestStatus::Pending),
        resolved_by_user_id: Set(None),
        ticket_id: Set(None),
        created: Set(OffsetDateTime::now_utc()),
        resolved_at: Set(None),
        deny_reason: Set(None),
        denied_via: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

fn discord_config() -> DiscordConfig {
    let mut config = DiscordConfig::default();
    config.enabled = true;
    config.channels.approvals = Some(CHANNEL.into());
    config.alert_events = vec![];
    config.record_thread_comments = true;
    config.admin_url = Some("https://gateway.example.invalid/@warpgate/admin".into());
    config
}

/// A bot reading its settings from a live configuration, as in the gateway.
fn bot_with(db: &DatabaseConnection, rest: Url, discord: DiscordConfig) -> Arc<Bot> {
    bot_with_net(db, rest, discord, &Net::default())
}

fn bot_with_net(db: &DatabaseConnection, rest: Url, discord: DiscordConfig, net: &Net) -> Arc<Bot> {
    let started = Settings::from_config(&discord, None).unwrap();
    let store = WarpgateConfigStore {
        discord,
        ..Default::default()
    };
    Arc::new(Bot {
        db: db.clone(),
        http: http::DiscordHttp::new(Secret::new(TOKEN.into()), rest, net).unwrap(),
        config: Arc::new(Mutex::new(WarpgateConfig { store })),
        started,
        bot_user_id: RwLock::new(None),
        reported_invalid: std::sync::atomic::AtomicBool::new(false),
        retired: std::sync::atomic::AtomicBool::new(false),
        problem: std::sync::Mutex::new(None),
    })
}

/// A press on the button the bot would post for the request now
async fn press(
    db: &DatabaseConnection,
    interaction: &str,
    presser: &str,
    action: &str,
    request_id: Uuid,
) -> Value {
    let custom_id = match action {
        "approve" => current_approve_id(db, request_id)
            .await
            .unwrap_or_else(|| format!("wg:approve:{request_id}")),
        _ => format!("wg:{action}:{request_id}"),
    };
    raw_press(interaction, presser, &custom_id)
}

/// The approve button's custom id for a role request as a message would
/// show it now
async fn current_approve_id(db: &DatabaseConnection, request_id: Uuid) -> Option<String> {
    use warpgate_core::ticket_requests::{RequestSubject, request_subject, request_weight};
    let request = TicketRequest::Entity::find_by_id(request_id)
        .one(db)
        .await
        .unwrap()?;
    let subject = request_subject(db, &request).await.unwrap();
    let RequestSubject::Role(role) = &subject else {
        return None;
    };
    let digest = warpgate_core::shown_role::load(db, role, request.user_id)
        .await
        .unwrap()
        .digest();
    Some(crate::interactions::approve_custom_id(
        request_id,
        request_weight(&subject),
        &digest,
    ))
}

fn raw_press(interaction: &str, presser: &str, custom_id: &str) -> Value {
    json!({
        "op": 0, "t": "INTERACTION_CREATE",
        "d": {
            "id": interaction,
            "application_id": "777",
            "type": 3,
            "token": format!("tok{interaction}"),
            "member": {"user": {"id": presser}},
            "data": {"custom_id": custom_id, "component_type": 2},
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
    let bot = bot_with(&db, rest, discord_config());

    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, APPROVER, approver).await;
    let human = user(&db, "bob", false).await;
    grant_request_management(&db, human).await;
    link(&db, REQUESTER, human).await;
    // Linked, but without the permission to decide requests
    let bystander = user(&db, "carol", false).await;
    link(&db, BYSTANDER, bystander).await;
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    let unlisted = target(&db, "prod-db").await;

    // Positions start now: nothing from before is posted
    notify::scan(&bot).await.unwrap();
    let eligible = request(&db, agent, listed, 600, false).await;
    // Long: the chat maximum no longer applies (the request's own cap does)
    let long = request(&db, agent, unlisted, 7200, false).await;
    let elsewhere = request(&db, agent, unlisted, 600, true).await;
    let own = request(&db, human, listed, 600, false).await;
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();

    let posted: Vec<Value> = calls
        .lock()
        .await
        .iter()
        .filter(|(m, p, b)| {
            m == "POST" && p == "channels/100/messages" && b.get("message_reference").is_none()
        })
        .map(|(_, _, b)| b.clone())
        .collect();
    assert_eq!(posted.len(), 4);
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
    // Every pending request for a limited time, the human's own included
    // (anyone else linked may decide it)
    assert_eq!(with_buttons.len(), 3);
    assert!(
        with_buttons
            .iter()
            .any(|b| b["content"].as_str().unwrap().contains(&long.to_string()))
    );
    for (id, reason) in [(elsewhere, "permanent access is decided in Warpgate only")] {
        let body = posted
            .iter()
            .find(|b| b["content"].as_str().unwrap().contains(&id.to_string()))
            .unwrap();
        assert!(body.get("components").is_none());
        assert!(body["content"].as_str().unwrap().contains(reason));
    }
    // A thread under each request, and a record of what was posted
    assert_eq!(DiscordPost::Entity::find().all(&db).await.unwrap().len(), 4);
    let threads = calls
        .lock()
        .await
        .iter()
        .filter(|(_, p, _)| p.ends_with("/threads"))
        .count();
    assert_eq!(threads, 4);
    // Then a reply under each message, in the channel (not in its thread)
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
    let posts = DiscordPost::Entity::find().all(&db).await.unwrap();
    assert_eq!(
        posts
            .iter()
            .filter(|p| p.kind == notify::KIND_REQUEST)
            .count(),
        4
    );
    let replies: Vec<Value> = calls
        .lock()
        .await
        .iter()
        .filter(|(m, p, b)| {
            m == "POST" && p == "channels/100/messages" && b.get("message_reference").is_some()
        })
        .map(|(_, _, b)| b.clone())
        .collect();
    assert_eq!(replies.len(), 4);
    for reply in &replies {
        let to = reply["message_reference"]["message_id"].as_str().unwrap();
        assert!(
            posts
                .iter()
                .any(|p| p.message_id == to && p.kind == notify::KIND_REQUEST)
        );
        assert_eq!(
            reply["allowed_mentions"],
            json!({"parse": [], "replied_user": false})
        );
    }
    assert_eq!(posts.len(), 8);
    // Posting again does nothing
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
    assert_eq!(DiscordPost::Entity::find().all(&db).await.unwrap().len(), 8);

    let (gateway_url, identify, events) = mock_gateway().await;
    let _bot_tasks = crate::start(
        bot.clone(),
        Secret::new(TOKEN.into()),
        Some(gateway_url),
        Net::default(),
    );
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
        .send(press(&db, "9001", OUTSIDER, "approve", eligible).await)
        .await
        .unwrap();
    assert!(followup_text(&calls, "9001").await.contains("not linked"));
    // Linked without the permission to decide requests
    events
        .send(press(&db, "9002", BYSTANDER, "approve", own).await)
        .await
        .unwrap();
    assert!(
        followup_text(&calls, "9002")
            .await
            .contains("may not decide requests")
    );
    // Not for chat at all
    events
        .send(press(&db, "9004", APPROVER, "approve", elsewhere).await)
        .await
        .unwrap();
    assert!(
        followup_text(&calls, "9004")
            .await
            .contains("decided in Warpgate only")
    );
    // A disabled account presses like an unlinked one: refused, nothing changes
    set_account_disabled(&db, approver, true).await;
    events
        .send(press(&db, "9003", APPROVER, "approve", eligible).await)
        .await
        .unwrap();
    assert!(followup_text(&calls, "9003").await.contains("not linked"));
    assert_eq!(
        TicketRequest::Entity::find_by_id(eligible)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .status,
        TicketRequestStatus::Pending
    );
    set_account_disabled(&db, approver, false).await;

    // Two presses at once decide the request once
    events
        .send(press(&db, "9005", APPROVER, "approve", eligible).await)
        .await
        .unwrap();
    events
        .send(press(&db, "9006", APPROVER, "deny", eligible).await)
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
    assert_eq!(callbacks.len(), 6);
    assert!(callbacks.iter().all(|(_, _, b)| b["type"] == 6));
    for id in [long, elsewhere, own] {
        let r = TicketRequest::Entity::find_by_id(id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.status, TicketRequestStatus::Pending);
    }
    // The requester decides their own request too: they may decide requests
    events
        .send(press(&db, "9007", REQUESTER, "approve", own).await)
        .await
        .unwrap();
    assert!(
        followup_text(&calls, "9007").await.starts_with("Approved"),
        "{}",
        followup_text(&calls, "9007").await
    );
    let stored = TicketRequest::Entity::find_by_id(own)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, TicketRequestStatus::Approved);
    assert_eq!(stored.resolved_by_user_id, Some(human));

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
    let calls_for_reload = calls.clone();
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
    drop(calls);

    // The configuration is reloaded while running: every press decides
    // under the settings in force at that moment
    let fresh = request(&db, agent, listed, 600, false).await;
    let change = |edit: fn(&mut DiscordConfig)| {
        let bot = bot.clone();
        async move {
            let mut config = bot.config.lock().await;
            edit(&mut config.store.discord);
        }
    };
    change(|d| d.enabled = false).await;
    events
        .send(press(&db, "9101", APPROVER, "approve", fresh).await)
        .await
        .unwrap();
    assert!(
        followup_text(&calls_for_reload, "9101")
            .await
            .contains("chat approval is off")
    );
    change(|d| {
        d.enabled = true;
        d.channels.approvals = None;
    })
    .await;
    events
        .send(press(&db, "9102", APPROVER, "approve", fresh).await)
        .await
        .unwrap();
    assert!(
        followup_text(&calls_for_reload, "9102")
            .await
            .contains("chat approval is off")
    );
    assert_eq!(
        TicketRequest::Entity::find_by_id(fresh)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .status,
        TicketRequestStatus::Pending
    );
    // And back: the same press now decides. The old per-target list and
    // chat maximum are ignored
    change(|d| {
        d.channels.approvals = Some(CHANNEL.into());
        d.chat_approval.targets = vec!["something-else".into()];
        d.chat_approval.max_duration = Duration::from_secs(60);
    })
    .await;
    events
        .send(press(&db, "9105", APPROVER, "approve", fresh).await)
        .await
        .unwrap();
    assert!(
        followup_text(&calls_for_reload, "9105")
            .await
            .starts_with("Approved")
    );
}

/// With `discord.language: ja` everything people see is Japanese: request,
/// decision, expiry, alert and report messages, buttons, thread names, the
/// refusals and answers to presses. After a reload to `en`, the next message
/// is English.
#[tokio::test]
async fn japanese_posts_and_refusals() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let mut discord = discord_config();
    discord.language = ChatLanguage::Ja;
    discord.channels.alerts = Some("200".into());
    discord.channels.periodic_checks = Some("300".into());
    let bot = bot_with(&db, rest, discord);

    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, APPROVER, approver).await;
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    let unlisted = target(&db, "prod-db").await;

    notify::scan(&bot).await.unwrap();
    let eligible = request(&db, agent, listed, 600, false).await;
    let elsewhere = request(&db, agent, unlisted, 90, true).await;
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();

    let posts = |calls: &[(String, String, Value)]| -> Vec<Value> {
        calls
            .iter()
            .filter(|(m, p, b)| {
                m == "POST" && p == "channels/100/messages" && b.get("message_reference").is_none()
            })
            .map(|(_, _, b)| b.clone())
            .collect()
    };
    let posted = posts(&calls.lock().await);
    assert_eq!(posted.len(), 2);
    let content_for = |id: Uuid| {
        posted
            .iter()
            .find(|b| b["content"].as_str().unwrap().contains(&id.to_string()))
            .unwrap()
            .clone()
    };
    let body = content_for(eligible);
    let lines: Vec<&str> = body["content"].as_str().unwrap().lines().collect();
    assert_eq!(
        lines[0],
        "**アクセス申請**（申請者：agent\\-ci（エージェント））"
    );
    assert_eq!(lines[1], "ロール：db\\-replica");
    assert_eq!(lines[2], "期間：10 分");
    assert!(lines[3].starts_with("理由：check disk"), "{lines:?}");
    assert_eq!(lines[4], "ターゲット：なし");
    assert_eq!(
        lines[5],
        "実行できるもの：コマンドなし／シークレット：マスクあり"
    );
    assert_eq!(lines[6], format!("申請 ID：`{eligible}`"));
    let buttons = &body["components"][0]["components"];
    assert_eq!(buttons[0]["label"], "承認");
    assert_eq!(buttons[1]["label"], "却下");
    // Custom IDs stay as they are
    assert_eq!(
        buttons[0]["custom_id"],
        current_approve_id(&db, eligible).await.unwrap()
    );
    let other = content_for(elsewhere);
    let other = other["content"].as_str().unwrap();
    assert!(other.contains("期間：無期限"), "{other}");
    assert!(
        other.contains(
            "Warpgate の管理画面で承認・却下してください（無期限のアクセスは Warpgate の管理画面でのみ承認・却下できます）。"
        ),
        "{other}"
    );
    let thread_names: Vec<Value> = calls
        .lock()
        .await
        .iter()
        .filter(|(_, p, _)| p.ends_with("/threads"))
        .map(|(_, _, b)| b["name"].clone())
        .collect();
    assert!(thread_names.contains(&json!(format!("申請 {eligible}"))));

    let (gateway_url, _identify, events) = mock_gateway().await;
    let _bot_tasks = crate::start(
        bot.clone(),
        Secret::new(TOKEN.into()),
        Some(gateway_url),
        Net::default(),
    );
    for _ in 0..100 {
        if bot.bot_user_id.read().await.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    events
        .send(press(&db, "9201", OUTSIDER, "approve", eligible).await)
        .await
        .unwrap();
    assert_eq!(
        followup_text(&calls, "9201").await,
        "実行しませんでした：Discord アカウントが Warpgate ユーザーに紐付けられていません。"
    );
    events
        .send(press(&db, "9202", APPROVER, "approve", elsewhere).await)
        .await
        .unwrap();
    assert_eq!(
        followup_text(&calls, "9202").await,
        "実行しませんでした：無期限のアクセスは Warpgate の管理画面でのみ承認・却下できます。"
    );
    events
        .send(press(&db, "9203", APPROVER, "approve", Uuid::new_v4()).await)
        .await
        .unwrap();
    assert_eq!(
        followup_text(&calls, "9203").await,
        "この申請はもう存在しません。"
    );
    // Not one of Warpgate's buttons: answered at once
    let mut foreign = press(&db, "9204", APPROVER, "approve", eligible).await;
    foreign["d"]["data"]["custom_id"] = json!("other:button");
    events.send(foreign).await.unwrap();
    let mut reply = None;
    for _ in 0..100 {
        reply = calls
            .lock()
            .await
            .iter()
            .find(|(_, p, _)| p == "interactions/9204/tok9204/callback")
            .map(|(_, _, b)| b.clone());
        if reply.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        reply.unwrap()["data"]["content"],
        "Warpgate が扱う操作ではありません。"
    );
    events
        .send(press(&db, "9205", APPROVER, "approve", eligible).await)
        .await
        .unwrap();
    assert_eq!(
        followup_text(&calls, "9205").await,
        format!("申請 {eligible} を承認しました。")
    );

    // The decision, in Japanese
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
    let decision = posts(&calls.lock().await)
        .into_iter()
        .find(|b| b["content"].as_str().unwrap().contains("承認されました"))
        .unwrap();
    let decision = decision["content"].as_str().unwrap();
    assert!(
        decision.starts_with(
            "**申請が承認されました**：agent\\-ci（エージェント） → db\\-replica（10 分）\n決定した人：alice"
        ),
        "{decision}"
    );

    // Expiry, an alert and a report, as composed now
    let s = bot.settings().await.unwrap();
    let expired = notify::compose(&bot, &s, notify::KIND_EXPIRED, &eligible.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        expired.body["content"].as_str().unwrap().lines().next(),
        Some("**チケットの期限切れ**：agent\\-ci（エージェント） → db\\-replica")
    );
    let entry = Uuid::new_v4();
    LogEntry::ActiveModel {
        id: Set(entry),
        text: Set("Agent credential refused outside the agent API".into()),
        target: Set("audit".into()),
        values: Set(json!({"_type": "AgentRequestRefused1", "username": "agent-ci", "target_name": "db-replica"})),
        timestamp: Set(OffsetDateTime::now_utc()),
        session_id: Set(None),
        username: Set(None),
        related_users: Set(None),
        related_access_roles: Set(None),
        related_admin_roles: Set(None),
    }
    .insert(&db)
    .await
    .unwrap();
    let alert = notify::compose(&bot, &s, notify::KIND_ALERT, &entry.to_string())
        .await
        .unwrap()
        .unwrap();
    let alert: Vec<String> = alert.body["content"]
        .as_str()
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(alert[0], "**セキュリティアラート**：AgentRequestRefused1");
    // The audit text and event name stay as recorded
    assert_eq!(alert[1], "Agent credential refused outside the agent API");
    assert_eq!(alert[2], "ユーザー：agent\\-ci");
    assert_eq!(alert[3], "ターゲット：db\\-replica");
    assert_eq!(alert[4], format!("ログ ID：`{entry}`"));
    let report = Uuid::new_v4();
    AgentReport::ActiveModel {
        id: Set(report),
        agent_id: Set(Some(agent)),
        agent_username: Set("agent-ci".into()),
        credential_id: Set(None),
        kind: Set("periodic_check".into()),
        severity: Set("info".into()),
        title: Set("disk usage".into()),
        target_id: Set(None),
        target_name: Set(Some("db-replica".into())),
        ticket_request_id: Set(None),
        user_session_id: Set(None),
        body: Set("all fine".into()),
        created: Set(OffsetDateTime::now_utc()),
    }
    .insert(&db)
    .await
    .unwrap();
    let report_post = notify::compose(&bot, &s, notify::KIND_REPORT, &report.to_string())
        .await
        .unwrap()
        .unwrap();
    let lines: Vec<String> = report_post.body["content"]
        .as_str()
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(lines[0], "**エージェントレポート** [info] disk usage");
    assert_eq!(lines[1], "エージェント：agent\\-ci");
    assert_eq!(lines[2], "ターゲット：db\\-replica");
    assert_eq!(lines[3], format!("レポート ID：`{report}`"));
    assert_eq!(report_post.thread_name, Some(format!("レポート {report}")));

    // Switched to English by a reload: the next message is English
    bot.config.lock().await.store.discord.language = ChatLanguage::En;
    warpgate_core::ticket_requests::deny_ticket_request(
        &db,
        elsewhere,
        Some(approver),
        Some("not now".into()),
        warpgate_db_entities::TicketRequest::TicketRequestDeniedVia::Admin,
    )
    .await
    .unwrap()
    .unwrap();
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
    let denial = posts(&calls.lock().await)
        .into_iter()
        .find(|b| b["content"].as_str().unwrap().contains("Request denied"))
        .unwrap();
    let denial = denial["content"].as_str().unwrap();
    assert!(
        denial.starts_with("**Request denied**: agent\\-ci (agent) → prod\\-db (permanent)\nDecided by alice\nReason: not now"),
        "{denial}"
    );
}

/// A secret backend that holds `second-token` (field `bot`), and can be
/// made to fail.
#[derive(Default)]
struct FakeSecrets {
    fail: std::sync::atomic::AtomicBool,
    asked: std::sync::atomic::AtomicUsize,
}

impl FakeSecrets {
    fn fail(&self, fail: bool) {
        self.fail.store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    fn asked(&self) -> usize {
        self.asked.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl warpgate_common::secrets::SecretResolver for FakeSecrets {
    async fn resolve(
        &self,
        reference: &warpgate_common::SecretRef,
    ) -> Result<Secret<String>, warpgate_common::secrets::SecretError> {
        use std::sync::atomic::Ordering;
        self.asked.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) || reference.field != "bot" {
            return Err(warpgate_common::secrets::SecretError::NotFound {
                path: reference.path.clone(),
            });
        }
        Ok(Secret::new("second-token".into()))
    }
}

async fn save(db: &DatabaseConnection, values: Value, token: &str) {
    save_token(db, values, Some(token)).await;
}

async fn save_token(db: &DatabaseConnection, values: Value, token: Option<&str>) {
    let row = ChatIntegrationSettings::ActiveModel {
        integration: Set("discord".into()),
        values: Set(values),
        bot_token: Set(token.map(Into::into)),
        app_token: Set(None),
        updated: Set(OffsetDateTime::now_utc()),
    };
    ChatIntegrationSettings::Entity::delete_many()
        .exec(db)
        .await
        .unwrap();
    ChatIntegrationSettings::Entity::insert(row)
        .exec_without_returning(db)
        .await
        .unwrap();
    warpgate_core::chat_settings::changed().notify_waiters();
}

async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..300 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Settings saved in the admin interface win over the file and apply while
/// running: a new channel, a new token and new intents (a new Gateway
/// connection), switched off, and a broken setting (nothing runs, the
/// reason is shown).
#[tokio::test]
async fn settings_saved_in_the_admin_interface_apply_while_running() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let (gateway_url, identify, _events) = mock_gateway().await;
    let mut file = discord_config();
    file.record_thread_comments = false;
    let store = WarpgateConfigStore {
        discord: file,
        ..Default::default()
    };
    let config = Arc::new(Mutex::new(WarpgateConfig { store }));
    let secrets = Arc::new(FakeSecrets::default());
    let ctx = crate::Ctx {
        db: db.clone(),
        config: config.clone(),
        secrets: secrets.clone(),
        test: Some((rest, gateway_url)),
    };
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    let posts_to = |channel: &'static str| {
        let calls = calls.clone();
        async move {
            calls
                .lock()
                .await
                .iter()
                .filter(|(m, p, _)| m == "POST" && p == &format!("channels/{channel}/messages"))
                .count()
        }
    };
    let identified = || {
        let identify = identify.clone();
        async move { identify.lock().await.clone() }
    };

    // A token saved in the admin interface; the channel from the file
    save(&db, json!({}), "first-token").await;
    let supervisor = tokio::spawn(async move { crate::supervise(&ctx).await });
    eventually("identify", || async { identified().await.is_some() }).await;
    let first = identified().await.unwrap();
    assert_eq!(first["token"], "first-token");
    assert_eq!(first["intents"].as_u64(), Some(1));
    request(&db, agent, listed, 600, false).await;
    eventually("a post to the file's channel", || async {
        posts_to("100").await == 1
    })
    .await;

    // A channel saved in the admin interface wins over the file's
    save(
        &db,
        json!({"channels": {"approvals": "101"}}),
        "first-token",
    )
    .await;
    request(&db, agent, listed, 600, false).await;
    eventually("a post to the saved channel", || async {
        posts_to("101").await == 1
    })
    .await;

    // A new token and thread recording: a new connection with both
    save(
        &db,
        json!({"channels": {"approvals": "101"}, "record_thread_comments": true}),
        "second-token",
    )
    .await;
    eventually("a new identify", || async {
        identified()
            .await
            .is_some_and(|i| i["token"] == "second-token")
    })
    .await;
    assert_eq!(
        identified().await.unwrap()["intents"].as_u64(),
        Some((1 << 0) | (1 << 9) | (1 << 15))
    );

    // The same token from the file's secret:// reference instead: read from
    // the backend, no new connection
    config.lock().await.store.discord.bot_token = Some("secret://vault/kv/discord#bot".into());
    *identify.lock().await = None;
    let values = json!({"channels": {"approvals": "101"}, "record_thread_comments": true});
    save_token(&db, values.clone(), None).await;
    eventually("the token read from the backend", || async {
        secrets.asked() >= 1
    })
    .await;

    // The backend fails: the connection goes on with the token read
    // earlier, and the problem is shown
    secrets.fail(true);
    warpgate_core::chat_settings::changed().notify_waiters();
    eventually("running with the problem shown", || async {
        matches!(crate::status(), crate::Status::Running { problem: Some(p) } if p.contains("could not be read"))
    })
    .await;
    let posts = posts_to("101").await;
    request(&db, agent, listed, 600, false).await;
    eventually("still posting", || async { posts_to("101").await > posts }).await;
    // Not asked again at every check, only after a change or a minute
    let asked = secrets.asked();
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(secrets.asked(), asked);
    assert!(identified().await.is_none());

    // A change that needs a new connection (other intents): none is made
    // with the token read earlier
    save_token(
        &db,
        json!({"channels": {"approvals": "101"}, "record_thread_comments": false}),
        None,
    )
    .await;
    eventually("stopped", || async {
        matches!(crate::status(), crate::Status::Failed { reason } if reason.contains("could not be read"))
    })
    .await;
    assert!(identified().await.is_none());

    // The backend answers again: connected with the secret
    secrets.fail(false);
    save_token(&db, values, None).await;
    eventually("an identify with the secret", || async {
        identified()
            .await
            .is_some_and(|i| i["token"] == "second-token")
    })
    .await;

    // Switched off: nothing more is posted
    save(&db, json!({"enabled": false}), "second-token").await;
    eventually("off", || async { crate::status() == crate::Status::Off }).await;
    let before = posts_to("100").await + posts_to("101").await;
    request(&db, agent, listed, 600, false).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(posts_to("100").await + posts_to("101").await, before);

    // A broken setting: nothing runs, and the reason is shown
    save(
        &db,
        json!({"channels": {"alerts": "general"}}),
        "second-token",
    )
    .await;
    eventually("failed", || async {
        matches!(crate::status(), crate::Status::Failed { reason } if reason.contains("discord.channels.alerts"))
    })
    .await;

    // A saved token that cannot be decrypted (encrypted with a key this
    // node does not have): nothing runs, and the reason is shown
    *identify.lock().await = None;
    save(
        &db,
        json!({}),
        "wgenc:v1:abcdef12:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
    )
    .await;
    eventually("failed", || async {
        matches!(crate::status(), crate::Status::Failed { reason } if reason.contains("could not be decrypted"))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(identified().await.is_none());
    supervisor.abort();
}

/// A press handled by a connection that was replaced or stopped decides
/// nothing: the request stays pending.
#[tokio::test]
async fn a_retired_connection_decides_nothing() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let bot = bot_with(&db, rest, discord_config());
    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, APPROVER, approver).await;
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    let pending = request(&db, agent, listed, 600, false).await;
    assert!(bot.settings().await.is_some());

    drop(crate::Running {
        wanted: crate::Wanted {
            token: crate::Token {
                value: Secret::new("first-token".into()),
                from: crate::TokenFrom::Environment,
                problem: None,
            },
            settings: crate::Settings::from_config(&discord_config(), None).unwrap(),
        },
        bot: bot.clone(),
        tasks: vec![],
    });
    assert!(bot.settings().await.is_none());
    let pressed = press(&db, "9201", APPROVER, "approve", pending).await;
    crate::interactions::handle(&bot, &pressed["d"]).await;
    assert!(
        followup_text(&calls, "9201")
            .await
            .contains("chat approval is off")
    );
    assert_eq!(
        TicketRequest::Entity::find_by_id(pending)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .status,
        TicketRequestStatus::Pending
    );
}

/// More rows than one page in a single window: every scan still reads them
/// all, queues each once, and moves on.
#[tokio::test]
async fn a_burst_larger_than_a_page_is_queued_once_and_the_scan_moves_on() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, _calls) = mock_rest().await;
    let mut discord = discord_config();
    discord.channels.alerts = Some("200".into());
    discord.alert_events = vec!["AgentRequestRefused1".into()];
    let bot = bot_with(&db, rest, discord);
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;

    notify::scan(&bot).await.unwrap();
    let burst = usize::try_from(notify::SCAN_LIMIT).unwrap() * 2 + 7;
    let now = OffsetDateTime::now_utc();
    for i in 0..burst {
        // Same timestamp for all: the worst case for a position-based scan
        let id = Uuid::new_v4();
        TicketRequest::ActiveModel {
            id: Set(id),
            user_id: Set(agent),
            target_id: Set(None),
            role_id: Set(Some(listed)),
            requested_duration_seconds: Set(Some(600)),
            permanent: Set(false),
            description: Set(format!("burst {i}")),
            status: Set(TicketRequestStatus::Pending),
            resolved_by_user_id: Set(None),
            ticket_id: Set(None),
            created: Set(now),
            resolved_at: Set(None),
            deny_reason: Set(None),
            denied_via: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        LogEntry::ActiveModel {
            id: Set(Uuid::new_v4()),
            text: Set("Agent credential refused outside the agent API".into()),
            target: Set("audit".into()),
            values: Set(json!({"_type": "AgentRequestRefused1"})),
            timestamp: Set(now),
            session_id: Set(None),
            username: Set(None),
            related_users: Set(None),
            related_access_roles: Set(None),
            related_admin_roles: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
    }
    let queued = |kind: &'static str| {
        let db = db.clone();
        async move {
            DiscordOutbox::Entity::find()
                .all(&db)
                .await
                .unwrap()
                .into_iter()
                .filter(|o| o.kind == kind)
                .count()
        }
    };
    notify::scan(&bot).await.unwrap();
    assert_eq!(queued(notify::KIND_REQUEST).await, burst);
    assert_eq!(queued(notify::KIND_ALERT).await, burst);
    // Scanning again neither adds nor stalls
    notify::scan(&bot).await.unwrap();
    assert_eq!(queued(notify::KIND_REQUEST).await, burst);
    assert_eq!(queued(notify::KIND_ALERT).await, burst);
}

/// A server that accepts the WebSocket and stays silent is left after the
/// Hello timeout, through the normal reconnect path.
#[tokio::test]
async fn a_silent_gateway_is_left_and_reconnected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        let mut open = vec![];
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // Accept the WebSocket, then say nothing
            if let Ok(ws) = tokio_tungstenite::accept_async(stream).await {
                open.push(ws);
            }
        }
    });
    let gateway = crate::gateway::Gateway {
        token: Secret::new(TOKEN.into()),
        intents: 1,
        allow_plaintext: true,
        hello_timeout: Duration::from_millis(200),
        net: Net::default(),
    };
    let (tx, _rx) = mpsc::channel(4);
    let run = tokio::spawn(async move {
        gateway
            .run(
                move || {
                    let url = url.clone();
                    async move { Some(url) }
                },
                tx,
            )
            .await
    });
    for _ in 0..100 {
        if accepted.load(std::sync::atomic::Ordering::SeqCst) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(accepted.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    run.abort();
}

#[test]
fn settings_are_checked() {
    let mut config = warpgate_common::DiscordConfig::default();
    assert!(!config.enabled);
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
    assert_eq!(Settings::from_config(&config, None).unwrap().proxy, None);
    config.proxy = Some("http://127.0.0.1:3128".into());
    assert_eq!(
        Settings::from_config(&config, None).unwrap().proxy,
        ProxyAddr::parse("http://127.0.0.1:3128")
    );
    for bad in [
        "socks5://127.0.0.1:1080",
        "http://u:p@proxy:3128",
        "https://proxy:3128",
    ] {
        config.proxy = Some(bad.into());
        assert_eq!(
            Settings::from_config(&config, None)
                .unwrap_err()
                .to_string(),
            "discord.proxy must be http://host:port, without credentials or a path",
            "{bad}"
        );
    }
    config.proxy = None;
    // Ignored now: any value loads
    config.chat_approval.max_duration = Duration::from_secs(8 * 24 * 3600);
    assert!(Settings::from_config(&config, None).is_ok());
}

async fn audit_entry(db: &DatabaseConnection) -> Uuid {
    let id = Uuid::new_v4();
    LogEntry::ActiveModel {
        id: Set(id),
        text: Set("Agent credential refused outside the agent API".into()),
        target: Set("audit".into()),
        values: Set(json!({"_type": "AgentRequestRefused1"})),
        timestamp: Set(OffsetDateTime::now_utc()),
        session_id: Set(None),
        username: Set(None),
        related_users: Set(None),
        related_access_roles: Set(None),
        related_admin_roles: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

async fn work_log(db: &DatabaseConnection) -> Uuid {
    let id = Uuid::new_v4();
    AgentReport::ActiveModel {
        id: Set(id),
        agent_id: Set(None),
        agent_username: Set("agent-ci".into()),
        credential_id: Set(None),
        kind: Set("work_log".into()),
        severity: Set("info".into()),
        title: Set("rotated logs".into()),
        target_id: Set(None),
        target_name: Set(None),
        ticket_request_id: Set(None),
        user_session_id: Set(None),
        body: Set("details".into()),
        created: Set(OffsetDateTime::now_utc()),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

/// A kind switched off posts nothing; switched on again, it posts what
/// happens from then on and not what happened while it was off. The same
/// for the whole integration.
#[tokio::test]
async fn switched_off_kinds_post_nothing_and_switching_on_does_not_replay() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let mut discord = discord_config();
    discord.record_thread_comments = false;
    discord.channels.alerts = Some("200".into());
    discord.channels.work_logs = Some("300".into());
    discord.alert_events = vec!["AgentRequestRefused1".into()];
    discord.posts.work_logs = Some(false);
    let bot = bot_with(&db, rest, discord);
    let set = |edit: fn(&mut DiscordConfig)| {
        let bot = bot.clone();
        async move { edit(&mut bot.config.lock().await.store.discord) }
    };
    let run = || {
        let bot = bot.clone();
        async move {
            notify::scan(&bot).await.unwrap();
            notify::deliver_due(&bot).await.unwrap();
        }
    };
    let posted = |channel: &'static str, id: Uuid| {
        let calls = calls.clone();
        async move {
            calls
                .lock()
                .await
                .iter()
                .filter(|(m, p, b)| {
                    m == "POST"
                        && p == &format!("channels/{channel}/messages")
                        && b.to_string().contains(&id.to_string())
                })
                .count()
        }
    };

    run().await;
    let alert = audit_entry(&db).await;
    let log_while_off = work_log(&db).await;
    run().await;
    assert_eq!(posted("200", alert).await, 1);
    assert_eq!(posted("300", log_while_off).await, 0);

    set(|c| c.posts.alerts = Some(false)).await;
    run().await;
    let alert_while_off = audit_entry(&db).await;
    run().await;
    assert_eq!(posted("200", alert_while_off).await, 0);

    set(|c| {
        c.posts.alerts = None;
        c.posts.work_logs = Some(true);
    })
    .await;
    run().await;
    run().await;
    assert_eq!(posted("200", alert_while_off).await, 0);
    assert_eq!(posted("300", log_while_off).await, 0);
    let alert_after = audit_entry(&db).await;
    let log_after = work_log(&db).await;
    run().await;
    assert_eq!(posted("200", alert_after).await, 1);
    assert_eq!(posted("300", log_after).await, 1);

    // The whole integration off, then on again
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    set(|c| c.enabled = false).await;
    run().await;
    let alert_disabled = audit_entry(&db).await;
    let request_disabled = request(&db, agent, listed, 600, false).await;
    notify::integration_off(&db).await.unwrap();
    set(|c| c.enabled = true).await;
    run().await;
    assert_eq!(posted("200", alert_disabled).await, 0);
    assert_eq!(posted(CHANNEL, request_disabled).await, 0);
    let request_after = request(&db, agent, listed, 600, false).await;
    run().await;
    assert_eq!(posted(CHANNEL, request_after).await, 1);
}

#[test]
fn approvals_are_required_and_switched_on_kinds_need_a_channel() {
    let mut config = discord_config();
    assert!(Settings::from_config(&config, None).is_ok());
    config.channels.approvals = None;
    let refused = Settings::from_config(&config, None)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("channels.approvals"), "{refused}");
    // Switched off, it may be missing
    config.enabled = false;
    assert!(Settings::from_config(&config, None).is_ok());

    let mut config = discord_config();
    config.posts.alerts = Some(true);
    let refused = Settings::from_config(&config, None)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("channels.alerts"), "{refused}");
    config.channels.alerts = Some("200".into());
    let s = Settings::from_config(&config, None).unwrap();
    assert_eq!(s.alerts_channel.as_deref(), Some("200"));
    // A channel set and the switch off: not posted
    config.posts.alerts = Some(false);
    let s = Settings::from_config(&config, None).unwrap();
    assert_eq!(s.alerts_channel, None);
    // No switch: follows the channel, as before the switches existed
    config.posts.alerts = None;
    let s = Settings::from_config(&config, None).unwrap();
    assert_eq!(s.alerts_channel.as_deref(), Some("200"));
}

/// A request for a heavy role (marked by hand, or allowing any command or
/// showing secrets unmasked) says so on the post's first line, in the
/// configured language, with no reasons.
#[tokio::test]
async fn a_heavy_request_says_so_first() {
    let db = db().await;
    let agent = user(&db, "agent-ci", true).await;
    let plain = target(&db, "db-replica").await;
    let both = heavy_target(&db, "break-glass", true, true).await;
    let marked = target(&db, "prod").await;
    let mut model: Role::ActiveModel = Role::Entity::find_by_id(marked)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into();
    model.marked_heavy = Set(true);
    model.update(&db).await.unwrap();
    let plain_request = request(&db, agent, plain, 600, false).await;
    let both_request = request(&db, agent, both, 600, false).await;
    let marked_request = request(&db, agent, marked, 600, false).await;
    let rest = Url::parse("http://127.0.0.1:9/").unwrap();

    let first_line = |bot: Arc<Bot>, id: Uuid| async move {
        let s = bot.settings().await.unwrap();
        let post = notify::compose(&bot, &s, notify::KIND_REQUEST, &id.to_string())
            .await
            .unwrap()
            .unwrap();
        post.body["content"]
            .as_str()
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .to_string()
    };
    let bot = bot_with(&db, rest.clone(), discord_config());
    assert!(
        first_line(bot.clone(), plain_request)
            .await
            .starts_with("**Access request**")
    );
    for heavy in [both_request, marked_request] {
        assert_eq!(first_line(bot.clone(), heavy).await, "**⚠️ Heavy request**");
    }
    let mut ja = discord_config();
    ja.language = ChatLanguage::Ja;
    let bot = bot_with(&db, rest, ja);
    assert_eq!(first_line(bot, marked_request).await, "**⚠️ 重い申請**");
}

/// A role made heavier after its request was posted is not granted by a
/// press on the old post: the presser is told it changed, the post is edited
/// to show the marker, and a press on the edited post decides.
#[tokio::test]
async fn a_role_made_heavier_after_the_post_needs_a_fresh_look() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let bot = bot_with(&db, rest, discord_config());
    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, APPROVER, approver).await;
    let agent = user(&db, "agent-ci", true).await;
    let role = target(&db, "db-replica").await;
    notify::scan(&bot).await.unwrap();
    let id = request(&db, agent, role, 600, false).await;
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
    let old_id = calls
        .lock()
        .await
        .iter()
        .find(|(m, p, _)| m == "POST" && p == "channels/100/messages")
        .map(|(_, _, b)| b["components"][0]["components"][0]["custom_id"].clone())
        .unwrap();
    assert_eq!(old_id, json!(current_approve_id(&db, id).await.unwrap()));
    assert!(
        old_id
            .as_str()
            .unwrap()
            .starts_with(&format!("wg:approve:{id}:0:"))
    );

    let (gateway_url, _identify, events) = mock_gateway().await;
    let _bot_tasks = crate::start(
        bot.clone(),
        Secret::new(TOKEN.into()),
        Some(gateway_url),
        Net::default(),
    );
    for _ in 0..100 {
        if bot.bot_user_id.read().await.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // An administrator lets the role show secrets unmasked after the post
    let mut model: Role::ActiveModel = Role::Entity::find_by_id(role)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into();
    model.secrets_unmasked = Set(true);
    model.update(&db).await.unwrap();

    let status = |db: DatabaseConnection| async move {
        TicketRequest::Entity::find_by_id(id)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .status
    };
    let mut pressed = press(&db, "9301", APPROVER, "approve", id).await;
    pressed["d"]["data"]["custom_id"] = old_id;
    events.send(pressed).await.unwrap();
    let answer = followup_text(&calls, "9301").await;
    assert!(answer.contains("the request changed"), "{answer}");
    assert_eq!(status(db.clone()).await, TicketRequestStatus::Pending);
    // A post from before buttons carried the weight counts as showing none
    events
        .send(raw_press("9302", APPROVER, &format!("wg:approve:{id}")))
        .await
        .unwrap();
    let answer = followup_text(&calls, "9302").await;
    assert!(answer.contains("the request changed"), "{answer}");
    assert_eq!(status(db.clone()).await, TicketRequestStatus::Pending);

    // The post now shows the marker first, and its button the new weight
    let edited = calls
        .lock()
        .await
        .iter()
        .rev()
        .find(|(m, _, b)| m == "PATCH" && b["components"].is_array())
        .map(|(_, _, b)| b.clone())
        .unwrap();
    // Unmasked secrets make the role heavy
    assert_eq!(
        edited["content"].as_str().unwrap().lines().next().unwrap(),
        "**⚠️ Heavy request**"
    );
    assert!(
        edited["content"]
            .as_str()
            .unwrap()
            .contains("Runs: no commands; secrets not masked")
    );
    // The reply under it was brought up to date too
    assert!(calls.lock().await.iter().any(|(m, _, b)| {
        m == "PATCH"
            && b["content"]
                .as_str()
                .is_some_and(|c| c.starts_with("Commands of role"))
    }));
    let new_id = edited["components"][0]["components"][0]["custom_id"].clone();
    assert_eq!(new_id, json!(current_approve_id(&db, id).await.unwrap()));
    assert!(
        new_id
            .as_str()
            .unwrap()
            .starts_with(&format!("wg:approve:{id}:6:"))
    );

    let mut pressed = press(&db, "9303", APPROVER, "approve", id).await;
    pressed["d"]["data"]["custom_id"] = new_id;
    events.send(pressed).await.unwrap();
    assert_eq!(
        followup_text(&calls, "9303").await,
        format!("Approved request {id}.")
    );
    assert_eq!(status(db.clone()).await, TicketRequestStatus::Approved);
}

/// The value the masking tests register. One value for all of them: the
/// registry is one per process, and each test reloads it from its own
/// database.
const MASKED_VALUE: &str = "wg-reply-secret-5c1d9e";

/// Registers `secret` for masking, under the name `reply-test`
async fn masked_value(db: &DatabaseConnection, secret: &str) {
    use warpgate_db_entities::{MaskedSecret, MaskedSecretValue};
    let now = OffsetDateTime::now_utc();
    let masked = MaskedSecret::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set("reply-test".into()),
        replacement: Set(None),
        created: Set(now),
        updated: Set(now),
    }
    .insert(db)
    .await
    .unwrap();
    MaskedSecretValue::ActiveModel {
        id: Set(Uuid::new_v4()),
        secret_id: Set(masked.id),
        value: Set(secret.into()),
        created: Set(now),
    }
    .insert(db)
    .await
    .unwrap();
    warpgate_core::secret_masking::reload(db).await.unwrap();
}

/// A role with many targets and long command lines, one of each holding a
/// value registered for masking
async fn big_role(db: &DatabaseConnection, secret: &str) -> RoleId {
    use warpgate_db_entities::{RegisteredCommand, RoleCommand, TargetRoleAssignment};
    masked_value(db, secret).await;

    let role = target(db, "ops").await;
    let mut model: Role::ActiveModel = Role::Entity::find_by_id(role)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .into();
    model.description = Set(format!("token {secret} for <@&1> @everyone"));
    model.update(db).await.unwrap();
    for i in 0..40 {
        let name = if i == 7 {
            format!("host-{secret}")
        } else {
            format!("host-{i:02}-{}", "x".repeat(50))
        };
        let t = warpgate_common::TargetId(Uuid::new_v4());
        warpgate_db_entities::Target::ActiveModel {
            id: Set(t),
            name: Set(name),
            description: Set(String::new()),
            kind: Set(warpgate_db_entities::Target::TargetKind::Ssh),
            options: Set(json!({})),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_requests_role_holders_only: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        TargetRoleAssignment::ActiveModel {
            target_id: Set(t),
            role_id: Set(role),
        }
        .insert(db)
        .await
        .unwrap();
    }
    for i in 0..30 {
        let id = Uuid::new_v4();
        let literal = if i == 3 {
            secret.to_string()
        } else {
            "y".repeat(120)
        };
        RegisteredCommand::ActiveModel {
            id: Set(id),
            name: Set(format!("cmd-{i:02}")),
            description: Set(String::new()),
            program: Set("/usr/bin/systemctl".into()),
            args: Set(format!("restart --tag={literal} {{unit}}")),
            params: Set("unit = unit".into()),
        }
        .insert(db)
        .await
        .unwrap();
        RoleCommand::ActiveModel {
            role_id: Set(role),
            command_id: Set(id),
        }
        .insert(db)
        .await
        .unwrap();
    }
    role
}

/// An alert's text and a report's title, agent and target are shown like
/// every other text of a message: a value registered for masking never
/// leaves.
#[tokio::test]
async fn alerts_and_report_notices_mask_registered_values() {
    let db = db().await;
    let secret = MASKED_VALUE;
    // A message escapes the hyphens, so the value is looked for by its last
    // part
    let tail = secret.rsplit('-').next().unwrap();
    masked_value(&db, secret).await;
    let mut discord = discord_config();
    discord.channels.alerts = Some("200".into());
    discord.channels.periodic_checks = Some("300".into());
    let bot = bot_with(&db, Url::parse("http://127.0.0.1:9/").unwrap(), discord);
    let s = bot.settings().await.unwrap();

    let entry = Uuid::new_v4();
    LogEntry::ActiveModel {
        id: Set(entry),
        text: Set(format!("refused {secret}")),
        target: Set("audit".into()),
        values: Set(json!({
            "_type": "AgentRequestRefused1",
            "username": format!("user-{secret}"),
            "target_name": format!("host-{secret}"),
        })),
        timestamp: Set(OffsetDateTime::now_utc()),
        session_id: Set(None),
        username: Set(None),
        related_users: Set(None),
        related_access_roles: Set(None),
        related_admin_roles: Set(None),
    }
    .insert(&db)
    .await
    .unwrap();
    let alert = notify::compose(&bot, &s, notify::KIND_ALERT, &entry.to_string())
        .await
        .unwrap()
        .unwrap();
    let content = alert.body["content"].as_str().unwrap();
    assert!(!content.contains(tail), "{content}");
    for expected in [
        "refused \\[REPLY\\-TEST\\]",
        "user\\-\\[REPLY\\-TEST\\]",
        "host\\-\\[REPLY\\-TEST\\]",
    ] {
        assert!(content.contains(expected), "{expected}: {content}");
    }

    let report = Uuid::new_v4();
    AgentReport::ActiveModel {
        id: Set(report),
        agent_id: Set(None),
        agent_username: Set(format!("agent-{secret}")),
        credential_id: Set(None),
        kind: Set("periodic_check".into()),
        severity: Set("info".into()),
        title: Set(format!("found {secret} in a file")),
        target_id: Set(None),
        target_name: Set(Some(format!("host-{secret}"))),
        ticket_request_id: Set(None),
        user_session_id: Set(None),
        body: Set("all fine".into()),
        created: Set(OffsetDateTime::now_utc()),
    }
    .insert(&db)
    .await
    .unwrap();
    let post = notify::compose(&bot, &s, notify::KIND_REPORT, &report.to_string())
        .await
        .unwrap()
        .unwrap();
    let content = post.body["content"].as_str().unwrap();
    assert!(!content.contains(tail), "{content}");
    for expected in [
        "found \\[REPLY\\-TEST\\] in a file",
        "agent\\-\\[REPLY\\-TEST\\]",
        "host\\-\\[REPLY\\-TEST\\]",
    ] {
        assert!(content.contains(expected), "{expected}: {content}");
    }
}

/// The post shows the first targets and a count; the reply lists every
/// target and command line, split under Discord's 2000 characters, each
/// part numbered. A value registered for masking never leaves, in either.
#[tokio::test]
async fn the_post_and_its_reply_show_the_role_masked_and_split() {
    let db = db().await;
    let secret = MASKED_VALUE;
    let agent = user(&db, "agent-ci", true).await;
    let role = big_role(&db, secret).await;
    let id = request(&db, agent, role, 600, false).await;
    let bot = bot_with(
        &db,
        Url::parse("http://127.0.0.1:9/").unwrap(),
        discord_config(),
    );
    let s = bot.settings().await.unwrap();

    let post = notify::compose(&bot, &s, notify::KIND_REQUEST, &id.to_string())
        .await
        .unwrap()
        .unwrap();
    let content = post.body["content"].as_str().unwrap();
    assert!(!content.contains(secret), "{content}");
    assert!(content.contains("New targets: "), "{content}");
    assert!(content.contains("+35 more"), "{content}");
    assert!(content.contains("Runs: 30 registered commands (listed in the reply); secrets masked"));
    assert!(
        content.contains("Role description: token \\[REPLY\\-TEST\\]"),
        "{content}"
    );
    assert!(!content.contains("<@&1>"), "{content}");
    assert!(content.chars().count() <= 2000);

    let role_model = Role::Entity::find_by_id(role)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let shown = warpgate_core::shown_role::load(&db, &role_model, agent)
        .await
        .unwrap();
    let parts = notify::reply_texts(ChatLanguage::En, id, &shown);
    assert!(parts.len() > 1, "{parts:?}");
    let all = parts.join("\n");
    assert!(!all.contains(secret));
    for (i, part) in parts.iter().enumerate() {
        assert!(part.chars().count() <= 2000, "part {i}");
        assert!(part.starts_with(&format!(
            "Commands of role ops, request {id} ({}/{})",
            i + 1,
            parts.len()
        )));
    }
    assert!(all.contains("Targets (40):"));
    for i in (0..40).filter(|i| *i != 7) {
        assert!(all.contains(&format!("• host\\-{i:02}\\-")), "target {i}");
    }
    assert!(all.contains("• host\\-\\[REPLY\\-TEST\\]"), "{all}");
    for i in 0..30 {
        assert!(
            all.contains(&format!(
                "• cmd\\-{i:02}: /usr/bin/systemctl restart \\-\\-tag="
            )),
            "command {i}: {all}"
        );
    }
    assert!(all.contains("\\-\\-tag=\\[REPLY\\-TEST\\] {unit}"), "{all}");
    assert!(all.contains("    unit = unit"));

    // Any command: no list, the reply says there is no restriction
    let mut model: Role::ActiveModel = role_model.into();
    model.any_command = Set(true);
    let role_model = model.update(&db).await.unwrap();
    let shown = warpgate_core::shown_role::load(&db, &role_model, agent)
        .await
        .unwrap();
    let parts = notify::reply_texts(ChatLanguage::Ja, id, &shown);
    let all = parts.join("\n");
    assert!(all.contains("制限なし：ロールのターゲットで任意のコマンドを実行できます。"));
    assert!(!all.contains("cmd\\-"));
}

// --- Through a proxy ----------------------------------------------------------
//
// The bot is given Discord's real host names; a fake CONNECT proxy tunnels
// them to TLS fronts of the mocks above, using a test CA (`net::TestNet`,
// which exists only under `cfg(test)`). Direct connections to those names
// land on a "trap" listener, so any connection that bypasses the proxy is
// counted.

const GATEWAY_HOST: &str = "gateway.discord.gg";
const RESUME_HOST: &str = "gateway-us-east1-b.discord.gg";

struct Tls {
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
}

fn tls() -> Tls {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.pem(), ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec![
        "discord.com".to_string(),
        GATEWAY_HOST.to_string(),
        RESUME_HOST.to_string(),
    ])
    .unwrap()
    .signed_by(&leaf_key, &issuer)
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    Tls {
        server: Arc::new(server),
        client: Arc::new(client),
    }
}

/// Terminates TLS and passes the plaintext on to `backend`.
async fn tls_front(tls: &Tls, backend: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.server.clone());
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut upstream = TcpStream::connect(backend).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    addr
}

#[derive(Default)]
struct FakeProxy {
    /// `host:port` of every CONNECT seen.
    connects: Mutex<Vec<String>>,
}

impl FakeProxy {
    async fn saw(&self, authority: &str) -> bool {
        self.connects.lock().await.iter().any(|a| a == authority)
    }
}

/// A CONNECT proxy. With `routes`, tunnels each host name to its address;
/// without, refuses everything with 403.
async fn fake_proxy(routes: Option<HashMap<String, SocketAddr>>) -> (ProxyAddr, Arc<FakeProxy>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(FakeProxy::default());
    let seen = state.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let routes = routes.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let head = String::from_utf8(head).unwrap();
                let mut parts = head.split(' ');
                assert_eq!(parts.next(), Some("CONNECT"), "{head}");
                let authority = parts.next().unwrap().to_string();
                seen.connects.lock().await.push(authority.clone());
                let host = authority.rsplit_once(':').unwrap().0;
                let Some(target) = routes.as_ref().and_then(|r| r.get(host)) else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n")
                        .await;
                    return;
                };
                let mut upstream = TcpStream::connect(target).await.unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    (
        ProxyAddr {
            host: "127.0.0.1".into(),
            port,
        },
        state,
    )
}

/// Counts connections made to it; stands in for "Discord, reached directly".
async fn trap() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (addr, count)
}

/// Every Discord host name a direct connection could go to, sent to `trap`
fn trapped_net(tls: &Tls, proxy: ProxyAddr, trap: SocketAddr) -> Net {
    Net {
        proxy: Some(proxy),
        test: Some(TestNet {
            tls: tls.client.clone(),
            direct: ["discord.com", GATEWAY_HOST, RESUME_HOST]
                .into_iter()
                .map(|h| (h.to_string(), trap))
                .collect(),
        }),
    }
}

fn api_base() -> Url {
    Url::parse(http::API_BASE).unwrap()
}

fn local_addr(url: &str) -> SocketAddr {
    let url = Url::parse(url).unwrap();
    format!("{}:{}", url.host_str().unwrap(), url.port().unwrap())
        .parse()
        .unwrap()
}

#[tokio::test]
async fn rest_gateway_and_resume_go_through_the_proxy() {
    let tls = tls();
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let (gateway, identify, events, resumes) =
        mock_gateway_resuming_at(Some(format!("wss://{RESUME_HOST}"))).await;
    let rest_front = tls_front(&tls, local_addr(rest.as_str())).await;
    let gateway_front = tls_front(&tls, local_addr(&gateway)).await;
    let (trap_addr, trapped) = trap().await;
    let (proxy, proxied) = fake_proxy(Some(HashMap::from([
        ("discord.com".to_string(), rest_front),
        (GATEWAY_HOST.to_string(), gateway_front),
        (RESUME_HOST.to_string(), gateway_front),
    ])))
    .await;
    let net = trapped_net(&tls, proxy.clone(), trap_addr);
    let mut config = discord_config();
    config.proxy = Some(proxy.url());
    let bot = bot_with_net(&db, api_base(), config, &net);

    // REST: a request is posted to its channel
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    notify::scan(&bot).await.unwrap();
    request(&db, agent, listed, 600, false).await;
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
    assert!(
        calls
            .lock()
            .await
            .iter()
            .any(|(m, p, _)| m == "POST" && p == &format!("channels/{CHANNEL}/messages"))
    );

    // Gateway: its URL comes from REST, then Identify through the tunnel
    let _bot_tasks = crate::start(bot.clone(), Secret::new(TOKEN.into()), None, net);
    eventually("Identify", || {
        let identify = identify.clone();
        async move { identify.lock().await.is_some() }
    })
    .await;
    assert_eq!(identify.lock().await.as_ref().unwrap()["token"], TOKEN);

    // Reconnect (op 7): the resume goes to the URL from READY, also through the proxy
    events.send(json!({"op": 7, "d": null})).await.unwrap();
    eventually("Resume", || {
        let resumes = resumes.clone();
        async move { !resumes.lock().await.is_empty() }
    })
    .await;
    assert_eq!(resumes.lock().await[0]["session_id"], "s1");

    for authority in [
        "discord.com:443".to_string(),
        format!("{GATEWAY_HOST}:443"),
        format!("{RESUME_HOST}:443"),
    ] {
        assert!(proxied.saw(&authority).await, "{authority}");
    }
    assert_eq!(trapped.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_refusing_proxy_leads_to_no_direct_connection() {
    let tls = tls();
    let db = db().await;
    let (trap_addr, trapped) = trap().await;
    let (proxy, proxied) = fake_proxy(None).await;
    let net = trapped_net(&tls, proxy.clone(), trap_addr);
    let mut config = discord_config();
    config.proxy = Some(proxy.url());
    let bot = bot_with_net(&db, api_base(), config, &net);
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    notify::scan(&bot).await.unwrap();
    request(&db, agent, listed, 600, false).await;
    notify::scan(&bot).await.unwrap();
    let _ = notify::deliver_due(&bot).await;
    // The Gateway at a fixed URL, so that it is tried without REST
    let _bot_tasks = crate::start(
        bot.clone(),
        Secret::new(TOKEN.into()),
        Some(format!("wss://{GATEWAY_HOST}")),
        net,
    );
    eventually("refused CONNECTs to REST and the Gateway", || {
        let proxied = proxied.clone();
        async move {
            proxied.saw("discord.com:443").await
                && proxied.saw(&format!("{GATEWAY_HOST}:443")).await
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(trapped.load(Ordering::SeqCst), 0);
    // The post stays queued for a retry
    let queued = DiscordOutbox::Entity::find().all(&db).await.unwrap();
    assert!(!queued.is_empty());
    assert!(queued.iter().all(|o| o.delivered_at.is_none()));
}

#[tokio::test]
async fn a_proxy_that_is_down_leads_to_no_direct_connection() {
    let tls = tls();
    let db = db().await;
    let (trap_addr, trapped) = trap().await;
    let down = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let proxy = ProxyAddr {
        host: "127.0.0.1".into(),
        port: down,
    };
    let net = trapped_net(&tls, proxy.clone(), trap_addr);
    let mut config = discord_config();
    config.proxy = Some(proxy.url());
    let bot = bot_with_net(&db, api_base(), config, &net);
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    notify::scan(&bot).await.unwrap();
    request(&db, agent, listed, 600, false).await;
    notify::scan(&bot).await.unwrap();
    let _ = notify::deliver_due(&bot).await;
    let _bot_tasks = crate::start(
        bot.clone(),
        Secret::new(TOKEN.into()),
        Some(format!("wss://{GATEWAY_HOST}")),
        net,
    );
    // Two Gateway attempts at least (the first retry waits up to a second)
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(trapped.load(Ordering::SeqCst), 0);
    let queued = DiscordOutbox::Entity::find().all(&db).await.unwrap();
    assert!(!queued.is_empty());
    assert!(queued.iter().all(|o| o.delivered_at.is_none()));
}
