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
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Database, DatabaseConnection, EntityTrait, QueryFilter, Set,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, mpsc};
use tokio_tungstenite::tungstenite::Message;
use url::Url;
use uuid::Uuid;
use warpgate_common::{
    ChatLanguage, DiscordConfig, PostQuantumService, RoleId, Secret, ServiceSet, UserId,
    WarpgateConfig, WarpgateConfigStore,
};
use warpgate_core::background_tasks::{self, DISCORD, Group};
use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
use warpgate_db_entities::TicketRequest::TicketRequestStatus;
use warpgate_db_entities::{
    AdminRole, AgentReport, ChatIntegrationSettings, DiscordComment, DiscordOutbox, DiscordPost,
    DiscordUserLink, LogEntry, RequestableRole, Role, TicketRequest, User, UserAdminRoleAssignment,
};
use warpgate_tls::TlsCryptoLevel;

use crate::net::{Net, ProxyAddr, TestNet};
use crate::{Bot, Settings, http, notify};

type Calls = Arc<Mutex<Vec<(String, String, Value)>>>;

const TOKEN: &str = "test-bot-token";
const CHANNEL: &str = "100";
const APPROVER: &str = "111";
const OUTSIDER: &str = "222";
const REQUESTER: &str = "333";
const BYSTANDER: &str = "555";

/// A message whose body contains this text is refused with a server error
#[derive(Clone, Default)]
struct FailWith(Arc<Mutex<Option<String>>>);

#[handler]
async fn create_message(
    Path(channel): Path<String>,
    Json(body): Json<Value>,
    calls: Data<&Calls>,
    fail: Data<&FailWith>,
) -> poem::Result<Json<Value>> {
    let refused = fail
        .0
        .0
        .lock()
        .await
        .as_ref()
        .is_some_and(|text| body.to_string().contains(text.as_str()));
    let mut calls = calls.lock().await;
    calls.push(("POST".into(), format!("channels/{channel}/messages"), body));
    if refused {
        return Err(poem::Error::from_status(
            poem::http::StatusCode::INTERNAL_SERVER_ERROR,
        ));
    }
    Ok(Json(json!({"id": format!("{}", 5000 + calls.len())})))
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
    let mut calls = calls.lock().await;
    calls.push(("POST".into(), format!("webhooks/{app}/{token}"), body));
    // Ids apart from those of channel messages
    Json(json!({"id": format!("{}", 70000 + calls.len())}))
}

/// The Gateway URL Discord hands out, as the real one looks
#[handler]
async fn gateway_bot() -> Json<Value> {
    Json(json!({"url": format!("wss://{GATEWAY_HOST}"), "shards": 1}))
}

async fn mock_rest() -> (Url, Calls) {
    let (url, calls, _) = mock_rest_failing().await;
    (url, calls)
}

/// [`mock_rest`] whose channel messages can be made to fail
async fn mock_rest_failing() -> (Url, Calls, FailWith) {
    let calls: Calls = Arc::default();
    let fail = FailWith::default();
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
        .data(calls.clone())
        .data(fail.clone());
    tokio::spawn(poem::Server::new_with_acceptor(acceptor).run(app));
    (
        Url::parse(&format!("http://{addr}/api/v10/")).unwrap(),
        calls,
        fail,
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
                                    "d": {"session_id": "s1", "resume_gateway_url": resume_url, "user": {"id": "999"}, "application": {"id": "777"}}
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
        gitops_manage: Set(false),
        ssh_keys_create: Set(false),
        ssh_keys_edit: Set(false),
        ssh_keys_delete: Set(false),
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
        services: None,
        wake: tokio::sync::Notify::new(),
        started,
        bot_user_id: RwLock::new(None),
        application_id: RwLock::new(Some("777".into())),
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
    let mut pressed = raw_press(interaction, presser, &custom_id);
    // On the message posted for the request, when there is one
    if let Some(post) = DiscordPost::Entity::find()
        .filter(DiscordPost::Column::Kind.eq(notify::KIND_REQUEST))
        .filter(DiscordPost::Column::RefId.eq(request_id.to_string()))
        .one(db)
        .await
        .unwrap()
    {
        pressed["d"]["channel_id"] = json!(post.channel_id);
        pressed["d"]["message"] = json!({"id": post.message_id, "channel_id": post.channel_id});
    }
    pressed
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
            "channel_id": CHANNEL,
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
        quiet_group(),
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
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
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
        quiet_group(),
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
    // A request deleted after its message was posted
    let gone = Uuid::new_v4();
    DiscordPost::ActiveModel {
        id: Set(Uuid::new_v4()),
        kind: Set(notify::KIND_REQUEST.into()),
        ref_id: Set(gone.to_string()),
        channel_id: Set(CHANNEL.into()),
        message_id: Set("8888".into()),
        thread_id: Set(None),
        created: Set(OffsetDateTime::now_utc()),
    }
    .insert(&db)
    .await
    .unwrap();
    events
        .send(press(&db, "9203", APPROVER, "approve", gone).await)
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
        stored_at: sea_orm::ActiveValue::NotSet,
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
        services: None,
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

    let _one = SUPERVISOR.lock().await;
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
    // Every connection above was replaced or stopped on purpose: none of
    // that is a stop by an unexpected error
    assert_eq!(background_tasks::stopped(DISCORD), None);
    supervisor.abort();
}

/// One supervisor at a time: they share the status and the record of stops.
static SUPERVISOR: Mutex<()> = Mutex::const_new(());

/// A group for tasks started by a test itself: they end with the test,
/// which is not reported as a stop.
pub(crate) fn quiet_group() -> Arc<Group> {
    let group = Group::new(DISCORD);
    group.retire();
    Arc::new(group)
}

/// A task of the running bot panics: the stop is recorded with where and
/// what (the token replaced, on one line), the rest of the bot is stopped,
/// nothing starts it again (not a while, not a save), and starting it in
/// the admin interface does.
#[tokio::test]
async fn a_stopped_task_is_shown_and_not_started_again() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _one = SUPERVISOR.lock().await;
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let (gateway_url, identify, _events) = mock_gateway().await;
    let store = WarpgateConfigStore {
        discord: discord_config(),
        ..Default::default()
    };
    let ctx = crate::Ctx {
        db: db.clone(),
        config: Arc::new(Mutex::new(WarpgateConfig { store })),
        secrets: Arc::new(FakeSecrets::default()),
        services: None,
        test: Some((rest, gateway_url)),
    };
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    let posts = || {
        let calls = calls.clone();
        async move {
            calls
                .lock()
                .await
                .iter()
                .filter(|(m, p, _)| m == "POST" && p.ends_with("/messages"))
                .count()
        }
    };
    save(&db, json!({}), "stop-test-token").await;
    let supervisor = tokio::spawn(async move { crate::supervise(&ctx).await });
    eventually("identify", || async { identify.lock().await.is_some() }).await;

    // Only this test's bot takes it (its token is used nowhere else):
    // other tests run bots at the same time
    *crate::TEST_PANIC.lock().unwrap() = Some((
        "stop-test-token".into(),
        "notifications broke with stop-test-token\nand more".into(),
    ));
    eventually("stopped", || async {
        background_tasks::stopped(DISCORD).is_some()
    })
    .await;
    let stopped = background_tasks::stopped(DISCORD).unwrap();
    assert!(
        stopped.location.as_deref().is_some_and(|l| l
            .replace('\\', "/")
            .contains("warpgate-discord/src/lib.rs:")),
        "{stopped:?}"
    );
    assert_eq!(stopped.message, "notifications broke with [token] and more");

    // Nothing runs: no post, no new Gateway connection, not after a while
    // and not after the settings are saved
    let before = posts().await;
    *identify.lock().await = None;
    request(&db, agent, listed, 600, false).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    save(&db, json!({}), "stop-test-token").await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(posts().await, before);
    assert!(identify.lock().await.is_none());
    assert_eq!(background_tasks::stopped(DISCORD), Some(stopped));

    // Started again by an administrator: a new connection, and the request
    // waiting meanwhile is posted
    background_tasks::start(DISCORD).unwrap();
    eventually("identify again", || async {
        identify.lock().await.is_some()
    })
    .await;
    eventually("posted", || async { posts().await > before }).await;
    assert_eq!(background_tasks::stopped(DISCORD), None);
    assert_eq!(
        background_tasks::start(DISCORD),
        Err(background_tasks::StartError::NotStopped)
    );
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
            crypto_level: TlsCryptoLevel::Normal,
        },
        bot: bot.clone(),
        group: quiet_group(),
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

/// An accepted Approve or Deny press wakes the notification loop, so the
/// decision is shown now rather than at the next pass.
#[tokio::test]
async fn an_accepted_ticket_press_wakes_the_notification_loop() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let bot = bot_with(&db, rest, discord_config());
    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, APPROVER, approver).await;
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    notify::scan(&bot).await.unwrap();
    let approved = request(&db, agent, listed, 600, false).await;
    let denied = request(&db, agent, listed, 600, false).await;
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();

    let woken = || async {
        tokio::time::timeout(Duration::from_millis(100), bot.wake.notified())
            .await
            .is_ok()
    };
    for (n, action, id, answer) in [
        ("9251", "approve", approved, "Approved"),
        ("9252", "deny", denied, "Denied"),
    ] {
        assert!(!woken().await);
        let pressed = press(&db, n, APPROVER, action, id).await;
        crate::interactions::handle(&bot, &pressed["d"]).await;
        assert!(followup_text(&calls, n).await.starts_with(answer));
        assert!(woken().await, "{action}");
    }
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
            stored_at: sea_orm::ActiveValue::NotSet,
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
        report: Box::new(|_| {}),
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

/// While the Gateway cannot be reached, why is reported (no token, no URL);
/// once READY arrives the report is cleared.
#[tokio::test]
async fn an_unreachable_gateway_is_reported_until_ready() {
    // A port nothing listens on
    let dead = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("ws://{}", listener.local_addr().unwrap())
    };
    let (live, _identify, _events) = mock_gateway().await;
    let reports: Arc<std::sync::Mutex<Vec<Option<&'static str>>>> = Arc::default();
    let seen = reports.clone();
    let gateway = crate::gateway::Gateway {
        token: Secret::new(TOKEN.into()),
        intents: 1,
        allow_plaintext: true,
        hello_timeout: Duration::from_millis(500),
        net: Net::default(),
        report: Box::new(move |problem| seen.lock().unwrap().push(problem)),
    };
    let (tx, mut rx) = mpsc::channel(4);
    let asked = Arc::new(AtomicUsize::new(0));
    let run = tokio::spawn(async move {
        gateway
            .run(
                move || {
                    let n = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let url = match n {
                        0 => None,
                        1 => Some(dead.clone()),
                        _ => Some(live.clone()),
                    };
                    async move { url }
                },
                tx,
            )
            .await
    });
    let ready = tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .unwrap();
    assert!(matches!(ready, Some(crate::gateway::Event::Ready { .. })));
    run.abort();
    let reports = reports.lock().unwrap().clone();
    assert_eq!(
        reports,
        vec![
            Some("could not get the Gateway URL; retrying"),
            Some("could not connect to the Gateway; retrying"),
            None,
        ]
    );
}

/// The running bot shows the Gateway's problem on its status.
#[tokio::test]
async fn the_bot_shows_why_the_gateway_is_not_connected() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, _calls) = mock_rest().await;
    let bot = bot_with(&db, rest, discord_config());
    let dead = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("ws://{}", listener.local_addr().unwrap())
    };
    let tasks = crate::start(
        bot.clone(),
        Secret::new(TOKEN.into()),
        Some(dead),
        Net::default(),
        quiet_group(),
    );
    let problem = || bot.problem.lock().unwrap().clone();
    for _ in 0..100 {
        if problem().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for task in tasks {
        task.abort();
    }
    let problem = problem().unwrap();
    assert_eq!(problem, "could not connect to the Gateway; retrying");
    assert!(!problem.contains(TOKEN));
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
    audit_entry_at(db, OffsetDateTime::now_utc()).await
}

/// An alert logged at `logged`, stored now
async fn audit_entry_at(db: &DatabaseConnection, logged: OffsetDateTime) -> Uuid {
    let id = Uuid::new_v4();
    LogEntry::ActiveModel {
        id: Set(id),
        text: Set("Agent credential refused outside the agent API".into()),
        target: Set("audit".into()),
        values: Set(json!({"_type": "AgentRequestRefused1"})),
        timestamp: Set(logged),
        stored_at: sea_orm::ActiveValue::NotSet,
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

/// Alerts are found by when their entry was stored: one logged 10 minutes
/// ago and stored now is queued once; one logged before alerts were last
/// seen off is not, also when stored after they were switched on; a row
/// whose stored time is its event time (as the migration fills existing
/// rows) is not queued.
#[tokio::test]
async fn alerts_are_found_by_when_they_were_stored() {
    use sea_orm::PaginatorTrait;
    use sea_orm::prelude::Expr;
    use warpgate_db_entities::DiscordCursor;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let mut discord = discord_config();
    discord.record_thread_comments = false;
    discord.channels.alerts = Some("200".into());
    discord.alert_events = vec!["AgentRequestRefused1".into()];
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
    let posted = |id: Uuid| {
        let calls = calls.clone();
        async move {
            calls
                .lock()
                .await
                .iter()
                .filter(|(m, p, b)| {
                    m == "POST"
                        && p == "channels/200/messages"
                        && b.to_string().contains(&id.to_string())
                })
                .count()
        }
    };
    let queued = |id: Uuid| {
        let db = db.clone();
        async move {
            DiscordOutbox::Entity::find()
                .filter(DiscordOutbox::Column::Kind.eq(notify::KIND_ALERT))
                .filter(DiscordOutbox::Column::RefId.eq(id.to_string()))
                .count(&db)
                .await
                .unwrap()
        }
    };

    run().await;
    // Alerts have been on for an hour
    let now = OffsetDateTime::now_utc();
    DiscordCursor::Entity::update_many()
        .col_expr(
            DiscordCursor::Column::Position,
            Expr::value(now - time::Duration::hours(1)),
        )
        .filter(DiscordCursor::Column::Name.eq("audit:off"))
        .exec(&db)
        .await
        .unwrap();

    let late = audit_entry_at(&db, now - time::Duration::minutes(10)).await;
    run().await;
    run().await;
    assert_eq!(queued(late).await, 1);
    assert_eq!(posted(late).await, 1);

    // Two overlapping scans: queued once
    let ordinary = audit_entry(&db).await;
    run().await;
    run().await;
    assert_eq!(queued(ordinary).await, 1);
    assert_eq!(posted(ordinary).await, 1);

    // Stored before the upgrade: the migration gave it its event time
    let existing = audit_entry_at(&db, now - time::Duration::minutes(10)).await;
    LogEntry::Entity::update_many()
        .col_expr(
            LogEntry::Column::StoredAt,
            Expr::col(LogEntry::Column::Timestamp),
        )
        .filter(LogEntry::Column::Id.eq(existing))
        .exec(&db)
        .await
        .unwrap();
    run().await;
    assert_eq!(queued(existing).await, 0);

    // Logged before alerts were last seen off, stored after they were on
    let before_off = OffsetDateTime::now_utc();
    set(|c| c.posts.alerts = Some(false)).await;
    run().await;
    set(|c| c.posts.alerts = None).await;
    run().await;
    let while_off = audit_entry_at(&db, before_off).await;
    run().await;
    run().await;
    assert_eq!(queued(while_off).await, 0);
    assert_eq!(posted(while_off).await, 0);
}

/// Alerts queued by one scan are posted in the order their events happened,
/// whatever order they were stored in. One that fails does not hold back
/// the others and is retried as before. A report notice queued with them is
/// posted as before.
#[tokio::test]
async fn alerts_are_posted_in_the_order_their_events_happened() {
    use sea_orm::prelude::Expr;
    use warpgate_db_entities::DiscordCursor;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, calls, fail) = mock_rest_failing().await;
    let mut discord = discord_config();
    discord.record_thread_comments = false;
    discord.channels.alerts = Some("200".into());
    discord.channels.work_logs = Some("300".into());
    discord.alert_events = vec!["AgentRequestRefused1".into()];
    let bot = bot_with(&db, rest, discord);
    let run = || {
        let bot = bot.clone();
        async move {
            notify::scan(&bot).await.unwrap();
            notify::deliver_due(&bot).await.unwrap();
        }
    };
    let posts = |channel: &'static str, id: Uuid| {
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
    let now = OffsetDateTime::now_utc();
    // Alerts have been on for an hour
    DiscordCursor::Entity::update_many()
        .col_expr(
            DiscordCursor::Column::Position,
            Expr::value(now - time::Duration::hours(1)),
        )
        .filter(DiscordCursor::Column::Name.eq("audit:off"))
        .exec(&db)
        .await
        .unwrap();

    // Stored in this order; the events happened 3, 1, 5, 2, 4 minutes ago
    let mut alerts = vec![];
    for minutes in [3, 1, 5, 2, 4] {
        let logged = now - time::Duration::minutes(minutes);
        alerts.push((minutes, audit_entry_at(&db, logged).await));
    }
    let log = work_log(&db).await;
    alerts.sort_by_key(|(minutes, _)| std::cmp::Reverse(*minutes));
    let in_event_order: Vec<Uuid> = alerts.iter().map(|(_, id)| *id).collect();
    let first = in_event_order[0];
    *fail.0.lock().await = Some(first.to_string());

    run().await;
    let posted: Vec<Uuid> = calls
        .lock()
        .await
        .iter()
        .filter(|(m, p, _)| m == "POST" && p == "channels/200/messages")
        .filter_map(|(_, _, b)| {
            in_event_order
                .iter()
                .copied()
                .find(|id| b.to_string().contains(&id.to_string()))
        })
        .collect();
    // The first was tried first and failed; the rest followed in order
    assert_eq!(posted, in_event_order);
    assert_eq!(posts("300", log).await, 1);
    let failed = DiscordOutbox::Entity::find()
        .filter(DiscordOutbox::Column::RefId.eq(first.to_string()))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(failed.attempts, 1);
    assert_eq!(failed.delivered_at, None);
    assert!(failed.next_attempt_at > now);

    // Its retry, once due, posts it
    *fail.0.lock().await = None;
    DiscordOutbox::Entity::update_many()
        .col_expr(DiscordOutbox::Column::NextAttemptAt, Expr::value(now))
        .filter(DiscordOutbox::Column::Id.eq(failed.id))
        .exec(&db)
        .await
        .unwrap();
    run().await;
    let retried = DiscordOutbox::Entity::find_by_id(failed.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retried.attempts, 2);
    assert!(retried.delivered_at.is_some());
    for id in &in_event_order {
        assert_eq!(posts("200", *id).await, 2 - usize::from(*id != first));
    }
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

    // Login approvals: on only when switched on, never by a channel alone
    let mut config = discord_config();
    config.channels.login_approvals = Some("400".into());
    let s = Settings::from_config(&config, None).unwrap();
    assert_eq!(s.login_approvals_channel, None);
    config.posts.login_approvals = Some(false);
    assert_eq!(
        Settings::from_config(&config, None)
            .unwrap()
            .login_approvals_channel,
        None
    );
    config.posts.login_approvals = Some(true);
    assert_eq!(
        Settings::from_config(&config, None)
            .unwrap()
            .login_approvals_channel
            .as_deref(),
        Some("400")
    );
    // Switched on, it needs a channel, and the channel is checked
    config.channels.login_approvals = None;
    let refused = Settings::from_config(&config, None)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("channels.login_approvals"), "{refused}");
    config.channels.login_approvals = Some("#logins".into());
    let refused = Settings::from_config(&config, None)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("channels.login_approvals"), "{refused}");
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
        quiet_group(),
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
    let mut pressed = press(&db, "9302", APPROVER, "approve", id).await;
    pressed["d"]["data"]["custom_id"] = json!(format!("wg:approve:{id}"));
    events.send(pressed).await.unwrap();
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
            all_targets: Set(true),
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
        stored_at: sea_orm::ActiveValue::NotSet,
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
    roots: Arc<rustls::RootCertStore>,
}

fn tls() -> Tls {
    tls_offering(None)
}

/// The fake Discord's TLS, offering only `groups` for the key exchange when
/// given
fn tls_offering(groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>) -> Tls {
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
    let server = match groups {
        None => rustls::ServerConfig::builder(),
        Some(groups) => {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = groups;
            rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
        }
    };
    let mut server = server
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    Tls {
        server: Arc::new(server),
        roots: Arc::new(roots),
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
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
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
    let _bot_tasks = crate::start(
        bot.clone(),
        Secret::new(TOKEN.into()),
        None,
        net,
        quiet_group(),
    );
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
        quiet_group(),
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
        quiet_group(),
    );
    // Two Gateway attempts at least (the first retry waits up to a second)
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(trapped.load(Ordering::SeqCst), 0);
    let queued = DiscordOutbox::Entity::find().all(&db).await.unwrap();
    assert!(!queued.is_empty());
    assert!(queued.iter().all(|o| o.delivered_at.is_none()));
}

// --- Login approvals --------------------------------------------------------

use warpgate_common::auth::{ApprovalKind, ApprovalScope};
use warpgate_common::{NodeId, UserSessionId};
use warpgate_core::approvals::ApprovalDecision;
use warpgate_db_entities::{DiscordLoginPost, SessionApprovalRequest as Sar};

use crate::logins::{LoginAction, login_custom_id};

const LOGINS: &str = "400";
const GUILD: &str = "900";

/// An administrator role that may approve sessions (and nothing about
/// ticket requests)
async fn grant_session_approval(db: &DatabaseConnection, user_id: UserId) {
    let role = Uuid::new_v4();
    AdminRole::ActiveModel {
        id: Set(role),
        name: Set(format!("session-approvers-{role}")),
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
        sessions_view: Set(true),
        sessions_terminate: Set(false),
        approve_sessions: Set(true),
        recordings_view: Set(false),
        tickets_create: Set(false),
        tickets_delete: Set(false),
        config_edit: Set(false),
        admin_roles_manage: Set(false),
        ticket_requests_manage: Set(false),
        gitops_manage: Set(false),
        ssh_keys_create: Set(false),
        ssh_keys_edit: Set(false),
        ssh_keys_delete: Set(false),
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

/// A login of `name` to `target` asking for its browser approval with
/// `key`; `ready` when nothing else is left to give
async fn login_question(
    db: &DatabaseConnection,
    user_id: UserId,
    name: &str,
    target: &str,
    key: &str,
    ready: bool,
) -> UserSessionId {
    let session_id = UserSessionId(Uuid::new_v4());
    Sar::upsert_request(
        db,
        Sar::NewRequest {
            session_id,
            target: target.into(),
            node_id: NodeId(Uuid::new_v4()),
            protocol: "SSH".into(),
            username: name.into(),
            user_id,
            remote_address: Some("203.0.113.7:50022".into()),
            match_digest: None,
            started: OffsetDateTime::now_utc(),
            about: Sar::RequestAsk::User {
                identification_string: key.into(),
                only_approval_left: ready,
            },
        },
    )
    .await
    .unwrap();
    session_id
}

async fn login_row(db: &DatabaseConnection, session_id: UserSessionId) -> Sar::Model {
    Sar::Entity::find()
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.session_id == session_id)
        .unwrap()
}

async fn login_post(
    db: &DatabaseConnection,
    session_id: UserSessionId,
) -> Option<DiscordLoginPost::Model> {
    DiscordLoginPost::Entity::find()
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.session_id == session_id)
}

/// The messages posted to the login approvals channel
async fn login_messages(calls: &Calls) -> Vec<Value> {
    calls
        .lock()
        .await
        .iter()
        .filter(|(m, p, _)| m == "POST" && p == &format!("channels/{LOGINS}/messages"))
        .map(|(_, _, b)| b.clone())
        .collect()
}

/// The last edit of a message in the login approvals channel
async fn last_login_edit(calls: &Calls, message_id: &str) -> Option<Value> {
    calls
        .lock()
        .await
        .iter()
        .filter(|(m, p, _)| {
            m == "PATCH" && p == &format!("channels/{LOGINS}/messages/{message_id}")
        })
        .map(|(_, _, b)| b.clone())
        .next_back()
}

fn has_buttons(body: &Value) -> bool {
    body["components"].as_array().is_some_and(|c| !c.is_empty())
}

async fn logins_once(bot: &Bot) {
    let settings = bot.settings().await.unwrap();
    crate::logins::run_once(bot, &settings).await.unwrap();
}

fn login_config() -> DiscordConfig {
    let mut config = discord_config();
    // The channel alone does not switch login approvals on
    config.channels.login_approvals = Some(LOGINS.into());
    config.record_thread_comments = false;
    config
}

/// A press of a login button, as Discord delivers it
fn login_payload(
    interaction: &str,
    presser: Option<&str>,
    guild: Option<&str>,
    channel: &str,
    message_id: &str,
    custom_id: &str,
) -> Value {
    let mut d = json!({
        "id": interaction,
        "application_id": "777",
        "type": 3,
        "token": format!("tok{interaction}"),
        "channel_id": channel,
        "channel": {"id": channel},
        "data": {"custom_id": custom_id, "component_type": 2},
        "message": {"id": message_id, "channel_id": channel},
    });
    if let Some(guild) = guild {
        d["guild_id"] = json!(guild);
    }
    if let Some(presser) = presser {
        d["member"] = json!({"user": {"id": presser}});
    }
    d
}

/// Presses a login button and returns the answer only the presser sees
async fn login_press(
    bot: &Bot,
    calls: &Calls,
    interaction: &str,
    presser: Option<&str>,
    guild: Option<&str>,
    channel: &str,
    message_id: &str,
    custom_id: &str,
) -> String {
    let d = login_payload(interaction, presser, guild, channel, message_id, custom_id);
    crate::interactions::handle(bot, &d).await;
    followup_text(calls, interaction).await
}

/// Logins waiting for their browser approval are posted only when switched
/// on, only once nothing else is left, never an agent's, and once. A press
/// decides only in a server, in the login approvals channel, on the very
/// message posted, by a linked enabled account allowed to approve sessions
/// (whoever's login it is), once, for this one connection. The message
/// shows how it ended: decided in Discord or in the browser, or closed.
#[tokio::test]
async fn login_approvals_are_posted_and_decided_once() {
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let bot = bot_with(&db, rest.clone(), login_config());

    let approver = user(&db, "alice", false).await;
    grant_session_approval(&db, approver).await;
    link(&db, APPROVER, approver).await;
    // May decide ticket requests, not sessions
    let bystander = user(&db, "carol", false).await;
    grant_request_management(&db, bystander).await;
    link(&db, BYSTANDER, bystander).await;
    let bob = user(&db, "bob @everyone https://evil.example", false).await;
    let agent = user(&db, "agent-ci", true).await;

    let ready = login_question(
        &db,
        bob,
        "bob @everyone https://evil.example **x**",
        "db-1",
        "AB12",
        true,
    )
    .await;
    let waiting = login_question(&db, bob, "bob", "db-2", "CD34", false).await;
    let agents = login_question(&db, agent, "agent-ci", "db-1", "EF56", true).await;
    let own = login_question(&db, approver, "alice", "", "GH78", true).await;
    let from_browser = login_question(&db, bob, "bob", "db-3", "JK90", true).await;
    let cancelled = login_question(&db, bob, "bob", "db-4", "LM12", true).await;

    // Off by default: nothing posted
    logins_once(&bot).await;
    assert!(login_messages(&calls).await.is_empty());
    assert!(login_post(&db, ready).await.is_none());

    save(&db, json!({"posts": {"login_approvals": true}}), TOKEN).await;
    logins_once(&bot).await;
    // Again, and from a second instance (a restart or another node): no
    // second post
    logins_once(&bot).await;
    logins_once(&bot_with(&db, rest, login_config())).await;

    let posted = login_messages(&calls).await;
    assert_eq!(posted.len(), 4, "{posted:#?}");
    assert!(login_post(&db, waiting).await.is_none());
    assert!(login_post(&db, agents).await.is_none());
    let post = login_post(&db, ready).await.unwrap();
    let message_id = post.message_id.clone().unwrap();
    let approve = login_custom_id(LoginAction::Approve, post.id);
    let reject = login_custom_id(LoginAction::Reject, post.id);
    let body = posted
        .iter()
        .find(|b| b.to_string().contains(&post.id.to_string()))
        .unwrap();
    assert_eq!(body["allowed_mentions"], json!({"parse": []}));
    let content = body["content"].as_str().unwrap();
    for line in [
        "**Login approval**",
        "Protocol: SSH",
        "Target: db\\-1",
        "From: 203\\.0\\.113\\.7\\:50022",
        "Security key: A B 1 2",
        "Requested: ",
        "Approve only if the user gave you this key",
    ] {
        assert!(content.contains(line), "{line} in {content}");
    }
    // Text from the login is neither a mention, nor a link, nor markdown
    assert!(!content.contains("@everyone"), "{content}");
    assert!(!content.contains("https://evil"), "{content}");
    assert!(!content.contains("**x**"), "{content}");
    assert!(has_buttons(body));
    let ids: Vec<&str> = body["components"][0]["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["custom_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [approve.as_str(), reject.as_str()]);
    assert!(!body.to_string().contains("CD34"));

    let pending = || async { login_row(&db, ready).await.status };
    let press = |interaction: &'static str,
                 presser: Option<&'static str>,
                 guild: Option<&'static str>,
                 channel: &'static str,
                 message_id: String,
                 custom_id: String| {
        let bot = bot.clone();
        let calls = calls.clone();
        async move {
            login_press(
                &bot,
                &calls,
                interaction,
                presser,
                guild,
                channel,
                &message_id,
                &custom_id,
            )
            .await
        }
    };

    // Not linked
    let answer = press(
        "8001",
        Some(OUTSIDER),
        Some(GUILD),
        LOGINS,
        message_id.clone(),
        approve.clone(),
    )
    .await;
    assert_eq!(
        answer,
        "Not done: your Discord account is not linked to a Warpgate user."
    );
    // Linked, but the account is disabled: as if not linked
    set_account_disabled(&db, approver, true).await;
    let answer = press(
        "8002",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        message_id.clone(),
        approve.clone(),
    )
    .await;
    assert_eq!(
        answer,
        "Not done: your Discord account is not linked to a Warpgate user."
    );
    set_account_disabled(&db, approver, false).await;
    // Linked, without the permission to approve sessions
    let answer = press(
        "8003",
        Some(BYSTANDER),
        Some(GUILD),
        LOGINS,
        message_id.clone(),
        approve.clone(),
    )
    .await;
    assert_eq!(
        answer,
        "Not done: your Warpgate user may not approve sessions."
    );
    // Another channel (the ticket approvals channel)
    let answer = press(
        "8004",
        Some(APPROVER),
        Some(GUILD),
        CHANNEL,
        message_id.clone(),
        approve.clone(),
    )
    .await;
    assert_eq!(answer, "Not done: logins are decided in another channel.");
    // Another message
    let answer = press(
        "8005",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        "4999".into(),
        approve.clone(),
    )
    .await;
    assert_eq!(
        answer,
        "Not done: this is not the message posted for the login."
    );
    // Another login's message with this login's button
    let own_post = login_post(&db, own).await.unwrap();
    let answer = press(
        "8006",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        own_post.message_id.clone().unwrap(),
        approve.clone(),
    )
    .await;
    assert_eq!(
        answer,
        "Not done: this is not the message posted for the login."
    );
    // Another application's button
    let mut other_app = login_payload(
        "8018",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        &message_id,
        &approve,
    );
    other_app["application_id"] = json!("778");
    crate::interactions::handle(&bot, &other_app).await;
    let answer = calls
        .lock()
        .await
        .iter()
        .find(|(_, p, _)| p == "webhooks/778/tok8018")
        .map(|(_, _, b)| b["content"].as_str().unwrap().to_string());
    assert_eq!(
        answer.as_deref(),
        Some("Not done: this button belongs to another app.")
    );
    // Before READY named this connection's application
    let known = bot.application_id.write().await.take();
    let answer = press(
        "8019",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        message_id.clone(),
        approve.clone(),
    )
    .await;
    assert_eq!(answer, "Not done: this button belongs to another app.");
    *bot.application_id.write().await = known;
    // Not in a server
    let answer = press(
        "8007",
        Some(APPROVER),
        None,
        LOGINS,
        message_id.clone(),
        approve.clone(),
    )
    .await;
    assert_eq!(answer, "Not done: the button was not pressed in a server.");
    // Nobody to tell
    let answer = press(
        "8008",
        None,
        Some(GUILD),
        LOGINS,
        message_id.clone(),
        approve.clone(),
    )
    .await;
    assert_eq!(answer, "Not done: could not tell who pressed the button.");
    // A button naming no message Warpgate posted
    let answer = press(
        "8009",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        message_id.clone(),
        login_custom_id(LoginAction::Approve, Uuid::new_v4()),
    )
    .await;
    assert_eq!(
        answer,
        "Not done: this is not the message posted for the login."
    );
    assert_eq!(pending().await, Sar::ApprovalRequestStatus::Pending);

    // Two people at once: one decision
    let (first, second) = tokio::join!(
        press(
            "8010",
            Some(APPROVER),
            Some(GUILD),
            LOGINS,
            message_id.clone(),
            approve.clone()
        ),
        press(
            "8011",
            Some(APPROVER),
            Some(GUILD),
            LOGINS,
            message_id.clone(),
            reject.clone()
        ),
    );
    let mut answers = [first, second];
    answers.sort();
    let decided = login_row(&db, ready).await;
    match decided.status {
        Sar::ApprovalRequestStatus::Approved => assert_eq!(
            answers,
            [
                "Login approved.".to_string(),
                "Not done: the login was already decided or has ended.".into()
            ]
        ),
        Sar::ApprovalRequestStatus::Rejected => assert_eq!(
            answers,
            [
                "Login rejected.".to_string(),
                "Not done: the login was already decided or has ended.".into()
            ]
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(decided.resolved_by_user_id, Some(approver));
    assert_eq!(decided.resolved_by_username.as_deref(), Some("alice"));
    if decided.status == Sar::ApprovalRequestStatus::Approved {
        // This one connection only
        assert_eq!(decided.scope, Some(ApprovalScope::Once));
    }
    // A stale button: decided, so a later press decides nothing
    let answer = press(
        "8012",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        message_id.clone(),
        approve.clone(),
    )
    .await;
    assert_eq!(
        answer,
        "Not done: the login was already decided or has ended."
    );

    // The approver's own login: whose login it is does not matter. The
    // approval admits it once.
    let own_approve = login_custom_id(LoginAction::Approve, own_post.id);
    let answer = press(
        "8013",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        own_post.message_id.clone().unwrap(),
        own_approve,
    )
    .await;
    assert_eq!(answer, "Login approved.");
    let own_row = login_row(&db, own).await;
    assert_eq!(own_row.status, Sar::ApprovalRequestStatus::Approved);
    assert_eq!(own_row.scope, Some(ApprovalScope::Once));

    // Decided in the browser; cancelled
    assert!(
        warpgate_core::approvals::record_decision(
            &db,
            from_browser,
            ApprovalKind::User,
            "db-3",
            ApprovalDecision::Approved(ApprovalScope::Once),
            Sar::ApprovalActor {
                username: Some("alice".into()),
                user_id: approver,
            },
        )
        .await
        .unwrap()
    );
    {
        use sea_orm::{ColumnTrait, QueryFilter};
        Sar::Entity::update_many()
            .col_expr(
                Sar::Column::Status,
                sea_orm::sea_query::Expr::value(Sar::ApprovalRequestStatus::Abandoned),
            )
            .filter(Sar::Column::SessionId.eq(cancelled))
            .exec(&db)
            .await
            .unwrap();
    }
    logins_once(&bot).await;

    let shown_as = |session_id: UserSessionId| {
        let db = db.clone();
        let calls = calls.clone();
        async move {
            let id = login_post(&db, session_id)
                .await
                .unwrap()
                .message_id
                .unwrap();
            last_login_edit(&calls, &id)
                .await
                .expect("the message was not rewritten")
        }
    };
    let update = shown_as(ready).await;
    let shown = update["content"].as_str().unwrap();
    assert!(
        shown.contains("**Login approved**") || shown.contains("**Login rejected**"),
        "{shown}"
    );
    assert!(shown.contains("Decided by alice"), "{shown}");
    assert!(!has_buttons(&update));
    assert_eq!(update["components"], json!([]));
    let update = shown_as(own).await;
    assert!(
        update["content"]
            .as_str()
            .unwrap()
            .contains("**Login approved**")
    );
    assert!(!has_buttons(&update));
    let update = shown_as(from_browser).await;
    let shown = update["content"].as_str().unwrap();
    assert!(shown.contains("**Login approved**"), "{shown}");
    assert!(shown.contains("Decided by alice"), "{shown}");
    assert!(!has_buttons(&update));
    let update = shown_as(cancelled).await;
    let shown = update["content"].as_str().unwrap();
    assert!(shown.contains("**Login approval closed**"), "{shown}");
    assert!(
        shown.contains("No decision: cancelled or expired"),
        "{shown}"
    );
    assert!(!has_buttons(&update));

    // Rewritten once: a later scan changes nothing
    let edits = calls
        .lock()
        .await
        .iter()
        .filter(|(m, _, _)| m == "PATCH")
        .count();
    logins_once(&bot).await;
    assert_eq!(
        calls
            .lock()
            .await
            .iter()
            .filter(|(m, _, _)| m == "PATCH")
            .count(),
        edits
    );
    assert_eq!(login_messages(&calls).await.len(), 4);

    // Asked again since the post (a reopened question): the old button
    // decides nothing, and its message is closed
    let reopened = login_question(&db, bob, "bob", "db-6", "RS56", true).await;
    logins_once(&bot).await;
    let reopened_post = login_post(&db, reopened).await.unwrap();
    {
        use sea_orm::{ColumnTrait, QueryFilter};
        Sar::Entity::update_many()
            .col_expr(
                Sar::Column::Started,
                sea_orm::sea_query::Expr::value(OffsetDateTime::now_utc() + time::Duration::SECOND),
            )
            .filter(Sar::Column::SessionId.eq(reopened))
            .exec(&db)
            .await
            .unwrap();
    }
    let answer = press(
        "8014",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        reopened_post.message_id.clone().unwrap(),
        login_custom_id(LoginAction::Approve, reopened_post.id),
    )
    .await;
    assert_eq!(answer, "Not done: the login request no longer exists.");
    assert_eq!(
        login_row(&db, reopened).await.status,
        Sar::ApprovalRequestStatus::Pending
    );

    // No longer only the approval left, or the user became an agent
    let not_ready = login_question(&db, bob, "bob", "db-7", "TU78", true).await;
    logins_once(&bot).await;
    let not_ready_post = login_post(&db, not_ready).await.unwrap();
    {
        use sea_orm::{ColumnTrait, QueryFilter};
        Sar::Entity::update_many()
            .col_expr(
                Sar::Column::OnlyApprovalLeft,
                sea_orm::sea_query::Expr::value(false),
            )
            .filter(Sar::Column::SessionId.eq(not_ready))
            .exec(&db)
            .await
            .unwrap();
    }
    let answer = press(
        "8015",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        not_ready_post.message_id.clone().unwrap(),
        login_custom_id(LoginAction::Approve, not_ready_post.id),
    )
    .await;
    assert_eq!(answer, "Not done: the login still needs other credentials.");
    let became_agent = user(&db, "agent-later", false).await;
    let agent_login = login_question(&db, became_agent, "agent-later", "db-8", "VW90", true).await;
    logins_once(&bot).await;
    let agent_post = login_post(&db, agent_login).await.unwrap();
    {
        use sea_orm::{ColumnTrait, QueryFilter};
        User::Entity::update_many()
            .col_expr(User::Column::IsAgent, sea_orm::sea_query::Expr::value(true))
            .filter(User::Column::Id.eq(became_agent))
            .exec(&db)
            .await
            .unwrap();
    }
    let answer = press(
        "8016",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        agent_post.message_id.clone().unwrap(),
        login_custom_id(LoginAction::Approve, agent_post.id),
    )
    .await;
    assert_eq!(
        answer,
        "Not done: agent logins are not approved in Discord."
    );

    // Switched off: a press decides nothing
    let later = login_question(&db, bob, "bob", "db-9", "XY12", true).await;
    logins_once(&bot).await;
    let later_post = login_post(&db, later).await.unwrap();
    save(&db, json!({"posts": {"login_approvals": false}}), TOKEN).await;
    let answer = press(
        "8017",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        later_post.message_id.clone().unwrap(),
        login_custom_id(LoginAction::Approve, later_post.id),
    )
    .await;
    assert_eq!(answer, "Not done: login approval in Discord is off.");
    assert_eq!(
        login_row(&db, later).await.status,
        Sar::ApprovalRequestStatus::Pending
    );
}

/// The channel changed since the post: the old message's buttons decide
/// nothing, even pressed where they are
#[tokio::test]
async fn a_login_posted_to_an_earlier_channel_is_not_decided_there() {
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let bot = bot_with(&db, rest, login_config());
    let approver = user(&db, "alice", false).await;
    grant_session_approval(&db, approver).await;
    link(&db, APPROVER, approver).await;
    let bob = user(&db, "bob", false).await;
    save(&db, json!({"posts": {"login_approvals": true}}), TOKEN).await;
    let login = login_question(&db, bob, "bob", "db-1", "AB12", true).await;
    logins_once(&bot).await;
    let post = login_post(&db, login).await.unwrap();
    save(
        &db,
        json!({"posts": {"login_approvals": true}, "channels": {"login_approvals": "401"}}),
        TOKEN,
    )
    .await;
    let custom_id = login_custom_id(LoginAction::Approve, post.id);
    let message_id = post.message_id.clone().unwrap();
    let answer = login_press(
        &bot,
        &calls,
        "8101",
        Some(APPROVER),
        Some(GUILD),
        LOGINS,
        &message_id,
        &custom_id,
    )
    .await;
    assert_eq!(answer, "Not done: logins are decided in another channel.");
    let answer = login_press(
        &bot,
        &calls,
        "8102",
        Some(APPROVER),
        Some(GUILD),
        "401",
        &message_id,
        &custom_id,
    )
    .await;
    assert_eq!(
        answer,
        "Not done: this is not the message posted for the login."
    );
    assert_eq!(
        login_row(&db, login).await.status,
        Sar::ApprovalRequestStatus::Pending
    );
}

/// In Japanese: the post and the answers
#[tokio::test]
async fn login_approvals_in_japanese() {
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let mut config = login_config();
    config.language = ChatLanguage::Ja;
    config.posts.login_approvals = Some(true);
    let bot = bot_with(&db, rest, config);
    let bystander = user(&db, "carol", false).await;
    link(&db, BYSTANDER, bystander).await;
    let bob = user(&db, "bob", false).await;
    let login = login_question(&db, bob, "bob", "db-1", "AB12", true).await;
    logins_once(&bot).await;
    let post = login_post(&db, login).await.unwrap();
    let body = &login_messages(&calls).await[0];
    let content = body["content"].as_str().unwrap();
    assert!(content.contains("**ログインの承認**"), "{content}");
    assert!(content.contains("セキュリティキー：A B 1 2"), "{content}");
    assert_eq!(body["components"][0]["components"][1]["label"], "拒否");
    let answer = login_press(
        &bot,
        &calls,
        "8201",
        Some(BYSTANDER),
        Some(GUILD),
        LOGINS,
        &post.message_id.unwrap(),
        &login_custom_id(LoginAction::Approve, post.id),
    )
    .await;
    assert_eq!(
        answer,
        "実行しませんでした：Warpgate ユーザーにセッションを承認する権限がありません。"
    );
}

/// A ticket button counts only in the approvals channel in force now, on the
/// very message posted for its request.
#[tokio::test]
async fn a_ticket_press_counts_only_on_its_message_in_the_approvals_channel() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let bot = bot_with(&db, rest, discord_config());
    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, APPROVER, approver).await;
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;

    notify::scan(&bot).await.unwrap();
    let first = request(&db, agent, listed, 600, false).await;
    let second = request(&db, agent, listed, 600, false).await;
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();

    let (gateway_url, _identify, events) = mock_gateway().await;
    let _bot_tasks = crate::start(
        bot.clone(),
        Secret::new(TOKEN.into()),
        Some(gateway_url),
        Net::default(),
        quiet_group(),
    );
    for _ in 0..100 {
        if bot.bot_user_id.read().await.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let status = |id: Uuid| {
        let db = db.clone();
        async move {
            TicketRequest::Entity::find_by_id(id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .status
        }
    };
    let message_of = |id: Uuid| {
        let db = db.clone();
        async move {
            DiscordPost::Entity::find()
                .filter(DiscordPost::Column::Kind.eq(notify::KIND_REQUEST))
                .filter(DiscordPost::Column::RefId.eq(id.to_string()))
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .message_id
        }
    };
    const OTHER_CHANNEL: &str = "101";
    let wrong_channel = "Not done: requests are decided in another channel.";
    let wrong_message = "Not done: this is not the message posted for the request.";

    // In another channel, every channel the press names, or only some
    for (n, edit) in [
        ("9501", "channel_id"),
        ("9502", "channel"),
        ("9503", "message_channel"),
    ] {
        let mut pressed = press(&db, n, APPROVER, "approve", first).await;
        match edit {
            "channel_id" => pressed["d"]["channel_id"] = json!(OTHER_CHANNEL),
            "channel" => pressed["d"]["channel"] = json!({"id": OTHER_CHANNEL}),
            _ => pressed["d"]["message"]["channel_id"] = json!(OTHER_CHANNEL),
        }
        events.send(pressed).await.unwrap();
        assert_eq!(followup_text(&calls, n).await, wrong_channel, "{edit}");
    }
    // Naming no channel at all
    let mut pressed = press(&db, "9504", APPROVER, "approve", first).await;
    pressed["d"].as_object_mut().unwrap().remove("channel_id");
    pressed["d"]["message"]
        .as_object_mut()
        .unwrap()
        .remove("channel_id");
    events.send(pressed).await.unwrap();
    assert_eq!(followup_text(&calls, "9504").await, wrong_channel);
    // On a message Warpgate did not post
    let mut pressed = press(&db, "9505", APPROVER, "approve", first).await;
    pressed["d"]["message"]["id"] = json!("424242");
    events.send(pressed).await.unwrap();
    assert_eq!(followup_text(&calls, "9505").await, wrong_message);
    // With no message named
    let mut pressed = press(&db, "9506", APPROVER, "deny", first).await;
    pressed["d"].as_object_mut().unwrap().remove("message");
    events.send(pressed).await.unwrap();
    assert_eq!(followup_text(&calls, "9506").await, wrong_message);
    // On the message of another request
    let mut pressed = press(&db, "9507", APPROVER, "deny", first).await;
    pressed["d"]["message"]["id"] = json!(message_of(second).await);
    events.send(pressed).await.unwrap();
    assert_eq!(followup_text(&calls, "9507").await, wrong_message);
    // For a request whose message Warpgate has no record of
    let unposted = request(&db, agent, listed, 600, false).await;
    let posts_of = |id: Uuid| {
        DiscordPost::Entity::find()
            .filter(DiscordPost::Column::Kind.eq(notify::KIND_REQUEST))
            .filter(DiscordPost::Column::RefId.eq(id.to_string()))
    };
    // The running bot posts it; then its record goes
    for _ in 0..200 {
        if posts_of(unposted).one(&db).await.unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut pressed = press(&db, "9508", APPROVER, "approve", unposted).await;
    assert_ne!(pressed["d"]["message"]["id"], json!("1"));
    DiscordPost::Entity::delete_many()
        .filter(DiscordPost::Column::Kind.eq(notify::KIND_REQUEST))
        .filter(DiscordPost::Column::RefId.eq(unposted.to_string()))
        .exec(&db)
        .await
        .unwrap();
    events.send(pressed).await.unwrap();
    assert_eq!(followup_text(&calls, "9508").await, wrong_message);
    // Nor without any message for it at all
    pressed = press(&db, "9512", APPROVER, "approve", unposted).await;
    events.send(pressed).await.unwrap();
    assert_eq!(followup_text(&calls, "9512").await, wrong_message);
    for id in [first, second, unposted] {
        assert_eq!(status(id).await, TicketRequestStatus::Pending);
    }

    // On its own message in the approvals channel: decided
    events
        .send(press(&db, "9509", APPROVER, "approve", first).await)
        .await
        .unwrap();
    assert!(followup_text(&calls, "9509").await.starts_with("Approved"));
    assert_eq!(status(first).await, TicketRequestStatus::Approved);

    // The approvals channel moves: a message in the old one no longer counts
    {
        let mut config = bot.config.lock().await;
        config.store.discord.channels.approvals = Some(OTHER_CHANNEL.into());
    }
    events
        .send(press(&db, "9510", APPROVER, "deny", second).await)
        .await
        .unwrap();
    assert_eq!(followup_text(&calls, "9510").await, wrong_channel);
    // Nor does the same message claimed to be in the new one
    let mut pressed = press(&db, "9511", APPROVER, "deny", second).await;
    pressed["d"]["channel_id"] = json!(OTHER_CHANNEL);
    pressed["d"]["message"]["channel_id"] = json!(OTHER_CHANNEL);
    events.send(pressed).await.unwrap();
    assert_eq!(followup_text(&calls, "9511").await, wrong_message);
    assert_eq!(status(second).await, TicketRequestStatus::Pending);
}

// --- Cancelling an approval -------------------------------------------------

use warpgate_core::approval_cancel::CancelActor;
use warpgate_db_entities::{
    DiscordApprovalReply, DiscordCancelConfirm, RoleRequestGrant, UserSession,
};

use crate::cancels::Approval;

/// The Cancel reply kept for an approval
async fn cancel_reply(
    db: &DatabaseConnection,
    kind: &str,
    ref_id: Uuid,
) -> Option<DiscordApprovalReply::Model> {
    DiscordApprovalReply::Entity::find()
        .filter(DiscordApprovalReply::Column::Kind.eq(kind))
        .filter(DiscordApprovalReply::Column::RefId.eq(ref_id))
        .one(db)
        .await
        .unwrap()
}

/// The messages posted as replies under `message_id`
async fn replies_under(calls: &Calls, message_id: &str) -> Vec<Value> {
    calls
        .lock()
        .await
        .iter()
        .filter(|(m, _, b)| m == "POST" && b["message_reference"]["message_id"] == message_id)
        .map(|(_, _, b)| b.clone())
        .collect()
}

/// Every edit of `message_id`, in order
async fn edits_of(calls: &Calls, message_id: &str) -> Vec<Value> {
    calls
        .lock()
        .await
        .iter()
        .filter(|(m, p, _)| m == "PATCH" && p.ends_with(&format!("/messages/{message_id}")))
        .map(|(_, _, b)| b.clone())
        .collect()
}

async fn edit_count(calls: &Calls) -> usize {
    calls
        .lock()
        .await
        .iter()
        .filter(|(m, _, _)| m == "PATCH")
        .count()
}

/// The answer to an interaction, as sent
async fn followup_body(calls: &Calls, interaction: &str) -> Value {
    for _ in 0..100 {
        if let Some((_, _, body)) = calls
            .lock()
            .await
            .iter()
            .find(|(_, path, _)| path == &format!("webhooks/777/tok{interaction}"))
        {
            return body.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no answer to interaction {interaction}");
}

/// A press in the server, as Discord delivers it; its whole answer
async fn press_in(
    bot: &Bot,
    calls: &Calls,
    interaction: &str,
    presser: &str,
    channel: &str,
    message_id: &str,
    custom_id: &str,
) -> Value {
    let d = login_payload(
        interaction,
        Some(presser),
        Some(GUILD),
        channel,
        message_id,
        custom_id,
    );
    crate::interactions::handle(bot, &d).await;
    followup_body(calls, interaction).await
}

/// The confirmation a first press answered with: its button's custom id and
/// the message it was shown in
async fn confirmation(db: &DatabaseConnection, answer: &Value) -> (String, String) {
    assert_eq!(answer["flags"], json!(64), "{answer:#}");
    let custom_id = answer["components"][0]["components"][0]["custom_id"]
        .as_str()
        .unwrap()
        .to_string();
    let id = Uuid::parse_str(custom_id.strip_prefix("wg:cancel:confirm:").unwrap()).unwrap();
    let message_id = DiscordCancelConfirm::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .message_id
        .unwrap();
    (custom_id, message_id)
}

/// Both presses: Cancel approval on the reply, then the confirmation's
/// button. The answer to the second, or to the first if it was refused.
#[allow(clippy::too_many_arguments)]
async fn cancel_twice(
    bot: &Bot,
    calls: &Calls,
    interaction: &str,
    presser: &str,
    channel: &str,
    reply: &DiscordApprovalReply::Model,
    approval: Approval,
) -> String {
    let first = press_in(
        bot,
        calls,
        interaction,
        presser,
        channel,
        &reply.message_id,
        &approval.custom_id(),
    )
    .await;
    if first["components"].as_array().is_none_or(Vec::is_empty) {
        return first["content"].as_str().unwrap().to_string();
    }
    let (confirm, message_id) = confirmation(&bot.db, &first).await;
    let second = format!("{interaction}9");
    press_in(bot, calls, &second, presser, channel, &message_id, &confirm).await["content"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn outbox_once(bot: &Bot) {
    crate::cancels::watch(bot).await.unwrap();
    notify::deliver_due(bot).await.unwrap();
}

async fn ticket_status(db: &DatabaseConnection, id: Uuid) -> TicketRequestStatus {
    TicketRequest::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .status
}

async fn decision_message(db: &DatabaseConnection, request_id: Uuid) -> Option<String> {
    DiscordPost::Entity::find()
        .filter(DiscordPost::Column::Kind.eq(notify::KIND_DECISION))
        .filter(DiscordPost::Column::RefId.eq(request_id.to_string()))
        .one(db)
        .await
        .unwrap()
        .map(|p| p.message_id)
}

/// Once a request posted to Discord is approved (here, in the admin
/// interface, anywhere), one reply under its decision message offers Cancel
/// approval; an approval without a decision message gets none. A cancel
/// takes two presses: the first only answers the presser with a
/// confirmation, the second cancels, each checked in full: in a server, in
/// the approvals channel, on the very reply (then the very confirmation, by
/// the same person, before it lapses), for a linked enabled account allowed
/// to decide requests, once. The reply and the decision message then say
/// who cancelled it and when; the request's message is not touched. When
/// the granted time runs out, the button goes and a late press changes
/// nothing.
#[tokio::test]
async fn an_approved_request_can_be_cancelled_under_its_decision() {
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let bot = bot_with(&db, rest, discord_config());

    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, APPROVER, approver).await;
    // May approve sessions, not decide requests
    let bystander = user(&db, "carol", false).await;
    grant_session_approval(&db, bystander).await;
    link(&db, BYSTANDER, bystander).await;
    let bob = user(&db, "bob", false).await;
    let ops = target(&db, "ops").await;
    let dev = target(&db, "dev").await;
    let web = target(&db, "web").await;
    let misc = target(&db, "misc").await;

    notify::scan(&bot).await.unwrap();
    let cancelled = request(&db, bob, ops, 600, false).await;
    let expiring = request(&db, bob, dev, 600, false).await;
    let elsewhere = request(&db, bob, web, 600, false).await;
    let undecided_post = request(&db, bob, misc, 600, false).await;
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();

    // Pending: no reply
    assert!(cancel_reply(&db, "ticket", cancelled).await.is_none());
    for (n, id) in [("9601", cancelled), ("9602", expiring), ("9603", elsewhere)] {
        let pressed = press(&db, n, APPROVER, "approve", id).await;
        crate::interactions::handle(&bot, &pressed["d"]).await;
        assert!(followup_text(&calls, n).await.starts_with("Approved"));
    }
    // Approved in the admin interface, its decision message never posted
    warpgate_core::ticket_requests::approve_ticket_request(
        &db,
        &file_config(),
        undecided_post,
        Some(approver),
        warpgate_common::request_weight::RequestWeight::ALL,
        None,
        warpgate_db_entities::TicketRequest::TicketRequestDeniedVia::Admin,
    )
    .await
    .unwrap()
    .unwrap();
    notify::scan(&bot).await.unwrap();
    DiscordOutbox::Entity::update_many()
        .col_expr(
            DiscordOutbox::Column::DeliveredAt,
            sea_orm::sea_query::Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(DiscordOutbox::Column::Kind.eq(notify::KIND_DECISION))
        .filter(DiscordOutbox::Column::RefId.eq(undecided_post.to_string()))
        .exec(&db)
        .await
        .unwrap();
    notify::deliver_due(&bot).await.unwrap();
    outbox_once(&bot).await;
    // Again: still one reply each
    crate::cancels::queue(&db, Approval::Ticket(cancelled))
        .await
        .unwrap();
    crate::cancels::queue(&db, Approval::Ticket(undecided_post))
        .await
        .unwrap();
    outbox_once(&bot).await;

    let decision = decision_message(&db, cancelled).await.unwrap();
    let posted = replies_under(&calls, &decision).await;
    assert_eq!(posted.len(), 1, "{posted:#?}");
    assert!(decision_message(&db, undecided_post).await.is_none());
    assert!(cancel_reply(&db, "ticket", undecided_post).await.is_none());
    let body = &posted[0];
    assert_eq!(
        body["allowed_mentions"],
        json!({"parse": [], "replied_user": false})
    );
    assert!(
        body["content"]
            .as_str()
            .unwrap()
            .starts_with("Approved. Cancelling ends the role")
    );
    let button = &body["components"][0]["components"][0];
    assert_eq!(button["custom_id"], format!("wg:cancel:{cancelled}"));
    assert_eq!(button["label"], "Cancel approval");
    let reply = cancel_reply(&db, "ticket", cancelled).await.unwrap();
    assert_eq!(reply.shown, "open");
    assert_eq!(reply.channel_id, CHANNEL);
    assert_eq!(reply.reply_to_id, decision);
    let approval = Approval::Ticket(cancelled);
    let first = |n: &'static str, presser: &'static str, channel: &'static str, message: String| {
        let (bot, calls) = (bot.clone(), calls.clone());
        async move {
            press_in(
                &bot,
                &calls,
                n,
                presser,
                channel,
                &message,
                &approval.custom_id(),
            )
            .await["content"]
                .as_str()
                .unwrap()
                .to_string()
        }
    };

    // Refused before any confirmation
    assert_eq!(
        first("9611", OUTSIDER, CHANNEL, reply.message_id.clone()).await,
        "Not done: your Discord account is not linked to a Warpgate user."
    );
    assert_eq!(
        first("9612", BYSTANDER, CHANNEL, reply.message_id.clone()).await,
        "Not done: your Warpgate user may not decide requests."
    );
    assert_eq!(
        first("9613", APPROVER, "101", reply.message_id.clone()).await,
        "Not done: approvals are cancelled in another channel."
    );
    let wrong_message = "Not done: this is not the message posted for the approval.";
    // On the decision message itself, the request's message, another reply
    assert_eq!(
        first("9614", APPROVER, CHANNEL, decision.clone()).await,
        wrong_message
    );
    let request_message = DiscordPost::Entity::find()
        .filter(DiscordPost::Column::Kind.eq(notify::KIND_REQUEST))
        .filter(DiscordPost::Column::RefId.eq(cancelled.to_string()))
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .message_id;
    assert_eq!(
        first("9615", APPROVER, CHANNEL, request_message.clone()).await,
        wrong_message
    );
    let other = cancel_reply(&db, "ticket", expiring).await.unwrap();
    assert_eq!(
        first("9616", APPROVER, CHANNEL, other.message_id.clone()).await,
        wrong_message
    );
    // Not in a server
    let d = login_payload(
        "9617",
        Some(APPROVER),
        None,
        CHANNEL,
        &reply.message_id,
        &approval.custom_id(),
    );
    crate::interactions::handle(&bot, &d).await;
    assert_eq!(
        followup_text(&calls, "9617").await,
        "Not done: the button was not pressed in a server."
    );
    // A disabled account presses like an unlinked one
    set_account_disabled(&db, approver, true).await;
    assert_eq!(
        first("9618", APPROVER, CHANNEL, reply.message_id.clone()).await,
        "Not done: your Discord account is not linked to a Warpgate user."
    );
    set_account_disabled(&db, approver, false).await;
    assert_eq!(
        ticket_status(&db, cancelled).await,
        TicketRequestStatus::Approved
    );

    // The first press changes nothing: it asks the presser only
    let asked = press_in(
        &bot,
        &calls,
        "9620",
        APPROVER,
        CHANNEL,
        &reply.message_id,
        &approval.custom_id(),
    )
    .await;
    let content = asked["content"].as_str().unwrap();
    assert!(
        content.starts_with("**Cancel this approval?**"),
        "{content}"
    );
    assert!(content.contains("within 2 minutes"), "{content}");
    assert_eq!(asked["allowed_mentions"], json!({"parse": []}));
    let (confirm, confirm_message) = confirmation(&db, &asked).await;
    assert_eq!(
        ticket_status(&db, cancelled).await,
        TicketRequestStatus::Approved
    );
    let second =
        |n: &'static str, presser: &'static str, channel: &'static str, message: String| {
            let (bot, calls, confirm) = (bot.clone(), calls.clone(), confirm.clone());
            async move {
                press_in(&bot, &calls, n, presser, channel, &message, &confirm).await["content"]
                    .as_str()
                    .unwrap()
                    .to_string()
            }
        };
    // Someone else, another message, another channel
    assert_eq!(
        second("9621", BYSTANDER, CHANNEL, confirm_message.clone()).await,
        "Not done: this confirmation was shown to someone else."
    );
    assert_eq!(
        second("9622", APPROVER, CHANNEL, reply.message_id.clone()).await,
        wrong_message
    );
    assert_eq!(
        second("9623", APPROVER, "101", confirm_message.clone()).await,
        "Not done: approvals are cancelled in another channel."
    );
    // Disabled meanwhile: checked again
    set_account_disabled(&db, approver, true).await;
    assert_eq!(
        second("9624", APPROVER, CHANNEL, confirm_message.clone()).await,
        "Not done: your Discord account is not linked to a Warpgate user."
    );
    set_account_disabled(&db, approver, false).await;
    assert_eq!(
        ticket_status(&db, cancelled).await,
        TicketRequestStatus::Approved
    );

    // Two presses of the confirmation at once cancel once
    let (a, b) = tokio::join!(
        second("9625", APPROVER, CHANNEL, confirm_message.clone()),
        second("9626", APPROVER, CHANNEL, confirm_message.clone()),
    );
    let done = format!("Cancelled the approval of request {cancelled}.");
    let answers = [a, b];
    assert_eq!(
        answers.iter().filter(|a| **a == done).count(),
        1,
        "{answers:?}"
    );
    assert!(
        answers
            .iter()
            .any(|a| a == "Not done: the confirmation has lapsed; press Cancel approval again."),
        "{answers:?}"
    );
    assert_eq!(
        ticket_status(&db, cancelled).await,
        TicketRequestStatus::Cancelled
    );
    // Used: a third press of it changes nothing
    assert_eq!(
        second("9627", APPROVER, CHANNEL, confirm_message.clone()).await,
        "Not done: the confirmation has lapsed; press Cancel approval again."
    );
    // The button again: already cancelled
    assert_eq!(
        first("9628", APPROVER, CHANNEL, reply.message_id.clone()).await,
        "Not done: the approval was already cancelled."
    );

    let reply = cancel_reply(&db, "ticket", cancelled).await.unwrap();
    assert_eq!(reply.shown, "cancelled");
    let shown = edits_of(&calls, &reply.message_id).await.pop().unwrap();
    assert!(!has_buttons(&shown), "{shown:#}");
    assert!(
        shown["content"]
            .as_str()
            .unwrap()
            .starts_with("Cancelled by alice at "),
        "{shown:#}"
    );
    let marked = edits_of(&calls, &decision).await.pop().unwrap();
    let marked = marked["content"].as_str().unwrap();
    assert!(
        marked.starts_with("**Request approval cancelled**"),
        "{marked}"
    );
    assert!(marked.contains("Decided by alice"), "{marked}");
    assert!(marked.contains("Cancelled by alice at "), "{marked}");
    // The request's message is not touched by the cancel
    assert!(
        edits_of(&calls, &request_message)
            .await
            .iter()
            .all(|e| !e.to_string().contains("cancelled")),
    );
    assert_eq!(replies_under(&calls, &decision).await.len(), 1);

    // A confirmation lapses
    let other_approval = Approval::Ticket(expiring);
    let asked = press_in(
        &bot,
        &calls,
        "9630",
        APPROVER,
        CHANNEL,
        &other.message_id,
        &other_approval.custom_id(),
    )
    .await;
    let (late, late_message) = confirmation(&db, &asked).await;
    DiscordCancelConfirm::Entity::update_many()
        .col_expr(
            DiscordCancelConfirm::Column::ExpiresAt,
            sea_orm::sea_query::Expr::value(OffsetDateTime::now_utc() - time::Duration::seconds(1)),
        )
        .exec(&db)
        .await
        .unwrap();
    let answer = press_in(
        &bot,
        &calls,
        "9631",
        APPROVER,
        CHANNEL,
        &late_message,
        &late,
    )
    .await;
    assert_eq!(
        answer["content"],
        "Not done: the confirmation has lapsed; press Cancel approval again."
    );
    assert!(
        DiscordCancelConfirm::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        ticket_status(&db, expiring).await,
        TicketRequestStatus::Approved
    );

    // Cancelled elsewhere (the admin interface): the reply and the decision
    // message say so, the button goes
    let elsewhere_reply = cancel_reply(&db, "ticket", elsewhere).await.unwrap();
    warpgate_core::approval_cancel::cancel_role_approval_in_db(
        &db,
        elsewhere,
        &CancelActor {
            user_id: None,
            username: None,
        },
    )
    .await
    .unwrap();
    outbox_once(&bot).await;
    let elsewhere_reply = cancel_reply(&db, "ticket", elsewhere_reply.ref_id)
        .await
        .unwrap();
    assert_eq!(elsewhere_reply.shown, "cancelled");
    let shown = edits_of(&calls, &elsewhere_reply.message_id)
        .await
        .pop()
        .unwrap();
    assert!(!has_buttons(&shown));
    assert!(
        shown["content"]
            .as_str()
            .unwrap()
            .starts_with("Cancelled by an administrator at ")
    );
    let marked = edits_of(&calls, &elsewhere_reply.reply_to_id)
        .await
        .pop()
        .unwrap();
    assert!(
        marked["content"]
            .as_str()
            .unwrap()
            .starts_with("**Request approval cancelled**")
    );

    // The granted time ran out: the button goes, a late press changes nothing
    RoleRequestGrant::Entity::update_many()
        .col_expr(
            RoleRequestGrant::Column::EndsAt,
            sea_orm::sea_query::Expr::value(OffsetDateTime::now_utc() - time::Duration::seconds(1)),
        )
        .filter(RoleRequestGrant::Column::RequestId.eq(expiring))
        .exec(&db)
        .await
        .unwrap();
    outbox_once(&bot).await;
    let ended = cancel_reply(&db, "ticket", expiring).await.unwrap();
    assert_eq!(ended.shown, "ended");
    let shown = edits_of(&calls, &ended.message_id).await.pop().unwrap();
    assert!(!has_buttons(&shown));
    assert_eq!(shown["content"], "Ended: nothing is left to cancel.");
    let late = press_in(
        &bot,
        &calls,
        "9640",
        APPROVER,
        CHANNEL,
        &ended.message_id,
        &other_approval.custom_id(),
    )
    .await;
    assert_eq!(late["content"], "Not done: the approval has already ended.");
    assert_eq!(
        ticket_status(&db, expiring).await,
        TicketRequestStatus::Approved
    );

    // Rewritten once: later rounds change nothing
    let edits = edit_count(&calls).await;
    outbox_once(&bot).await;
    outbox_once(&bot).await;
    assert_eq!(edit_count(&calls).await, edits);

    // Cancelling switched off with the approvals channel
    {
        let mut config = bot.config.lock().await;
        config.store.discord.channels.approvals = None;
    }
    assert_eq!(
        first("9641", APPROVER, CHANNEL, reply.message_id.clone()).await,
        "Not done: chat approval is off."
    );
}

/// The same for a login approved from its message: the reply offers Cancel
/// while its connection is open, to who may approve sessions, in the login
/// approvals channel; cancelling (two presses) says so on the reply and the
/// login's message. Cancelled elsewhere, or once the connection ends, the
/// button goes.
#[tokio::test]
async fn an_approved_login_can_be_cancelled_under_its_message() {
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let bot = bot_with(&db, rest, login_config());
    save(&db, json!({"posts": {"login_approvals": true}}), TOKEN).await;

    let approver = user(&db, "alice", false).await;
    grant_session_approval(&db, approver).await;
    link(&db, APPROVER, approver).await;
    // May decide requests, not approve sessions
    let bystander = user(&db, "carol", false).await;
    grant_request_management(&db, bystander).await;
    link(&db, BYSTANDER, bystander).await;
    let bob = user(&db, "bob", false).await;

    let open_session = |session_id: UserSessionId| {
        let db = db.clone();
        async move {
            UserSession::ActiveModel {
                id: Set(session_id),
                username: Set(Some("bob".into())),
                user_id: Set(Some(bob)),
                remote_address: Set("203.0.113.7:50022".into()),
                started: Set(OffsetDateTime::now_utc()),
                ended: Set(None),
                protocol: Set("SSH".into()),
                node_id: Set(None),
                auth_state_node_id: Set(None),
            }
            .insert(&db)
            .await
            .unwrap();
        }
    };
    let login = login_question(&db, bob, "bob", "db-1", "AB12", true).await;
    open_session(login).await;
    let ending = login_question(&db, bob, "bob", "db-2", "CD34", true).await;
    open_session(ending).await;
    let elsewhere = login_question(&db, bob, "bob", "db-3", "EF56", true).await;
    open_session(elsewhere).await;
    logins_once(&bot).await;

    let mut posts = vec![];
    for (n, session) in [("9701", login), ("9702", ending), ("9703", elsewhere)] {
        let post = login_post(&db, session).await.unwrap();
        let answer = press_in(
            &bot,
            &calls,
            n,
            APPROVER,
            LOGINS,
            post.message_id.as_ref().unwrap(),
            &login_custom_id(LoginAction::Approve, post.id),
        )
        .await;
        assert_eq!(answer["content"], "Login approved.");
        posts.push(post);
    }
    logins_once(&bot).await;
    outbox_once(&bot).await;
    outbox_once(&bot).await;

    let post = &posts[0];
    let message_id = post.message_id.clone().unwrap();
    let posted = replies_under(&calls, &message_id).await;
    assert_eq!(posted.len(), 1, "{posted:#?}");
    assert!(
        posted[0]["content"]
            .as_str()
            .unwrap()
            .starts_with("Approved. Cancelling closes this connection")
    );
    let button = &posted[0]["components"][0]["components"][0];
    assert_eq!(button["custom_id"], format!("wg:login:cancel:{}", post.id));
    let reply = cancel_reply(&db, "login", post.id).await.unwrap();
    assert_eq!(reply.channel_id, LOGINS);
    let approval = Approval::Login(post.id);

    assert_eq!(
        cancel_twice(&bot, &calls, "9711", BYSTANDER, LOGINS, &reply, approval).await,
        "Not done: your Warpgate user may not approve sessions."
    );
    assert_eq!(
        cancel_twice(&bot, &calls, "9712", OUTSIDER, LOGINS, &reply, approval).await,
        "Not done: your Discord account is not linked to a Warpgate user."
    );
    assert_eq!(
        cancel_twice(&bot, &calls, "9713", APPROVER, CHANNEL, &reply, approval).await,
        "Not done: approvals are cancelled in another channel."
    );
    assert_eq!(
        login_row(&db, login).await.status,
        Sar::ApprovalRequestStatus::Approved
    );

    assert_eq!(
        cancel_twice(&bot, &calls, "9714", APPROVER, LOGINS, &reply, approval).await,
        "Cancelled the login approval."
    );
    let row = login_row(&db, login).await;
    assert_eq!(row.status, Sar::ApprovalRequestStatus::Cancelled);
    assert_eq!(row.cancelled_by_user_id, Some(approver));
    assert_eq!(
        cancel_twice(&bot, &calls, "9715", APPROVER, LOGINS, &reply, approval).await,
        "Not done: the approval was already cancelled."
    );
    let reply = cancel_reply(&db, "login", post.id).await.unwrap();
    assert_eq!(reply.shown, "cancelled");
    let shown = edits_of(&calls, &reply.message_id).await.pop().unwrap();
    assert!(!has_buttons(&shown));
    assert!(
        shown["content"]
            .as_str()
            .unwrap()
            .starts_with("Cancelled by alice at ")
    );
    let marked = last_login_edit(&calls, &message_id).await.unwrap();
    let content = marked["content"].as_str().unwrap();
    assert!(
        content.starts_with("**Login approval cancelled**"),
        "{content}"
    );
    assert!(content.contains("Decided by alice"), "{content}");
    assert!(content.contains("Cancelled by alice at "), "{content}");
    assert!(!has_buttons(&marked));

    // Cancelled elsewhere: the reply and the message say so
    let other = &posts[2];
    let row = login_row(&db, elsewhere).await;
    warpgate_core::approval_cancel::cancel_login_approval_in_db(
        &db,
        elsewhere,
        &row.target,
        Some(row.started),
        &CancelActor {
            user_id: None,
            username: None,
        },
    )
    .await
    .unwrap();
    outbox_once(&bot).await;
    let other_reply = cancel_reply(&db, "login", other.id).await.unwrap();
    assert_eq!(other_reply.shown, "cancelled");
    let marked = last_login_edit(&calls, other.message_id.as_ref().unwrap())
        .await
        .unwrap();
    assert!(
        marked["content"]
            .as_str()
            .unwrap()
            .contains("Cancelled by an administrator at ")
    );

    // The other connection ended: nothing is left to cancel
    UserSession::Entity::update_many()
        .col_expr(
            UserSession::Column::Ended,
            sea_orm::sea_query::Expr::value(Some(OffsetDateTime::now_utc())),
        )
        .filter(UserSession::Column::Id.eq(ending))
        .exec(&db)
        .await
        .unwrap();
    outbox_once(&bot).await;
    let ended = cancel_reply(&db, "login", posts[1].id).await.unwrap();
    assert_eq!(ended.shown, "ended");
    assert_eq!(
        cancel_twice(
            &bot,
            &calls,
            "9716",
            APPROVER,
            LOGINS,
            &ended,
            Approval::Login(posts[1].id)
        )
        .await,
        "Not done: the approval has already ended."
    );
    assert_eq!(
        login_row(&db, ending).await.status,
        Sar::ApprovalRequestStatus::Approved
    );
}

/// Audit events go through the same database layer as in the gateway; an
/// entry waits until the test stores it with `flush_database_logger`.
/// Installed once and globally, as in warpgate-core's audit tests.
fn audit_to_database() {
    use tracing_subscriber::layer::SubscriberExt;
    static INSTALLED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INSTALLED.get_or_init(|| {
        let subscriber = tracing_subscriber::registry()
            .with(warpgate_core::logging::make_database_logger_layer());
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

/// The refused ticket presses recorded for a request so far
async fn ticket_refusals(db: &DatabaseConnection, request_id: Uuid) -> Vec<LogEntry::Model> {
    warpgate_core::logging::flush_database_logger(db)
        .await
        .unwrap();
    LogEntry::Entity::find()
        .filter(LogEntry::Column::Target.eq("audit"))
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .filter(|e| {
            crate::at(&e.values, "/_type") == "ChatTicketDecisionRefused1"
                && crate::at(&e.values, "/request_id") == request_id.to_string().as_str()
        })
        .collect()
}

/// What a refused press must leave as it was: the requests, any ticket or
/// role grant, the links, the cancel records and what is queued for Discord
/// (alerts aside, which a refusal may add)
async fn decision_state(db: &DatabaseConnection) -> Value {
    use sea_orm::PaginatorTrait;
    use warpgate_db_entities::{
        DiscordApprovalReply, DiscordCancelConfirm, Ticket, UserRoleAssignment,
    };
    let requests: Vec<Value> = TicketRequest::Entity::find()
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .map(|r| {
            json!([
                r.id,
                format!("{:?}", r.status),
                r.resolved_by_user_id,
                r.resolved_at.map(|t| t.unix_timestamp()),
                r.ticket_id,
                r.deny_reason,
            ])
        })
        .collect();
    let links: Vec<Value> = DiscordUserLink::Entity::find()
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .map(|l| json!([l.discord_user_id, l.user_id]))
        .collect();
    let mut queued: Vec<String> = DiscordOutbox::Entity::find()
        .filter(DiscordOutbox::Column::Kind.ne(notify::KIND_ALERT))
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .map(|o| format!("{}:{}", o.kind, o.ref_id))
        .collect();
    queued.sort();
    json!({
        "requests": requests,
        "tickets": Ticket::Entity::find().count(db).await.unwrap(),
        "grants": UserRoleAssignment::Entity::find().count(db).await.unwrap(),
        "links": links,
        "replies": DiscordApprovalReply::Entity::find().count(db).await.unwrap(),
        "confirms": DiscordCancelConfirm::Entity::find().count(db).await.unwrap(),
        "queued": queued,
    })
}

/// A press that names no valid presser is refused before anything is looked
/// up, even when all else about it is right and links exist for the very
/// values it carries; a press for a request that is gone is refused too.
/// Both are recorded with only what Warpgate checked or produced, nothing
/// from the press is echoed back, and the records alert like any other
/// refusal once an administrator lists the event (it is not a default).
#[tokio::test]
async fn a_press_with_no_valid_presser_or_request_is_refused_and_recorded() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    audit_to_database();
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let mut discord = discord_config();
    discord.channels.alerts = Some("200".into());
    // Listed by an administrator: refused presses are not a default alert
    assert!(
        !DiscordConfig::default()
            .alert_events
            .contains(&"ChatTicketDecisionRefused1".to_string())
    );
    discord.alert_events = vec!["ChatTicketDecisionRefused1".into()];
    let bot = bot_with(&db, rest, discord);
    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, APPROVER, approver).await;
    const JUNK: &str = "wg-junk-presser";
    const TOO_LONG: &str = "111111111111111111111";
    const OVER_U64: &str = "18446744073709551616";
    const NUMBER: u64 = 98_765_432_109_876_543;
    // Were any of these looked up, the approver's permission would decide
    for odd in ["", JUNK, TOO_LONG, OVER_U64, " 98765432109876543"] {
        link(&db, odd, approver).await;
    }
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;

    notify::scan(&bot).await.unwrap();
    let first = request(&db, agent, listed, 600, false).await;
    let gone = request(&db, agent, listed, 600, false).await;
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();

    let (gateway_url, _identify, events) = mock_gateway().await;
    let _bot_tasks = crate::start(
        bot.clone(),
        Secret::new(TOKEN.into()),
        Some(gateway_url),
        Net::default(),
        quiet_group(),
    );
    for _ in 0..100 {
        if bot.bot_user_id.read().await.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let before = decision_state(&db).await;
    let unknown = "Could not tell who pressed the button.";

    // (what the press carries, a value that must not show up anywhere)
    let presses: Vec<(&str, Value, Option<&str>)> = vec![
        ("no member or user", json!(null), None),
        ("member without user", json!({}), None),
        ("user without id", json!({"user": {}}), None),
        ("empty", json!({"user": {"id": ""}}), None),
        (
            "number",
            json!({"user": {"id": NUMBER}}),
            Some("98765432109876543"),
        ),
        (
            "array",
            json!({"user": {"id": ["98765432109876543"]}}),
            Some("98765432109876543"),
        ),
        (
            "object",
            json!({"user": {"id": {"id": "98765432109876543"}}}),
            Some("98765432109876543"),
        ),
        ("null", json!({"user": {"id": null}}), None),
        ("not digits", json!({"user": {"id": JUNK}}), Some(JUNK)),
        (
            "leading space",
            json!({"user": {"id": " 98765432109876543"}}),
            Some(" 98765432109876543"),
        ),
        (
            "trailing newline",
            json!({"user": {"id": "98765432109876543\n"}}),
            Some("98765432109876543\n"),
        ),
        (
            "sign",
            json!({"user": {"id": "+98765432109876543"}}),
            Some("+98765432109876543"),
        ),
        (
            "negative",
            json!({"user": {"id": "-98765432109876543"}}),
            Some("-98765432109876543"),
        ),
        (
            "full-width digits",
            json!({"user": {"id": "９８７６５４３２１"}}),
            Some("９８７６５４３２１"),
        ),
        (
            "too long",
            json!({"user": {"id": TOO_LONG}}),
            Some(TOO_LONG),
        ),
        (
            "over a snowflake",
            json!({"user": {"id": OVER_U64}}),
            Some(OVER_U64),
        ),
    ];
    let mut n = 9700;
    let mut send = |member: Value, user: Option<Value>| {
        n += 1;
        let interaction = n.to_string();
        let db = db.clone();
        let events = events.clone();
        async move {
            let mut pressed = press(&db, &interaction, APPROVER, "approve", first).await;
            let d = pressed["d"].as_object_mut().unwrap();
            if member.is_null() {
                d.remove("member");
            } else {
                d.insert("member".into(), member);
            }
            if let Some(user) = user {
                d.insert("user".into(), user);
            }
            events.send(pressed).await.unwrap();
            interaction
        }
    };
    let mut refused = Vec::new();
    for (what, member, marker) in &presses {
        // As a server press, and (for the ids) as a press naming only `user`
        let mut shapes = vec![(member.clone(), None)];
        if let Some(user) = member.get("user").filter(|u| u.get("id").is_some()) {
            shapes.push((json!(null), Some(user.clone())));
        }
        for (member, user) in shapes {
            let interaction = send(member, user).await;
            assert_eq!(followup_text(&calls, &interaction).await, unknown, "{what}");
            refused.push((*what, interaction, *marker));
        }
    }
    // A server press whose member id is a string, valid or not, is final:
    // a valid `user` beside it is not used
    for (what, member_id) in [
        ("member junk, user valid", json!(JUNK)),
        ("member empty, user valid", json!("")),
    ] {
        let interaction = send(
            json!({"user": {"id": member_id}}),
            Some(json!({"id": APPROVER})),
        )
        .await;
        assert_eq!(followup_text(&calls, &interaction).await, unknown, "{what}");
        refused.push((what, interaction, None));
    }
    assert_eq!(
        decision_state(&db).await,
        before,
        "a refused press changed something"
    );
    assert_eq!(
        TicketRequest::Entity::find_by_id(first)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .status,
        TicketRequestStatus::Pending
    );

    // Every one recorded, with only the request id, a fixed reason and no
    // presser; nothing the press carried is in the record or the answer
    let recorded = ticket_refusals(&db, first).await;
    assert_eq!(recorded.len(), refused.len(), "{recorded:?}");
    for entry in &recorded {
        let mut keys: Vec<&str> = entry
            .values
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["_type", "reason", "request_id", "via"], "{entry:?}");
        assert_eq!(entry.values["reason"], "unknown_presser");
        assert_eq!(entry.values["via"], "discord");
        assert_eq!(entry.text, "Discord button press refused");
        assert_eq!(entry.related_users.as_deref(), Some("$"));
        assert_eq!(entry.session_id, None);
        assert_eq!(entry.username, None);
    }
    let answers = calls.lock().await.clone();
    for (what, interaction, marker) in &refused {
        let Some(marker) = marker else { continue };
        for entry in &recorded {
            assert!(!entry.values.to_string().contains(marker), "{what} logged");
        }
        let answer = answers
            .iter()
            .find(|(_, path, _)| path == &format!("webhooks/777/tok{interaction}"))
            .unwrap();
        assert!(!answer.2.to_string().contains(marker), "{what} echoed");
    }

    // A server press whose member id is not a string falls back to `user`;
    // with a valid member id, `user` is not used. Neither is linked here.
    for (what, member_id, user_id) in [
        ("member number, user valid", json!(NUMBER), OUTSIDER),
        ("member valid, user other", json!(OUTSIDER), APPROVER),
    ] {
        let interaction = send(
            json!({"user": {"id": member_id}}),
            Some(json!({"id": user_id})),
        )
        .await;
        assert_eq!(
            followup_text(&calls, &interaction).await,
            "Not done: your Discord account is not linked to a Warpgate user.",
            "{what}"
        );
    }
    let recorded = ticket_refusals(&db, first).await;
    let unlinked: Vec<_> = recorded
        .iter()
        .filter(|e| e.values["reason"] == "unlinked")
        .collect();
    assert_eq!(unlinked.len(), 2);
    assert!(
        unlinked
            .iter()
            .all(|e| e.values["discord_user_id"] == OUTSIDER)
    );
    assert_eq!(decision_state(&db).await, before);

    // A request that is gone, pressed on its own message by a linked
    // approver: refused, recorded with the presser and no Warpgate user
    let pressed = press(&db, "9800", APPROVER, "deny", gone).await;
    TicketRequest::Entity::delete_by_id(gone)
        .exec(&db)
        .await
        .unwrap();
    let before = decision_state(&db).await;
    events.send(pressed).await.unwrap();
    assert_eq!(
        followup_text(&calls, "9800").await,
        "This request no longer exists."
    );
    assert_eq!(decision_state(&db).await, before);
    let recorded = ticket_refusals(&db, gone).await;
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    let mut keys: Vec<&str> = recorded[0]
        .values
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["_type", "discord_user_id", "reason", "request_id", "via"]
    );
    assert_eq!(recorded[0].values["reason"], "no_such_request");
    assert_eq!(recorded[0].values["discord_user_id"], APPROVER);

    // Listed, they alert like any other refusal
    let mut ids: Vec<String> = ticket_refusals(&db, first)
        .await
        .into_iter()
        .chain(recorded)
        .map(|e| e.id.to_string())
        .collect();
    ids.sort();
    eventually("an alert for every refused press", || {
        let calls = calls.clone();
        let ids = ids.clone();
        async move {
            let calls = calls.lock().await;
            ids.iter().all(|id| {
                calls.iter().any(|(_, path, body)| {
                    path == "channels/200/messages"
                        && body.to_string().contains(id)
                        && body.to_string().contains("ChatTicketDecisionRefused1")
                })
            })
        }
    })
    .await;
}

// --- Posts given up ----------------------------------------------------------

/// A post that reaches the attempt limit is recorded as given up, not as
/// delivered, is not tried again, and is counted for the admin interface; a
/// delivered post is not counted.
#[tokio::test]
async fn posts_that_reach_the_limit_are_given_up_and_counted() {
    use sea_orm::sea_query::Expr;
    let db = db().await;
    // Discord cannot be reached: nothing listens there
    let dead = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Url::parse(&format!(
            "http://{}/api/v10/",
            listener.local_addr().unwrap()
        ))
        .unwrap()
    };
    let mut config = login_config();
    config.posts.login_approvals = Some(true);
    let bot = bot_with(&db, dead, config);
    let agent = user(&db, "agent-ci", true).await;
    let bob = user(&db, "bob", false).await;
    let listed = target(&db, "db-replica").await;

    notify::scan(&bot).await.unwrap();
    let request_id = request(&db, agent, listed, 600, false).await;
    let login = login_question(&db, bob, "bob", "db-1", "AB12", true).await;
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
    logins_once(&bot).await;
    assert!(login_post(&db, login).await.is_some());
    assert_eq!(crate::given_up_recently(&db).await.unwrap(), 0);

    // One attempt left for each, due now
    let now = OffsetDateTime::now_utc();
    DiscordOutbox::Entity::update_many()
        .col_expr(
            DiscordOutbox::Column::Attempts,
            Expr::value(notify::MAX_ATTEMPTS - 1),
        )
        .col_expr(DiscordOutbox::Column::NextAttemptAt, Expr::value(now))
        .exec(&db)
        .await
        .unwrap();
    DiscordLoginPost::Entity::update_many()
        .col_expr(
            DiscordLoginPost::Column::Attempts,
            Expr::value(crate::logins::MAX_ATTEMPTS - 1),
        )
        .col_expr(DiscordLoginPost::Column::NextAttemptAt, Expr::value(now))
        .exec(&db)
        .await
        .unwrap();
    notify::deliver_due(&bot).await.unwrap();
    logins_once(&bot).await;

    let queued = DiscordOutbox::Entity::find()
        .filter(DiscordOutbox::Column::Kind.eq(notify::KIND_REQUEST))
        .filter(DiscordOutbox::Column::RefId.eq(request_id.to_string()))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(queued.gave_up_at.is_some());
    assert!(queued.delivered_at.is_none());
    assert_eq!(queued.attempts, notify::MAX_ATTEMPTS);
    let post = login_post(&db, login).await.unwrap();
    assert!(post.message_id.is_none());
    assert!(post.gave_up_at.is_some() && post.finished_at.is_some());
    assert_eq!(post.attempts, crate::logins::MAX_ATTEMPTS);
    assert_eq!(crate::given_up_recently(&db).await.unwrap(), 2);

    // Due again: still not tried
    DiscordOutbox::Entity::update_many()
        .col_expr(
            DiscordOutbox::Column::NextAttemptAt,
            Expr::value(OffsetDateTime::now_utc()),
        )
        .exec(&db)
        .await
        .unwrap();
    notify::deliver_due(&bot).await.unwrap();
    let again = DiscordOutbox::Entity::find_by_id(queued.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.attempts, notify::MAX_ATTEMPTS);
    assert_eq!(again.gave_up_at, queued.gave_up_at);
    assert_eq!(crate::given_up_recently(&db).await.unwrap(), 2);

    // Only the last 7 days count
    DiscordOutbox::Entity::update_many()
        .col_expr(
            DiscordOutbox::Column::GaveUpAt,
            Expr::value(
                OffsetDateTime::now_utc() - crate::GIVEN_UP_WINDOW - Duration::from_secs(1),
            ),
        )
        .exec(&db)
        .await
        .unwrap();
    assert_eq!(crate::given_up_recently(&db).await.unwrap(), 1);

    // Delivered posts are not counted
    let db = self::db().await;
    let (rest, _calls) = mock_rest().await;
    let bot = bot_with(&db, rest, discord_config());
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    notify::scan(&bot).await.unwrap();
    let request_id = request(&db, agent, listed, 600, false).await;
    notify::scan(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
    let delivered = DiscordOutbox::Entity::find()
        .filter(DiscordOutbox::Column::Kind.eq(notify::KIND_REQUEST))
        .filter(DiscordOutbox::Column::RefId.eq(request_id.to_string()))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(delivered.delivered_at.is_some() && delivered.gave_up_at.is_none());
    assert_eq!(crate::given_up_recently(&db).await.unwrap(), 0);
}

/// A request nobody decided in time reads as an automatic expiry, not an
/// automatic approval, in each language
#[tokio::test]
async fn a_request_denied_for_its_age_reads_as_an_automatic_expiry() {
    let db = db().await;
    let agent = user(&db, "agent-ci", true).await;
    let role = target(&db, "db-replica").await;
    let id = request(&db, agent, role, 600, false).await;
    warpgate_core::ticket_requests::deny_ticket_request(
        &db,
        id,
        None,
        Some(warpgate_core::ticket_requests::EXPIRED_REASON.into()),
        warpgate_db_entities::TicketRequest::TicketRequestDeniedVia::Expiry,
    )
    .await
    .unwrap()
    .unwrap();

    let mut ja = discord_config();
    ja.language = ChatLanguage::Ja;
    for (config, expected) in [
        (
            discord_config(),
            "Decided by automatic expiry (not decided in time)",
        ),
        (ja, "期限切れによる自動却下（期限内に判断されませんでした）"),
    ] {
        let bot = bot_with(&db, Url::parse("http://127.0.0.1:9/").unwrap(), config);
        let s = bot.settings().await.unwrap();
        let post = notify::compose(&bot, &s, notify::KIND_DECISION, &id.to_string())
            .await
            .unwrap()
            .unwrap();
        let content = post.body["content"].as_str().unwrap();
        assert!(content.contains(expected), "{content}");
        assert!(!content.contains("automatic approval"), "{content}");
        assert!(!content.contains("自動承認"), "{content}");
        // The stored English reason is not repeated
        assert!(
            !content.contains("Expired: not decided in time"),
            "{content}"
        );
    }
}

/// A request deleted (with its account) after its messages were posted:
/// the notifications still queued for it (its message, a decision, an
/// expiry, the reply under its message) are dropped without calling
/// Discord, and an open Cancel reply under its decision is rewritten once,
/// without the button, and not queued again. (A press on its message is
/// refused as a request that no longer exists:
/// `a_press_with_no_valid_presser_or_request_is_refused_and_recorded`.)
#[tokio::test]
async fn a_deleted_request_is_passed_over() {
    use warpgate_db_entities::DiscordApprovalReply;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, calls) = mock_rest().await;
    let bot = bot_with(&db, rest, discord_config());

    let agent = user(&db, "agent-ci", true).await;
    let role = target(&db, "db-replica").await;
    let posted = request(&db, agent, role, 600, false).await;
    let unposted = request(&db, agent, role, 600, false).await;
    let approved = request(&db, agent, role, 600, false).await;

    let now = OffsetDateTime::now_utc();
    for (kind, ref_id, message_id) in [
        (notify::KIND_REQUEST, posted, "8801"),
        (notify::KIND_DECISION, approved, "8802"),
    ] {
        DiscordPost::ActiveModel {
            id: Set(Uuid::new_v4()),
            kind: Set(kind.into()),
            ref_id: Set(ref_id.to_string()),
            channel_id: Set(CHANNEL.into()),
            message_id: Set(message_id.into()),
            thread_id: Set(None),
            created: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
    }
    DiscordApprovalReply::ActiveModel {
        id: Set(Uuid::new_v4()),
        kind: Set("ticket".into()),
        ref_id: Set(approved),
        channel_id: Set(CHANNEL.into()),
        reply_to_id: Set("8802".into()),
        message_id: Set("8803".into()),
        shown: Set("open".into()),
        created: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    for (kind, ref_id) in [
        (notify::KIND_REQUEST, unposted),
        (notify::KIND_DECISION, posted),
        (notify::KIND_EXPIRED, posted),
        (notify::KIND_REPLY, posted),
    ] {
        DiscordOutbox::ActiveModel {
            id: Set(Uuid::new_v4()),
            kind: Set(kind.into()),
            ref_id: Set(ref_id.to_string()),
            created: Set(now),
            next_attempt_at: Set(now),
            delivered_at: Set(None),
            gave_up_at: Set(None),
            attempts: Set(0),
            event_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
    }
    for id in [posted, unposted, approved] {
        TicketRequest::Entity::delete_by_id(id)
            .exec(&db)
            .await
            .unwrap();
    }

    let waiting = || async {
        DiscordOutbox::Entity::find()
            .filter(DiscordOutbox::Column::DeliveredAt.is_null())
            .all(&db)
            .await
            .unwrap()
            .len()
    };
    notify::deliver_due(&bot).await.unwrap();
    assert_eq!(waiting().await, 0);
    assert!(calls.lock().await.is_empty());

    crate::cancels::watch(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
    let reply = DiscordApprovalReply::Entity::find()
        .filter(DiscordApprovalReply::Column::RefId.eq(approved))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(reply.shown, "open");
    let rewritten: Vec<(String, String, Value)> = calls.lock().await.clone();
    assert_eq!(rewritten.len(), 1);
    assert_eq!(rewritten[0].0, "PATCH");
    assert_eq!(rewritten[0].1, "channels/100/messages/8803");
    assert!(!rewritten[0].2.to_string().contains("custom_id"));

    crate::cancels::watch(&bot).await.unwrap();
    notify::deliver_due(&bot).await.unwrap();
    assert_eq!(waiting().await, 0);
    assert_eq!(calls.lock().await.len(), 1);
}

/// `MASKED_VALUE` with a zero-width space in the middle: Discord shows it
/// as the value itself
fn split_value() -> String {
    let (a, b) = MASKED_VALUE.split_at(8);
    format!("{a}\u{200b}{b}")
}

/// Invisible characters are removed before masking and the length cut
/// comes after it: a value split by a zero-width space is masked, a plain
/// value still is, a value the cut would split shows no part of itself,
/// and text without secrets is shown as before.
#[tokio::test]
async fn shown_text_removes_invisible_characters_then_masks_then_cuts() {
    use crate::text::{inline, shown_text};
    let db = db().await;
    masked_value(&db, MASKED_VALUE).await;
    let tail = MASKED_VALUE.rsplit('-').next().unwrap();

    assert_eq!(
        shown_text(&format!("token {} here", split_value()), 100),
        "token \\[REPLY\\-TEST\\] here"
    );
    assert_eq!(
        shown_text(&format!("token {MASKED_VALUE} here"), 100),
        "token \\[REPLY\\-TEST\\] here"
    );
    // The limit falls inside the value, written plainly or split
    for value in [MASKED_VALUE.to_string(), split_value()] {
        let text = format!("{}{value}", "x".repeat(10));
        for max in 11..text.chars().count() {
            let shown = shown_text(&text, max);
            assert!(!shown.contains("wg\\-"), "{max}: {shown}");
            assert!(!shown.contains(tail), "{max}: {shown}");
        }
    }
    for plain in [
        "disk usage on db1",
        "ログを確認",
        "a\u{200b}b\u{202e}c",
        "check @everyone **now** https://example.invalid",
    ] {
        assert_eq!(shown_text(plain, 100), inline(plain, 100), "{plain}");
    }
    assert_eq!(shown_text("abcdef", 3), "abc…");
}

/// A request's reason, an alert's text and an agent report's title each
/// hide a registered value written with a zero-width space in it.
#[tokio::test]
async fn reason_alert_and_report_title_mask_a_value_split_by_an_invisible_character() {
    let db = db().await;
    masked_value(&db, MASKED_VALUE).await;
    let split = split_value();
    let tail = MASKED_VALUE.rsplit('-').next().unwrap();
    let mut discord = discord_config();
    discord.channels.alerts = Some("200".into());
    discord.channels.periodic_checks = Some("300".into());
    let bot = bot_with(&db, Url::parse("http://127.0.0.1:9/").unwrap(), discord);
    let s = bot.settings().await.unwrap();

    let agent = user(&db, "agent-ci", true).await;
    let role = target(&db, "db-replica").await;
    let id = request(&db, agent, role, 600, false).await;
    let mut model: TicketRequest::ActiveModel = TicketRequest::Entity::find_by_id(id)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into();
    model.description = Set(format!("need {split} now"));
    model.update(&db).await.unwrap();
    let post = notify::compose(&bot, &s, notify::KIND_REQUEST, &id.to_string())
        .await
        .unwrap()
        .unwrap();
    let content = post.body["content"].as_str().unwrap();
    assert!(!content.contains(tail), "{content}");
    assert!(content.contains("need \\[REPLY\\-TEST\\] now"), "{content}");

    let alert = Uuid::new_v4();
    LogEntry::ActiveModel {
        id: Set(alert),
        text: Set(format!("refused {split}")),
        target: Set("audit".into()),
        values: Set(json!({"_type": "AgentRequestRefused1"})),
        timestamp: Set(OffsetDateTime::now_utc()),
        stored_at: sea_orm::ActiveValue::NotSet,
        session_id: Set(None),
        username: Set(None),
        related_users: Set(None),
        related_access_roles: Set(None),
        related_admin_roles: Set(None),
    }
    .insert(&db)
    .await
    .unwrap();
    let post = notify::compose(&bot, &s, notify::KIND_ALERT, &alert.to_string())
        .await
        .unwrap()
        .unwrap();
    let content = post.body["content"].as_str().unwrap();
    assert!(!content.contains(tail), "{content}");
    assert!(content.contains("refused \\[REPLY\\-TEST\\]"), "{content}");

    let report = Uuid::new_v4();
    AgentReport::ActiveModel {
        id: Set(report),
        agent_id: Set(None),
        agent_username: Set("agent-ci".into()),
        credential_id: Set(None),
        kind: Set("periodic_check".into()),
        severity: Set("info".into()),
        title: Set(format!("found {split} in a file")),
        target_id: Set(None),
        target_name: Set(None),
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
    assert!(
        content.contains("found \\[REPLY\\-TEST\\] in a file"),
        "{content}"
    );
}

/// A configuration file with every default, for approvals made directly
/// through `warpgate_core`
fn file_config() -> tokio::sync::Mutex<warpgate_common::WarpgateConfig> {
    tokio::sync::Mutex::new(warpgate_common::WarpgateConfig {
        store: warpgate_common::WarpgateConfigStore::default(),
    })
}

// --- Post-quantum policy ----------------------------------------------------

fn classical_only() -> Tls {
    tls_offering(Some(vec![rustls::crypto::aws_lc_rs::kx_group::X25519]))
}

fn post_quantum_only() -> Tls {
    tls_offering(Some(vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
    ]))
}

/// Accepts WebSocket connections and holds them open
async fn websocket_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut open = vec![];
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            if let Ok(ws) = tokio_tungstenite::accept_async(stream).await {
                open.push(ws);
            }
        }
    });
    addr
}

/// Whether a REST call and the Gateway WebSocket get through to a fake
/// Discord with `tls` at `level`: directly, then through a proxy
async fn connects(tls: &Tls, level: TlsCryptoLevel) -> [(bool, bool); 2] {
    let (rest, _calls) = mock_rest().await;
    let rest_front = tls_front(tls, local_addr(rest.as_str())).await;
    let gateway_front = tls_front(tls, websocket_backend().await).await;
    let routes = HashMap::from([
        ("discord.com".to_string(), rest_front),
        (GATEWAY_HOST.to_string(), gateway_front),
    ]);
    let (proxy, proxied) = fake_proxy(Some(routes)).await;
    let mut results = [(false, false); 2];
    for (result, proxy) in results.iter_mut().zip([None, Some(proxy)]) {
        let net = Net {
            proxy,
            crypto_level: level,
            test: Some(TestNet {
                roots: tls.roots.clone(),
                direct: vec![
                    ("discord.com".into(), rest_front),
                    (GATEWAY_HOST.into(), gateway_front),
                ],
            }),
        };
        let base = Url::parse(&format!(
            "https://discord.com:{}/api/v10/",
            rest_front.port()
        ))
        .unwrap();
        let http = http::DiscordHttp::new(Secret::new(TOKEN.into()), base, &net).unwrap();
        let gateway = crate::gateway::Gateway {
            token: Secret::new(TOKEN.into()),
            intents: 1,
            allow_plaintext: false,
            hello_timeout: Duration::from_secs(5),
            net,
            report: Box::new(|_| {}),
        };
        let url = Url::parse(&format!("wss://{GATEWAY_HOST}")).unwrap();
        *result = (
            http.gateway_url().await.is_ok(),
            gateway.open(&url).await.is_ok(),
        );
    }
    // Both connections of the second round went through the proxy
    assert_eq!(proxied.connects.lock().await.len(), 2);
    results
}

#[tokio::test]
async fn the_post_quantum_policy_applies_to_every_connection_to_discord() {
    use TlsCryptoLevel::{Normal, PostQuantumOnly};
    // Required: a server without a post-quantum key exchange is refused
    assert_eq!(
        connects(&classical_only(), PostQuantumOnly).await,
        [(false, false); 2]
    );
    // Required: a server with one is reached
    assert_eq!(
        connects(&post_quantum_only(), PostQuantumOnly).await,
        [(true, true); 2]
    );
    // Not required (the default): either is reached
    assert_eq!(connects(&classical_only(), Normal).await, [(true, true); 2]);
    assert_eq!(
        connects(&post_quantum_only(), Normal).await,
        [(true, true); 2]
    );
}

/// Saves the post-quantum policy's services, as the admin interface does
async fn require_post_quantum_for(db: &DatabaseConnection, services: &[PostQuantumService]) {
    use sea_orm::prelude::Expr;
    warpgate_db_entities::Parameters::Entity::update_many()
        .col_expr(
            warpgate_db_entities::Parameters::Column::PostQuantumOnlyServices,
            Expr::value(services.iter().copied().collect::<ServiceSet>()),
        )
        .exec(db)
        .await
        .unwrap();
    warpgate_core::chat_settings::changed().notify_waiters();
}

/// A change of the policy for Discord reconnects, as a change of the token
/// does. Other services' switches leave the connection alone
#[tokio::test]
async fn a_policy_change_reconnects() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let db = db().await;
    let (rest, _calls) = mock_rest().await;
    let (gateway_url, identify, _events) = mock_gateway().await;
    let store = WarpgateConfigStore {
        discord: discord_config(),
        ..Default::default()
    };
    let ctx = crate::Ctx {
        db: db.clone(),
        config: Arc::new(Mutex::new(WarpgateConfig { store })),
        secrets: Arc::new(FakeSecrets::default()),
        services: None,
        test: Some((rest, gateway_url)),
    };
    let identified = || {
        let identify = identify.clone();
        async move { identify.lock().await.take().is_some() }
    };
    let _one = SUPERVISOR.lock().await;
    save(&db, json!({}), "first-token").await;
    let supervisor = tokio::spawn(async move { crate::supervise(&ctx).await });
    eventually("identify", identified).await;

    require_post_quantum_for(&db, &[PostQuantumService::Slack]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!identified().await);

    for services in [&[PostQuantumService::Discord][..], &[]] {
        require_post_quantum_for(&db, services).await;
        eventually("identify on a new connection", identified).await;
    }
    supervisor.abort();
}
