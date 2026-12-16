//! The app against a local fake of Slack's Web API and Socket Mode, over
//! TLS, optionally behind a fake HTTP CONNECT proxy. Nothing here talks to
//! Slack.
//!
//! The production code runs unchanged: the Socket Mode URL the fake hands
//! out is a real-looking `wss://wss-primary.slack.com/...` that passes the
//! strict host check. What the tests change exists only under `cfg(test)`
//! (`net::TestNet`): the TLS trust anchor (a test CA), the Web API base
//! (`https://slack.com:<port>/api/`), and where a *direct* connection to a
//! host name lands. Direct connections land on a "trap" listener in the
//! proxy tests, so any connection that bypasses the proxy is counted.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Database, DatabaseConnection, EntityTrait, QueryFilter, Set,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, RwLock, mpsc};
use tokio_tungstenite::tungstenite::Message;
use url::Url;
use uuid::Uuid;
use warpgate_common::auth::{ApprovalKind, ApprovalScope};
use warpgate_common::{
    ChatLanguage, NodeId, PostQuantumService, RoleId, Secret, ServiceSet, SlackConfig, UserId,
    UserSessionId, WarpgateConfig, WarpgateConfigStore,
};
use warpgate_core::approvals::ApprovalDecision;
use warpgate_core::background_tasks::{self, Group, SLACK};
use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
use warpgate_db_entities::TicketRequest::TicketRequestStatus;
use warpgate_db_entities::{
    AdminRole, AgentReport, ChatIntegrationSettings, LogEntry, RequestableRole, Role,
    RoleRequestGrant, SessionApprovalRequest as Sar, SlackApprovalReply, SlackLoginPost, SlackPost,
    SlackUserLink, TicketRequest, User, UserAdminRoleAssignment, UserRoleAssignment, UserSession,
};
use warpgate_tls::TlsCryptoLevel;

use crate::net::{Net, ProxyAddr, TestNet};
use crate::press::{APPROVE_ACTION, DENY_ACTION, LoginAction, login_button_value};
use crate::{Bot, api, notices, notify};

const BOT_TOKEN: &str = "xoxb-test-bot-token";
const APP_TOKEN: &str = "xapp-test-app-token";
const TEAM: &str = "T0TEAM";
const CHANNEL: &str = "C0APPROVE";
const APP: &str = "A0WARPGATE";
const APPROVER: &str = "U0ALICE";
const REQUESTER: &str = "U0BOB";
const OUTSIDER: &str = "U0EVE";
const BYSTANDER: &str = "U0CAROL";
const WS_HOST: &str = "wss-primary.slack.com";

// --- TLS --------------------------------------------------------------------

struct Tls {
    server: Arc<rustls::ServerConfig>,
    roots: Arc<rustls::RootCertStore>,
}

fn tls() -> Tls {
    tls_offering(None)
}

/// The fake Slack's TLS, offering only `groups` for the key exchange when
/// given
fn tls_offering(groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>) -> Tls {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.pem(), ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["slack.com".to_string(), WS_HOST.to_string()])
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

// --- Fake Web API -----------------------------------------------------------

#[derive(Clone, Debug)]
struct Call {
    method: String,
    auth: String,
    body: Value,
}

#[derive(Default)]
struct FakeApi {
    calls: Mutex<Vec<Call>>,
    /// URLs `apps.connections.open` hands out next; then the good one.
    urls: Mutex<Vec<String>>,
    ts: AtomicUsize,
    /// `chat.postMessage` fails (a transient error) for a body containing
    /// this text
    fail_with: Mutex<Option<String>>,
}

impl FakeApi {
    /// Calls of `method`, leaving out the replies under request messages
    async fn calls(&self, method: &str) -> Vec<Call> {
        self.calls
            .lock()
            .await
            .iter()
            .filter(|c| c.method == method && !is_reply(&c.body))
            .cloned()
            .collect()
    }

    /// The replies under request messages: posted, updated or deleted
    async fn replies(&self, method: &str) -> Vec<Call> {
        self.calls
            .lock()
            .await
            .iter()
            .filter(|c| c.method == method && (is_reply(&c.body) || method == "chat.delete"))
            .cloned()
            .collect()
    }

    async fn answer(&self, method: &str, auth: &str, body: Value) -> Value {
        self.calls.lock().await.push(Call {
            method: method.into(),
            auth: auth.into(),
            body: body.clone(),
        });
        // The tokens the fake workspace knows
        let bot = [BOT_TOKEN, "xoxb-second-bot-token", STOP_BOT_TOKEN]
            .iter()
            .any(|t| auth == format!("Bearer {t}"));
        let app = [APP_TOKEN, "xapp-second-app-token", STOP_APP_TOKEN]
            .iter()
            .any(|t| auth == format!("Bearer {t}"));
        match method {
            "apps.connections.open" if app => {
                let mut urls = self.urls.lock().await;
                let url = if urls.is_empty() {
                    format!(
                        "wss://{WS_HOST}/link/?ticket=t{}",
                        self.ts.fetch_add(1, Ordering::SeqCst)
                    )
                } else {
                    urls.remove(0)
                };
                json!({"ok": true, "url": url})
            }
            "chat.postMessage"
                if self
                    .fail_with
                    .lock()
                    .await
                    .as_ref()
                    .is_some_and(|text| body.to_string().contains(text.as_str())) =>
            {
                json!({"ok": false, "error": "internal_error"})
            }
            "chat.postMessage" if bot => {
                let n = self.ts.fetch_add(1, Ordering::SeqCst);
                json!({"ok": true, "channel": body["channel"], "ts": format!("1700000000.{n:06}")})
            }
            "chat.update" | "chat.delete" if bot => {
                json!({"ok": true, "channel": body["channel"], "ts": body["ts"]})
            }
            "chat.postEphemeral" if bot => json!({"ok": true, "message_ts": "1.2"}),
            _ => json!({"ok": false, "error": "invalid_auth"}),
        }
    }
}

/// A reply under a request message: posted in a thread, or its fallback
/// text names the request's commands
fn is_reply(body: &Value) -> bool {
    body["thread_ts"].is_string()
        || body["text"]
            .as_str()
            .is_some_and(|t| t.starts_with("Commands of request ") || t.contains("のコマンド（"))
}

/// Reads one HTTP/1.1 request (headers and a Content-Length body).
async fn read_request<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Option<(String, HashMap<String, String>, Vec<u8>)> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.ok()? == 0 || head.len() > 64 * 1024 {
            return None;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).ok()?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?.to_string();
    let headers: HashMap<String, String> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .and_then(|l| l.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await.ok()?;
    Some((request_line, headers, body))
}

async fn fake_api(tls: &Tls) -> (SocketAddr, Arc<FakeApi>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(FakeApi::default());
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.server.clone());
    let fake = state.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let fake = fake.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                while let Some((line, headers, body)) = read_request(&mut stream).await {
                    let method = line
                        .split(' ')
                        .nth(1)
                        .and_then(|p| p.strip_prefix("/api/"))
                        .unwrap_or_default()
                        .to_string();
                    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let auth = headers.get("authorization").cloned().unwrap_or_default();
                    let answer = fake.answer(&method, &auth, body).await.to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{answer}",
                        answer.len()
                    );
                    if stream.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, state)
}

// --- Fake Socket Mode -------------------------------------------------------

/// One accepted Socket Mode connection: send envelopes, read the acks.
struct Conn {
    send: mpsc::Sender<Value>,
    acks: Arc<Mutex<Vec<String>>>,
}

async fn fake_socket(tls: &Tls) -> (SocketAddr, mpsc::Receiver<Conn>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.server.clone());
    let (conns_tx, conns_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let Ok(stream) = acceptor.accept(stream).await else {
                continue;
            };
            let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                continue;
            };
            let (send, mut rx) = mpsc::channel::<Value>(16);
            let acks = Arc::new(Mutex::new(vec![]));
            conns_tx
                .send(Conn {
                    send,
                    acks: acks.clone(),
                })
                .await
                .unwrap();
            tokio::spawn(async move {
                ws.send(Message::text(
                    json!({"type": "hello", "num_connections": 1, "connection_info": {"app_id": APP},
                           "debug_info": {"host": "applink-test", "approximate_connection_time": 18060}})
                    .to_string(),
                ))
                .await
                .unwrap();
                loop {
                    tokio::select! {
                        message = ws.next() => match message {
                            Some(Ok(Message::Text(text))) => {
                                let value: Value = serde_json::from_str(&text).unwrap();
                                acks.lock().await.push(value["envelope_id"].as_str().unwrap().to_string());
                                assert_eq!(value.as_object().unwrap().len(), 1, "an ack is the envelope id only");
                            }
                            Some(Ok(_)) => {}
                            _ => return,
                        },
                        out = rx.recv() => {
                            let Some(out) = out else { return };
                            if ws.send(Message::text(out.to_string())).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, conns_rx)
}

// --- Fake proxy and trap ----------------------------------------------------

#[derive(Default)]
struct FakeProxy {
    /// `host:port` of every CONNECT seen.
    connects: Mutex<Vec<String>>,
}

/// A CONNECT proxy. With `routes`, tunnels each host name to its fake;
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
                let Some((line, _, _)) = read_request(&mut stream).await else {
                    return;
                };
                let mut parts = line.split(' ');
                assert_eq!(parts.next(), Some("CONNECT"), "{line}");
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

/// Counts connections made to it; stands in for "Slack, reached directly".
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

// --- Database ---------------------------------------------------------------

async fn db() -> DatabaseConnection {
    set_config_migration_values(ConfigMigrationValues::default());
    let db = Database::connect("sqlite::memory:").await.unwrap();
    warpgate_db_migrations::migrate_database(&db).await.unwrap();
    db
}

async fn set_account_disabled(db: &DatabaseConnection, user: UserId, disabled: bool) {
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

async fn link(db: &DatabaseConnection, team: &str, slack: &str, user_id: UserId) {
    SlackUserLink::ActiveModel {
        id: Set(Uuid::new_v4()),
        team_id: Set(team.into()),
        slack_user_id: Set(slack.into()),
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

async fn request_with(
    db: &DatabaseConnection,
    user_id: UserId,
    role_id: RoleId,
    permanent: bool,
) -> Uuid {
    let id = Uuid::new_v4();
    TicketRequest::ActiveModel {
        id: Set(id),
        user_id: Set(user_id),
        target_id: Set(None),
        role_id: Set(Some(role_id)),
        requested_duration_seconds: Set(Some(600)),
        permanent: Set(permanent),
        description: Set("check disk <!here> @everyone *now* https://example.invalid".into()),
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

async fn request(db: &DatabaseConnection, user_id: UserId, role_id: RoleId) -> Uuid {
    request_with(db, user_id, role_id, false).await
}

/// A request that cannot be decided from chat (a permanent one, filed
/// before requests asked for a role for a limited time)
async fn unlisted_request(db: &DatabaseConnection, user_id: UserId, role_id: RoleId) -> Uuid {
    request_with(db, user_id, role_id, true).await
}

async fn status(db: &DatabaseConnection, id: Uuid) -> TicketRequestStatus {
    TicketRequest::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .status
}

async fn message_ts(db: &DatabaseConnection, id: Uuid) -> String {
    SlackPost::Entity::find()
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.request_id == id)
        .unwrap()
        .message_ts
        .unwrap()
}

// --- The app ----------------------------------------------------------------

fn slack_config(proxy: Option<&ProxyAddr>) -> SlackConfig {
    let mut config = SlackConfig::default();
    config.enabled = true;
    config.team_id = Some(TEAM.into());
    config.channels.approvals = Some(CHANNEL.into());
    config.admin_url = Some("https://gateway.example.invalid/@warpgate/admin".into());
    config.proxy = proxy.map(ProxyAddr::url);
    config
}

fn bot_with(db: &DatabaseConnection, net: &Net, slack: SlackConfig) -> Arc<Bot> {
    let store = WarpgateConfigStore {
        slack,
        ..Default::default()
    };
    Arc::new(Bot {
        db: db.clone(),
        api: api::SlackApi::new(
            net,
            api::Tokens {
                bot: Secret::new(BOT_TOKEN.into()),
                app: Secret::new(APP_TOKEN.into()),
            },
        )
        .unwrap(),
        config: Arc::new(Mutex::new(WarpgateConfig { store })),
        services: None,
        app_id: RwLock::new(None),
        wake: Notify::new(),
        reported_invalid: std::sync::atomic::AtomicBool::new(false),
        retired: std::sync::atomic::AtomicBool::new(false),
        problem: std::sync::Mutex::new(None),
    })
}

async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

/// A block_actions envelope as Slack sends it over Socket Mode.
struct PressArgs<'a> {
    envelope: &'a str,
    team: &'a str,
    user: &'a str,
    channel: &'a str,
    ts: &'a str,
    action: &'a str,
    request_id: Uuid,
}

fn press(p: &PressArgs) -> Value {
    let word = if p.action == APPROVE_ACTION {
        "approve"
    } else {
        "deny"
    };
    json!({
        "envelope_id": p.envelope,
        "type": "interactive",
        "accepts_response_payload": false,
        "payload": {
            "type": "block_actions",
            "api_app_id": APP,
            "team": {"id": p.team, "domain": "example"},
            "user": {"id": p.user, "team_id": p.team},
            "container": {"type": "message", "message_ts": p.ts, "channel_id": p.channel, "is_ephemeral": false},
            "channel": {"id": p.channel},
            "message": {"ts": p.ts},
            "response_url": "https://hooks.slack.com/actions/T/1/x",
            "trigger_id": "1.2.3",
            "actions": [{"type": "button", "action_id": p.action, "block_id": "b",
                         "value": format!("wg:{word}:{}", p.request_id), "action_ts": "1.2"}],
        }
    })
}

async fn answers(api: &FakeApi, user: &str) -> Vec<String> {
    api.calls("chat.postEphemeral")
        .await
        .into_iter()
        .filter(|c| c.body["user"] == user)
        .map(|c| c.body["text"].as_str().unwrap().to_string())
        .collect()
}

/// The value of the approve button the bot posted or updated last for the
/// request, if any
async fn posted_approve_value(api: &FakeApi, request_id: Uuid) -> Option<String> {
    let prefix = format!("wg:approve:{request_id}:");
    let mut bodies: Vec<Value> = api
        .calls("chat.postMessage")
        .await
        .into_iter()
        .map(|c| c.body)
        .collect();
    bodies.extend(api.calls("chat.update").await.into_iter().map(|c| c.body));
    bodies.iter().rev().find_map(|body| {
        body["blocks"].as_array()?.iter().find_map(|block| {
            block["elements"].as_array()?.iter().find_map(|e| {
                e["value"]
                    .as_str()
                    .filter(|v| v.starts_with(&prefix))
                    .map(String::from)
            })
        })
    })
}

/// Sends a press and waits for the presser's next private answer.
async fn press_and_answer(api: &FakeApi, conn: &Conn, p: &PressArgs<'_>) -> String {
    press_value_and_answer(api, conn, p, None).await
}

/// The same, with the button's value as given
async fn press_value_and_answer(
    api: &FakeApi,
    conn: &Conn,
    p: &PressArgs<'_>,
    value: Option<&str>,
) -> String {
    let before = answers(api, p.user).await.len();
    let mut envelope = press(p);
    // An approve press is on the button the bot posted last for the request
    let value = match value {
        Some(value) => Some(value.to_string()),
        None if p.action == APPROVE_ACTION => posted_approve_value(api, p.request_id).await,
        None => None,
    };
    if let Some(value) = value {
        envelope["payload"]["actions"][0]["value"] = json!(value);
    }
    conn.send.send(envelope).await.unwrap();
    let mut out = None;
    for _ in 0..200 {
        let now = answers(api, p.user).await;
        if now.len() > before {
            out = Some(now[before].clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let answer = out.expect("no answer to the press");
    assert!(conn.acks.lock().await.contains(&p.envelope.to_string()));
    answer
}

#[tokio::test]
async fn requests_and_buttons_through_the_proxy() {
    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let (trap_addr, trapped) = trap().await;
    let (proxy, proxied) = fake_proxy(Some(HashMap::from([
        ("slack.com".to_string(), api_addr),
        (WS_HOST.to_string(), ws_addr),
    ])))
    .await;
    let net = Net {
        proxy: Some(proxy.clone()),
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", trap_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), trap_addr), (WS_HOST.into(), trap_addr)],
        }),
    };
    let bot = bot_with(&db, &net, slack_config(Some(&proxy)));

    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, TEAM, APPROVER, approver).await;
    let human = user(&db, "bob", false).await;
    grant_request_management(&db, human).await;
    link(&db, TEAM, REQUESTER, human).await;
    // The same Slack user ID in another workspace is someone else
    link(&db, "T0OTHER", OUTSIDER, approver).await;
    // Linked, but without the permission to decide requests
    let bystander = user(&db, "carol", false).await;
    link(&db, TEAM, BYSTANDER, bystander).await;
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    let unlisted = target(&db, "prod-db").await;

    // Positions start now: nothing from before is posted
    let old = request(&db, agent, listed).await;
    notify::run_once(&bot).await.unwrap();
    let eligible = request(&db, agent, listed).await;
    let elsewhere = unlisted_request(&db, agent, unlisted).await;
    let own = request(&db, human, listed).await;
    notify::run_once(&bot).await.unwrap();

    let posted = fake.calls("chat.postMessage").await;
    assert_eq!(posted.len(), 3);
    for call in &posted {
        assert_eq!(call.body["channel"], CHANNEL);
        assert_eq!(call.body["unfurl_links"], false);
        let all = call.body.to_string();
        assert!(!all.contains(&old.to_string()));
        for hostile in ["@everyone", "<!here>", "https://example.invalid"] {
            assert!(!all.contains(hostile), "{hostile} in {all}");
        }
        // The fallback text carries nothing anyone wrote
        assert!(
            call.body["text"]
                .as_str()
                .unwrap()
                .starts_with("Warpgate: access request ")
        );
        assert!(all.contains("Requester: agent-ci (agent)") || all.contains("Requester: bob"));
    }
    let body_for = |id: Uuid| {
        posted
            .iter()
            .find(|c| c.body.to_string().contains(&id.to_string()))
            .unwrap()
            .body
            .clone()
    };
    let has_buttons = |body: &Value| {
        body["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["type"] == "actions")
    };
    assert!(has_buttons(&body_for(eligible)));
    assert!(has_buttons(&body_for(own)));
    assert!(!has_buttons(&body_for(elsewhere)));
    assert!(body_for(elsewhere).to_string().contains(
        "Decide in the Warpgate admin interface (permanent access is decided in Warpgate only)."
    ));
    assert!(
        body_for(eligible)
            .to_string()
            .contains(&format!("wg:approve:{eligible}:0"))
    );
    // Posting again does nothing
    notify::run_once(&bot).await.unwrap();
    assert_eq!(fake.calls("chat.postMessage").await.len(), 3);

    let _socket = crate::start_socket(bot.clone(), net.clone(), quiet_group());
    let conn = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    eventually("hello", || {
        let bot = bot.clone();
        async move { bot.app_id.read().await.as_deref() == Some(APP) }
    })
    .await;

    let ts = message_ts(&db, eligible).await;
    let ok = PressArgs {
        envelope: "e-0",
        team: TEAM,
        user: APPROVER,
        channel: CHANNEL,
        ts: &ts,
        action: APPROVE_ACTION,
        request_id: eligible,
    };
    // Wrong channel
    let answer = press_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "e-1",
            channel: "C0OTHER",
            ..ok
        },
    )
    .await;
    assert!(answer.contains("another channel"), "{answer}");
    // Wrong message: the right request on another message
    let other_ts = message_ts(&db, own).await;
    let answer = press_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "e-2",
            ts: &other_ts,
            ..ok
        },
    )
    .await;
    assert!(answer.contains("not the message posted"), "{answer}");
    // Unlinked (this ID is linked, but in another workspace)
    let answer = press_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "e-3",
            user: OUTSIDER,
            ..ok
        },
    )
    .await;
    assert!(answer.contains("not linked"), "{answer}");
    // Linked without the permission to decide requests
    let answer = press_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "e-4",
            user: BYSTANDER,
            ts: &other_ts,
            request_id: own,
            ..ok
        },
    )
    .await;
    assert!(answer.contains("may not decide requests"), "{answer}");
    // Not eligible for chat at all
    let elsewhere_ts = message_ts(&db, elsewhere).await;
    let answer = press_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "e-5",
            ts: &elsewhere_ts,
            request_id: elsewhere,
            ..ok
        },
    )
    .await;
    assert!(answer.contains("decided in Warpgate only"), "{answer}");
    // A disabled account presses like an unlinked one
    set_account_disabled(&db, approver, true).await;
    let answer = press_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "e-disabled",
            ..ok
        },
    )
    .await;
    assert!(answer.contains("not linked"), "{answer}");
    assert_eq!(status(&db, eligible).await, TicketRequestStatus::Pending);
    set_account_disabled(&db, approver, false).await;
    // Wrong workspace: refused, and not answered (the bot token is for the
    // configured workspace only)
    conn.send
        .send(press(&PressArgs {
            envelope: "e-6",
            team: "T0OTHER",
            ..ok
        }))
        .await
        .unwrap();
    eventually("ack of e-6", || {
        let acks = conn.acks.clone();
        async move { acks.lock().await.contains(&"e-6".to_string()) }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    for id in [eligible, elsewhere, own] {
        assert_eq!(status(&db, id).await, TicketRequestStatus::Pending);
    }
    // Other envelopes are acknowledged and do nothing
    conn.send
        .send(json!({"envelope_id": "e-7", "type": "events_api", "payload": {"type": "event_callback"}}))
        .await
        .unwrap();

    // Two presses at once decide the request once
    let before = answers(&fake, APPROVER).await.len();
    let mut approve = press(&PressArgs {
        envelope: "e-8",
        ..ok
    });
    approve["payload"]["actions"][0]["value"] =
        json!(posted_approve_value(&fake, eligible).await.unwrap());
    conn.send.send(approve).await.unwrap();
    conn.send
        .send(press(&PressArgs {
            envelope: "e-9",
            action: DENY_ACTION,
            ..ok
        }))
        .await
        .unwrap();
    eventually("two answers", || {
        let fake = fake.clone();
        async move { answers(&fake, APPROVER).await.len() >= before + 2 }
    })
    .await;
    let both = answers(&fake, APPROVER).await[before..].to_vec();
    let decided = both
        .iter()
        .filter(|a| a.starts_with("Approved") || a.starts_with("Denied"))
        .count();
    assert_eq!(decided, 1, "{both:?}");
    assert!(
        both.iter().any(|a| a.contains("already decided")),
        "{both:?}"
    );
    let stored = TicketRequest::Entity::find_by_id(eligible)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(stored.status, TicketRequestStatus::Pending);
    assert_eq!(stored.resolved_by_user_id, Some(approver));
    let acks = conn.acks.lock().await.clone();
    for id in [
        "e-1", "e-2", "e-3", "e-4", "e-5", "e-6", "e-7", "e-8", "e-9",
    ] {
        assert!(
            acks.contains(&id.to_string()),
            "{id} not acknowledged: {acks:?}"
        );
    }

    // The decision replaces the message: result, who, reason, no buttons.
    // A request decided in the admin interface is shown the same way.
    warpgate_core::ticket_requests::approve_ticket_request(
        &db,
        &file_config(),
        own,
        Some(approver),
        warpgate_common::request_weight::RequestWeight::ALL,
        None,
        warpgate_db_entities::TicketRequest::TicketRequestDeniedVia::Admin,
    )
    .await
    .unwrap()
    .unwrap();
    notify::run_once(&bot).await.unwrap();
    let updates = fake.calls("chat.update").await;
    assert_eq!(updates.len(), 2, "{updates:?}");
    for update in &updates {
        assert_eq!(update.body["channel"], CHANNEL);
        assert!(!has_buttons(&update.body));
        let all = update.body.to_string();
        assert!(all.contains("Decided by: alice"), "{all}");
    }
    let eligible_update = updates
        .iter()
        .find(|u| u.body["ts"] == ts.as_str())
        .unwrap()
        .body
        .to_string();
    if stored.status == TicketRequestStatus::Denied {
        assert!(eligible_update.contains("Request denied"));
        assert!(eligible_update.contains("Deny reason: Denied from Slack"));
    } else {
        assert!(eligible_update.contains("Request approved"));
    }
    // Shown once
    notify::run_once(&bot).await.unwrap();
    assert_eq!(fake.calls("chat.update").await.len(), 2);

    // Slack refreshes the connection: the app connects to a fresh URL and
    // presses work there
    conn.send
        .send(json!({"type": "disconnect", "reason": "refresh_requested", "debug_info": {"host": "wss-111.slack.com"}}))
        .await
        .unwrap();
    let conn2 = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fake.calls("apps.connections.open").await.len(), 2);
    let fresh = request(&db, agent, listed).await;
    notify::run_once(&bot).await.unwrap();
    let fresh_ts = message_ts(&db, fresh).await;
    let answer = press_and_answer(
        &fake,
        &conn2,
        &PressArgs {
            envelope: "e-10",
            ts: &fresh_ts,
            request_id: fresh,
            ..ok
        },
    )
    .await;
    assert!(answer.starts_with("Approved"), "{answer}");
    assert_eq!(status(&db, fresh).await, TicketRequestStatus::Approved);
    // The requester decides their own request too: they may decide requests
    let mine = request(&db, human, listed).await;
    notify::run_once(&bot).await.unwrap();
    let mine_ts = message_ts(&db, mine).await;
    let answer = press_and_answer(
        &fake,
        &conn2,
        &PressArgs {
            envelope: "e-11",
            user: REQUESTER,
            ts: &mine_ts,
            request_id: mine,
            ..ok
        },
    )
    .await;
    assert!(answer.starts_with("Approved"), "{answer}");
    let stored = TicketRequest::Entity::find_by_id(mine)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, TicketRequestStatus::Approved);
    assert_eq!(stored.resolved_by_user_id, Some(human));

    // Every connection went through the proxy; none was made directly
    assert_eq!(trapped.load(Ordering::SeqCst), 0);
    let connects = proxied.connects.lock().await.clone();
    assert!(
        connects.contains(&format!("slack.com:{}", trap_addr.port())),
        "{connects:?}"
    );
    assert!(connects.contains(&format!("{WS_HOST}:443")), "{connects:?}");
    // Each token went only where it belongs, and never into a body
    for call in fake.calls.lock().await.iter() {
        let expected = if call.method == "apps.connections.open" {
            APP_TOKEN
        } else {
            BOT_TOKEN
        };
        assert_eq!(call.auth, format!("Bearer {expected}"), "{}", call.method);
        let body = call.body.to_string();
        assert!(!body.contains(BOT_TOKEN) && !body.contains(APP_TOKEN));
        // response_url is never used
        assert!(!body.contains("hooks.slack.com"));
    }
}

#[tokio::test]
async fn a_refusing_proxy_leads_to_no_direct_connection() {
    let tls = tls();
    let db = db().await;
    let (_api_addr, fake) = fake_api(&tls).await;
    let (trap_addr, trapped) = trap().await;
    let (proxy, proxied) = fake_proxy(None).await;
    let net = Net {
        proxy: Some(proxy.clone()),
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", trap_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), trap_addr), (WS_HOST.into(), trap_addr)],
        }),
    };
    let bot = bot_with(&db, &net, slack_config(Some(&proxy)));
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    notify::run_once(&bot).await.unwrap();
    let id = request(&db, agent, listed).await;
    notify::run_once(&bot).await.unwrap();
    let _socket = crate::start_socket(bot.clone(), net, quiet_group());
    eventually("two refused CONNECTs", || {
        let proxied = proxied.clone();
        async move { proxied.connects.lock().await.len() >= 2 }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(trapped.load(Ordering::SeqCst), 0);
    assert!(fake.calls.lock().await.is_empty());
    // The post stays queued for a retry
    let post = SlackPost::Entity::find().all(&db).await.unwrap();
    assert_eq!(post.len(), 1);
    assert_eq!(post[0].request_id, id);
    assert!(post[0].message_ts.is_none() && post[0].finished_at.is_none());
}

#[tokio::test]
async fn direct_connection_and_a_refused_socket_url() {
    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let (evil_addr, evil) = trap().await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![
                ("slack.com".into(), api_addr),
                (WS_HOST.into(), ws_addr),
                ("wss-primary.slack.com.evil.test".into(), evil_addr),
                ("evil.test".into(), evil_addr),
            ],
        }),
    };
    // The first URLs handed out are not Slack's: refused, not connected to
    fake.urls.lock().await.extend([
        "wss://wss-primary.slack.com.evil.test/link/?ticket=x".to_string(),
        "wss://evil.test/link/".to_string(),
    ]);
    let bot = bot_with(&db, &net, slack_config(None));
    let _socket = crate::start_socket(bot.clone(), net, quiet_group());
    let _conn = tokio::time::timeout(Duration::from_secs(15), conns.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fake.calls("apps.connections.open").await.len(), 3);
    assert_eq!(evil.load(Ordering::SeqCst), 0);
    eventually("hello", || {
        let bot = bot.clone();
        async move { bot.app_id.read().await.is_some() }
    })
    .await;
}

/// With `slack.language: ja` everything people see is Japanese: the post,
/// its buttons, the refusals and answers to presses, and the update. After
/// a reload to `en`, the next update of a message is English.
#[tokio::test]
async fn japanese_posts_updates_and_refusals() {
    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)],
        }),
    };
    let mut config = slack_config(None);
    config.language = ChatLanguage::Ja;
    let bot = bot_with(&db, &net, config);

    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, TEAM, APPROVER, approver).await;
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    let unlisted = target(&db, "prod-db").await;
    notify::run_once(&bot).await.unwrap();
    let eligible = request(&db, agent, listed).await;
    let elsewhere = unlisted_request(&db, agent, unlisted).await;
    notify::run_once(&bot).await.unwrap();

    let posted = fake.calls("chat.postMessage").await;
    assert_eq!(posted.len(), 2);
    let body_for = |id: Uuid| {
        posted
            .iter()
            .find(|c| c.body.to_string().contains(&id.to_string()))
            .unwrap()
            .body
            .clone()
    };
    let post = body_for(eligible);
    assert_eq!(
        post["text"].as_str().unwrap(),
        format!("Warpgate：アクセス申請 {eligible}")
    );
    assert_eq!(post["blocks"][0]["text"]["text"], "アクセス申請");
    let fields: Vec<_> = post["blocks"][1]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["text"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(fields[0], "申請者：agent-ci（エージェント）");
    assert_eq!(fields[1], "ロール：db-replica");
    assert_eq!(fields[2], "期間：10 分");
    assert!(fields[3].starts_with("理由：check disk"), "{fields:?}");
    assert_eq!(fields[4], format!("申請 ID：{eligible}"));
    let detail: Vec<_> = post["blocks"][2]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["text"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        detail,
        [
            "ターゲット：なし",
            "実行できるもの：コマンドなし／シークレット：マスクあり"
        ]
    );
    let buttons = &post["blocks"][3]["elements"];
    assert_eq!(buttons[0]["text"]["text"], "承認");
    assert_eq!(buttons[1]["text"]["text"], "却下");
    // IDs and values stay as they are
    assert_eq!(buttons[0]["action_id"], APPROVE_ACTION);
    assert!(
        buttons[0]["value"]
            .as_str()
            .unwrap()
            .starts_with(&format!("wg:approve:{eligible}:0:"))
    );
    let all = post.to_string();
    assert!(all.contains("|Warpgate で開く>"), "{all}");
    for english in ["Requester", "Role:", "Approve\"", "Open in Warpgate"] {
        assert!(!all.contains(english), "{english} in {all}");
    }
    assert!(body_for(elsewhere).to_string().contains(
        "Warpgate の管理画面で承認・却下してください（無期限のアクセスは Warpgate の管理画面でのみ承認・却下できます）。"
    ));

    let _socket = crate::start_socket(bot.clone(), net.clone(), quiet_group());
    let conn = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    eventually("hello", || {
        let bot = bot.clone();
        async move { bot.app_id.read().await.as_deref() == Some(APP) }
    })
    .await;
    let ts = message_ts(&db, eligible).await;
    let ok = PressArgs {
        envelope: "j-0",
        team: TEAM,
        user: APPROVER,
        channel: CHANNEL,
        ts: &ts,
        action: APPROVE_ACTION,
        request_id: eligible,
    };
    let answer = press_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "j-1",
            channel: "C0OTHER",
            ..ok
        },
    )
    .await;
    assert_eq!(
        answer,
        "実行しませんでした：申請の承認・却下は別のチャンネルで行います。"
    );
    let answer = press_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "j-2",
            user: OUTSIDER,
            ..ok
        },
    )
    .await;
    assert_eq!(
        answer,
        "実行しませんでした：Slack アカウントが Warpgate ユーザーに紐付けられていません。"
    );
    let answer = press_and_answer(&fake, &conn, &ok).await;
    assert_eq!(answer, format!("申請 {eligible} を承認しました。"));
    assert_eq!(status(&db, eligible).await, TicketRequestStatus::Approved);

    notify::run_once(&bot).await.unwrap();
    let updates = fake.calls("chat.update").await;
    assert_eq!(updates.len(), 1, "{updates:?}");
    let update = &updates[0].body;
    assert_eq!(
        update["text"].as_str().unwrap(),
        format!("Warpgate：申請 {eligible} が承認されました")
    );
    assert_eq!(update["blocks"][0]["text"]["text"], "申請が承認されました");
    assert!(update.to_string().contains("決定した人：alice"), "{update}");

    // Switched to English by a reload: the next update is in English
    bot.config.lock().await.store.slack.language = ChatLanguage::En;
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
    notify::run_once(&bot).await.unwrap();
    let updates = fake.calls("chat.update").await;
    assert_eq!(updates.len(), 2, "{updates:?}");
    let update = updates[1].body.to_string();
    assert!(update.contains("Request denied"), "{update}");
    assert!(update.contains("Deny reason: not now"), "{update}");
    assert!(update.contains("Requester: agent-ci (agent)"), "{update}");
}

/// A secret backend that holds the second token pair (fields `bot` and
/// `app`), and can be made to fail.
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
        match reference.field.as_str() {
            _ if self.fail.load(Ordering::SeqCst) => {
                Err(warpgate_common::secrets::SecretError::NotFound {
                    path: reference.path.clone(),
                })
            }
            "bot" => Ok(Secret::new("xoxb-second-bot-token".into())),
            "app" => Ok(Secret::new("xapp-second-app-token".into())),
            _ => Err(warpgate_common::secrets::SecretError::NotFound {
                path: reference.path.clone(),
            }),
        }
    }
}

async fn save(db: &DatabaseConnection, values: Value, bot: &str, app: &str) {
    save_tokens(db, values, Some(bot), Some(app)).await;
}

async fn save_tokens(db: &DatabaseConnection, values: Value, bot: Option<&str>, app: Option<&str>) {
    use sea_orm::EntityTrait;
    let row = ChatIntegrationSettings::ActiveModel {
        integration: Set("slack".into()),
        values: Set(values),
        bot_token: Set(bot.map(Into::into)),
        app_token: Set(app.map(Into::into)),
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

/// Settings saved in the admin interface win over the file and apply while
/// running: a new channel, new tokens (a new connection), switched off, and
/// a broken setting (nothing runs, the reason is shown).
#[tokio::test]
async fn settings_saved_in_the_admin_interface_apply_while_running() {
    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let test = TestNet {
        roots: tls.roots.clone(),
        api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
        direct: vec![("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)],
    };
    // The file: switched on, channel C0APPROVE, no tokens anywhere
    let store = WarpgateConfigStore {
        slack: slack_config(None),
        ..Default::default()
    };
    let config = Arc::new(Mutex::new(WarpgateConfig { store }));
    let secrets = Arc::new(FakeSecrets::default());
    let ctx = crate::Ctx {
        db: db.clone(),
        config: config.clone(),
        secrets: secrets.clone(),
        services: None,
        test: Some(test),
    };
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    let posted_to = |channel: &'static str| {
        let fake = fake.clone();
        async move {
            fake.calls("chat.postMessage")
                .await
                .iter()
                .filter(|c| c.body["channel"] == channel)
                .count()
        }
    };

    let _one = SUPERVISOR.lock().await;
    // Tokens saved in the admin interface; the channel from the file
    save(&db, json!({}), BOT_TOKEN, APP_TOKEN).await;
    let supervisor = tokio::spawn(async move { crate::supervise(&ctx).await });
    let _conn = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    eventually("running", || async {
        crate::status() == crate::Status::Running { problem: None }
    })
    .await;
    request(&db, agent, listed).await;
    eventually("a post to the file's channel", || async {
        posted_to(CHANNEL).await == 1
    })
    .await;

    // A channel saved in the admin interface wins over the file's
    save(
        &db,
        json!({"channels": {"approvals": "C0WEBCHAN"}}),
        BOT_TOKEN,
        APP_TOKEN,
    )
    .await;
    request(&db, agent, listed).await;
    eventually("a post to the saved channel", || async {
        posted_to("C0WEBCHAN").await == 1
    })
    .await;
    assert_eq!(fake.calls("apps.connections.open").await.len(), 1);

    // New tokens: a new connection, made with the new app-level token, and
    // posts with the new bot token
    save(
        &db,
        json!({"channels": {"approvals": "C0WEBCHAN"}}),
        "xoxb-second-bot-token",
        "xapp-second-app-token",
    )
    .await;
    let _conn2 = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    let opens = fake.calls("apps.connections.open").await;
    assert_eq!(opens.len(), 2);
    assert_eq!(opens[1].auth, "Bearer xapp-second-app-token");
    request(&db, agent, listed).await;
    eventually("a post with the new bot token", || async {
        fake.calls("chat.postMessage")
            .await
            .iter()
            .any(|c| c.auth == "Bearer xoxb-second-bot-token")
    })
    .await;

    // The same tokens from the file's secret:// references instead: read
    // from the backend, no new connection
    {
        let mut config = config.lock().await;
        config.store.slack.bot_token = Some("secret://vault/kv/slack#bot".into());
        config.store.slack.app_token = Some("secret://vault/kv/slack#app".into());
    }
    let web_channel = json!({"channels": {"approvals": "C0WEBCHAN"}});
    save_tokens(&db, web_channel.clone(), None, None).await;
    eventually("tokens read from the backend", || async {
        secrets.asked() >= 2
    })
    .await;

    // The backend fails: the connection goes on with the tokens read
    // earlier, and the problem is shown
    secrets.fail(true);
    warpgate_core::chat_settings::changed().notify_waiters();
    eventually("running with the problem shown", || async {
        matches!(crate::status(), crate::Status::Running { problem: Some(p) } if p.contains("could not be read"))
    })
    .await;
    let posts = fake.calls("chat.postMessage").await.len();
    request(&db, agent, listed).await;
    eventually("still posting", || async {
        fake.calls("chat.postMessage").await.len() > posts
    })
    .await;
    assert_eq!(fake.calls("apps.connections.open").await.len(), 2);
    // Not asked again at every check, only after a change or a minute
    let asked = secrets.asked();
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(secrets.asked(), asked);

    // A change that needs a new connection: none is made with a token read
    // earlier
    save_tokens(&db, web_channel.clone(), Some(BOT_TOKEN), None).await;
    eventually("stopped", || async {
        matches!(crate::status(), crate::Status::Failed { reason } if reason.contains("could not be read"))
    })
    .await;
    assert_eq!(fake.calls("apps.connections.open").await.len(), 2);

    // The backend answers again: started with the secrets
    secrets.fail(false);
    save_tokens(&db, web_channel, None, None).await;
    let _conn3 = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    eventually("running", || async {
        crate::status() == crate::Status::Running { problem: None }
    })
    .await;
    assert_eq!(fake.calls("apps.connections.open").await.len(), 3);

    // Switched off in the admin interface: nothing more is posted
    save(
        &db,
        json!({"enabled": false, "channels": {"approvals": "C0WEBCHAN"}}),
        "xoxb-second-bot-token",
        "xapp-second-app-token",
    )
    .await;
    eventually("off", || async { crate::status() == crate::Status::Off }).await;
    let before = fake.calls("chat.postMessage").await.len();
    request(&db, agent, listed).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(fake.calls("chat.postMessage").await.len(), before);

    // A broken setting: nothing runs, and the reason is shown
    save(
        &db,
        json!({"team_id": "not-a-team"}),
        "xoxb-second-bot-token",
        "xapp-second-app-token",
    )
    .await;
    eventually("failed", || async {
        matches!(crate::status(), crate::Status::Failed { reason } if reason.contains("team_id"))
    })
    .await;
    assert_eq!(fake.calls("apps.connections.open").await.len(), 3);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(fake.calls("chat.postMessage").await.len(), before);

    // A saved token that cannot be decrypted (encrypted with a key this
    // node does not have): nothing runs, and the reason is shown
    save(
        &db,
        json!({}),
        "wgenc:v1:abcdef12:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        "xapp-second-app-token",
    )
    .await;
    eventually("failed", || async {
        matches!(crate::status(), crate::Status::Failed { reason } if reason.contains("could not be decrypted"))
    })
    .await;
    request(&db, agent, listed).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(fake.calls("apps.connections.open").await.len(), 3);
    assert_eq!(fake.calls("chat.postMessage").await.len(), before);
    // Every connection above was replaced or stopped on purpose: none of
    // that is a stop by an unexpected error
    assert_eq!(background_tasks::stopped(SLACK), None);
    supervisor.abort();
}

/// The tokens of the bot `a_stopped_task_is_shown_and_not_started_again`
/// makes panic; no other test uses them.
const STOP_BOT_TOKEN: &str = "xoxb-stop-test-token";
const STOP_APP_TOKEN: &str = "xapp-stop-test-token";

/// One supervisor at a time: they share the status and the record of stops.
static SUPERVISOR: Mutex<()> = Mutex::const_new(());

/// A group for tasks started by a test itself: they end with the test,
/// which is not reported as a stop.
pub(crate) fn quiet_group() -> Arc<Group> {
    let group = Group::new(SLACK);
    group.retire();
    Arc::new(group)
}

/// A task of the running app panics: the stop is recorded with where and
/// what (the token replaced, on one line), the rest of the app is stopped,
/// nothing starts it again (not a while, not a save), and starting it in
/// the admin interface does.
#[tokio::test]
async fn a_stopped_task_is_shown_and_not_started_again() {
    let _one = SUPERVISOR.lock().await;
    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let test = TestNet {
        roots: tls.roots.clone(),
        api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
        direct: vec![("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)],
    };
    let store = WarpgateConfigStore {
        slack: slack_config(None),
        ..Default::default()
    };
    let ctx = crate::Ctx {
        db: db.clone(),
        config: Arc::new(Mutex::new(WarpgateConfig { store })),
        secrets: Arc::new(FakeSecrets::default()),
        services: None,
        test: Some(test),
    };
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    save(&db, json!({}), STOP_BOT_TOKEN, STOP_APP_TOKEN).await;
    let supervisor = tokio::spawn(async move { crate::supervise(&ctx).await });
    let _conn = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    eventually("running", || async {
        crate::status() == crate::Status::Running { problem: None }
    })
    .await;

    // Only this test's bot takes it: other tests run bots at the same time
    *crate::TEST_PANIC.lock().unwrap() = Some((
        STOP_BOT_TOKEN.into(),
        format!("posting broke with {STOP_BOT_TOKEN}\nand more"),
    ));
    eventually("stopped", || async {
        background_tasks::stopped(SLACK).is_some()
    })
    .await;
    let stopped = background_tasks::stopped(SLACK).unwrap();
    assert!(
        stopped
            .location
            .as_deref()
            .is_some_and(|l| l.replace('\\', "/").contains("warpgate-slack/src/lib.rs:")),
        "{stopped:?}"
    );
    assert_eq!(stopped.message, "posting broke with [token] and more");

    // Nothing runs: no post, no new connection, not after a while and not
    // after the settings are saved
    let posts = fake.calls("chat.postMessage").await.len();
    request(&db, agent, listed).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    save(&db, json!({}), STOP_BOT_TOKEN, STOP_APP_TOKEN).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(fake.calls("chat.postMessage").await.len(), posts);
    assert_eq!(fake.calls("apps.connections.open").await.len(), 1);
    assert_eq!(background_tasks::stopped(SLACK), Some(stopped));

    // Started again by an administrator: a new connection, and the request
    // waiting meanwhile is posted
    background_tasks::start(SLACK).unwrap();
    let _conn2 = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    eventually("posted", || async {
        fake.calls("chat.postMessage").await.len() > posts
    })
    .await;
    assert_eq!(background_tasks::stopped(SLACK), None);
    assert_eq!(
        background_tasks::start(SLACK),
        Err(background_tasks::StartError::NotStopped)
    );
    supervisor.abort();
}

/// A press from the channel used before the admin interface moved the
/// approvals elsewhere is refused; a press handled by a connection that was
/// replaced or stopped decides nothing. Both leave the request pending.
#[tokio::test]
async fn old_channels_and_retired_connections_decide_nothing() {
    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)],
        }),
    };
    let bot = bot_with(&db, &net, slack_config(None));
    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, TEAM, APPROVER, approver).await;
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    notify::run_once(&bot).await.unwrap();
    let first = request(&db, agent, listed).await;
    let second = request(&db, agent, listed).await;
    notify::run_once(&bot).await.unwrap();

    let _socket = crate::start_socket(bot.clone(), net.clone(), quiet_group());
    let conn = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    eventually("hello", || {
        let bot = bot.clone();
        async move { bot.app_id.read().await.as_deref() == Some(APP) }
    })
    .await;

    // The approvals channel moved in the admin interface: a press on the
    // message in the old channel is refused
    save_tokens(
        &db,
        json!({"channels": {"approvals": "C0MOVED"}}),
        None,
        None,
    )
    .await;
    let ts = message_ts(&db, first).await;
    let answer = press_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "o-1",
            team: TEAM,
            user: APPROVER,
            channel: CHANNEL,
            ts: &ts,
            action: APPROVE_ACTION,
            request_id: first,
        },
    )
    .await;
    assert_eq!(answer, "Not done: requests are decided in another channel.");
    assert_eq!(status(&db, first).await, TicketRequestStatus::Pending);

    // Back to the file's channel; then this connection is replaced: what
    // it still handles decides nothing
    save_tokens(&db, json!({}), None, None).await;
    assert!(bot.settings().await.is_some());
    drop(crate::Running {
        wanted: crate::Wanted {
            bot: crate::Token {
                value: Secret::new(BOT_TOKEN.into()),
                from: crate::TokenFrom::Environment,
                problem: None,
            },
            app: crate::Token {
                value: Secret::new(APP_TOKEN.into()),
                from: crate::TokenFrom::Environment,
                problem: None,
            },
            proxy: None,
            crypto_level: TlsCryptoLevel::Normal,
        },
        bot: bot.clone(),
        group: quiet_group(),
        tasks: vec![],
    });
    assert!(bot.settings().await.is_none());
    let ts = message_ts(&db, second).await;
    conn.send
        .send(press(&PressArgs {
            envelope: "o-2",
            team: TEAM,
            user: APPROVER,
            channel: CHANNEL,
            ts: &ts,
            action: APPROVE_ACTION,
            request_id: second,
        }))
        .await
        .unwrap();
    eventually("the press acknowledged", || async {
        conn.acks.lock().await.contains(&"o-2".to_string())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(status(&db, second).await, TicketRequestStatus::Pending);
    assert!(fake.calls("chat.update").await.is_empty());
}

/// What the admin interface checks before saving: every value present,
/// also while the integration is off (when the workspace and channel may
/// still be missing).
#[test]
fn values_are_checked_before_saving() {
    let mut off = SlackConfig::default();
    assert_eq!(crate::check(&off, None), Ok(()));
    off.proxy = Some("socks5://127.0.0.1:1080".into());
    assert!(crate::check(&off, None).is_err());
    off.proxy = None;
    off.team_id = Some("acme".into());
    assert!(crate::check(&off, None).is_err());
    let mut on = slack_config(None);
    assert_eq!(crate::check(&on, None), Ok(()));
    on.team_id = None;
    assert!(crate::check(&on, None).is_err());
}

#[test]
fn settings_are_checked() {
    use crate::Settings;
    let mut config = slack_config(None);
    config.admin_url = None;
    let s = Settings::from_config(&config, Some("gw.example.invalid")).unwrap();
    assert_eq!(
        s.admin_url.as_deref(),
        Some("https://gw.example.invalid/@warpgate/admin")
    );
    assert_eq!(s.proxy, None);
    config.proxy = Some("http://127.0.0.1:3128".into());
    assert_eq!(
        Settings::from_config(&config, None).unwrap().proxy,
        ProxyAddr::parse("http://127.0.0.1:3128")
    );
    for edit in [
        (|c: &mut SlackConfig| c.proxy = Some("socks5://127.0.0.1:1080".into()))
            as fn(&mut SlackConfig),
        |c| c.team_id = None,
        |c| c.team_id = Some("my-team".into()),
        |c| c.channels.approvals = None,
        |c| c.channels.approvals = Some("#approvals".into()),
        |c| c.channels.approvals = Some("D0DIRECT".into()),
        |c| c.admin_url = Some("http://insecure.example.invalid".into()),
    ] {
        let mut c = slack_config(None);
        edit(&mut c);
        assert!(Settings::from_config(&c, None).is_err());
    }
    assert!(!SlackConfig::default().enabled);
    // No longer used, but a file that still sets them loads
    let mut c = slack_config(None);
    c.chat_approval.targets = vec!["db-replica".into()];
    c.chat_approval.max_duration = Duration::from_secs(8 * 24 * 3600);
    assert!(Settings::from_config(&c, None).is_ok());
}

#[test]
fn tokens_are_checked() {
    use crate::{TokenKind, token_is_well_formed};
    assert!(token_is_well_formed(TokenKind::Bot, "xoxb-1-2-abc"));
    assert!(token_is_well_formed(TokenKind::App, "xapp-1-A1-2-abc"));
    assert!(!token_is_well_formed(TokenKind::Bot, "xapp-1-A1-2-abc"));
    assert!(!token_is_well_formed(TokenKind::App, "xoxb-1-2-abc"));
    assert!(!token_is_well_formed(TokenKind::Bot, "xoxb-"));
    assert!(!token_is_well_formed(TokenKind::Bot, "xoxb-a b"));
    assert!(!token_is_well_formed(
        TokenKind::Bot,
        &format!("xoxb-{}", "a".repeat(600))
    ));
}

// --- Alerts and report notices (output only) --------------------------------

const ALERTS: &str = "C0ALERTS";
const PERIODIC: &str = "C0PERIODIC";
const VULNS: &str = "C0VULNS";
const BODY: &str = "SECRET-REPORT-BODY";

async fn audit(db: &DatabaseConnection, event: &str) -> Uuid {
    audit_at(db, event, OffsetDateTime::now_utc()).await
}

/// An audit entry logged at `logged`, stored now
async fn audit_at(db: &DatabaseConnection, event: &str, logged: OffsetDateTime) -> Uuid {
    let id = Uuid::new_v4();
    LogEntry::ActiveModel {
        id: Set(id),
        text: Set("Agent credential refused outside the agent API".into()),
        target: Set("audit".into()),
        values: Set(json!({"_type": event, "username": "agent-ci", "target_name": "db-replica"})),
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

async fn report(db: &DatabaseConnection, kind: &str) -> Uuid {
    let id = Uuid::new_v4();
    AgentReport::ActiveModel {
        id: Set(id),
        agent_id: Set(None),
        agent_username: Set("agent-ci".into()),
        credential_id: Set(None),
        kind: Set(kind.into()),
        severity: Set("high".into()),
        title: Set(format!("{kind} <!here> title")),
        target_id: Set(None),
        target_name: Set(Some("db-replica".into())),
        ticket_request_id: Set(None),
        user_session_id: Set(None),
        body: Set(format!("{BODY} {kind}")),
        created: Set(OffsetDateTime::now_utc()),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

/// The posts to `channel` whose text mentions `id`.
async fn posts_about(api: &FakeApi, channel: &str, id: Uuid) -> usize {
    api.calls("chat.postMessage")
        .await
        .iter()
        .filter(|c| c.body["channel"] == channel && c.body.to_string().contains(&id.to_string()))
        .count()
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
    use warpgate_db_entities::{SlackCursor, SlackOutbox};

    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr)],
        }),
    };
    let mut config = slack_config(None);
    config.channels.alerts = Some(ALERTS.into());
    let bot = bot_with(&db, &net, config);
    let set = |edit: fn(&mut SlackConfig)| {
        let bot = bot.clone();
        async move { edit(&mut bot.config.lock().await.store.slack) }
    };
    let queued = |id: Uuid| {
        let db = db.clone();
        async move {
            SlackOutbox::Entity::find()
                .filter(SlackOutbox::Column::Kind.eq(notices::KIND_ALERT))
                .filter(SlackOutbox::Column::RefId.eq(id.to_string()))
                .count(&db)
                .await
                .unwrap()
        }
    };

    notify::run_once(&bot).await.unwrap();
    // Alerts have been on for an hour
    let now = OffsetDateTime::now_utc();
    SlackCursor::Entity::update_many()
        .col_expr(
            SlackCursor::Column::Position,
            Expr::value(now - time::Duration::hours(1)),
        )
        .filter(SlackCursor::Column::Name.eq("audit:off"))
        .exec(&db)
        .await
        .unwrap();

    let late = audit_at(
        &db,
        "AgentRequestRefused1",
        now - time::Duration::minutes(10),
    )
    .await;
    notify::run_once(&bot).await.unwrap();
    notify::run_once(&bot).await.unwrap();
    assert_eq!(queued(late).await, 1);
    assert_eq!(posts_about(&fake, ALERTS, late).await, 1);

    // Two overlapping scans: queued once
    let ordinary = audit(&db, "AgentRequestRefused1").await;
    notify::run_once(&bot).await.unwrap();
    notify::run_once(&bot).await.unwrap();
    assert_eq!(queued(ordinary).await, 1);
    assert_eq!(posts_about(&fake, ALERTS, ordinary).await, 1);

    // Stored before the upgrade: the migration gave it its event time
    let existing = audit_at(
        &db,
        "AgentRequestRefused1",
        now - time::Duration::minutes(10),
    )
    .await;
    LogEntry::Entity::update_many()
        .col_expr(
            LogEntry::Column::StoredAt,
            Expr::col(LogEntry::Column::Timestamp),
        )
        .filter(LogEntry::Column::Id.eq(existing))
        .exec(&db)
        .await
        .unwrap();
    notify::run_once(&bot).await.unwrap();
    assert_eq!(queued(existing).await, 0);

    // Logged before alerts were last seen off, stored after they were on
    let before_off = OffsetDateTime::now_utc();
    set(|c| c.posts.alerts = Some(false)).await;
    notify::run_once(&bot).await.unwrap();
    set(|c| c.posts.alerts = None).await;
    notify::run_once(&bot).await.unwrap();
    let while_off = audit_at(&db, "AgentRequestRefused1", before_off).await;
    notify::run_once(&bot).await.unwrap();
    notify::run_once(&bot).await.unwrap();
    assert_eq!(queued(while_off).await, 0);
    assert_eq!(posts_about(&fake, ALERTS, while_off).await, 0);
}

/// Alerts queued by one scan are posted in the order their events happened,
/// whatever order they were stored in. One that fails does not hold back
/// the others and is retried as before. A report notice queued with them is
/// posted as before.
#[tokio::test]
async fn alerts_are_posted_in_the_order_their_events_happened() {
    use sea_orm::prelude::Expr;
    use warpgate_db_entities::{SlackCursor, SlackOutbox};

    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr)],
        }),
    };
    let mut config = slack_config(None);
    config.channels.alerts = Some(ALERTS.into());
    config.channels.periodic_checks = Some(PERIODIC.into());
    let bot = bot_with(&db, &net, config);

    notify::run_once(&bot).await.unwrap();
    let now = OffsetDateTime::now_utc();
    // Alerts have been on for an hour
    SlackCursor::Entity::update_many()
        .col_expr(
            SlackCursor::Column::Position,
            Expr::value(now - time::Duration::hours(1)),
        )
        .filter(SlackCursor::Column::Name.eq("audit:off"))
        .exec(&db)
        .await
        .unwrap();

    // Stored in this order; the events happened 3, 1, 5, 2, 4 minutes ago
    let mut alerts = vec![];
    for minutes in [3, 1, 5, 2, 4] {
        let logged = now - time::Duration::minutes(minutes);
        alerts.push((minutes, audit_at(&db, "AgentRequestRefused1", logged).await));
    }
    let periodic = report(&db, "periodic_check").await;
    alerts.sort_by_key(|(minutes, _)| std::cmp::Reverse(*minutes));
    let in_event_order: Vec<Uuid> = alerts.iter().map(|(_, id)| *id).collect();
    let first = in_event_order[0];
    *fake.fail_with.lock().await = Some(first.to_string());

    notify::run_once(&bot).await.unwrap();
    let posted: Vec<Uuid> = fake
        .calls("chat.postMessage")
        .await
        .iter()
        .filter(|c| c.body["channel"] == ALERTS)
        .filter_map(|c| {
            in_event_order
                .iter()
                .copied()
                .find(|id| c.body.to_string().contains(&id.to_string()))
        })
        .collect();
    // The first was tried first and failed; the rest followed in order
    assert_eq!(posted, in_event_order);
    assert_eq!(posts_about(&fake, PERIODIC, periodic).await, 1);
    let failed = SlackOutbox::Entity::find()
        .filter(SlackOutbox::Column::RefId.eq(first.to_string()))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(failed.attempts, 1);
    assert_eq!(failed.delivered_at, None);
    assert!(failed.next_attempt_at > now);

    // Its retry, once due, posts it
    *fake.fail_with.lock().await = None;
    SlackOutbox::Entity::update_many()
        .col_expr(SlackOutbox::Column::NextAttemptAt, Expr::value(now))
        .filter(SlackOutbox::Column::Id.eq(failed.id))
        .exec(&db)
        .await
        .unwrap();
    notify::run_once(&bot).await.unwrap();
    let retried = SlackOutbox::Entity::find_by_id(failed.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retried.attempts, 2);
    assert!(retried.delivered_at.is_some());
    for id in &in_event_order {
        assert_eq!(
            posts_about(&fake, ALERTS, *id).await,
            2 - usize::from(*id != first)
        );
    }
}

#[tokio::test]
async fn alerts_and_reports_each_to_their_channel_switchable_without_replay() {
    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr)],
        }),
    };
    let mut config = slack_config(None);
    config.channels.alerts = Some(ALERTS.into());
    config.channels.periodic_checks = Some(PERIODIC.into());
    config.channels.vulnerabilities = Some(VULNS.into());
    // Switched off although its channel is set
    config.posts.vulnerabilities = Some(false);
    // No channel and no switch: off
    assert_eq!(config.channels.work_logs, None);
    let bot = bot_with(&db, &net, config);
    let set = |edit: fn(&mut SlackConfig)| {
        let bot = bot.clone();
        async move { edit(&mut bot.config.lock().await.store.slack) }
    };

    // Positions start now
    notify::run_once(&bot).await.unwrap();
    let alert = audit(&db, "AgentRequestRefused1").await;
    let not_listed = audit(&db, "TicketRequestCreated1").await;
    let periodic = report(&db, "periodic_check").await;
    let vuln_while_off = report(&db, "vulnerability").await;
    let work_log = report(&db, "work_log").await;
    notify::run_once(&bot).await.unwrap();

    assert_eq!(posts_about(&fake, ALERTS, alert).await, 1);
    assert_eq!(posts_about(&fake, ALERTS, not_listed).await, 0);
    assert_eq!(posts_about(&fake, PERIODIC, periodic).await, 1);
    for id in [vuln_while_off, work_log] {
        let anywhere = fake
            .calls("chat.postMessage")
            .await
            .iter()
            .filter(|c| c.body.to_string().contains(&id.to_string()))
            .count();
        assert_eq!(anywhere, 0, "a switched-off kind posted");
    }
    for call in fake.calls("chat.postMessage").await {
        let text = call.body.to_string();
        // Never a report body, nothing that pings, no buttons
        assert!(!text.contains(BODY), "{text}");
        assert!(!text.contains("<!here>"), "{text}");
        assert!(!text.contains("\"actions\""), "{text}");
        assert_eq!(call.body["unfurl_links"], json!(false));
        assert_eq!(call.auth, format!("Bearer {BOT_TOKEN}"));
    }
    let report_post = fake
        .calls("chat.postMessage")
        .await
        .into_iter()
        .find(|c| c.body["channel"] == PERIODIC)
        .unwrap()
        .body;
    assert_eq!(
        report_post["text"],
        json!(format!("Warpgate: agent report {periodic}"))
    );
    let text = report_post.to_string();
    for expected in [
        "Severity: high",
        "Agent: agent-ci",
        "Target: db-replica",
        "#/status/agent-reports/",
    ] {
        assert!(text.contains(expected), "{expected} missing: {text}");
    }

    // Alerts switched off: nothing posted, and switching them on again
    // does not post what happened meanwhile
    set(|c| c.posts.alerts = Some(false)).await;
    notify::run_once(&bot).await.unwrap();
    let alert_while_off = audit(&db, "AgentRequestRefused1").await;
    notify::run_once(&bot).await.unwrap();
    set(|c| {
        c.posts.alerts = None;
        c.posts.vulnerabilities = Some(true);
    })
    .await;
    notify::run_once(&bot).await.unwrap();
    notify::run_once(&bot).await.unwrap();
    assert_eq!(posts_about(&fake, ALERTS, alert_while_off).await, 0);
    assert_eq!(posts_about(&fake, VULNS, vuln_while_off).await, 0);
    // What happens from then on is posted, once
    let alert_after = audit(&db, "AgentRequestRefused1").await;
    let vuln_after = report(&db, "vulnerability").await;
    notify::run_once(&bot).await.unwrap();
    notify::run_once(&bot).await.unwrap();
    assert_eq!(posts_about(&fake, ALERTS, alert_after).await, 1);
    assert_eq!(posts_about(&fake, VULNS, vuln_after).await, 1);
    assert_eq!(posts_about(&fake, ALERTS, alert).await, 1);
    assert_eq!(posts_about(&fake, PERIODIC, periodic).await, 1);

    // The whole integration off: on again, nothing from meanwhile is posted,
    // also no ticket request
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;
    set(|c| c.enabled = false).await;
    notify::run_once(&bot).await.unwrap();
    let alert_disabled = audit(&db, "AgentRequestRefused1").await;
    let request_disabled = request(&db, agent, listed).await;
    notices::integration_off(&db).await.unwrap();
    set(|c| c.enabled = true).await;
    notify::run_once(&bot).await.unwrap();
    assert_eq!(posts_about(&fake, ALERTS, alert_disabled).await, 0);
    assert_eq!(posts_about(&fake, CHANNEL, request_disabled).await, 0);
    let request_after = request(&db, agent, listed).await;
    notify::run_once(&bot).await.unwrap();
    assert_eq!(posts_about(&fake, CHANNEL, request_after).await, 1);
}

#[test]
fn a_switched_on_kind_needs_its_channel() {
    use crate::Settings;
    for edit in [
        (|c: &mut SlackConfig| c.posts.alerts = Some(true)) as fn(&mut SlackConfig),
        |c| c.posts.periodic_checks = Some(true),
        |c| c.posts.vulnerabilities = Some(true),
        |c| c.posts.work_logs = Some(true),
        |c| c.posts.login_approvals = Some(true),
        |c| c.channels.alerts = Some("#alerts".into()),
        |c| c.channels.login_approvals = Some("#logins".into()),
    ] {
        let mut c = slack_config(None);
        edit(&mut c);
        assert!(Settings::from_config(&c, None).is_err());
    }
    // Unset switches follow the channel; an explicit off wins
    let mut c = slack_config(None);
    c.channels.alerts = Some(ALERTS.into());
    c.channels.work_logs = Some("C0WORK".into());
    c.posts.work_logs = Some(false);
    let s = Settings::from_config(&c, None).unwrap();
    assert_eq!(s.notices.alerts_channel.as_deref(), Some(ALERTS));
    assert_eq!(s.notices.work_logs_channel, None);
    assert_eq!(s.notices.periodic_checks_channel, None);
    // Login approvals are on only when switched on, not by a channel alone
    c.channels.login_approvals = Some(LOGINS.into());
    let s = Settings::from_config(&c, None).unwrap();
    assert_eq!(s.login_approvals_channel, None);
    c.posts.login_approvals = Some(true);
    let s = Settings::from_config(&c, None).unwrap();
    assert_eq!(s.login_approvals_channel.as_deref(), Some(LOGINS));
    // The approvals channel may be used for them too
    c.channels.login_approvals = Some(CHANNEL.into());
    let s = Settings::from_config(&c, None).unwrap();
    assert_eq!(s.login_approvals_channel.as_deref(), Some(CHANNEL));
    c.posts.login_approvals = None;
    c.channels.login_approvals = None;
    // Switched off, a switch may wait for its channel
    c.enabled = false;
    c.posts.periodic_checks = Some(true);
    assert_eq!(crate::check(&c, None), Ok(()));
}

/// A request for a heavy role (marked by hand, or allowing any command or
/// showing secrets unmasked) says so in the message's first block and at
/// the start of its notification text, in the configured language, with no
/// reasons.
#[tokio::test]
async fn a_heavy_request_says_so_first() {
    let tls = tls();
    let db = db().await;
    let agent = user(&db, "agent-ci", true).await;
    let plain = target(&db, "db-replica").await;
    let unmasked = heavy_target(&db, "auditor", false, true).await;
    let marked = target(&db, "prod").await;
    let mut model: Role::ActiveModel = Role::Entity::find_by_id(marked)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into();
    model.marked_heavy = Set(true);
    model.update(&db).await.unwrap();
    let plain_request = request(&db, agent, plain).await;
    let unmasked_request = request(&db, agent, unmasked).await;
    let marked_request = request(&db, agent, marked).await;
    // Nothing is sent: the client only has to exist
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse("https://slack.com:9/api/").unwrap(),
            direct: vec![],
        }),
    };

    let message = |bot: Arc<Bot>, id: Uuid| async move {
        let s = bot.settings().await.unwrap();
        notify::compose(&bot, &s, id).await.unwrap().unwrap().0
    };
    let bot = bot_with(&db, &net, slack_config(None));
    let body = message(bot.clone(), plain_request).await;
    assert_eq!(body["blocks"][0]["type"], "header");
    assert!(!body["text"].as_str().unwrap().contains("Heavy"));
    for heavy in [unmasked_request, marked_request] {
        let body = message(bot.clone(), heavy).await;
        assert_eq!(body["blocks"][0]["text"]["text"], "⚠️ Heavy request");
        assert!(
            body["text"]
                .as_str()
                .unwrap()
                .starts_with("⚠️ Heavy request\n")
        );
    }
    let mut ja = slack_config(None);
    ja.language = ChatLanguage::Ja;
    let body = message(bot_with(&db, &net, ja), unmasked_request).await;
    assert_eq!(body["blocks"][0]["text"]["text"], "⚠️ 重い申請");
}

/// A role made heavier after its request was posted is not granted by a
/// press on the old message: the presser is told it changed, the message is
/// updated to show the marker, and a press on the updated message decides.
#[tokio::test]
async fn a_role_made_heavier_after_the_post_needs_a_fresh_look() {
    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)],
        }),
    };
    let bot = bot_with(&db, &net, slack_config(None));
    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, TEAM, APPROVER, approver).await;
    let agent = user(&db, "agent-ci", true).await;
    let role = target(&db, "db-replica").await;
    notify::run_once(&bot).await.unwrap();
    let id = request(&db, agent, role).await;
    notify::run_once(&bot).await.unwrap();
    let posted = fake.calls("chat.postMessage").await;
    let old_value = posted[0].body["blocks"][3]["elements"][0]["value"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(old_value.starts_with(&format!("wg:approve:{id}:0:")));

    let _socket = crate::start_socket(bot.clone(), net.clone(), quiet_group());
    let conn = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    eventually("hello", || {
        let bot = bot.clone();
        async move { bot.app_id.read().await.as_deref() == Some(APP) }
    })
    .await;

    // An administrator lets the role run any command after the post
    let mut model: Role::ActiveModel = Role::Entity::find_by_id(role)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into();
    model.any_command = Set(true);
    model.update(&db).await.unwrap();

    let ts = message_ts(&db, id).await;
    let args = PressArgs {
        envelope: "h-1",
        team: TEAM,
        user: APPROVER,
        channel: CHANNEL,
        ts: &ts,
        action: APPROVE_ACTION,
        request_id: id,
    };
    let answer = press_value_and_answer(&fake, &conn, &args, Some(&old_value)).await;
    assert!(answer.contains("the request changed"), "{answer}");
    assert_eq!(status(&db, id).await, TicketRequestStatus::Pending);
    // A message from before buttons carried the weight counts as showing none
    let answer = press_value_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "h-2",
            ..args
        },
        Some(&format!("wg:approve:{id}")),
    )
    .await;
    assert!(answer.contains("the request changed"), "{answer}");
    assert_eq!(status(&db, id).await, TicketRequestStatus::Pending);

    // The message now shows the marker first (any command makes the role
    // heavy), and its button the new weight
    let updates = fake.calls("chat.update").await;
    let update = &updates.last().unwrap().body;
    assert_eq!(update["ts"], ts.as_str());
    assert_eq!(update["blocks"][0]["text"]["text"], "⚠️ Heavy request");
    let new_value = update["blocks"][4]["elements"][0]["value"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(new_value.starts_with(&format!("wg:approve:{id}:5:")));
    // The reply in the message's thread was rewritten in place: no
    // second reply, and it now says any command may run
    let replies = fake.replies("chat.postMessage").await;
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].body["thread_ts"], ts.as_str());
    let reply_updates = fake.replies("chat.update").await;
    let last = &reply_updates.last().unwrap().body;
    assert!(
        last["blocks"][0]["text"]["text"]
            .as_str()
            .unwrap()
            .contains("No restriction: any command may run"),
        "{last}"
    );
    assert!(last.get("unfurl_links").is_none());

    let answer = press_value_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "h-3",
            ..args
        },
        Some(&new_value),
    )
    .await;
    assert_eq!(answer, format!("Approved request {id}."));
    assert_eq!(status(&db, id).await, TicketRequestStatus::Approved);
}

/// The value the masking tests register. One value for all of them: the
/// registry is one per process, and each test reloads it from its own
/// database.
const MASKED_VALUE: &str = "wg-reply-secret-0b7e41";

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
/// value registered for masking; `commands` registered commands
async fn big_role(db: &DatabaseConnection, secret: &str, commands: usize) -> RoleId {
    use warpgate_db_entities::{RegisteredCommand, RoleCommand, Target, TargetRoleAssignment};
    masked_value(db, secret).await;
    let role = target(db, "ops").await;
    for i in 0..40 {
        let name = if i == 7 {
            format!("host-{secret}")
        } else {
            format!("host-{i:02}-{}", "x".repeat(50))
        };
        let t = warpgate_common::TargetId(Uuid::new_v4());
        Target::ActiveModel {
            id: Set(t),
            name: Set(name),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::Ssh),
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
    for i in 0..commands {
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
/// every other text of a post: a value registered for masking never leaves.
#[tokio::test]
async fn alerts_and_report_notices_mask_registered_values() {
    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr)],
        }),
    };
    let mut config = slack_config(None);
    config.channels.alerts = Some(ALERTS.into());
    config.channels.periodic_checks = Some(PERIODIC.into());
    let bot = bot_with(&db, &net, config);
    let secret = MASKED_VALUE;
    masked_value(&db, secret).await;
    // Positions start now
    notify::run_once(&bot).await.unwrap();

    let alert = Uuid::new_v4();
    LogEntry::ActiveModel {
        id: Set(alert),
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
    let report = Uuid::new_v4();
    AgentReport::ActiveModel {
        id: Set(report),
        agent_id: Set(None),
        agent_username: Set(format!("agent-{secret}")),
        credential_id: Set(None),
        kind: Set("periodic_check".into()),
        severity: Set("high".into()),
        title: Set(format!("found {secret} in a file")),
        target_id: Set(None),
        target_name: Set(Some(format!("host-{secret}"))),
        ticket_request_id: Set(None),
        user_session_id: Set(None),
        body: Set(BODY.into()),
        created: Set(OffsetDateTime::now_utc()),
    }
    .insert(&db)
    .await
    .unwrap();
    notify::run_once(&bot).await.unwrap();

    assert_eq!(posts_about(&fake, ALERTS, alert).await, 1);
    assert_eq!(posts_about(&fake, PERIODIC, report).await, 1);
    for call in fake.calls("chat.postMessage").await {
        let text = call.body.to_string();
        assert!(!text.contains(secret), "{text}");
    }
    let post_to = |channel: &'static str| {
        let fake = fake.clone();
        async move {
            fake.calls("chat.postMessage")
                .await
                .into_iter()
                .find(|c| c.body["channel"] == channel)
                .unwrap()
                .body
                .to_string()
        }
    };
    let alert_post = post_to(ALERTS).await;
    for expected in [
        "refused [REPLY-TEST]",
        "user-[REPLY-TEST]",
        "host-[REPLY-TEST]",
    ] {
        assert!(alert_post.contains(expected), "{expected}: {alert_post}");
    }
    let report_post = post_to(PERIODIC).await;
    for expected in [
        "found [REPLY-TEST] in a file",
        "agent-[REPLY-TEST]",
        "host-[REPLY-TEST]",
    ] {
        assert!(report_post.contains(expected), "{expected}: {report_post}");
    }
}

/// The reply goes into the request message's thread, split so that each
/// part's section stays within Slack's 3000 characters, numbered, with a
/// fallback text that holds no untrusted text. A value registered for
/// masking never leaves. When the role shrinks, the parts are rewritten in
/// place and the surplus ones deleted.
#[tokio::test]
async fn the_reply_is_split_masked_and_rewritten_in_place() {
    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr)],
        }),
    };
    let bot = bot_with(&db, &net, slack_config(None));
    let secret = MASKED_VALUE;
    let agent = user(&db, "agent-ci", true).await;
    notify::run_once(&bot).await.unwrap();
    let role = big_role(&db, secret, 30).await;
    let id = request(&db, agent, role).await;
    notify::run_once(&bot).await.unwrap();

    let ts = message_ts(&db, id).await;
    let post = &fake.calls("chat.postMessage").await[0].body;
    assert!(!post.to_string().contains(secret));
    let detail = post["blocks"][2]["fields"].to_string();
    assert!(detail.contains("+35 more"), "{detail}");
    assert!(
        detail.contains("30 registered commands (listed in the reply)"),
        "{detail}"
    );

    let replies = fake.replies("chat.postMessage").await;
    assert!(replies.len() > 1, "{}", replies.len());
    let parts = replies.len();
    let mut all = String::new();
    for (i, reply) in replies.iter().enumerate() {
        let body = &reply.body;
        assert_eq!(body["thread_ts"], ts.as_str());
        assert_eq!(body["channel"], CHANNEL);
        assert_eq!(
            body["text"],
            format!("Commands of request {id} ({}/{parts})", i + 1)
        );
        let text = body["blocks"][0]["text"]["text"].as_str().unwrap();
        assert_eq!(body["blocks"][0]["text"]["type"], "plain_text");
        assert!(text.chars().count() <= 3000);
        assert!(text.starts_with(&format!(
            "Commands of role ops, request {id} ({}/{parts})",
            i + 1
        )));
        all.push_str(text);
    }
    assert!(!all.contains(secret));
    assert!(all.contains("• host-[REPLY-TEST]"), "{all}");
    assert!(all.contains("--tag=[REPLY-TEST] {unit}"));
    for i in 0..30 {
        assert!(all.contains(&format!("• cmd-{i:02}: /usr/bin/systemctl restart --tag=")));
    }
    let stored = warpgate_db_entities::SlackReply::Entity::find()
        .all(&db)
        .await
        .unwrap();
    assert_eq!(stored.len(), parts);
    // Running again posts nothing more
    notify::run_once(&bot).await.unwrap();
    assert_eq!(fake.replies("chat.postMessage").await.len(), parts);

    // The role allows any command now: one part, edited in place, the rest
    // deleted
    let mut model: Role::ActiveModel = Role::Entity::find_by_id(role)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into();
    model.any_command = Set(true);
    model.update(&db).await.unwrap();
    let s = bot.settings().await.unwrap();
    notify::sync_replies(&bot, &s, id).await.unwrap();
    assert_eq!(fake.replies("chat.postMessage").await.len(), parts);
    let updates = fake.replies("chat.update").await;
    assert_eq!(updates.len(), 1);
    let first = stored.iter().find(|r| r.part == 1).unwrap();
    assert_eq!(updates[0].body["ts"], first.message_ts.as_str());
    let deleted = fake.replies("chat.delete").await;
    assert_eq!(deleted.len(), parts - 1);
    assert_eq!(
        warpgate_db_entities::SlackReply::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .len(),
        1
    );
}

// --- Login approvals --------------------------------------------------------

const LOGINS: &str = "C0LOGINS";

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
) -> Option<SlackLoginPost::Model> {
    SlackLoginPost::Entity::find()
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.session_id == session_id)
}

/// The messages posted to the login approvals channel
async fn login_messages(api: &FakeApi) -> Vec<Value> {
    api.calls("chat.postMessage")
        .await
        .into_iter()
        .filter(|c| c.body["channel"] == LOGINS)
        .map(|c| c.body)
        .collect()
}

/// The last update of the message `ts`
async fn last_update(api: &FakeApi, ts: &str) -> Option<Value> {
    api.calls("chat.update")
        .await
        .into_iter()
        .map(|c| c.body)
        .filter(|b| b["ts"] == ts)
        .last()
}

fn has_buttons(body: &Value) -> bool {
    body["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|b| b["type"] == "actions")
}

/// Logins waiting for their browser approval are posted only when switched
/// on, only once nothing else is left, never an agent's, and once. A press
/// decides only for a linked account allowed to approve sessions, whoever's
/// login it is, on the right channel and message, once, for this one
/// connection. The message shows how it ended: decided in Slack or in the
/// browser, or cancelled.
#[tokio::test]
async fn login_approvals_are_posted_and_decided_once() {
    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)],
        }),
    };
    let mut config = slack_config(None);
    // The channel alone does not switch login approvals on
    config.channels.login_approvals = Some(LOGINS.into());
    let bot = bot_with(&db, &net, config);

    let approver = user(&db, "alice", false).await;
    grant_session_approval(&db, approver).await;
    link(&db, TEAM, APPROVER, approver).await;
    // May decide ticket requests, not sessions
    let bystander = user(&db, "carol", false).await;
    grant_request_management(&db, bystander).await;
    link(&db, TEAM, BYSTANDER, bystander).await;
    let bob = user(&db, "bob <@U0EVE> https://evil.example", false).await;
    let agent = user(&db, "agent-ci", true).await;

    let ready = login_question(
        &db,
        bob,
        "bob <@U0EVE> https://evil.example",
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

    notify::run_once(&bot).await.unwrap();
    assert!(login_messages(&fake).await.is_empty());
    assert!(login_post(&db, ready).await.is_none());

    save_tokens(&db, json!({"posts": {"login_approvals": true}}), None, None).await;
    notify::run_once(&bot).await.unwrap();
    // Again, and from a second instance (a restart or another node): no
    // second post
    notify::run_once(&bot).await.unwrap();
    notify::run_once(&bot_with(&db, &net, {
        let mut c = slack_config(None);
        c.channels.login_approvals = Some(LOGINS.into());
        c
    }))
    .await
    .unwrap();

    let posted = login_messages(&fake).await;
    assert_eq!(posted.len(), 4, "{posted:#?}");
    assert!(login_post(&db, waiting).await.is_none());
    assert!(login_post(&db, agents).await.is_none());
    let post = login_post(&db, ready).await.unwrap();
    let ts = post.message_ts.clone().unwrap();
    let body = posted
        .iter()
        .find(|b| b.to_string().contains(&post.id.to_string()))
        .unwrap();
    assert_eq!(body["text"], "Warpgate: login approval requested");
    let shown = body["blocks"].to_string();
    for line in [
        "Protocol: SSH",
        "Target: db-1",
        "From: 203.0.113.7:50022",
        "Security key: A B 1 2",
        "Requested: ",
    ] {
        assert!(shown.contains(line), "{line} in {shown}");
    }
    // Text from the login is neither a mention nor a link
    assert!(!shown.contains("<@U0EVE>"), "{shown}");
    assert!(!shown.contains("https://evil"), "{shown}");
    assert!(has_buttons(body));
    assert!(!body.to_string().contains("CD34"));

    let _socket = crate::start_socket(bot.clone(), net.clone(), quiet_group());
    let conn = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    eventually("hello", || {
        let bot = bot.clone();
        async move { bot.app_id.read().await.as_deref() == Some(APP) }
    })
    .await;

    let conn = &conn;
    let api = fake.clone();
    let login_press = move |envelope: &'static str,
                            user: &'static str,
                            channel: &'static str,
                            ts: String,
                            action: LoginAction,
                            post_id: Uuid| {
        let fake = api.clone();
        async move {
            press_value_and_answer(
                &fake,
                conn,
                &PressArgs {
                    envelope,
                    team: TEAM,
                    user,
                    channel,
                    ts: &ts,
                    action: action.action_id(),
                    request_id: post_id,
                },
                Some(&login_button_value(action, post_id)),
            )
            .await
        }
    };

    // Not linked
    let answer = login_press(
        "l-1",
        OUTSIDER,
        LOGINS,
        ts.clone(),
        LoginAction::Approve,
        post.id,
    )
    .await;
    assert_eq!(
        answer,
        "Not done: your Slack account is not linked to a Warpgate user."
    );
    // Linked, but the account is disabled: as if not linked
    set_account_disabled(&db, approver, true).await;
    let answer = login_press(
        "l-1d",
        APPROVER,
        LOGINS,
        ts.clone(),
        LoginAction::Approve,
        post.id,
    )
    .await;
    assert_eq!(
        answer,
        "Not done: your Slack account is not linked to a Warpgate user."
    );
    set_account_disabled(&db, approver, false).await;
    // Linked, without the permission to approve sessions
    let answer = login_press(
        "l-2",
        BYSTANDER,
        LOGINS,
        ts.clone(),
        LoginAction::Approve,
        post.id,
    )
    .await;
    assert_eq!(
        answer,
        "Not done: your Warpgate user may not approve sessions."
    );
    // Another channel
    let answer = login_press(
        "l-3",
        APPROVER,
        CHANNEL,
        ts.clone(),
        LoginAction::Approve,
        post.id,
    )
    .await;
    assert_eq!(answer, "Not done: requests are decided in another channel.");
    // Another message
    let answer = login_press(
        "l-4",
        APPROVER,
        LOGINS,
        "1.000001".into(),
        LoginAction::Approve,
        post.id,
    )
    .await;
    assert!(answer.starts_with("Not done: "), "{answer}");
    assert_eq!(
        login_row(&db, ready).await.status,
        Sar::ApprovalRequestStatus::Pending
    );

    // Approved, for this one connection; a second press decides nothing
    let answer = login_press(
        "l-5",
        APPROVER,
        LOGINS,
        ts.clone(),
        LoginAction::Approve,
        post.id,
    )
    .await;
    assert_eq!(answer, "Login approved.");
    let answer = login_press(
        "l-6",
        APPROVER,
        LOGINS,
        ts.clone(),
        LoginAction::Reject,
        post.id,
    )
    .await;
    assert_eq!(
        answer,
        "Not done: the login was already decided or has ended."
    );
    let row = login_row(&db, ready).await;
    assert_eq!(row.status, Sar::ApprovalRequestStatus::Approved);
    assert_eq!(row.scope, Some(ApprovalScope::Once));
    assert_eq!(row.resolved_by_user_id, Some(approver));
    assert_eq!(row.resolved_by_username.as_deref(), Some("alice"));

    // The approver's own login: whose login it is does not matter
    let own_post = login_post(&db, own).await.unwrap();
    let answer = login_press(
        "l-7",
        APPROVER,
        LOGINS,
        own_post.message_ts.clone().unwrap(),
        LoginAction::Reject,
        own_post.id,
    )
    .await;
    assert_eq!(answer, "Login rejected.");
    assert_eq!(
        login_row(&db, own).await.status,
        Sar::ApprovalRequestStatus::Rejected
    );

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
    Sar::Entity::update_many()
        .col_expr(
            Sar::Column::Status,
            sea_orm::sea_query::Expr::value(Sar::ApprovalRequestStatus::Abandoned),
        )
        .filter(Sar::Column::SessionId.eq(cancelled))
        .exec(&db)
        .await
        .unwrap();
    notify::run_once(&bot).await.unwrap();

    let shown_as = |session_id: UserSessionId| {
        let db = db.clone();
        let fake = fake.clone();
        async move {
            let ts = login_post(&db, session_id)
                .await
                .unwrap()
                .message_ts
                .unwrap();
            let mut update = None;
            for _ in 0..200 {
                update = last_update(&fake, &ts).await;
                if update.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            update.expect("the message was not rewritten")
        }
    };
    let update = shown_as(ready).await;
    assert_eq!(update["text"], "Warpgate: login approved");
    assert!(update["blocks"].to_string().contains("Decided by: alice"));
    assert!(!has_buttons(&update));
    let update = shown_as(own).await;
    assert_eq!(update["text"], "Warpgate: login rejected");
    assert!(!has_buttons(&update));
    let update = shown_as(from_browser).await;
    assert_eq!(update["text"], "Warpgate: login approved");
    assert!(update["blocks"].to_string().contains("Decided by: alice"));
    assert!(!has_buttons(&update));
    let update = shown_as(cancelled).await;
    assert_eq!(update["text"], "Warpgate: login approval closed");
    assert!(!has_buttons(&update));

    // Rewritten once: a later scan changes nothing
    let updates = fake.calls("chat.update").await.len();
    notify::run_once(&bot).await.unwrap();
    assert_eq!(fake.calls("chat.update").await.len(), updates);
    assert_eq!(login_messages(&fake).await.len(), 4);

    // Switched off: a press decides nothing
    let pending = login_question(&db, bob, "bob", "db-5", "NP34", true).await;
    notify::run_once(&bot).await.unwrap();
    let pending_post = login_post(&db, pending).await.unwrap();
    save_tokens(
        &db,
        json!({"posts": {"login_approvals": false}}),
        None,
        None,
    )
    .await;
    let answer = login_press(
        "l-8",
        APPROVER,
        LOGINS,
        pending_post.message_ts.clone().unwrap(),
        LoginAction::Approve,
        pending_post.id,
    )
    .await;
    assert_eq!(answer, "Not done: login approval in Slack is off.");
    assert_eq!(
        login_row(&db, pending).await.status,
        Sar::ApprovalRequestStatus::Pending
    );
}

// --- Cancelling an approval -------------------------------------------------

/// The Cancel reply kept for an approval
async fn cancel_reply(
    db: &DatabaseConnection,
    kind: &str,
    ref_id: Uuid,
) -> Option<SlackApprovalReply::Model> {
    SlackApprovalReply::Entity::find()
        .filter(SlackApprovalReply::Column::Kind.eq(kind))
        .filter(SlackApprovalReply::Column::RefId.eq(ref_id))
        .one(db)
        .await
        .unwrap()
}

/// The replies in the thread of `thread_ts` that carry a Cancel button
async fn cancel_replies_posted(api: &FakeApi, thread_ts: &str) -> Vec<Value> {
    api.replies("chat.postMessage")
        .await
        .into_iter()
        .map(|c| c.body)
        .filter(|b| b["thread_ts"] == thread_ts && b.to_string().contains("\"wg_"))
        .collect()
}

/// The approval reply as Slack shows it last (posted, then updated)
async fn shown_reply(api: &FakeApi, reply: &SlackApprovalReply::Model) -> Value {
    let updated = api
        .replies("chat.update")
        .await
        .into_iter()
        .chain(api.calls("chat.update").await)
        .map(|c| c.body)
        .filter(|b| b["ts"] == reply.message_ts.as_str())
        .next_back();
    match updated {
        Some(body) => body,
        None => api
            .replies("chat.postMessage")
            .await
            .into_iter()
            .map(|c| c.body)
            .find(|b| b["thread_ts"] == reply.thread_ts.as_str() && b["text"].is_string())
            .unwrap(),
    }
}

async fn connected(
    bot: &Arc<Bot>,
    net: &Net,
    conns: &mut mpsc::Receiver<Conn>,
) -> (Conn, Vec<tokio::task::JoinHandle<()>>) {
    let socket = crate::start_socket(bot.clone(), net.clone(), quiet_group());
    let conn = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    eventually("hello", || {
        let bot = bot.clone();
        async move { bot.app_id.read().await.as_deref() == Some(APP) }
    })
    .await;
    (conn, socket)
}

async fn cancel_press(
    api: &FakeApi,
    conn: &Conn,
    envelope: &str,
    user: &str,
    channel: &str,
    ts: &str,
    approval: crate::cancels::Approval,
) -> String {
    press_value_and_answer(
        api,
        conn,
        &PressArgs {
            envelope,
            team: TEAM,
            user,
            channel,
            ts,
            action: approval.action_id(),
            request_id: Uuid::nil(),
        },
        Some(&approval.button_value()),
    )
    .await
}

/// Once a request posted to Slack is approved, one reply in its thread
/// offers a Cancel button with Slack's confirmation; a request never posted
/// gets none. A press cancels only on that reply, in the approvals channel,
/// for a linked account allowed to decide requests, and once: the role
/// ends, the reply and the post say who cancelled it and when. When the
/// granted time runs out, the button goes and a late press changes nothing.
#[tokio::test]
async fn an_approved_request_can_be_cancelled_from_its_thread() {
    use crate::cancels::Approval;

    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)],
        }),
    };
    let mut config = slack_config(None);
    config.channels.login_approvals = Some(LOGINS.into());
    let bot = bot_with(&db, &net, config);

    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, TEAM, APPROVER, approver).await;
    // May approve sessions, not decide requests
    let bystander = user(&db, "carol", false).await;
    grant_session_approval(&db, bystander).await;
    link(&db, TEAM, BYSTANDER, bystander).await;
    let bob = user(&db, "bob", false).await;
    let ops = target(&db, "ops").await;
    let dev = target(&db, "dev").await;

    notify::run_once(&bot).await.unwrap();
    let cancelled = request(&db, bob, ops).await;
    let expiring = request(&db, bob, dev).await;
    notify::run_once(&bot).await.unwrap();
    let ts = message_ts(&db, cancelled).await;
    let expiring_ts = message_ts(&db, expiring).await;

    // Pending: no reply
    assert!(cancel_replies_posted(&fake, &ts).await.is_empty());

    let (conn, _socket) = connected(&bot, &net, &mut conns).await;
    for (envelope, id, ts) in [("a-1", cancelled, &ts), ("a-2", expiring, &expiring_ts)] {
        let answer = press_and_answer(
            &fake,
            &conn,
            &PressArgs {
                envelope,
                team: TEAM,
                user: APPROVER,
                channel: CHANNEL,
                ts,
                action: APPROVE_ACTION,
                request_id: id,
            },
        )
        .await;
        assert_eq!(answer, format!("Approved request {id}."));
    }
    // Approved outside Slack, never posted: no reply
    let misc = target(&db, "misc").await;
    let unposted = request(&db, bob, misc).await;
    TicketRequest::Entity::update_many()
        .col_expr(
            TicketRequest::Column::Created,
            sea_orm::sea_query::Expr::value(OffsetDateTime::now_utc() - time::Duration::days(1)),
        )
        .filter(TicketRequest::Column::Id.eq(unposted))
        .exec(&db)
        .await
        .unwrap();
    SlackPost::Entity::delete_many()
        .filter(SlackPost::Column::RequestId.eq(unposted))
        .exec(&db)
        .await
        .unwrap();
    warpgate_core::ticket_requests::approve_ticket_request(
        &db,
        &file_config(),
        unposted,
        Some(approver),
        warpgate_common::request_weight::RequestWeight::ALL,
        None,
        warpgate_db_entities::TicketRequest::TicketRequestDeniedVia::Admin,
    )
    .await
    .unwrap()
    .unwrap();
    notify::run_once(&bot).await.unwrap();
    // Again: still one reply each
    notify::run_once(&bot).await.unwrap();

    let posted = cancel_replies_posted(&fake, &ts).await;
    assert_eq!(posted.len(), 1, "{posted:#?}");
    assert_eq!(cancel_replies_posted(&fake, &expiring_ts).await.len(), 1);
    assert!(cancel_reply(&db, "ticket", unposted).await.is_none());
    let body = &posted[0];
    assert_eq!(body["channel"], CHANNEL);
    assert_eq!(
        body["text"],
        format!("Warpgate: approval of request {cancelled}")
    );
    let button = &body["blocks"][1]["elements"][0];
    assert_eq!(button["action_id"], "wg_cancel");
    assert_eq!(button["value"], format!("wg:cancel:{cancelled}"));
    assert_eq!(button["confirm"]["title"]["text"], "Cancel this approval?");
    let reply = cancel_reply(&db, "ticket", cancelled).await.unwrap();
    assert_eq!(reply.shown, "open");
    assert_eq!(reply.thread_ts, ts);
    let approval = Approval::Ticket(cancelled);

    // Not linked
    let answer = cancel_press(
        &fake,
        &conn,
        "c-1",
        OUTSIDER,
        CHANNEL,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(
        answer,
        "Not done: your Slack account is not linked to a Warpgate user."
    );
    // Linked, without the permission to decide requests
    let answer = cancel_press(
        &fake,
        &conn,
        "c-2",
        BYSTANDER,
        CHANNEL,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(
        answer,
        "Not done: your Warpgate user may not decide requests."
    );
    // Another channel
    let answer = cancel_press(
        &fake,
        &conn,
        "c-3",
        APPROVER,
        LOGINS,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(answer, "Not done: requests are decided in another channel.");
    // Not on the reply: on the post itself
    let answer = cancel_press(&fake, &conn, "c-4", APPROVER, CHANNEL, &ts, approval).await;
    assert_eq!(
        answer,
        "Not done: this is not the message posted for the request."
    );
    // The reply of another approval
    let other = cancel_reply(&db, "ticket", expiring).await.unwrap();
    let answer = cancel_press(
        &fake,
        &conn,
        "c-5",
        APPROVER,
        CHANNEL,
        &other.message_ts,
        approval,
    )
    .await;
    assert!(answer.starts_with("Not done: "), "{answer}");
    assert_eq!(status(&db, cancelled).await, TicketRequestStatus::Approved);

    // Cancelled, once
    let answer = cancel_press(
        &fake,
        &conn,
        "c-6",
        APPROVER,
        CHANNEL,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(
        answer,
        format!("Cancelled the approval of request {cancelled}.")
    );
    assert_eq!(status(&db, cancelled).await, TicketRequestStatus::Cancelled);
    let assignment = UserRoleAssignment::Entity::find()
        .filter(UserRoleAssignment::Column::UserId.eq(bob))
        .filter(UserRoleAssignment::Column::RoleId.eq(ops))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(!assignment.active());
    let answer = cancel_press(
        &fake,
        &conn,
        "c-7",
        APPROVER,
        CHANNEL,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(answer, "Not done: the approval was already cancelled.");

    let reply = cancel_reply(&db, "ticket", cancelled).await.unwrap();
    assert_eq!(reply.shown, "cancelled");
    let shown = shown_reply(&fake, &reply).await;
    assert!(!has_buttons(&shown), "{shown:#}");
    assert!(
        shown["blocks"]
            .to_string()
            .contains("Cancelled by alice at "),
        "{shown:#}"
    );
    let post = last_update(&fake, &ts).await.unwrap();
    assert_eq!(
        post["text"],
        format!("Warpgate: approval of request {cancelled} cancelled")
    );
    assert!(post["blocks"].to_string().contains("Approval cancelled"));
    assert!(
        post["blocks"]
            .to_string()
            .contains("Cancelled by alice at ")
    );
    assert!(!has_buttons(&post));
    assert_eq!(cancel_replies_posted(&fake, &ts).await.len(), 1);

    // The granted time ran out: the button goes, a late press changes nothing
    let past = OffsetDateTime::now_utc() - time::Duration::seconds(1);
    RoleRequestGrant::Entity::update_many()
        .col_expr(
            RoleRequestGrant::Column::EndsAt,
            sea_orm::sea_query::Expr::value(past),
        )
        .filter(RoleRequestGrant::Column::RequestId.eq(expiring))
        .exec(&db)
        .await
        .unwrap();
    notify::run_once(&bot).await.unwrap();
    let ended = cancel_reply(&db, "ticket", expiring).await.unwrap();
    assert_eq!(ended.shown, "ended");
    let shown = shown_reply(&fake, &ended).await;
    assert!(!has_buttons(&shown));
    assert!(
        shown["blocks"]
            .to_string()
            .contains("Ended: nothing is left to cancel.")
    );
    let answer = cancel_press(
        &fake,
        &conn,
        "c-8",
        APPROVER,
        CHANNEL,
        &ended.message_ts,
        Approval::Ticket(expiring),
    )
    .await;
    assert_eq!(answer, "Not done: the approval has already ended.");
    assert_eq!(status(&db, expiring).await, TicketRequestStatus::Approved);

    // Rewritten once: later scans change nothing
    let updates = fake.replies("chat.update").await.len() + fake.calls("chat.update").await.len();
    notify::run_once(&bot).await.unwrap();
    notify::run_once(&bot).await.unwrap();
    assert_eq!(
        fake.replies("chat.update").await.len() + fake.calls("chat.update").await.len(),
        updates
    );
}

/// The same for a login approved from its post: the reply offers Cancel
/// while its connection is open, to who may approve sessions; cancelling
/// says so on the reply and the post. Once the connection ends, the button
/// goes.
#[tokio::test]
async fn an_approved_login_can_be_cancelled_from_its_thread() {
    use crate::cancels::Approval;

    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)],
        }),
    };
    let mut config = slack_config(None);
    config.channels.login_approvals = Some(LOGINS.into());
    let bot = bot_with(&db, &net, config);
    save_tokens(&db, json!({"posts": {"login_approvals": true}}), None, None).await;

    let approver = user(&db, "alice", false).await;
    grant_session_approval(&db, approver).await;
    link(&db, TEAM, APPROVER, approver).await;
    // May decide requests, not approve sessions
    let bystander = user(&db, "carol", false).await;
    grant_request_management(&db, bystander).await;
    link(&db, TEAM, BYSTANDER, bystander).await;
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
    notify::run_once(&bot).await.unwrap();
    let post = login_post(&db, login).await.unwrap();
    let ending_post = login_post(&db, ending).await.unwrap();

    let (conn, _socket) = connected(&bot, &net, &mut conns).await;
    for (envelope, p) in [("l-1", &post), ("l-2", &ending_post)] {
        let answer = press_value_and_answer(
            &fake,
            &conn,
            &PressArgs {
                envelope,
                team: TEAM,
                user: APPROVER,
                channel: LOGINS,
                ts: p.message_ts.as_ref().unwrap(),
                action: LoginAction::Approve.action_id(),
                request_id: p.id,
            },
            Some(&login_button_value(LoginAction::Approve, p.id)),
        )
        .await;
        assert_eq!(answer, "Login approved.");
    }
    notify::run_once(&bot).await.unwrap();
    notify::run_once(&bot).await.unwrap();

    let ts = post.message_ts.clone().unwrap();
    let posted = cancel_replies_posted(&fake, &ts).await;
    assert_eq!(posted.len(), 1, "{posted:#?}");
    assert_eq!(posted[0]["channel"], LOGINS);
    assert_eq!(posted[0]["text"], "Warpgate: login approval");
    let button = &posted[0]["blocks"][1]["elements"][0];
    assert_eq!(button["value"], format!("wg:login:cancel:{}", post.id));
    assert!(button["confirm"].is_object());
    let reply = cancel_reply(&db, "login", post.id).await.unwrap();
    let approval = Approval::Login(post.id);

    let answer = cancel_press(
        &fake,
        &conn,
        "c-1",
        BYSTANDER,
        LOGINS,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(
        answer,
        "Not done: your Warpgate user may not approve sessions."
    );
    let answer = cancel_press(
        &fake,
        &conn,
        "c-2",
        OUTSIDER,
        LOGINS,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(
        answer,
        "Not done: your Slack account is not linked to a Warpgate user."
    );
    let answer = cancel_press(
        &fake,
        &conn,
        "c-3",
        APPROVER,
        CHANNEL,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(answer, "Not done: requests are decided in another channel.");
    assert_eq!(
        login_row(&db, login).await.status,
        Sar::ApprovalRequestStatus::Approved
    );

    let answer = cancel_press(
        &fake,
        &conn,
        "c-4",
        APPROVER,
        LOGINS,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(answer, "Cancelled the login approval.");
    let row = login_row(&db, login).await;
    assert_eq!(row.status, Sar::ApprovalRequestStatus::Cancelled);
    assert_eq!(row.cancelled_by_user_id, Some(approver));
    let answer = cancel_press(
        &fake,
        &conn,
        "c-5",
        APPROVER,
        LOGINS,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(answer, "Not done: the approval was already cancelled.");
    let reply = cancel_reply(&db, "login", post.id).await.unwrap();
    assert_eq!(reply.shown, "cancelled");
    let shown = shown_reply(&fake, &reply).await;
    assert!(!has_buttons(&shown));
    assert!(
        shown["blocks"]
            .to_string()
            .contains("Cancelled by alice at ")
    );
    let update = last_update(&fake, &ts).await.unwrap();
    assert_eq!(update["text"], "Warpgate: login approval cancelled");
    assert!(update["blocks"].to_string().contains("Decided by: alice"));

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
    notify::run_once(&bot).await.unwrap();
    let ended = cancel_reply(&db, "login", ending_post.id).await.unwrap();
    assert_eq!(ended.shown, "ended");
    assert!(!has_buttons(&shown_reply(&fake, &ended).await));
    let answer = cancel_press(
        &fake,
        &conn,
        "c-6",
        APPROVER,
        LOGINS,
        &ended.message_ts,
        Approval::Login(ending_post.id),
    )
    .await;
    assert_eq!(answer, "Not done: the approval has already ended.");
    assert_eq!(
        login_row(&db, ending).await.status,
        Sar::ApprovalRequestStatus::Approved
    );
}

/// A disabled account presses Cancel like an unlinked one: refused with the
/// same answer, and the role request stays approved. Enabled again, the
/// same press cancels.
#[tokio::test]
async fn a_disabled_account_cannot_cancel_a_role_approval() {
    use crate::cancels::Approval;

    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)],
        }),
    };
    let bot = bot_with(&db, &net, slack_config(None));
    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, TEAM, APPROVER, approver).await;
    let bob = user(&db, "bob", false).await;
    let ops = target(&db, "ops").await;

    notify::run_once(&bot).await.unwrap();
    let request_id = request(&db, bob, ops).await;
    notify::run_once(&bot).await.unwrap();
    let ts = message_ts(&db, request_id).await;
    let (conn, _socket) = connected(&bot, &net, &mut conns).await;
    let answer = press_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "a-1",
            team: TEAM,
            user: APPROVER,
            channel: CHANNEL,
            ts: &ts,
            action: APPROVE_ACTION,
            request_id,
        },
    )
    .await;
    assert_eq!(answer, format!("Approved request {request_id}."));
    notify::run_once(&bot).await.unwrap();
    let reply = cancel_reply(&db, "ticket", request_id).await.unwrap();
    let approval = Approval::Ticket(request_id);

    set_account_disabled(&db, approver, true).await;
    let answer = cancel_press(
        &fake,
        &conn,
        "c-disabled",
        APPROVER,
        CHANNEL,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(
        answer,
        "Not done: your Slack account is not linked to a Warpgate user."
    );
    assert_eq!(status(&db, request_id).await, TicketRequestStatus::Approved);
    assert_eq!(
        cancel_reply(&db, "ticket", request_id).await.unwrap().shown,
        "open"
    );

    set_account_disabled(&db, approver, false).await;
    let answer = cancel_press(
        &fake,
        &conn,
        "c-enabled",
        APPROVER,
        CHANNEL,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(
        answer,
        format!("Cancelled the approval of request {request_id}.")
    );
    assert_eq!(
        status(&db, request_id).await,
        TicketRequestStatus::Cancelled
    );
}

/// The same for a login approval: a disabled account's Cancel is refused
/// as unlinked and the login stays approved; enabled again, it cancels.
#[tokio::test]
async fn a_disabled_account_cannot_cancel_a_login_approval() {
    use crate::cancels::Approval;

    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)],
        }),
    };
    let mut config = slack_config(None);
    config.channels.login_approvals = Some(LOGINS.into());
    let bot = bot_with(&db, &net, config);
    save_tokens(&db, json!({"posts": {"login_approvals": true}}), None, None).await;
    let approver = user(&db, "alice", false).await;
    grant_session_approval(&db, approver).await;
    link(&db, TEAM, APPROVER, approver).await;
    let bob = user(&db, "bob", false).await;

    let login = login_question(&db, bob, "bob", "db-1", "AB12", true).await;
    UserSession::ActiveModel {
        id: Set(login),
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
    notify::run_once(&bot).await.unwrap();
    let post = login_post(&db, login).await.unwrap();
    let (conn, _socket) = connected(&bot, &net, &mut conns).await;
    let answer = press_value_and_answer(
        &fake,
        &conn,
        &PressArgs {
            envelope: "l-1",
            team: TEAM,
            user: APPROVER,
            channel: LOGINS,
            ts: post.message_ts.as_ref().unwrap(),
            action: LoginAction::Approve.action_id(),
            request_id: post.id,
        },
        Some(&login_button_value(LoginAction::Approve, post.id)),
    )
    .await;
    assert_eq!(answer, "Login approved.");
    notify::run_once(&bot).await.unwrap();
    let reply = cancel_reply(&db, "login", post.id).await.unwrap();
    let approval = Approval::Login(post.id);

    set_account_disabled(&db, approver, true).await;
    let answer = cancel_press(
        &fake,
        &conn,
        "c-disabled",
        APPROVER,
        LOGINS,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(
        answer,
        "Not done: your Slack account is not linked to a Warpgate user."
    );
    assert_eq!(
        login_row(&db, login).await.status,
        Sar::ApprovalRequestStatus::Approved
    );
    assert_eq!(
        cancel_reply(&db, "login", post.id).await.unwrap().shown,
        "open"
    );

    set_account_disabled(&db, approver, false).await;
    let answer = cancel_press(
        &fake,
        &conn,
        "c-enabled",
        APPROVER,
        LOGINS,
        &reply.message_ts,
        approval,
    )
    .await;
    assert_eq!(answer, "Cancelled the login approval.");
    assert_eq!(
        login_row(&db, login).await.status,
        Sar::ApprovalRequestStatus::Cancelled
    );
}

// --- Posts given up ----------------------------------------------------------

/// A post that reaches the attempt limit is recorded as given up, not as
/// delivered, is not tried again, and is counted for the admin interface; a
/// delivered post is not counted.
#[tokio::test]
async fn posts_that_reach_the_limit_are_given_up_and_counted() {
    use warpgate_db_entities::SlackOutbox;
    let tls = tls();
    let db = db().await;
    // Slack cannot be reached: nothing listens there
    let dead = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", dead.port())).unwrap(),
            direct: vec![("slack.com".into(), dead)],
        }),
    };
    let mut config = slack_config(None);
    config.channels.alerts = Some(ALERTS.into());
    let bot = bot_with(&db, &net, config);
    let agent = user(&db, "agent-ci", true).await;
    let listed = target(&db, "db-replica").await;

    notify::run_once(&bot).await.unwrap();
    let request_id = request(&db, agent, listed).await;
    let alert = audit(&db, "AgentRequestRefused1").await;
    notify::run_once(&bot).await.unwrap();
    assert_eq!(crate::given_up_recently(&db).await.unwrap(), 0);

    // One attempt left for each, due now
    let now = OffsetDateTime::now_utc();
    SlackPost::Entity::update_many()
        .col_expr(
            SlackPost::Column::Attempts,
            sea_orm::sea_query::Expr::value(notify::MAX_ATTEMPTS - 1),
        )
        .col_expr(
            SlackPost::Column::NextAttemptAt,
            sea_orm::sea_query::Expr::value(now),
        )
        .exec(&db)
        .await
        .unwrap();
    SlackOutbox::Entity::update_many()
        .col_expr(
            SlackOutbox::Column::Attempts,
            sea_orm::sea_query::Expr::value(notices::MAX_ATTEMPTS - 1),
        )
        .col_expr(
            SlackOutbox::Column::NextAttemptAt,
            sea_orm::sea_query::Expr::value(now),
        )
        .exec(&db)
        .await
        .unwrap();
    notify::run_once(&bot).await.unwrap();

    let post = SlackPost::Entity::find().one(&db).await.unwrap().unwrap();
    assert_eq!(post.request_id, request_id);
    assert!(post.message_ts.is_none());
    assert!(post.gave_up_at.is_some() && post.finished_at.is_some());
    assert_eq!(post.attempts, notify::MAX_ATTEMPTS);
    let queued = SlackOutbox::Entity::find()
        .filter(SlackOutbox::Column::RefId.eq(alert.to_string()))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(queued.gave_up_at.is_some());
    assert!(queued.delivered_at.is_none());
    assert_eq!(queued.attempts, notices::MAX_ATTEMPTS);
    assert_eq!(crate::given_up_recently(&db).await.unwrap(), 2);

    // Due again: still not tried
    SlackOutbox::Entity::update_many()
        .col_expr(
            SlackOutbox::Column::NextAttemptAt,
            sea_orm::sea_query::Expr::value(OffsetDateTime::now_utc()),
        )
        .exec(&db)
        .await
        .unwrap();
    notify::run_once(&bot).await.unwrap();
    let again = SlackOutbox::Entity::find_by_id(queued.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.attempts, notices::MAX_ATTEMPTS);
    assert_eq!(again.gave_up_at, queued.gave_up_at);
    assert_eq!(crate::given_up_recently(&db).await.unwrap(), 2);

    // Only the last 7 days count
    SlackOutbox::Entity::update_many()
        .col_expr(
            SlackOutbox::Column::GaveUpAt,
            sea_orm::sea_query::Expr::value(
                OffsetDateTime::now_utc() - crate::GIVEN_UP_WINDOW - Duration::from_secs(1),
            ),
        )
        .exec(&db)
        .await
        .unwrap();
    assert_eq!(crate::given_up_recently(&db).await.unwrap(), 1);

    // Delivered posts are not counted
    let db = self::db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr)],
        }),
    };
    let mut config = slack_config(None);
    config.channels.alerts = Some(ALERTS.into());
    let bot = bot_with(&db, &net, config);
    notify::run_once(&bot).await.unwrap();
    let alert = audit(&db, "AgentRequestRefused1").await;
    notify::run_once(&bot).await.unwrap();
    assert_eq!(posts_about(&fake, ALERTS, alert).await, 1);
    let delivered = SlackOutbox::Entity::find().one(&db).await.unwrap().unwrap();
    assert!(delivered.delivered_at.is_some() && delivered.gave_up_at.is_none());
    assert_eq!(crate::given_up_recently(&db).await.unwrap(), 0);
}

/// A request nobody decided in time reads as an automatic expiry, not an
/// automatic approval, in each language; an approve press on it is refused
/// with its own reason
#[tokio::test]
async fn a_request_denied_for_its_age_reads_as_an_automatic_expiry() {
    let tls = tls();
    let db = db().await;
    let agent = user(&db, "agent-ci", true).await;
    let role = target(&db, "db-replica").await;
    let id = request(&db, agent, role).await;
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
    // Nothing is sent: the client only has to exist
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse("https://slack.com:9/api/").unwrap(),
            direct: vec![],
        }),
    };

    let mut ja = slack_config(None);
    ja.language = ChatLanguage::Ja;
    for (config, expected) in [
        (
            slack_config(None),
            "Decided by: automatic expiry (not decided in time)",
        ),
        (
            ja,
            "決定した人：期限切れによる自動却下（期限内に判断されませんでした）",
        ),
    ] {
        let bot = bot_with(&db, &net, config);
        let s = bot.settings().await.unwrap();
        let body = notify::compose(&bot, &s, id).await.unwrap().unwrap().0;
        let text = body.to_string();
        assert!(text.contains(expected), "{text}");
        assert!(!text.contains("automatic approval"), "{text}");
        assert!(!text.contains("自動承認"), "{text}");
        // The stored English reason is not repeated
        assert!(!text.contains("Expired: not decided in time"), "{text}");
    }

    assert_eq!(crate::press::Refusal::Expired.code(), "expired");
    assert_eq!(
        crate::lang::refusal(crate::press::Refusal::Expired).text(ChatLanguage::En),
        "the request has expired: it was not decided in time"
    );
}

/// A request deleted (with its account) after its message was posted: a
/// press on the message is refused as a request that no longer exists, a
/// post not yet made is dropped without posting, the scan that shows
/// decisions passes over the message without calling Slack, and an open
/// Cancel reply under an approval of the request is rewritten once, without
/// the button, and not queued again
#[tokio::test]
async fn a_deleted_request_is_refused_and_passed_over() {
    use warpgate_db_entities::SlackOutbox;

    use crate::cancels;

    let tls = tls();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
            direct: vec![("slack.com".into(), api_addr)],
        }),
    };
    let bot = bot_with(&db, &net, slack_config(None));
    *bot.app_id.write().await = Some(APP.into());
    let s = bot.settings().await.unwrap();

    let approver = user(&db, "alice", false).await;
    grant_request_management(&db, approver).await;
    link(&db, TEAM, APPROVER, approver).await;
    let agent = user(&db, "agent-ci", true).await;
    let role = target(&db, "db-replica").await;
    let posted = request(&db, agent, role).await;
    let unposted = request(&db, agent, role).await;
    let approved = request(&db, agent, role).await;

    let post = |request_id: Uuid, ts: Option<&str>, finished: bool| {
        let now = OffsetDateTime::now_utc();
        SlackPost::ActiveModel {
            id: Set(Uuid::new_v4()),
            request_id: Set(request_id),
            team_id: Set(TEAM.into()),
            channel_id: Set(CHANNEL.into()),
            message_ts: Set(ts.map(String::from)),
            created: Set(now),
            next_attempt_at: Set(now),
            attempts: Set(0),
            finished_at: Set(finished.then_some(now)),
            gave_up_at: Set(None),
        }
    };
    post(posted, Some("1700000000.000101"), false)
        .insert(&db)
        .await
        .unwrap();
    post(unposted, None, false).insert(&db).await.unwrap();
    post(approved, Some("1700000000.000102"), true)
        .insert(&db)
        .await
        .unwrap();
    SlackApprovalReply::ActiveModel {
        id: Set(Uuid::new_v4()),
        kind: Set("ticket".into()),
        ref_id: Set(approved),
        channel_id: Set(CHANNEL.into()),
        thread_ts: Set("1700000000.000102".into()),
        message_ts: Set("1700000000.000103".into()),
        shown: Set("open".into()),
        created: Set(OffsetDateTime::now_utc()),
    }
    .insert(&db)
    .await
    .unwrap();
    for id in [posted, unposted, approved] {
        TicketRequest::Entity::delete_by_id(id)
            .exec(&db)
            .await
            .unwrap();
    }

    // A press on the posted message
    let pressed = press(&PressArgs {
        envelope: "e1",
        team: TEAM,
        user: APPROVER,
        channel: CHANNEL,
        ts: "1700000000.000101",
        action: DENY_ACTION,
        request_id: posted,
    });
    crate::press::handle(&bot, &pressed["payload"]).await;
    let answered = answers(&fake, APPROVER).await;
    assert_eq!(answered.len(), 1);
    assert!(answered[0].contains("the request no longer exists"));

    // The posting and decision scans, twice: nothing is posted or updated
    for _ in 0..2 {
        notify::deliver_due(&bot, &s).await.unwrap();
        notify::show_decisions(&bot, &s).await.unwrap();
    }
    assert!(fake.calls("chat.postMessage").await.is_empty());
    assert!(fake.calls("chat.update").await.is_empty());
    let unposted_row = SlackPost::Entity::find()
        .filter(SlackPost::Column::RequestId.eq(unposted))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(unposted_row.message_ts.is_none());
    assert!(unposted_row.finished_at.is_some());

    // The open Cancel reply: rewritten once, then left alone
    cancels::watch(&bot).await.unwrap();
    notices::deliver_due(&bot, &s).await.unwrap();
    let reply = cancel_reply(&db, "ticket", approved).await.unwrap();
    assert_ne!(reply.shown, "open");
    // The only update so far: the scans above updated nothing
    let rewritten = fake.calls("chat.update").await;
    assert_eq!(rewritten.len(), 1);
    assert_eq!(rewritten[0].body["ts"], "1700000000.000103");
    assert!(!rewritten[0].body.to_string().contains("\"wg_"));
    cancels::watch(&bot).await.unwrap();
    notices::deliver_due(&bot, &s).await.unwrap();
    assert_eq!(fake.calls("chat.update").await.len(), 1);
    let waiting = SlackOutbox::Entity::find()
        .filter(SlackOutbox::Column::DeliveredAt.is_null())
        .all(&db)
        .await
        .unwrap();
    assert!(waiting.is_empty());
}

/// `MASKED_VALUE` with a zero-width space in the middle: Slack shows it as
/// the value itself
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
        "token [REPLY-TEST] here"
    );
    assert_eq!(
        shown_text(&format!("token {MASKED_VALUE} here"), 100),
        "token [REPLY-TEST] here"
    );
    // The limit falls inside the value, written plainly or split
    for value in [MASKED_VALUE.to_string(), split_value()] {
        let text = format!("{}{value}", "x".repeat(10));
        for max in 11..text.chars().count() {
            let shown = shown_text(&text, max);
            assert!(!shown.contains("wg-"), "{max}: {shown}");
            assert!(!shown.contains(tail), "{max}: {shown}");
        }
    }
    for plain in [
        "disk usage on db1",
        "ログを確認",
        "a\u{200b}b\u{202e}c",
        "check <!here> @everyone https://example.invalid",
    ] {
        assert_eq!(shown_text(plain, 100), inline(plain, 100), "{plain}");
    }
    assert_eq!(shown_text("abcdef", 3), "abc…");
}

/// A request's reason, an alert's text and an agent report's title each
/// hide a registered value written with a zero-width space in it.
#[tokio::test]
async fn reason_alert_and_report_title_mask_a_value_split_by_an_invisible_character() {
    let tls = tls();
    let db = db().await;
    masked_value(&db, MASKED_VALUE).await;
    let split = split_value();
    let net = Net {
        proxy: None,
        crypto_level: TlsCryptoLevel::Normal,
        test: Some(TestNet {
            roots: tls.roots.clone(),
            api_base: Url::parse("https://slack.com:9/api/").unwrap(),
            direct: vec![],
        }),
    };
    let mut config = slack_config(None);
    config.channels.alerts = Some(ALERTS.into());
    config.channels.periodic_checks = Some(PERIODIC.into());
    let bot = bot_with(&db, &net, config);
    let s = bot.settings().await.unwrap();
    let hidden = |text: &str| {
        let a = &MASKED_VALUE[..8];
        let b = &MASKED_VALUE[8..];
        !text.contains(&format!("{a}{b}")) && !text.contains(b)
    };

    let agent = user(&db, "agent-ci", true).await;
    let role = target(&db, "db-replica").await;
    let id = request(&db, agent, role).await;
    let mut model: TicketRequest::ActiveModel = TicketRequest::Entity::find_by_id(id)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into();
    model.description = Set(format!("need {split} now"));
    model.update(&db).await.unwrap();
    let body = notify::compose(&bot, &s, id).await.unwrap().unwrap().0;
    let text = body.to_string();
    assert!(hidden(&text), "{text}");
    assert!(text.contains("need [REPLY-TEST] now"), "{text}");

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
    let (_, body) = notices::compose(&bot, &s, notices::KIND_ALERT, &alert.to_string())
        .await
        .unwrap()
        .unwrap();
    let text = body.to_string();
    assert!(hidden(&text), "{text}");
    assert!(text.contains("refused [REPLY-TEST]"), "{text}");

    let report = Uuid::new_v4();
    AgentReport::ActiveModel {
        id: Set(report),
        agent_id: Set(None),
        agent_username: Set("agent-ci".into()),
        credential_id: Set(None),
        kind: Set("periodic_check".into()),
        severity: Set("high".into()),
        title: Set(format!("found {split} in a file")),
        target_id: Set(None),
        target_name: Set(None),
        ticket_request_id: Set(None),
        user_session_id: Set(None),
        body: Set(BODY.into()),
        created: Set(OffsetDateTime::now_utc()),
    }
    .insert(&db)
    .await
    .unwrap();
    let (_, body) = notices::compose(&bot, &s, notices::KIND_REPORT, &report.to_string())
        .await
        .unwrap()
        .unwrap();
    let text = body.to_string();
    assert!(hidden(&text), "{text}");
    assert!(text.contains("found [REPLY-TEST] in a file"), "{text}");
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

/// Whether a Web API call and the Socket Mode WebSocket get through to a
/// fake Slack with `tls` at `level`: directly, then through a proxy
async fn connects(tls: &Tls, level: TlsCryptoLevel) -> [(bool, bool); 2] {
    let (api_addr, _fake) = fake_api(tls).await;
    let (ws_addr, _conns) = fake_socket(tls).await;
    let routes = HashMap::from([("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)]);
    let (proxy, proxied) = fake_proxy(Some(routes)).await;
    let mut results = [(false, false); 2];
    for (result, proxy) in results.iter_mut().zip([None, Some(proxy)]) {
        let net = Net {
            proxy,
            crypto_level: level,
            test: Some(TestNet {
                roots: tls.roots.clone(),
                api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port()))
                    .unwrap(),
                direct: vec![("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)],
            }),
        };
        let api = api::SlackApi::new(
            &net,
            api::Tokens {
                bot: Secret::new(BOT_TOKEN.into()),
                app: Secret::new(APP_TOKEN.into()),
            },
        )
        .unwrap();
        let url = Url::parse(&format!("wss://{WS_HOST}/link/")).unwrap();
        *result = (
            api.connections_open().await.is_ok(),
            crate::socket::open(&net, &url).await.is_some(),
        );
    }
    // Both connections of the second round went through the proxy
    assert_eq!(proxied.connects.lock().await.len(), 2);
    results
}

#[tokio::test]
async fn the_post_quantum_policy_applies_to_every_connection_to_slack() {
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

/// A change of the policy for Slack reconnects, as a change of the tokens
/// does. Other services' switches leave the connection alone
#[tokio::test]
async fn a_policy_change_reconnects() {
    let tls = classical_only();
    let db = db().await;
    let (api_addr, fake) = fake_api(&tls).await;
    let (ws_addr, mut conns) = fake_socket(&tls).await;
    let test = TestNet {
        roots: tls.roots.clone(),
        api_base: Url::parse(&format!("https://slack.com:{}/api/", api_addr.port())).unwrap(),
        direct: vec![("slack.com".into(), api_addr), (WS_HOST.into(), ws_addr)],
    };
    let store = WarpgateConfigStore {
        slack: slack_config(None),
        ..Default::default()
    };
    let ctx = crate::Ctx {
        db: db.clone(),
        config: Arc::new(Mutex::new(WarpgateConfig { store })),
        secrets: Arc::new(FakeSecrets::default()),
        services: None,
        test: Some(test),
    };
    let _one = SUPERVISOR.lock().await;
    save(&db, json!({}), BOT_TOKEN, APP_TOKEN).await;
    let supervisor = tokio::spawn(async move { crate::supervise(&ctx).await });
    let _conn = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();

    require_post_quantum_for(&db, &[PostQuantumService::Discord]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(fake.calls("apps.connections.open").await.len(), 1);

    // Required for Slack: the new connection is refused by this server
    require_post_quantum_for(&db, &[PostQuantumService::Slack]).await;
    eventually("the refused connection reported", || async {
        matches!(crate::status(), crate::Status::Running { problem: Some(_) })
    })
    .await;
    assert_eq!(fake.calls("apps.connections.open").await.len(), 1);
    assert!(conns.try_recv().is_err());

    // Not required again: connected again
    require_post_quantum_for(&db, &[]).await;
    let _conn = tokio::time::timeout(Duration::from_secs(10), conns.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fake.calls("apps.connections.open").await.len(), 2);
    supervisor.abort();
}
