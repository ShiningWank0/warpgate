//! A minimal client for Discord's Gateway (an outbound WebSocket): identify,
//! heartbeat, resume, and hand the few events the bot uses to the caller.
//!
//! Protocol: <https://docs.discord.com/developers/events/gateway>, opcodes
//! and close codes: <https://docs.discord.com/developers/topics/opcodes-and-status-codes>.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tracing::{debug, error, info, warn};
use url::Url;
use warpgate_common::Secret;

use crate::net::Net;

const OP_DISPATCH: u64 = 0;
const OP_HEARTBEAT: u64 = 1;
const OP_IDENTIFY: u64 = 2;
const OP_RESUME: u64 = 6;
const OP_RECONNECT: u64 = 7;
const OP_INVALID_SESSION: u64 = 9;
const OP_HELLO: u64 = 10;
const OP_HEARTBEAT_ACK: u64 = 11;

pub const INTENT_GUILDS: u64 = 1 << 0;
pub const INTENT_GUILD_MESSAGES: u64 = 1 << 9;
/// Privileged: must also be switched on in the developer portal.
pub const INTENT_MESSAGE_CONTENT: u64 = 1 << 15;

const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// What the rest of the bot needs from the Gateway.
#[derive(Debug)]
pub enum Event {
    /// READY: the bot's user id, and its application's id when Discord
    /// names it
    Ready {
        bot_user_id: String,
        application_id: Option<String>,
    },
    Interaction(Value),
    MessageCreate(Value),
}

/// The connection cannot work without an operator fixing something.
#[derive(Debug, thiserror::Error)]
pub enum Fatal {
    #[error("Discord rejected the bot token (close code 4004)")]
    Authentication,
    #[error(
        "Discord refused the requested intents (close code {0}); enable them for the bot in the developer portal or turn off record_thread_comments"
    )]
    Intents(u16),
    #[error("Discord closed the connection with code {0}, which must not be retried")]
    Other(u16),
}

/// Close codes after which reconnecting is pointless.
pub const fn fatal_close(code: u16) -> Option<Fatal> {
    match code {
        4004 => Some(Fatal::Authentication),
        4013 | 4014 => Some(Fatal::Intents(code)),
        4010..=4012 => Some(Fatal::Other(code)),
        _ => None,
    }
}

/// Close codes after which the session cannot be resumed (a fresh Identify
/// is needed): invalid sequence and session timed out.
const fn session_lost(code: u16) -> bool {
    matches!(code, 4007 | 4009)
}

#[derive(Clone, Debug, Default)]
struct Session {
    id: Option<String>,
    resume_url: Option<String>,
    seq: Option<u64>,
}

pub struct Gateway {
    pub token: Secret<String>,
    pub intents: u64,
    /// Accept `ws://` Gateway URLs. Only for tests.
    pub allow_plaintext: bool,
    /// How long to wait for the connection to open and for Hello.
    pub hello_timeout: Duration,
    /// Directly or through the proxy (`discord.proxy`)
    pub net: Net,
    /// Told why the Gateway cannot be reached while it is retried, and
    /// `None` once a session is up again (READY or RESUMED). For the admin
    /// interface; the text carries no token and no URL.
    pub report: Box<dyn Fn(Option<&'static str>) + Send + Sync>,
}

/// What the admin interface shows while the Gateway is retried
const NO_URL: &str = "could not get the Gateway URL; retrying";
const NOT_CONNECTED: &str = "could not connect to the Gateway; retrying";
const NO_HELLO: &str = "the Gateway did not answer; retrying";

/// Discord sends Hello right after the connection opens.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(20);

enum Outcome {
    /// Reconnect, resuming if possible.
    Reconnect,
    Fatal(Fatal),
}

fn jitter() -> f64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    f64::from(nanos) / 1e9
}

/// The connection URL with our query parameters. Only `wss` is accepted,
/// unless plaintext is allowed (tests against a local mock).
fn with_query(url: &str, allow_plaintext: bool) -> Option<Url> {
    let mut url = Url::parse(url).ok()?;
    match url.scheme() {
        "wss" => {}
        "ws" if allow_plaintext => {}
        _ => return None,
    }
    url.query_pairs_mut()
        .clear()
        .append_pair("v", "10")
        .append_pair("encoding", "json");
    Some(url)
}

impl Gateway {
    /// Runs until a fatal close. `gateway_url` is asked for again on every
    /// fresh connection; resumes use the URL Discord gave in READY.
    pub async fn run<F, Fut>(&self, mut gateway_url: F, events: mpsc::Sender<Event>) -> Fatal
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Option<String>>,
    {
        let mut session = Session::default();
        let mut backoff = Duration::from_secs(1);
        loop {
            let url = match &session.resume_url {
                Some(url) if session.id.is_some() => Some(url.clone()),
                _ => gateway_url().await,
            };
            let Some(url) = url
                .as_deref()
                .and_then(|u| with_query(u, self.allow_plaintext))
            else {
                warn!("Discord Gateway URL unavailable, retrying in {:?}", backoff);
                (self.report)(Some(NO_URL));
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            };
            match self.connection(&url, &mut session, &events).await {
                Ok(Outcome::Fatal(fatal)) => return fatal,
                Ok(Outcome::Reconnect) => {
                    // A session that got going resets the backoff
                    if session.seq.is_some() {
                        backoff = Duration::from_secs(1);
                    }
                }
                Err(error) => {
                    debug!(%error, "Discord Gateway connection failed");
                    (self.report)(Some(NOT_CONNECTED));
                }
            }
            if events.is_closed() {
                return Fatal::Other(1000);
            }
            tokio::time::sleep(backoff.mul_f64(0.5 + jitter() / 2.0)).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    fn identify(&self) -> Message {
        Message::text(
            json!({
                "op": OP_IDENTIFY,
                "d": {
                    "token": self.token.expose_secret(),
                    "intents": self.intents,
                    "properties": {"os": std::env::consts::OS, "browser": "warpgate", "device": "warpgate"},
                }
            })
            .to_string(),
        )
    }

    fn resume(&self, session_id: &str, seq: Option<u64>) -> Message {
        Message::text(
            json!({
                "op": OP_RESUME,
                "d": {"token": self.token.expose_secret(), "session_id": session_id, "seq": seq}
            })
            .to_string(),
        )
    }

    /// Opens the WebSocket: through the proxy when one is set (and then
    /// only through it), otherwise as `connect_async` does. Both use the
    /// TLS settings of [`Net::connector`].
    pub(crate) async fn open(
        &self,
        url: &Url,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        tokio_tungstenite::tungstenite::Error,
    > {
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
            return Err(tokio_tungstenite::tungstenite::Error::Url(
                tokio_tungstenite::tungstenite::error::UrlError::NoHostName,
            ));
        };
        let connector = self.net.connector().map_err(std::io::Error::other)?;
        let stream = match self.net.tunnel(host, port).await {
            Ok(Some(stream)) => stream,
            Ok(None) => {
                return Ok(tokio_tungstenite::connect_async_tls_with_config(
                    url.as_str(),
                    None,
                    false,
                    Some(connector),
                )
                .await?
                .0);
            }
            Err(error) => {
                warn!(%error, "Could not connect to the Discord Gateway through the proxy");
                return Err(std::io::Error::other(error).into());
            }
        };
        let (ws, _) = tokio_tungstenite::client_async_tls_with_config(
            url.as_str(),
            stream,
            None,
            Some(connector),
        )
        .await?;
        Ok(ws)
    }

    async fn connection(
        &self,
        url: &Url,
        session: &mut Session,
        events: &mpsc::Sender<Event>,
    ) -> Result<Outcome, tokio_tungstenite::tungstenite::Error> {
        let Ok(connected) = tokio::time::timeout(self.hello_timeout, self.open(url)).await else {
            warn!(timeout = ?self.hello_timeout, "Discord Gateway did not complete the connection; reconnecting");
            (self.report)(Some(NOT_CONNECTED));
            return Ok(Outcome::Reconnect);
        };
        let ws = connected?;
        let (mut tx, mut rx) = ws.split();

        // Hello comes first; a server that stays silent is left for another
        let hello_by = tokio::time::Instant::now() + self.hello_timeout;
        let interval = loop {
            let Ok(message) = tokio::time::timeout_at(hello_by, rx.next()).await else {
                warn!(timeout = ?self.hello_timeout, "Discord Gateway sent no Hello; reconnecting");
                (self.report)(Some(NO_HELLO));
                return Ok(Outcome::Reconnect);
            };
            match message {
                Some(Ok(Message::Text(text))) => {
                    let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                    if crate::at(&value, "/op").as_u64() == Some(OP_HELLO) {
                        let ms = crate::at(&value, "/d/heartbeat_interval")
                            .as_u64()
                            .unwrap_or(41_250);
                        break Duration::from_millis(ms.clamp(1_000, 120_000));
                    }
                }
                Some(Ok(Message::Close(frame))) => {
                    return Ok(close_outcome(frame.as_ref(), session));
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e),
                None => return Ok(Outcome::Reconnect),
            }
        };

        match session.id.clone() {
            Some(id) => tx.send(self.resume(&id, session.seq)).await?,
            None => tx.send(self.identify()).await?,
        }

        let mut next_beat = tokio::time::Instant::now() + interval.mul_f64(jitter());
        let mut acked = true;
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(next_beat) => {
                    if !acked {
                        // A zombie connection: close (not 1000/1001) and resume
                        let _ = tx.send(Message::Close(Some(CloseFrame {
                            code: CloseCode::from(4000),
                            reason: "heartbeat not acknowledged".into(),
                        }))).await;
                        return Ok(Outcome::Reconnect);
                    }
                    acked = false;
                    tx.send(Message::text(json!({"op": OP_HEARTBEAT, "d": session.seq}).to_string())).await?;
                    next_beat = tokio::time::Instant::now() + interval;
                }
                message = rx.next() => {
                    let text = match message {
                        Some(Ok(Message::Text(text))) => text,
                        Some(Ok(Message::Close(frame))) => return Ok(close_outcome(frame.as_ref(), session)),
                        Some(Ok(_)) => continue,
                        Some(Err(e)) => return Err(e),
                        None => return Ok(Outcome::Reconnect),
                    };
                    let Ok(value) = serde_json::from_str::<Value>(&text) else {
                        continue;
                    };
                    match crate::at(&value, "/op").as_u64() {
                        Some(OP_DISPATCH) => {
                            if let Some(seq) = crate::at(&value, "/s").as_u64() {
                                session.seq = Some(seq);
                            }
                            let data = crate::at(&value, "/d").clone();
                            let event = match crate::at(&value, "/t").as_str() {
                                Some("READY") => {
                                    session.id = crate::at(&data, "/session_id").as_str().map(String::from);
                                    session.resume_url = crate::at(&data, "/resume_gateway_url").as_str().map(String::from);
                                    info!("Connected to the Discord Gateway");
                                    (self.report)(None);
                                    crate::at(&data, "/user/id").as_str().map(|id| Event::Ready {
                                        bot_user_id: id.to_string(),
                                        application_id: crate::at(&data, "/application/id")
                                            .as_str()
                                            .filter(|a| crate::http::is_snowflake(a))
                                            .map(String::from),
                                    })
                                }
                                Some("RESUMED") => {
                                    (self.report)(None);
                                    None
                                }
                                Some("INTERACTION_CREATE") => Some(Event::Interaction(data)),
                                Some("MESSAGE_CREATE") => Some(Event::MessageCreate(data)),
                                _ => None,
                            };
                            if let Some(event) = event
                                && events.send(event).await.is_err()
                            {
                                return Ok(Outcome::Fatal(Fatal::Other(1000)));
                            }
                        }
                        Some(OP_HEARTBEAT) => {
                            tx.send(Message::text(json!({"op": OP_HEARTBEAT, "d": session.seq}).to_string())).await?;
                        }
                        Some(OP_HEARTBEAT_ACK) => acked = true,
                        Some(OP_RECONNECT) => return Ok(Outcome::Reconnect),
                        Some(OP_INVALID_SESSION) => {
                            if crate::at(&value, "/d").as_bool() != Some(true) {
                                *session = Session::default();
                            }
                            tokio::time::sleep(Duration::from_secs(1) + Duration::from_secs_f64(4.0 * jitter())).await;
                            return Ok(Outcome::Reconnect);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn close_outcome(frame: Option<&CloseFrame>, session: &mut Session) -> Outcome {
    let code = frame.map_or(1000, |f| u16::from(f.code));
    if let Some(fatal) = fatal_close(code) {
        error!(code, "Discord Gateway closed the connection for good");
        return Outcome::Fatal(fatal);
    }
    if session_lost(code) {
        *session = Session::default();
    }
    Outcome::Reconnect
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_codes() {
        assert!(matches!(fatal_close(4004), Some(Fatal::Authentication)));
        assert!(matches!(fatal_close(4014), Some(Fatal::Intents(4014))));
        assert!(matches!(fatal_close(4013), Some(Fatal::Intents(4013))));
        for code in [4010, 4011, 4012] {
            assert!(matches!(fatal_close(code), Some(Fatal::Other(_))));
        }
        for code in [1000, 1001, 4000, 4001, 4002, 4003, 4005, 4007, 4008, 4009] {
            assert!(fatal_close(code).is_none(), "{code}");
        }
        assert!(session_lost(4007) && session_lost(4009) && !session_lost(4000));
    }

    #[test]
    fn gateway_urls() {
        assert_eq!(
            with_query("wss://gateway.discord.gg", false)
                .unwrap()
                .as_str(),
            "wss://gateway.discord.gg/?v=10&encoding=json"
        );
        assert_eq!(
            with_query("wss://g.example/?v=6&compress=zlib-stream", false)
                .unwrap()
                .as_str(),
            "wss://g.example/?v=10&encoding=json"
        );
        assert!(with_query("ws://gateway.discord.gg", false).is_none());
        assert!(with_query("ws://127.0.0.1:1", true).is_some());
        assert!(with_query("https://gateway.discord.gg", false).is_none());
        assert!(with_query("not a url", false).is_none());
    }
}
