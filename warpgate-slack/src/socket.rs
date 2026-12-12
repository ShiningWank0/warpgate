//! A minimal Socket Mode client: get a WebSocket URL with
//! `apps.connections.open`, check it, connect (through the proxy when one is
//! configured), acknowledge every envelope at once, and hand button presses
//! on. Slack refreshes connections every few hours and announces it with a
//! `disconnect` message; the client then connects to a fresh URL.
//!
//! Protocol: <https://docs.slack.dev/apis/events-api/using-socket-mode>

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use tracing::{debug, error, info, warn};
use url::Url;
use warpgate_common::slack_ids::is_app_id;

use crate::Bot;
use crate::net::{Net, check_socket_url};

const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// After Slack says Socket Mode is off for the app, wait this long.
const DISABLED_BACKOFF: Duration = Duration::from_secs(300);
/// Slack sends `hello` right after the connection opens.
const HELLO_TIMEOUT: Duration = Duration::from_secs(20);
/// A WebSocket ping this often keeps the connection's liveness known ...
const PING_INTERVAL: Duration = Duration::from_secs(30);
/// ... and a connection silent for this long is left.
const SILENCE_TIMEOUT: Duration = Duration::from_secs(120);
/// Bounds on what Slack may send in one message.
const MAX_MESSAGE: usize = 1024 * 1024;
const MAX_ENVELOPE_ID: usize = 128;

#[derive(Debug)]
pub enum Event {
    /// A connection is up; Slack named the app it belongs to.
    Hello { app_id: Option<String> },
    /// The `payload` of an `interactive` envelope of type `block_actions`.
    BlockActions(Value),
}

/// What ended a connection.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Connect again to a fresh URL right away (refresh, warning).
    Refresh,
    /// Socket Mode was switched off for the app (`link_disabled`).
    Disabled,
    /// Lost or failed; back off.
    Lost,
    /// Nobody listens to the events any more.
    Stop,
}

fn jitter() -> f64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    f64::from(nanos) / 1e9
}

/// What to do with one text message from Slack.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    Hello {
        app_id: Option<String>,
    },
    Disconnect {
        reason: String,
    },
    /// An envelope to acknowledge, and the block_actions payload in it, if any.
    Envelope {
        id: String,
        block_actions: Option<Value>,
    },
    Ignore,
}

pub fn parse_incoming(text: &str) -> Incoming {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Incoming::Ignore;
    };
    if let Some(id) = crate::at(&value, "/envelope_id").as_str() {
        if id.is_empty() || id.len() > MAX_ENVELOPE_ID || !id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Incoming::Ignore;
        }
        let payload = crate::at(&value, "/payload");
        let block_actions = (crate::at(&value, "/type").as_str() == Some("interactive")
            && crate::at(payload, "/type").as_str() == Some("block_actions"))
        .then(|| payload.clone());
        return Incoming::Envelope {
            id: id.to_string(),
            block_actions,
        };
    }
    match crate::at(&value, "/type").as_str() {
        Some("hello") => Incoming::Hello {
            app_id: crate::at(&value, "/connection_info/app_id")
                .as_str()
                .filter(|a| is_app_id(a))
                .map(String::from),
        },
        Some("disconnect") => Incoming::Disconnect {
            reason: crate::at(&value, "/reason")
                .as_str()
                .filter(|r| r.len() <= 64 && r.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
                .unwrap_or("unknown")
                .to_string(),
        },
        _ => Incoming::Ignore,
    }
}

/// The acknowledgement of one envelope: its id and nothing else.
pub fn ack(envelope_id: &str) -> String {
    json!({ "envelope_id": envelope_id }).to_string()
}

/// Runs until nobody listens to the events.
pub async fn run(bot: &Bot, net: &Net, events: mpsc::Sender<Event>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let outcome = match bot.api.connections_open().await {
            Err(e) => {
                warn!(error = %e, "Could not open a Slack Socket Mode connection");
                bot.set_problem(Some(format!(
                    "could not open a Socket Mode connection: {e}"
                )));
                Outcome::Lost
            }
            Ok(raw) => match check_socket_url(&raw) {
                Err(why) => {
                    // The URL itself is not logged: it carries a ticket
                    error!(reason = %why, "Refused the Socket Mode URL Slack returned");
                    bot.set_problem(Some(format!("refused the Socket Mode URL: {why}")));
                    Outcome::Lost
                }
                Ok(url) => connection(net, &url, &events, &mut backoff).await,
            },
        };
        if events.is_closed() || outcome == Outcome::Stop {
            return;
        }
        let wait = match outcome {
            Outcome::Refresh => Duration::ZERO,
            Outcome::Disabled => DISABLED_BACKOFF,
            _ => {
                let wait = backoff.mul_f64(0.5 + jitter() / 2.0);
                backoff = (backoff * 2).min(MAX_BACKOFF);
                wait
            }
        };
        tokio::time::sleep(wait).await;
    }
}

/// The WebSocket to `url`, through the proxy when one is configured, or
/// `None` (logged) if it could not be opened
pub(crate) async fn open(
    net: &Net,
    url: &Url,
) -> Option<WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>> {
    let host = url.host_str()?;
    let stream = match net.connect_tcp(host, 443).await {
        Ok(stream) => stream,
        Err(e) => {
            warn!(error = %e, "Could not connect to Slack Socket Mode");
            return None;
        }
    };
    let tls = match net.tls_config() {
        Ok(tls) => tls,
        Err(e) => {
            warn!(error = %e, "Could not set up TLS for Slack Socket Mode");
            return None;
        }
    };
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(MAX_MESSAGE);
    config.max_frame_size = Some(MAX_MESSAGE);
    let handshake = tokio_tungstenite::client_async_tls_with_config(
        url.as_str(),
        stream,
        Some(config),
        Some(Connector::Rustls(Arc::new(tls))),
    );
    match tokio::time::timeout(HELLO_TIMEOUT, handshake).await {
        Ok(Ok((ws, _))) => Some(ws),
        Ok(Err(e)) => {
            warn!(error = %e, "Slack Socket Mode handshake failed");
            None
        }
        Err(_) => {
            warn!("Slack Socket Mode handshake timed out");
            None
        }
    }
}

async fn connection(
    net: &Net,
    url: &Url,
    events: &mpsc::Sender<Event>,
    backoff: &mut Duration,
) -> Outcome {
    let Some(ws) = open(net, url).await else {
        return Outcome::Lost;
    };
    let (mut tx, mut rx) = ws.split();

    let mut hello_seen = false;
    let hello_by = tokio::time::Instant::now() + HELLO_TIMEOUT;
    let mut silent_until = hello_by;
    let mut ping = tokio::time::interval(PING_INTERVAL);
    ping.reset();
    loop {
        let deadline = if hello_seen { silent_until } else { hello_by };
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => {
                warn!(hello_seen, "Slack Socket Mode connection went silent; reconnecting");
                let _ = tx.send(Message::Close(None)).await;
                return Outcome::Lost;
            }
            _ = ping.tick() => {
                if tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                    return Outcome::Lost;
                }
            }
            message = rx.next() => {
                silent_until = tokio::time::Instant::now() + SILENCE_TIMEOUT;
                let text = match message {
                    Some(Ok(Message::Text(text))) => text,
                    Some(Ok(Message::Close(_))) | None => return Outcome::Lost,
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => {
                        debug!(error = %e, "Slack Socket Mode connection failed");
                        return Outcome::Lost;
                    }
                };
                match parse_incoming(&text) {
                    Incoming::Envelope { id, block_actions } => {
                        // Acknowledge first: Slack expects it within seconds,
                        // whatever the deciding takes
                        if tx.send(Message::text(ack(&id))).await.is_err() {
                            return Outcome::Lost;
                        }
                        if let Some(payload) = block_actions
                            && events.send(Event::BlockActions(payload)).await.is_err()
                        {
                            return Outcome::Stop;
                        }
                    }
                    Incoming::Hello { app_id } => {
                        if app_id.is_none() {
                            warn!("Slack's hello named no app; button presses are refused");
                        }
                        hello_seen = true;
                        *backoff = Duration::from_secs(1);
                        info!("Connected to Slack Socket Mode");
                        if events.send(Event::Hello { app_id }).await.is_err() {
                            return Outcome::Stop;
                        }
                    }
                    Incoming::Disconnect { reason } => {
                        info!(%reason, "Slack asked to reconnect");
                        let _ = tx.send(Message::Close(None)).await;
                        return if reason == "link_disabled" {
                            error!("Socket Mode is off for the Slack app; turn it on in the app settings");
                            Outcome::Disabled
                        } else {
                            Outcome::Refresh
                        };
                    }
                    Incoming::Ignore => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages() {
        assert_eq!(
            parse_incoming(
                r#"{"type":"hello","num_connections":1,"connection_info":{"app_id":"A0TEST1"}}"#
            ),
            Incoming::Hello {
                app_id: Some("A0TEST1".into())
            }
        );
        assert_eq!(
            parse_incoming(r#"{"type":"hello","connection_info":{"app_id":"<@x>"}}"#),
            Incoming::Hello { app_id: None }
        );
        assert_eq!(
            parse_incoming(r#"{"type":"disconnect","reason":"refresh_requested"}"#),
            Incoming::Disconnect {
                reason: "refresh_requested".into()
            }
        );
        assert_eq!(
            parse_incoming(r#"{"type":"disconnect","reason":"a\nb"}"#),
            Incoming::Disconnect {
                reason: "unknown".into()
            }
        );
        let press = r#"{"envelope_id":"e-1","type":"interactive","accepts_response_payload":false,
                        "payload":{"type":"block_actions","x":1}}"#;
        match parse_incoming(press) {
            Incoming::Envelope { id, block_actions } => {
                assert_eq!(id, "e-1");
                assert_eq!(block_actions.unwrap()["x"], 1);
            }
            other => panic!("{other:?}"),
        }
        // Other envelopes are acknowledged and otherwise ignored
        assert_eq!(
            parse_incoming(
                r#"{"envelope_id":"e-2","type":"events_api","payload":{"type":"block_actions"}}"#
            ),
            Incoming::Envelope {
                id: "e-2".into(),
                block_actions: None
            }
        );
        assert_eq!(
            parse_incoming(
                r#"{"envelope_id":"e-3","type":"interactive","payload":{"type":"view_submission"}}"#
            ),
            Incoming::Envelope {
                id: "e-3".into(),
                block_actions: None
            }
        );
        for bad in [
            "",
            "not json",
            r#"{"envelope_id":""}"#,
            r#"{"envelope_id":"a b"}"#,
            r#"{"type":"something_else"}"#,
        ] {
            assert_eq!(parse_incoming(bad), Incoming::Ignore, "{bad}");
        }
        let long = format!(r#"{{"envelope_id":"{}"}}"#, "e".repeat(MAX_ENVELOPE_ID + 1));
        assert_eq!(parse_incoming(&long), Incoming::Ignore);
        assert_eq!(ack("e-1"), r#"{"envelope_id":"e-1"}"#);
    }
}
