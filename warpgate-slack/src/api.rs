//! The few Slack Web API calls the app makes, all to `https://slack.com/api/`.
//! Tokens go in the `Authorization` header only, and errors carry neither the
//! tokens nor anything Slack sent beyond a short, checked error code.
//!
//! Methods: <https://docs.slack.dev/reference/methods/apps.connections.open>,
//! <https://docs.slack.dev/reference/methods/chat.postMessage>,
//! <https://docs.slack.dev/reference/methods/chat.update>,
//! <https://docs.slack.dev/reference/methods/chat.postEphemeral>.

use std::time::Duration;

use reqwest::{StatusCode, Url};
use serde_json::Value;
use warpgate_common::Secret;
use warpgate_tls::{TlsCryptoLevel, UnencryptedHttp, http_client_builder};

use crate::net::Net;

pub const API_BASE: &str = "https://slack.com/api/";
const USER_AGENT: &str = concat!("warpgate-slack/", env!("CARGO_PKG_VERSION"));
/// A rate limit longer than this is not waited out inline; the caller retries.
const MAX_INLINE_RETRY: Duration = Duration::from_secs(10);
/// Answers larger than this are not read.
const MAX_RESPONSE: usize = 256 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("Slack could not be reached")]
    Unreachable,
    #[error("Slack is rate limiting the app")]
    RateLimited,
    #[error("Slack refused the call (HTTP {0})")]
    Status(StatusCode),
    #[error("Slack refused the call ({0})")]
    Slack(String),
    #[error("unexpected answer from Slack")]
    Unexpected,
}

impl ApiError {
    /// An error retrying will not fix (for example the message is gone).
    pub fn is_permanent(&self) -> bool {
        match self {
            Self::Slack(code) => !matches!(
                code.as_str(),
                "ratelimited"
                    | "rate_limited"
                    | "internal_error"
                    | "service_unavailable"
                    | "fatal_error"
                    | "request_timeout"
            ),
            _ => false,
        }
    }
}

pub struct Tokens {
    pub bot: Secret<String>,
    pub app: Secret<String>,
}

pub struct SlackApi {
    client: reqwest::Client,
    base: Url,
    tokens: Tokens,
}

#[cfg(test)]
impl SlackApi {
    /// The bot token this client sends (tests only)
    pub fn bot_token(&self) -> &str {
        self.tokens.bot.expose_secret()
    }
}

/// An error code from Slack as it may be logged: short, lowercase ASCII.
fn error_code(value: &Value) -> String {
    match crate::at(value, "/error").as_str() {
        Some(code)
            if !code.is_empty()
                && code.len() <= 64
                && code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') =>
        {
            code.to_string()
        }
        _ => "unknown_error".into(),
    }
}

impl SlackApi {
    pub fn new(net: &Net, tokens: Tokens) -> Result<Self, ApiError> {
        // No proxy from the environment, ever; the configured one or none.
        // Slack is not one of the post-quantum policy's services, so the
        // client keeps the normal TLS level.
        let mut builder =
            http_client_builder(false, TlsCryptoLevel::Normal, UnencryptedHttp::Refuse)
                .map_err(|_| ApiError::Unexpected)?
                .user_agent(USER_AGENT)
                .redirect(reqwest::redirect::Policy::none())
                .https_only(true)
                .timeout(Duration::from_secs(15))
                .no_proxy();
        if let Some(proxy) = &net.proxy {
            builder =
                builder.proxy(reqwest::Proxy::all(proxy.url()).map_err(|_| ApiError::Unexpected)?);
        }
        #[allow(clippy::unwrap_used)] // a constant that parses
        let base = Url::parse(API_BASE).unwrap();
        #[cfg(test)]
        let base = match &net.test {
            Some(test) => {
                builder = builder.use_preconfigured_tls((*test.tls).clone());
                for (host, addr) in &test.direct {
                    builder = builder.resolve(host, *addr);
                }
                test.api_base.clone()
            }
            None => base,
        };
        let client = builder.build().map_err(|_| ApiError::Unexpected)?;
        Ok(Self {
            client,
            base,
            tokens,
        })
    }

    async fn call(
        &self,
        method: &str,
        token: &Secret<String>,
        body: Option<&Value>,
    ) -> Result<Value, ApiError> {
        let url = self.base.join(method).map_err(|_| ApiError::Unexpected)?;
        for _attempt in 0..2 {
            let mut request = self
                .client
                .post(url.clone())
                .bearer_auth(token.expose_secret());
            request = match body {
                Some(body) => request.json(body),
                None => request
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(""),
            };
            let mut response = request.send().await.map_err(|_| ApiError::Unreachable)?;
            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                let wait = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .map_or_else(
                        || MAX_INLINE_RETRY + Duration::from_secs(1),
                        Duration::from_secs,
                    );
                if wait > MAX_INLINE_RETRY {
                    return Err(ApiError::RateLimited);
                }
                tokio::time::sleep(wait).await;
                continue;
            }
            if !status.is_success() {
                return Err(ApiError::Status(status));
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| ApiError::Unexpected)? {
                if bytes.len() + chunk.len() > MAX_RESPONSE {
                    return Err(ApiError::Unexpected);
                }
                bytes.extend_from_slice(&chunk);
            }
            let value: Value = serde_json::from_slice(&bytes).map_err(|_| ApiError::Unexpected)?;
            if crate::at(&value, "/ok").as_bool() != Some(true) {
                return Err(ApiError::Slack(error_code(&value)));
            }
            return Ok(value);
        }
        Err(ApiError::RateLimited)
    }

    /// A fresh Socket Mode URL (not yet checked; see `check_socket_url`).
    pub async fn connections_open(&self) -> Result<String, ApiError> {
        let value = self
            .call("apps.connections.open", &self.tokens.app, None)
            .await?;
        crate::at(&value, "/url")
            .as_str()
            .map(String::from)
            .ok_or(ApiError::Unexpected)
    }

    /// Posts a message; returns its `ts`.
    pub async fn post_message(&self, body: &Value) -> Result<String, ApiError> {
        let value = self
            .call("chat.postMessage", &self.tokens.bot, Some(body))
            .await?;
        crate::at(&value, "/ts")
            .as_str()
            .filter(|ts| is_message_ts(ts))
            .map(String::from)
            .ok_or(ApiError::Unexpected)
    }

    pub async fn update_message(&self, body: &Value) -> Result<(), ApiError> {
        self.call("chat.update", &self.tokens.bot, Some(body))
            .await
            .map(drop)
    }

    /// Deletes one of the app's own messages (`chat:write`)
    pub async fn delete_message(&self, channel: &str, ts: &str) -> Result<(), ApiError> {
        self.call(
            "chat.delete",
            &self.tokens.bot,
            Some(&serde_json::json!({"channel": channel, "ts": ts})),
        )
        .await
        .map(drop)
    }

    /// A message only `user` sees.
    pub async fn post_ephemeral(&self, body: &Value) -> Result<(), ApiError> {
        self.call("chat.postEphemeral", &self.tokens.bot, Some(body))
            .await
            .map(drop)
    }
}

/// A message timestamp such as `1503435956.000247`.
pub fn is_message_ts(ts: &str) -> bool {
    let Some((seconds, fraction)) = ts.split_once('.') else {
        return false;
    };
    !seconds.is_empty()
        && seconds.len() <= 12
        && !fraction.is_empty()
        && fraction.len() <= 12
        && seconds.bytes().all(|b| b.is_ascii_digit())
        && fraction.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn timestamps() {
        assert!(is_message_ts("1503435956.000247"));
        for bad in [
            "",
            "1503435956",
            ".1",
            "1.",
            "1.2.3",
            "a.1",
            "1503435956.000247 ",
            "-1.2",
        ] {
            assert!(!is_message_ts(bad), "{bad:?}");
        }
    }

    #[test]
    fn error_codes() {
        assert_eq!(
            error_code(&json!({"ok": false, "error": "channel_not_found"})),
            "channel_not_found"
        );
        assert_eq!(
            error_code(&json!({"ok": false, "error": "a\nb"})),
            "unknown_error"
        );
        assert_eq!(error_code(&json!({"ok": false})), "unknown_error");
        assert!(ApiError::Slack("message_not_found".into()).is_permanent());
        assert!(!ApiError::Slack("ratelimited".into()).is_permanent());
        assert!(!ApiError::Unreachable.is_permanent());
    }
}
