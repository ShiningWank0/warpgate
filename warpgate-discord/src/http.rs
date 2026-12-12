//! The few Discord REST calls the bot makes. Errors never carry the request
//! URL (interaction callbacks have a token in the path) or the bot token.
//!
//! API reference: <https://docs.discord.com/developers/reference>

use std::time::Duration;

use reqwest::{Method, StatusCode, Url};
use serde::Deserialize;
use serde_json::Value;
use warpgate_common::Secret;
use warpgate_tls::{TlsCryptoLevel, UnencryptedHttp, http_client_builder};

use crate::net::Net;

pub const API_BASE: &str = "https://discord.com/api/v10/";
const USER_AGENT: &str = concat!(
    "DiscordBot (https://github.com/warp-tech/warpgate, ",
    env!("CARGO_PKG_VERSION"),
    ")"
);
/// A rate limit longer than this is not waited out inline; the outbox retries.
const MAX_INLINE_RETRY: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("Discord could not be reached")]
    Unreachable,
    #[error("Discord rejected the bot token")]
    Unauthorized,
    #[error("Discord refused the call ({0})")]
    Refused(StatusCode),
    #[error("Discord is rate limiting the bot")]
    RateLimited,
    #[error("unexpected answer from Discord")]
    Unexpected,
}

#[derive(Clone)]
pub struct DiscordHttp {
    client: reqwest::Client,
    base: Url,
    token: Secret<String>,
}

#[cfg(test)]
impl DiscordHttp {
    /// The bot token this client sends (tests only)
    pub fn token(&self) -> &str {
        self.token.expose_secret()
    }
}

#[derive(Deserialize)]
struct Created {
    id: String,
}

#[derive(Deserialize)]
struct RateLimit {
    retry_after: f64,
}

#[derive(Deserialize)]
struct GatewayBot {
    url: String,
}

impl DiscordHttp {
    pub fn new(token: Secret<String>, base: Url, net: &Net) -> Result<Self, HttpError> {
        // Discord is not one of the post-quantum policy's services, so the
        // client keeps the normal TLS level.
        let builder = http_client_builder(false, TlsCryptoLevel::Normal, UnencryptedHttp::Refuse)
            .map_err(|_| HttpError::Unexpected)?
            .user_agent(USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10));
        let client = net
            .http_client(builder)
            .and_then(reqwest::ClientBuilder::build)
            .map_err(|_| HttpError::Unexpected)?;
        Ok(Self {
            client,
            base,
            token,
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, HttpError> {
        let url = self.base.join(path).map_err(|_| HttpError::Unexpected)?;
        for _attempt in 0..2 {
            let mut request = self.client.request(method.clone(), url.clone()).header(
                "authorization",
                format!("Bot {}", self.token.expose_secret()),
            );
            if let Some(body) = body {
                request = request.json(body);
            }
            let response = request.send().await.map_err(|_| HttpError::Unreachable)?;
            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                let wait = response
                    .json::<RateLimit>()
                    .await
                    .ok()
                    .and_then(|r| Duration::try_from_secs_f64(r.retry_after).ok())
                    .unwrap_or(MAX_INLINE_RETRY);
                if wait > MAX_INLINE_RETRY {
                    return Err(HttpError::RateLimited);
                }
                tokio::time::sleep(wait).await;
                continue;
            }
            if status == StatusCode::UNAUTHORIZED {
                return Err(HttpError::Unauthorized);
            }
            if !status.is_success() {
                return Err(HttpError::Refused(status));
            }
            if status == StatusCode::NO_CONTENT {
                return Ok(Value::Null);
            }
            let text = response.text().await.map_err(|_| HttpError::Unexpected)?;
            if text.is_empty() {
                return Ok(Value::Null);
            }
            return serde_json::from_str(&text).map_err(|_| HttpError::Unexpected);
        }
        Err(HttpError::RateLimited)
    }

    /// The Gateway URL to connect to.
    pub async fn gateway_url(&self) -> Result<String, HttpError> {
        let value = self.call(Method::GET, "gateway/bot", None).await?;
        serde_json::from_value::<GatewayBot>(value)
            .map(|g| g.url)
            .map_err(|_| HttpError::Unexpected)
    }

    /// Posts a message; returns its id.
    pub async fn create_message(
        &self,
        channel_id: &str,
        body: &Value,
    ) -> Result<String, HttpError> {
        let value = self
            .call(
                Method::POST,
                &format!("channels/{channel_id}/messages"),
                Some(body),
            )
            .await?;
        created_id(value)
    }

    pub async fn edit_message(
        &self,
        channel_id: &str,
        message_id: &str,
        body: &Value,
    ) -> Result<(), HttpError> {
        self.call(
            Method::PATCH,
            &format!("channels/{channel_id}/messages/{message_id}"),
            Some(body),
        )
        .await
        .map(drop)
    }

    /// Deletes one of the bot's own messages
    pub async fn delete_message(
        &self,
        channel_id: &str,
        message_id: &str,
    ) -> Result<(), HttpError> {
        self.call(
            Method::DELETE,
            &format!("channels/{channel_id}/messages/{message_id}"),
            None,
        )
        .await
        .map(drop)
    }

    /// Opens a public thread under a message; returns the thread id.
    pub async fn start_thread(
        &self,
        channel_id: &str,
        message_id: &str,
        name: &str,
    ) -> Result<String, HttpError> {
        let value = self
            .call(
                Method::POST,
                &format!("channels/{channel_id}/messages/{message_id}/threads"),
                Some(&serde_json::json!({ "name": name, "auto_archive_duration": 10080 })),
            )
            .await?;
        created_id(value)
    }

    /// The initial answer to an interaction (within 3 seconds).
    pub async fn interaction_callback(
        &self,
        interaction_id: &str,
        token: &str,
        body: &Value,
    ) -> Result<(), HttpError> {
        self.call(
            Method::POST,
            &format!("interactions/{interaction_id}/{token}/callback"),
            Some(body),
        )
        .await
        .map(drop)
    }

    /// A follow-up message to an interaction (within 15 minutes).
    pub async fn followup(
        &self,
        application_id: &str,
        token: &str,
        body: &Value,
    ) -> Result<Option<String>, HttpError> {
        // The message sent, when Discord names it
        self.call(
            Method::POST,
            &format!("webhooks/{application_id}/{token}"),
            Some(body),
        )
        .await
        .map(|created| created_id(created).ok())
    }
}

fn created_id(value: Value) -> Result<String, HttpError> {
    let created: Created = serde_json::from_value(value).map_err(|_| HttpError::Unexpected)?;
    if is_snowflake(&created.id) {
        Ok(created.id)
    } else {
        Err(HttpError::Unexpected)
    }
}

/// Discord ids are unsigned 64-bit integers written in decimal.
pub fn is_snowflake(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 20
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u64>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::is_snowflake;

    #[test]
    fn snowflakes() {
        assert!(is_snowflake("175928847299117063"));
        assert!(!is_snowflake(""));
        assert!(!is_snowflake("12a"));
        assert!(!is_snowflake("../x"));
        assert!(!is_snowflake("99999999999999999999"));
        assert!(!is_snowflake("-1"));
    }
}
