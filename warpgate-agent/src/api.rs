//! The agent API client. TLS verification is always on: either the platform
//! trust store or, with `WARPGATE_AGENT_CA_FILE`, only the given CA.

use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode, Url};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::Config;
use crate::error::{AgentError, ErrorKind, Result};
use crate::secret::Secret;

const TOKEN_HEADER: &str = "x-warpgate-token";
const MAX_MESSAGE_CHARS: usize = 500;

#[derive(Debug, Deserialize, Serialize)]
pub struct CredentialInfo {
    pub id: String,
    pub label: String,
    pub expires_at: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Identity {
    pub id: String,
    pub username: String,
    pub description: String,
    pub credential: CredentialInfo,
    pub server_time: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Target {
    pub name: String,
    pub kind: String,
    pub max_duration_seconds: Option<i64>,
    pub requires_approval: bool,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TicketRequest {
    pub id: String,
    pub target: String,
    /// pending | approved | activated | denied
    pub status: String,
    pub duration_seconds: Option<i64>,
    pub reason: String,
    pub created: String,
    pub resolved_at: Option<String>,
    pub deny_reason: Option<String>,
    /// The bundle the request asks for, if any
    #[serde(default)]
    pub bundle: Option<String>,
    /// The named operations the request asks for beyond the target's own
    /// set; empty for a plain request
    #[serde(default)]
    pub operations: Vec<String>,
}

/// What a request asks for beyond the target's own named operations
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grant {
    Bundle(String),
    Operation(String),
}

#[derive(Debug, Deserialize, Serialize)]
pub struct OperationParam {
    pub name: String,
    pub r#type: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Operation {
    pub name: String,
    pub description: String,
    pub class: String,
    pub params: Vec<OperationParam>,
    pub standing: bool,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Bundle {
    pub name: String,
    pub description: String,
    pub max_duration_seconds: i64,
    pub operations: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Operations {
    pub target: String,
    pub operations: Vec<Operation>,
    pub bundles: Vec<Bundle>,
}

#[derive(Debug, Deserialize)]
pub struct Ticket {
    pub request: TicketRequest,
    pub target_kind: String,
    pub secret: Secret,
    pub expires_at: Option<String>,
    pub uses_left: Option<i16>,
}

/// A filed report. The body is never read back or printed.
#[derive(Debug, Deserialize, Serialize)]
pub struct Report {
    pub id: String,
    pub kind: Option<String>,
    pub severity: Option<String>,
    pub title: String,
    pub target: Option<String>,
    pub ticket_request_id: Option<String>,
    pub session_id: Option<String>,
    pub created: String,
}

pub struct NewReport<'a> {
    pub kind: &'a str,
    pub severity: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    pub target: Option<&'a str>,
    pub ticket_request_id: Option<&'a str>,
    pub session_id: Option<&'a str>,
}

pub struct Client {
    http: reqwest::Client,
    base: Url,
}

/// The single place an HTTP status becomes an error kind.
pub fn error_for_status(status: StatusCode, message: String) -> AgentError {
    match status.as_u16() {
        401 => AgentError::new(
            ErrorKind::Auth,
            "the gateway rejected the agent credential (unknown, expired, revoked, or used from a disallowed address)",
        )
        .hint("ask an administrator for a new credential, or check where you connect from"),
        403 => AgentError::new(ErrorKind::NotAllowed, message),
        404 => AgentError::new(ErrorKind::NotAllowed, message)
            .hint("run `warpgate-agent targets` to see what this agent may request"),
        409 | 410 => AgentError::new(ErrorKind::Expired, message)
            .hint("file a new request with `warpgate-agent request`"),
        400 | 422 => AgentError::new(ErrorKind::Rejected, message),
        _ => AgentError::new(
            ErrorKind::Server,
            format!("unexpected answer from the gateway ({status}): {message}"),
        ),
    }
}

/// Error bodies are JSON strings; anything else is shown shortened and with
/// control characters removed.
fn error_message(status: StatusCode, body: &str) -> String {
    let text = serde_json::from_str::<String>(body).unwrap_or_else(|_| body.to_string());
    let clean: String = text
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_MESSAGE_CHARS)
        .collect();
    if clean.trim().is_empty() {
        status.to_string()
    } else {
        clean
    }
}

fn network_error(error: &reqwest::Error) -> AgentError {
    let mut message = format!("cannot reach the gateway: {error}");
    let mut source = std::error::Error::source(error);
    while let Some(inner) = source {
        message.push_str(&format!(": {inner}"));
        source = inner.source();
    }
    AgentError::new(ErrorKind::Network, message).hint(
        "check WARPGATE_AGENT_URL, the network path to the gateway and, for a private CA, WARPGATE_AGENT_CA_FILE",
    )
}

impl Client {
    pub fn new(config: &Config) -> Result<Self> {
        // reqwest is built without a default crypto provider.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut token = HeaderValue::from_str(config.token.expose())
            .map_err(|_| AgentError::config("the credential contains invalid characters"))?;
        token.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(TOKEN_HEADER, token);

        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("warpgate-agent/", env!("CARGO_PKG_VERSION")))
            .default_headers(headers);
        if let Some(ca_file) = &config.ca_file {
            let pem = std::fs::read(ca_file).map_err(|e| {
                AgentError::config(format!("cannot read {}: {e}", ca_file.display()))
            })?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| {
                AgentError::config(format!("{} is not a PEM bundle: {e}", ca_file.display()))
            })?;
            if certs.is_empty() {
                return Err(AgentError::config(format!(
                    "{} holds no certificate",
                    ca_file.display()
                )));
            }
            builder = builder.tls_certs_only(certs);
        }
        let http = builder
            .build()
            .map_err(|e| AgentError::config(format!("cannot set up HTTPS: {e}")))?;

        let mut base = config.base_url.clone();
        let path = format!("{}/@warpgate/api/agent/", base.path().trim_end_matches('/'));
        base.set_path(&path);
        Ok(Self { http, base })
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T> {
        let url = self
            .base
            .join(path)
            .map_err(|e| AgentError::config(format!("bad request path {path:?}: {e}")))?;
        self.call_url(method, url, body).await
    }

    async fn call_url<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<serde_json::Value>,
    ) -> Result<T> {
        let mut request = self.http.request(method, url);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.map_err(|e| network_error(&e))?;
        let status = response.status();
        let text = response.text().await.map_err(|e| network_error(&e))?;
        if status.is_success() {
            serde_json::from_str(&text).map_err(|e| {
                AgentError::new(
                    ErrorKind::Server,
                    format!("the gateway sent an unexpected response: {e}"),
                )
                .hint("check that WARPGATE_AGENT_URL points at a Warpgate with agent support")
            })
        } else {
            Err(error_for_status(status, error_message(status, &text)))
        }
    }

    pub async fn whoami(&self) -> Result<Identity> {
        self.call(Method::GET, "whoami", None).await
    }

    pub async fn targets(&self) -> Result<Vec<Target>> {
        self.call(Method::GET, "targets", None).await
    }

    pub async fn requests(&self) -> Result<Vec<TicketRequest>> {
        self.call(Method::GET, "ticket-requests", None).await
    }

    pub async fn create_request(
        &self,
        target: &str,
        duration: Duration,
        reason: &str,
        grant: Option<&Grant>,
    ) -> Result<TicketRequest> {
        let mut body = json!({
            "target": target,
            "duration_seconds": duration.as_secs(),
            "reason": reason,
        });
        match grant {
            None => {}
            Some(Grant::Bundle(name)) => body["bundle"] = json!(name),
            Some(Grant::Operation(operation)) => body["operation"] = json!(operation),
        }
        self.call(Method::POST, "ticket-requests", Some(body)).await
    }

    /// What can be run or requested on one target
    pub async fn operations(&self, target: &str) -> Result<Operations> {
        let mut url = self
            .base
            .join("operations")
            .map_err(|e| AgentError::config(format!("bad request path: {e}")))?;
        url.query_pairs_mut().append_pair("target", target);
        self.call_url(Method::GET, url, None).await
    }

    pub async fn request(&self, id: &str) -> Result<TicketRequest> {
        check_request_id(id)?;
        self.call(Method::GET, &format!("ticket-requests/{id}"), None)
            .await
            .map_err(|e| e.request(id))
    }

    pub async fn submit_report(&self, report: &NewReport<'_>) -> Result<Report> {
        for id in [report.ticket_request_id, report.session_id]
            .into_iter()
            .flatten()
        {
            check_request_id(id)?;
        }
        self.call(
            Method::POST,
            "reports",
            Some(json!({
                "kind": report.kind,
                "severity": report.severity,
                "title": report.title,
                "body": report.body,
                "target": report.target,
                "ticket_request_id": report.ticket_request_id,
                "session_id": report.session_id,
            })),
        )
        .await
        .map_err(|e| {
            if e.kind == ErrorKind::Expired {
                // 409 here is the per-agent report limit, not an old request.
                AgentError::new(ErrorKind::NotAllowed, e.message)
                    .hint("ask an administrator about agents.reports.max_per_agent")
            } else {
                e
            }
        })
    }

    pub async fn reports(&self) -> Result<Vec<Report>> {
        self.call(Method::GET, "reports", None).await
    }

    pub async fn activate(&self, id: &str) -> Result<Ticket> {
        check_request_id(id)?;
        self.call(
            Method::POST,
            &format!("ticket-requests/{id}/activate"),
            None,
        )
        .await
        .map_err(|e| e.request(id))
    }
}

/// Request and session ids are UUIDs; anything else never leaves the machine.
pub fn check_request_id(id: &str) -> Result<()> {
    let ok = id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    if ok {
        Ok(())
    } else {
        Err(AgentError::new(
            ErrorKind::Rejected,
            format!("{id:?} is not a request or session id"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_map_to_stable_kinds() {
        for (status, kind) in [
            (401, ErrorKind::Auth),
            (403, ErrorKind::NotAllowed),
            (404, ErrorKind::NotAllowed),
            (409, ErrorKind::Expired),
            (410, ErrorKind::Expired),
            (400, ErrorKind::Rejected),
            (500, ErrorKind::Server),
            (502, ErrorKind::Server),
            (302, ErrorKind::Server),
        ] {
            let e = error_for_status(StatusCode::from_u16(status).unwrap(), "m".into());
            assert_eq!(e.kind, kind, "{status}");
            assert_eq!(e.exit_code, kind.exit_code());
        }
        assert!(
            error_for_status(StatusCode::UNAUTHORIZED, String::new())
                .hint
                .is_some()
        );
    }

    #[test]
    fn error_bodies_are_cleaned() {
        assert_eq!(
            error_message(StatusCode::BAD_REQUEST, "\"Duration too long\""),
            "Duration too long"
        );
        assert_eq!(
            error_message(StatusCode::FORBIDDEN, "plain\u{1b}[31mtext\n"),
            "plain[31mtext"
        );
        assert_eq!(error_message(StatusCode::FORBIDDEN, ""), "403 Forbidden");
        assert_eq!(
            error_message(StatusCode::FORBIDDEN, &"x".repeat(2000)).len(),
            MAX_MESSAGE_CHARS
        );
    }

    #[test]
    fn request_ids() {
        assert!(check_request_id("0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b").is_ok());
        for bad in [
            "",
            "../whoami",
            "0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b/activate",
            "x",
        ] {
            assert!(check_request_id(bad).is_err());
        }
    }

    #[test]
    fn ticket_secret_is_redacted() {
        let ticket: Ticket = serde_json::from_value(json!({
            "request": {"id": "i", "target": "t", "status": "activated",
                        "duration_seconds": 60, "reason": "r", "created": "c",
                        "resolved_at": null, "deny_reason": null},
            "target_kind": "Ssh",
            "secret": "deadbeef",
            "expires_at": null,
            "uses_left": 1
        }))
        .unwrap();
        assert!(!format!("{ticket:?}").contains("deadbeef"));
    }
}
