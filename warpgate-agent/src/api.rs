//! The agent API client. TLS verification is always on: either the platform
//! trust store or, with `WARPGATE_AGENT_CA_FILE`, only the given CA.

use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode, Url};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use warpgate_tls::{TlsCryptoLevel, UnencryptedHttp, http_client_builder};

use crate::config::Config;
use crate::error::{AgentError, ErrorKind, Result};

const TOKEN_HEADER: &str = "x-warpgate-token";
const MAX_MESSAGE_CHARS: usize = 500;

#[derive(Debug, Deserialize, Serialize)]
pub struct CredentialInfo {
    pub id: String,
    pub label: String,
    /// `None`: the credential does not expire.
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Identity {
    pub id: String,
    pub username: String,
    pub description: String,
    pub credential: CredentialInfo,
    pub server_time: String,
}

/// A target this agent's roles give it now.
#[derive(Debug, Deserialize, Serialize)]
pub struct Target {
    pub name: String,
    pub kind: String,
}

/// A role this agent may request.
#[derive(Debug, Deserialize, Serialize)]
pub struct RequestableRole {
    pub name: String,
    pub description: String,
    pub max_duration_seconds: Option<i64>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TicketRequest {
    pub id: String,
    /// The role asked for
    #[serde(default)]
    pub role: Option<String>,
    /// Instead of `role` on requests for a target from before requests
    /// asked for a role
    #[serde(default)]
    pub target: Option<String>,
    /// pending | approved | denied (and activated, for old target requests)
    pub status: String,
    pub duration_seconds: Option<i64>,
    pub reason: String,
    pub created: String,
    pub resolved_at: Option<String>,
    pub deny_reason: Option<String>,
    /// admin | slack | discord, when a human denied it (absent from older
    /// gateways)
    #[serde(default)]
    pub denied_via: Option<String>,
    /// When the role from an approved request ends
    #[serde(default)]
    pub grant_expires_at: Option<String>,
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
            .hint("run `warpgate-agent targets` and `warpgate-agent roles` to see what this agent may use and request"),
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

/// TLS that trusts only `certs`, not the system's roots
fn trusting_only(
    certs: Vec<CertificateDer<'static>>,
) -> std::result::Result<rustls::ClientConfig, rustls::Error> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots.add(cert)?;
    }
    let level = TlsCryptoLevel::Normal;
    let mut config = rustls::ClientConfig::builder_with_provider(level.crypto_provider())
        .with_protocol_versions(level.protocol_versions())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

impl Client {
    pub fn new(config: &Config) -> Result<Self> {
        // reqwest is built without a default crypto provider.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut token = HeaderValue::from_str(config.token()?.expose())
            .map_err(|_| AgentError::config("the credential contains invalid characters"))?;
        token.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(TOKEN_HEADER, token);

        let mut builder =
            http_client_builder(false, TlsCryptoLevel::Normal, UnencryptedHttp::Refuse)
                .map_err(|e| AgentError::config(format!("cannot set up HTTPS: {e}")))?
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
            let certs = CertificateDer::pem_slice_iter(&pem)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| {
                    AgentError::config(format!("{} is not a PEM bundle: {e}", ca_file.display()))
                })?;
            if certs.is_empty() {
                return Err(AgentError::config(format!(
                    "{} holds no certificate",
                    ca_file.display()
                )));
            }
            builder = builder.tls_backend_preconfigured(
                trusting_only(certs)
                    .map_err(|e| AgentError::config(format!("{}: {e}", ca_file.display())))?,
            );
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

    pub async fn requestable_roles(&self) -> Result<Vec<RequestableRole>> {
        self.call(Method::GET, "requestable-roles", None).await
    }

    pub async fn create_request(
        &self,
        role: &str,
        duration: Option<Duration>,
        reason: &str,
    ) -> Result<TicketRequest> {
        self.call(
            Method::POST,
            "ticket-requests",
            Some(json!({
                "role": role,
                "duration_seconds": duration.map(|d| d.as_secs()),
                "reason": reason,
            })),
        )
        .await
        .map_err(|e| match e.kind {
            // 409 here: the agent already holds the role
            ErrorKind::Expired => AgentError::new(ErrorKind::Rejected, e.message)
                .reason("already_held")
                .hint("no request is needed: run `warpgate-agent targets`"),
            // 404 here: no such role, or not one this agent may request
            ErrorKind::NotAllowed => AgentError::new(ErrorKind::NotAllowed, e.message)
                .hint("run `warpgate-agent roles` to see what this agent may request"),
            _ => e,
        })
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
    use std::path::PathBuf;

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

    /// A gateway whose certificate a private CA signed: one HTTP/1.1 answer
    /// of `[]` per connection. Returns its address and the CA in PEM form
    async fn gateway_with_private_ca() -> (std::net::SocketAddr, String) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.pem(), ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        let server = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((tcp, _)) = listener.accept().await {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut request = Vec::new();
                let mut buf = [0; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                          content-length: 2\r\nconnection: close\r\n\r\n[]",
                    )
                    .await;
                let _ = tls.shutdown().await;
            }
        });
        (addr, ca.pem())
    }

    fn config(addr: std::net::SocketAddr, ca_file: Option<PathBuf>) -> Config {
        Config {
            base_url: Url::parse(&format!("https://localhost:{}", addr.port())).unwrap(),
            token: Some(crate::secret::Secret::new("t".into())),
            ca_file,
            ssh_host: String::new(),
            ssh_port: 22,
            ssh_host_keys: Vec::new(),
            ssh_program: PathBuf::new(),
            ssh_key_file: None,
            name: None,
            state_dir: PathBuf::new(),
            uid: 0,
        }
    }

    /// The CA file is the only trust anchor when set; without it the
    /// system's roots do not cover the private CA
    #[tokio::test]
    async fn a_ca_file_is_trusted_and_needed_for_a_private_ca() {
        let (addr, ca_pem) = gateway_with_private_ca().await;
        let dir = tempfile::tempdir().unwrap();
        let ca_file = dir.path().join("ca.pem");
        std::fs::write(&ca_file, ca_pem).unwrap();

        let with_ca = Client::new(&config(addr, Some(ca_file))).unwrap();
        assert!(with_ca.targets().await.unwrap().is_empty());

        let without_ca = Client::new(&config(addr, None)).unwrap();
        assert!(without_ca.targets().await.is_err());
    }
}
