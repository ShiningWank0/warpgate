//! An outbound HTTP proxy reached with CONNECT, shared by the chat
//! integrations (`slack.proxy`, `discord.proxy`).
//!
//! With a proxy configured, an integration opens every connection through
//! it and never directly, also not when the proxy refuses or is down. Proxy
//! environment variables are never read.

use std::fmt;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::{Host, Url};

/// The longest proxy answer to CONNECT read before giving up.
const MAX_PROXY_RESPONSE: usize = 8 * 1024;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// An HTTP proxy, from the configuration (`http://host:port`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyAddr {
    pub host: String,
    pub port: u16,
}

impl ProxyAddr {
    /// `http://host[:port][/]` only: no credentials, path, query or fragment.
    pub fn parse(value: &str) -> Option<Self> {
        let url = Url::parse(value.trim()).ok()?;
        if url.scheme() != "http"
            || !url.username().is_empty()
            || url.password().is_some()
            || !matches!(url.path(), "" | "/")
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return None;
        }
        let host = match url.host()? {
            Host::Domain(d) if !d.is_empty() => d.to_string(),
            Host::Domain(_) => return None,
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => format!("[{ip}]"),
        };
        Some(Self {
            host,
            port: url.port_or_known_default()?,
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}:{}", self.host, self.port)
    }

    /// A TCP stream to `host:port` tunnelled through this proxy, within
    /// [`CONNECT_TIMEOUT`]. A refusal or an unreachable proxy is an error;
    /// nothing is tried directly.
    pub async fn connect(&self, host: &str, port: u16) -> Result<TcpStream, ConnectError> {
        tokio::time::timeout(CONNECT_TIMEOUT, async {
            let proxy_host = self.host.trim_start_matches('[').trim_end_matches(']');
            let mut stream = TcpStream::connect((proxy_host, self.port))
                .await
                .map_err(|_| ConnectError::ProxyUnreachable)?;
            connect_through(&mut stream, host, port).await?;
            Ok(stream)
        })
        .await
        .map_err(|_| ConnectError::Timeout)?
    }
}

impl fmt::Display for ProxyAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.url())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("could not connect to the proxy")]
    ProxyUnreachable,
    #[error("the proxy refused the connection ({0})")]
    ProxyRefused(String),
    #[error("could not connect")]
    Unreachable,
    #[error("timed out")]
    Timeout,
}

/// Asks the proxy on `stream` for a tunnel to `host:port` and reads its
/// answer up to the end of the headers (byte by byte, so nothing of the
/// tunnelled data is consumed). Any status other than 2xx refuses.
async fn connect_through(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
) -> Result<(), ConnectError> {
    let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| ConnectError::ProxyUnreachable)?;
    let mut response = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        if response.len() >= MAX_PROXY_RESPONSE {
            return Err(ConnectError::ProxyRefused("answer too long".into()));
        }
        let read = stream
            .read(&mut byte)
            .await
            .map_err(|_| ConnectError::ProxyUnreachable)?;
        if read == 0 {
            return Err(ConnectError::ProxyRefused("closed".into()));
        }
        response.push(byte[0]);
    }
    let status_line = response.split(|b| *b == b'\n').next().unwrap_or_default();
    match proxy_status(status_line) {
        Some(code) if (200..300).contains(&code) => Ok(()),
        Some(code) => Err(ConnectError::ProxyRefused(code.to_string())),
        None => Err(ConnectError::ProxyRefused("not HTTP".into())),
    }
}

/// The status code of an `HTTP/1.x NNN ...` line.
fn proxy_status(line: &[u8]) -> Option<u16> {
    let line = std::str::from_utf8(line).ok()?.trim_end();
    let mut parts = line.splitn(3, ' ');
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn proxies() {
        assert_eq!(
            ProxyAddr::parse("http://127.0.0.1:3128"),
            Some(ProxyAddr {
                host: "127.0.0.1".into(),
                port: 3128
            })
        );
        assert_eq!(
            ProxyAddr::parse("http://proxy.internal:8080/").map(|p| p.url()),
            Some("http://proxy.internal:8080".into())
        );
        assert_eq!(
            ProxyAddr::parse("http://[::1]:3128").map(|p| p.url()),
            Some("http://[::1]:3128".into())
        );
        assert_eq!(ProxyAddr::parse("http://proxy").map(|p| p.port), Some(80));
        for bad in [
            "https://127.0.0.1:3128",
            "socks5://127.0.0.1:1080",
            "http://user:pass@127.0.0.1:3128",
            "http://127.0.0.1:3128/path",
            "http://127.0.0.1:3128/?x=1",
            "127.0.0.1:3128",
            "",
        ] {
            assert_eq!(ProxyAddr::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn proxy_status_lines() {
        assert_eq!(
            proxy_status(b"HTTP/1.1 200 Connection established\r"),
            Some(200)
        );
        assert_eq!(proxy_status(b"HTTP/1.0 403 Forbidden"), Some(403));
        assert_eq!(proxy_status(b"HTTP/2 200"), None);
        assert_eq!(proxy_status(b"SSH-2.0-x"), None);
        assert_eq!(proxy_status(b"HTTP/1.1 20"), None);
    }

    /// A proxy that answers `answer` to CONNECT and records the request.
    async fn proxy_answering(
        answer: &'static [u8],
    ) -> (ProxyAddr, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            stream.write_all(answer).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        (
            ProxyAddr {
                host: "127.0.0.1".into(),
                port,
            },
            task,
        )
    }

    #[tokio::test]
    async fn connect_asks_for_a_tunnel_and_takes_only_2xx() {
        let (proxy, seen) = proxy_answering(b"HTTP/1.1 200 Connection established\r\n\r\n").await;
        assert!(proxy.connect("example.com", 443).await.is_ok());
        assert_eq!(
            seen.await.unwrap(),
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        );

        let (proxy, _) = proxy_answering(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
        assert!(matches!(
            proxy.connect("example.com", 443).await,
            Err(ConnectError::ProxyRefused(code)) if code == "403"
        ));

        // Nothing listening
        let closed = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap().port()
        };
        let down = ProxyAddr {
            host: "127.0.0.1".into(),
            port: closed,
        };
        assert!(matches!(
            down.connect("example.com", 443).await,
            Err(ConnectError::ProxyUnreachable)
        ));
    }
}
