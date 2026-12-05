//! Where connections to Slack may go, and how they get there.
//!
//! * The Socket Mode URL Slack hands out is accepted only if it is `wss`, on
//!   port 443, with a host name under `.slack.com` ([`check_socket_url`]).
//!   This check has no switch: tests point the client at a fake Slack by
//!   other means (see [`Net`]), never by relaxing it.
//! * With a proxy configured, every connection (the Web API through
//!   `reqwest`, the WebSocket through [`Net::connect_tcp`]) is opened with
//!   HTTP CONNECT through it. If the proxy refuses or is down, the attempt
//!   fails; there is no direct fallback. Without one, connections are
//!   direct. Proxy environment variables are never read.

use std::fmt;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::{Host, Url};

/// The longest Socket Mode URL accepted.
const MAX_URL_LEN: usize = 2048;
/// The longest proxy answer to CONNECT read before giving up.
const MAX_PROXY_RESPONSE: usize = 8 * 1024;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// An HTTP proxy, from `slack.proxy` (`http://host:port`).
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
}

impl fmt::Display for ProxyAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.url())
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum UrlRefused {
    #[error("not a URL")]
    Malformed,
    #[error("not wss://")]
    Scheme,
    #[error("carries credentials")]
    Credentials,
    #[error("host is not under .slack.com")]
    Host,
    #[error("port is not 443")]
    Port,
}

/// The Socket Mode URL from `apps.connections.open`, if it is one Warpgate
/// connects to: `wss`, port 443, a host name (not an address) ending in
/// `.slack.com`, no credentials or fragment.
pub fn check_socket_url(value: &str) -> Result<Url, UrlRefused> {
    if value.len() > MAX_URL_LEN {
        return Err(UrlRefused::Malformed);
    }
    let url = Url::parse(value).map_err(|_| UrlRefused::Malformed)?;
    if url.scheme() != "wss" {
        return Err(UrlRefused::Scheme);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UrlRefused::Credentials);
    }
    if url.fragment().is_some() {
        return Err(UrlRefused::Malformed);
    }
    match url.host() {
        // The url crate lowercases and punycode-encodes domain names
        Some(Host::Domain(host))
            if host.len() > ".slack.com".len()
                && host.ends_with(".slack.com")
                && !host.starts_with('.')
                && !host.contains("..") => {}
        _ => return Err(UrlRefused::Host),
    }
    if url.port_or_known_default() != Some(443) {
        return Err(UrlRefused::Port);
    }
    Ok(url)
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

/// Test-only redirections: a trust anchor for the fake Slack's certificates,
/// the Web API base, and where a *direct* connection to a host name lands.
/// None of this exists outside `cfg(test)`, so no configuration can reach it.
#[cfg(test)]
#[derive(Clone)]
pub struct TestNet {
    pub tls: std::sync::Arc<rustls::ClientConfig>,
    pub api_base: Url,
    pub direct: Vec<(String, std::net::SocketAddr)>,
}

/// How connections to Slack are opened.
#[derive(Clone)]
pub struct Net {
    pub proxy: Option<ProxyAddr>,
    #[cfg(test)]
    pub test: Option<TestNet>,
}

impl Net {
    pub const fn new(proxy: Option<ProxyAddr>) -> Self {
        Self {
            proxy,
            #[cfg(test)]
            test: None,
        }
    }

    /// Where a direct connection to `host:port` goes.
    async fn direct(&self, host: &str, port: u16) -> std::io::Result<TcpStream> {
        #[cfg(test)]
        if let Some(test) = &self.test {
            let Some((_, addr)) = test.direct.iter().find(|(h, _)| h == host) else {
                return Err(std::io::Error::other("no test route for this host"));
            };
            return TcpStream::connect(addr).await;
        }
        TcpStream::connect((host, port)).await
    }

    /// A TCP stream to `host:port`: through the proxy with CONNECT when one
    /// is configured (and then only through it), otherwise direct.
    pub async fn connect_tcp(&self, host: &str, port: u16) -> Result<TcpStream, ConnectError> {
        tokio::time::timeout(CONNECT_TIMEOUT, async {
            match &self.proxy {
                None => self
                    .direct(host, port)
                    .await
                    .map_err(|_| ConnectError::Unreachable),
                Some(proxy) => {
                    let proxy_host = proxy.host.trim_start_matches('[').trim_end_matches(']');
                    let mut stream = TcpStream::connect((proxy_host, proxy.port))
                        .await
                        .map_err(|_| ConnectError::ProxyUnreachable)?;
                    connect_through(&mut stream, host, port).await?;
                    Ok(stream)
                }
            }
        })
        .await
        .map_err(|_| ConnectError::Timeout)?
    }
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
mod tests {
    use super::*;

    #[test]
    fn socket_urls() {
        for good in [
            "wss://wss-primary.slack.com/link/?ticket=1234-5678&app_id=A1",
            "wss://wss.slack.com/link",
            "wss://wss-111.slack.com:443/link/?ticket=x",
            "WSS://WSS-PRIMARY.SLACK.COM/link",
        ] {
            assert!(check_socket_url(good).is_ok(), "{good}");
        }
        for (bad, why) in [
            ("ws://wss-primary.slack.com/link", UrlRefused::Scheme),
            ("https://wss-primary.slack.com/link", UrlRefused::Scheme),
            ("wss://slack.com/link", UrlRefused::Host),
            ("wss://.slack.com/link", UrlRefused::Host),
            ("wss://evilslack.com/link", UrlRefused::Host),
            ("wss://wss.slack.com.evil.example/link", UrlRefused::Host),
            ("wss://wss.slack.com./link", UrlRefused::Host),
            ("wss://slack.com@evil.example/link", UrlRefused::Credentials),
            ("wss://u:p@wss.slack.com/link", UrlRefused::Credentials),
            ("wss://127.0.0.1/link", UrlRefused::Host),
            ("wss://[::1]/link", UrlRefused::Host),
            ("wss://wss.slack.com:8443/link", UrlRefused::Port),
            ("wss://wss.slack.com:80/link", UrlRefused::Port),
            ("wss://wss.slack.com/link#x", UrlRefused::Malformed),
            ("not a url", UrlRefused::Malformed),
            ("", UrlRefused::Malformed),
        ] {
            assert_eq!(check_socket_url(bad).err(), Some(why), "{bad}");
        }
        let long = format!("wss://wss.slack.com/{}", "a".repeat(MAX_URL_LEN));
        assert_eq!(check_socket_url(&long).err(), Some(UrlRefused::Malformed));
    }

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
}
