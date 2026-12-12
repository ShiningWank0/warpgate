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
//! * Every TLS connection (the Web API and the WebSocket, with or without the
//!   proxy) uses [`Net::tls_config`]: the OS trust store and the key exchange
//!   of the post-quantum policy's level for Slack.

use tokio::net::TcpStream;
use url::{Host, Url};
pub use warpgate_common::helpers::connect_proxy::{CONNECT_TIMEOUT, ConnectError, ProxyAddr};
use warpgate_tls::{RustlsSetupError, TlsCryptoLevel, configure_tls_connector};

/// The longest Socket Mode URL accepted.
const MAX_URL_LEN: usize = 2048;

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

/// Test-only redirections: the trust anchors for the fake Slack's
/// certificates (in place of the OS trust store), the Web API base, and where
/// a *direct* connection to a host name lands. None of this exists outside
/// `cfg(test)`, so no configuration can reach it.
#[cfg(test)]
#[derive(Clone)]
pub struct TestNet {
    pub roots: std::sync::Arc<rustls::RootCertStore>,
    pub api_base: Url,
    pub direct: Vec<(String, std::net::SocketAddr)>,
}

/// How connections to Slack are opened.
#[derive(Clone)]
pub struct Net {
    pub proxy: Option<ProxyAddr>,
    /// The post-quantum policy's level for Slack when the connection was made
    pub crypto_level: TlsCryptoLevel,
    #[cfg(test)]
    pub test: Option<TestNet>,
}

impl Net {
    pub const fn new(proxy: Option<ProxyAddr>, crypto_level: TlsCryptoLevel) -> Self {
        Self {
            proxy,
            crypto_level,
            #[cfg(test)]
            test: None,
        }
    }

    /// The TLS settings for a connection to Slack. At the post-quantum only
    /// level, a server without a post-quantum key exchange is refused
    pub fn tls_config(&self) -> Result<rustls::ClientConfig, RustlsSetupError> {
        #[cfg(test)]
        if let Some(test) = &self.test {
            return Ok(rustls::ClientConfig::builder_with_provider(
                self.crypto_level.crypto_provider(),
            )
            .with_protocol_versions(self.crypto_level.protocol_versions())?
            .with_root_certificates(test.roots.clone())
            .with_no_client_auth());
        }
        configure_tls_connector(false, false, None, self.crypto_level)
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
        match &self.proxy {
            None => tokio::time::timeout(CONNECT_TIMEOUT, self.direct(host, port))
                .await
                .map_err(|_| ConnectError::Timeout)?
                .map_err(|_| ConnectError::Unreachable),
            Some(proxy) => proxy.connect(host, port).await,
        }
    }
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
}
