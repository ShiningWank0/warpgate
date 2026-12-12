//! How connections to Discord are opened.
//!
//! With `discord.proxy` set, every connection (REST calls through `reqwest`,
//! the Gateway WebSocket through [`Net::tunnel`], resumes included) is
//! opened with HTTP CONNECT through the proxy. If the proxy refuses or is
//! down, the attempt fails; there is no direct fallback. Without a proxy,
//! connections are made as before, directly. Proxy environment variables
//! are never read.
//!
//! Every TLS connection (REST and the Gateway, with or without the proxy)
//! uses the OS trust store and the key exchange of the post-quantum
//! policy's level for Discord.

use std::sync::Arc;

pub use warpgate_common::helpers::connect_proxy::{ConnectError, ProxyAddr};
use warpgate_tls::{RustlsSetupError, TlsCryptoLevel, configure_tls_connector};

/// Test-only redirections: the trust anchors for the fake Discord's
/// certificates (in place of the OS trust store), and where a *direct*
/// connection to a host name lands. None of this exists outside
/// `cfg(test)`, so no configuration can reach it.
#[cfg(test)]
#[derive(Clone)]
pub struct TestNet {
    pub roots: Arc<rustls::RootCertStore>,
    pub direct: Vec<(String, std::net::SocketAddr)>,
}

/// Why a client could not be set up
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    #[error("proxy: {0}")]
    Proxy(#[from] reqwest::Error),
    #[error("TLS: {0}")]
    Tls(#[from] RustlsSetupError),
}

#[derive(Clone, Default)]
pub struct Net {
    pub proxy: Option<ProxyAddr>,
    /// The post-quantum policy's level for Discord when the connection was
    /// made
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

    /// The TLS settings for a connection to Discord. At the post-quantum
    /// only level, a server without a post-quantum key exchange is refused
    fn tls_config(&self) -> Result<rustls::ClientConfig, RustlsSetupError> {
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

    /// A TCP stream to `host:port` through the proxy, when one is set.
    /// `None` means "connect directly, as without a proxy".
    pub async fn tunnel(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Option<tokio::net::TcpStream>, ConnectError> {
        if let Some(proxy) = &self.proxy {
            return proxy.connect(host, port).await.map(Some);
        }
        #[cfg(test)]
        if let Some(test) = &self.test {
            let Some((_, addr)) = test.direct.iter().find(|(h, _)| h == host) else {
                return Err(ConnectError::Unreachable);
            };
            return tokio::net::TcpStream::connect(addr)
                .await
                .map(Some)
                .map_err(|_| ConnectError::Unreachable);
        }
        Ok(None)
    }

    /// The TLS settings for the WebSocket
    pub fn connector(&self) -> Result<tokio_tungstenite::Connector, RustlsSetupError> {
        Ok(tokio_tungstenite::Connector::Rustls(Arc::new(
            self.tls_config()?,
        )))
    }

    /// The REST client builder with the proxy (or none; never one from the
    /// environment).
    pub fn http_client(
        &self,
        mut builder: reqwest::ClientBuilder,
    ) -> Result<reqwest::ClientBuilder, SetupError> {
        builder = builder.no_proxy();
        if let Some(proxy) = &self.proxy {
            builder = builder.proxy(reqwest::Proxy::all(proxy.url())?);
        }
        #[cfg(test)]
        if let Some(test) = &self.test {
            builder = builder.use_preconfigured_tls(self.tls_config()?);
            for (host, addr) in &test.direct {
                builder = builder.resolve(host, *addr);
            }
        }
        Ok(builder)
    }
}
