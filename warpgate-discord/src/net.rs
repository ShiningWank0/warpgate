//! How connections to Discord are opened.
//!
//! With `discord.proxy` set, every connection (REST calls through `reqwest`,
//! the Gateway WebSocket through [`Net::tunnel`], resumes included) is
//! opened with HTTP CONNECT through the proxy. If the proxy refuses or is
//! down, the attempt fails; there is no direct fallback. Without a proxy,
//! connections are made as before, directly. Proxy environment variables
//! are never read.

pub use warpgate_common::helpers::connect_proxy::{ConnectError, ProxyAddr};

/// Test-only redirections: a trust anchor for the fake Discord's
/// certificates, and where a *direct* connection to a host name lands. None
/// of this exists outside `cfg(test)`, so no configuration can reach it.
#[cfg(test)]
#[derive(Clone)]
pub struct TestNet {
    pub tls: std::sync::Arc<rustls::ClientConfig>,
    pub direct: Vec<(String, std::net::SocketAddr)>,
}

#[derive(Clone, Default)]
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

    /// The TLS settings for the WebSocket: the default, except in tests.
    pub fn connector(&self) -> Option<tokio_tungstenite::Connector> {
        #[cfg(test)]
        if let Some(test) = &self.test {
            return Some(tokio_tungstenite::Connector::Rustls(test.tls.clone()));
        }
        None
    }

    /// The REST client builder with the proxy (or none; never one from the
    /// environment).
    pub fn http_client(
        &self,
        mut builder: reqwest::ClientBuilder,
    ) -> Result<reqwest::ClientBuilder, reqwest::Error> {
        builder = builder.no_proxy();
        if let Some(proxy) = &self.proxy {
            builder = builder.proxy(reqwest::Proxy::all(proxy.url())?);
        }
        #[cfg(test)]
        if let Some(test) = &self.test {
            builder = builder.use_preconfigured_tls((*test.tls).clone());
            for (host, addr) in &test.direct {
                builder = builder.resolve(host, *addr);
            }
        }
        Ok(builder)
    }
}
