//! Fork: lets the listener supervisor swap the certificates of a running
//! HTTP listener without closing its socket

use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, Result};
use warpgate_ca::ClusterTlsIdentity;
use warpgate_common::Protocol;
use warpgate_common_http::cluster_tls::{ClusterAwareTlsConfigs, ClusterTlsSlot};
use warpgate_core::Services;
use warpgate_tls::{HandshakeFuture, TlsCertificateAndPrivateKey};

/// One per listener. `bind` hands it the configs of the socket it opened
#[derive(Clone, Default)]
pub struct HttpTlsReload(Arc<Mutex<Option<ClusterTlsSlot>>>);

impl HttpTlsReload {
    /// Called by `bind` once the socket is open
    pub(crate) fn attach(&self, slot: ClusterTlsSlot) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(slot);
    }

    /// Builds the configs exactly as `bind` does, then swaps them in. Fails
    /// without changing anything if they can't be built
    pub fn reload(&self, services: &Services, tls: Vec<TlsCertificateAndPrivateKey>) -> Result<()> {
        self.reload_with(
            tls,
            &services.cluster.tls_identity,
            services.post_quantum_required_for_clients(Protocol::Http),
        )
    }

    fn reload_with(
        &self,
        tls: Vec<TlsCertificateAndPrivateKey>,
        identity: &ClusterTlsIdentity,
        post_quantum_required: impl Fn() -> HandshakeFuture<bool> + Send + Sync + 'static,
    ) -> Result<()> {
        let slot = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .context("listener is not running")?;
        let configs = ClusterAwareTlsConfigs::new(tls, identity, post_quantum_required)?;
        slot.replace(configs);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use warpgate_tls::{RustlsSetupError, TlsCertificateBundle, TlsPrivateKey};

    use super::*;

    fn identity() -> ClusterTlsIdentity {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (ca_cert, ca_key) = warpgate_ca::issue_ca_root_certificate().unwrap();
        ClusterTlsIdentity::issue(&ca_cert, &ca_key).unwrap()
    }

    /// Any certificate and its key will do
    fn pair() -> TlsCertificateAndPrivateKey {
        let (certificate, key) = warpgate_ca::issue_ca_root_certificate().unwrap();
        TlsCertificateAndPrivateKey {
            certificate: TlsCertificateBundle::from_bytes(certificate.into_bytes()).unwrap(),
            private_key: TlsPrivateKey::from_bytes(key.into_bytes()).unwrap(),
        }
    }

    fn not_required() -> HandshakeFuture<bool> {
        Box::pin(async { Ok(false) })
    }

    #[test]
    fn reload_fails_while_no_listener_is_running() {
        let identity = identity();
        let reload = HttpTlsReload::default();
        let error = reload
            .reload_with(vec![pair()], &identity, not_required)
            .unwrap_err();
        assert_eq!(error.to_string(), "listener is not running");
        assert!(reload.0.lock().unwrap().is_none());

        let configs = ClusterAwareTlsConfigs::new(vec![pair()], &identity, not_required).unwrap();
        reload.attach(ClusterTlsSlot::new(configs));
        reload
            .reload_with(vec![pair()], &identity, not_required)
            .unwrap();
        // Configs that can't be built are refused
        let error = reload
            .reload_with(Vec::new(), &identity, not_required)
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(RustlsSetupError::NoCertificates)
        ));
    }
}
