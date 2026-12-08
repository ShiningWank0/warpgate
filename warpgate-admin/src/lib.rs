pub mod api;
pub mod approvals;
pub use api::common::require_admin_permission;
use poem::http::header::CONTENT_SECURITY_POLICY;
use poem::middleware::SetHeader;
use poem::{EndpointExt, IntoEndpoint, Route};
use poem_openapi::OpenApiService;
use warpgate_common::version::warpgate_version;
use warpgate_common_http::WARPGATE_PLAYGROUND_CSP;
use warpgate_core::cluster::{CLOSE_SESSIONS_ROUTE, NOTIFICATIONS_ROUTE};

pub fn admin_api_app() -> impl IntoEndpoint {
    let api_service =
        OpenApiService::new(crate::api::get(), "Warpgate admin API", warpgate_version())
            .server("/@warpgate/admin/api");

    // Stoplight Elements loads its assets from unpkg.com; the gateway's strict
    // default CSP would otherwise blank the playground.
    let ui = api_service
        .stoplight_elements()
        .with(SetHeader::new().overriding(CONTENT_SECURITY_POLICY, WARPGATE_PLAYGROUND_CSP));
    let spec = api_service.spec_endpoint();

    Route::new()
        .nest("", api_service)
        .nest("/playground", ui)
        .nest("/openapi.json", spec)
        .at(
            "/recordings/:id/stream",
            crate::api::recordings_detail::api_get_recording_stream,
        )
        .at(
            "/recordings/:id/tcpdump",
            crate::api::recordings_detail::api_get_recording_tcpdump,
        )
        .at(
            "/recordings/:id/data",
            crate::api::recordings_detail::api_get_recording_data,
        )
        .at(
            "/recordings/:id/index",
            crate::api::recordings_detail::api_get_recording_index,
        )
        .at(
            "/sessions/changes",
            crate::api::sessions_list::api_get_sessions_changes_stream,
        )
        .at(
            "/session-approvals/changes",
            crate::api::session_approvals::api_get_session_approvals_stream,
        )
        .at(
            NOTIFICATIONS_ROUTE,
            crate::api::cluster_notifications::api_post_cluster_notification,
        )
        .at(
            CLOSE_SESSIONS_ROUTE,
            crate::api::cluster_notifications::api_post_cluster_close_sessions,
        )
}

/// The encryption key of this crate's tests
#[cfg(test)]
pub(crate) mod test_keyring {
    /// A key made for these tests only
    const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    /// Puts the test key in force. `env_keyring` reads the environment once
    /// per process and keeps what it found, so a test that encrypts or
    /// decrypts before the key is set would leave every later test of the
    /// binary without encryption, depending on the order the tests run in.
    /// Every test that reads the keyring calls this first.
    pub fn use_test_key() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            // SAFETY: done once, before the first read of the keyring; a
            // caller arriving meanwhile waits on the `Once`. `std::env`
            // serialises its own reads and writes; what remains is a read
            // of the environment by C code (SQLite) in another test at the
            // same moment, which these tests accept.
            unsafe {
                std::env::set_var("WARPGATE_ENCRYPTION_KEY", KEY);
            }
            assert!(
                warpgate_common::encryption::env_keyring()
                    .primary()
                    .is_some(),
                "the keyring was read before the test key was set"
            );
        });
    }
}
