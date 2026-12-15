//! The target listener (`http.target_listen`): HTTP targets not bound to a
//! host name, served on a port of their own.
//!
//! The target listener has no Warpgate pages: its redirects to them go to
//! the main listener, and the main listener sends requests for these targets
//! to the target listener. Both are reached on the request's host name; only
//! the port differs.

use std::sync::{Arc, Weak};
use std::time::Duration;

use http::StatusCode;
use poem::web::{Data, Redirect};
use poem::{Endpoint, EndpointExt, FromRequest, IntoResponse, Request, Response};
use sea_orm::DatabaseConnection;
use tokio::sync::Mutex;
use url::Url;
use warpgate_common::WarpgateConfig;
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::errors::render_errors_with_logo;
use warpgate_core::ConfigProvider;

use crate::client_cache::HttpClientCache;
use crate::middleware::warpgate_surface_path;
use crate::session::SessionStore;
use crate::session_storage::{
    SESSION_CLEANUP_INTERVAL, SharedSessionStorage, spawn_session_cleanup,
};

/// Request-data marker for requests that arrived on the target listener
#[derive(Clone, Copy)]
pub struct TargetListener;

pub fn on_target_listener(req: &Request) -> bool {
    req.data::<TargetListener>().is_some()
}

/// `render_errors` for both listeners: error pages on the target listener have
/// no Warpgate logo, as it does not serve Warpgate's assets
pub async fn render_errors<E: Endpoint + 'static>(
    ep: Arc<E>,
    req: Request,
) -> poem::Result<Response> {
    let logo = !on_target_listener(&req);
    render_errors_with_logo(ep, req, logo).await
}

/// What both HTTP listeners serve from: the node's live browser sessions
/// and the upstream client cache. A browser session is used on both
/// listeners, and its live state must have one home on the node.
pub struct ListenerState {
    pub session_store: Arc<Mutex<SessionStore>>,
    pub session_storage: SharedSessionStorage,
    pub http_client_cache: HttpClientCache,
}

/// Hands both listeners the same [`ListenerState`] while either one is
/// alive; a new one once neither is (the earlier behavior of a fresh state
/// per bind).
#[derive(Clone, Default)]
pub struct SharedHttpState(Arc<std::sync::Mutex<Weak<ListenerState>>>);

impl SharedHttpState {
    pub fn get_or_create(
        &self,
        db: &DatabaseConnection,
        session_max_age: Duration,
        cookie_max_age: Duration,
    ) -> Arc<ListenerState> {
        let mut slot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = slot.upgrade() {
            return state;
        }
        let state = Arc::new(ListenerState {
            session_store: SessionStore::new(),
            session_storage: SharedSessionStorage::new(db.clone()),
            http_client_cache: HttpClientCache::new(Duration::MAX),
        });
        spawn_session_cleanup(
            &state.session_store,
            state.session_storage.clone(),
            session_max_age,
            cookie_max_age,
            SESSION_CLEANUP_INTERVAL,
        );
        *slot = Arc::downgrade(&state);
        state
    }
}

/// `https://<host>:<port>`, the port left out when it is 443
fn listener_url(host: &str, port: u16) -> Option<Url> {
    let url = if port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{port}")
    };
    Url::parse(&url).ok()
}

/// The main listener as the browser reaches it: the request's host, and
/// `http.external_port` (or the port of `http.listen`)
pub fn main_listener_url(config: &WarpgateConfig, request_host: &str) -> Option<Url> {
    listener_url(request_host, config.store.http.external_port())
}

/// The target listener as the browser reaches it: the request's host, and
/// the port of `http.target_listen`. `None` when it is not configured.
pub fn target_listener_url(config: &WarpgateConfig, request_host: &str) -> Option<Url> {
    let port = config.store.http.target_listen.as_ref()?.port();
    listener_url(request_host, port)
}

/// `base` with the path and query of `uri`
fn same_path_on(base: &Url, uri: &http::Uri) -> String {
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    format!("{}{path}", base.as_str().trim_end_matches('/'))
}

/// A redirect to one of Warpgate's own pages (`/@warpgate...`, relative)
/// made absolute on the main listener. Anything else is `None`.
pub fn main_listener_location(location: &str, main: &Url) -> Option<String> {
    let path = location.split(['?', '#']).next().unwrap_or_default();
    warpgate_surface_path(path)?;
    Some(format!("{}{location}", main.as_str().trim_end_matches('/')))
}

/// Wraps the whole target listener app: its redirects to Warpgate's pages
/// (login, target list, MFA setup) point at the main listener
pub fn send_warpgate_redirects_to_main<E: Endpoint + 'static>(
    ep: E,
    ctx: UnauthenticatedRequestContext,
) -> impl Endpoint<Output = Response> {
    ep.around(move |ep, req| {
        let ctx = ctx.clone();
        async move {
            let request_host = ctx.trusted_hostname(&req);
            let mut response = match ep.call(req).await {
                Ok(response) => response.into_response(),
                Err(error) => error.into_response(),
            };
            let location = response
                .headers()
                .get(http::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            if let (Some(location), Some(host)) = (location, request_host) {
                let main = main_listener_url(&*ctx.services().config.lock().await, &host);
                if let Some(rewritten) = main
                    .and_then(|main| main_listener_location(&location, &main))
                    .and_then(|value| value.parse().ok())
                {
                    response
                        .headers_mut()
                        .insert(http::header::LOCATION, rewritten);
                }
            }
            Ok(response)
        }
    })
}

/// Wraps the main listener's target route: with `http.target_listen` set,
/// only targets bound to the request's host name are served here. Any other
/// request is redirected to the same path on the target listener.
pub fn unbound_targets_on_target_listener<E: Endpoint + 'static>(
    ep: E,
) -> impl Endpoint<Output = Response> {
    ep.around(|ep, req| async move {
        let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(&req)
            .await?
            .clone();
        let target_listen_set = ctx
            .services()
            .config
            .lock()
            .await
            .store
            .http
            .target_listen
            .is_some();
        if !target_listen_set {
            return Ok(ep.call(req).await?.into_response());
        }

        let Some(host) = ctx.trusted_hostname(&req) else {
            return Err(poem::Error::from_status(StatusCode::BAD_REQUEST));
        };
        if ctx
            .services()
            .config_provider
            .get_target_by_hostname(&host)
            .await?
            .is_some()
        {
            return Ok(ep.call(req).await?.into_response());
        }

        let target_listener = target_listener_url(&*ctx.services().config.lock().await, &host)
            .ok_or_else(|| poem::Error::from_status(StatusCode::BAD_REQUEST))?;
        Ok(Redirect::temporary(same_path_on(&target_listener, req.original_uri())).into_response())
    })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use warpgate_common::{ListenEndpoint, Secret, WarpgateConfigStore};

    use super::*;

    fn config(external_port: Option<u16>, target_listen: Option<&str>) -> WarpgateConfig {
        let mut store = WarpgateConfigStore::default();
        store.database_url = Secret::new("sqlite:target-listener-test".to_owned());
        let endpoint = |address: &str| ListenEndpoint::from(address.parse::<SocketAddr>().unwrap());
        store.http.listen = endpoint("0.0.0.0:8888");
        store.http.external_port = external_port;
        store.http.target_listen = target_listen.map(endpoint);
        WarpgateConfig { store }
    }

    #[test]
    fn listener_urls() {
        let c = config(None, Some("0.0.0.0:8889"));
        assert_eq!(
            main_listener_url(&c, "example.com").unwrap().as_str(),
            "https://example.com:8888/"
        );
        assert_eq!(
            target_listener_url(&c, "example.com").unwrap().as_str(),
            "https://example.com:8889/"
        );

        // The main listener is reached on its external port; 443 is implied
        let c = config(Some(443), Some("[::]:8889"));
        assert_eq!(
            main_listener_url(&c, "example.com").unwrap().as_str(),
            "https://example.com/"
        );
        assert_eq!(
            target_listener_url(&c, "[::1]").unwrap().as_str(),
            "https://[::1]:8889/"
        );

        // Not configured: no target listener
        assert!(target_listener_url(&config(None, None), "example.com").is_none());
    }

    #[test]
    fn only_warpgate_redirects_move_to_the_main_listener() {
        let main = Url::parse("https://example.com:8888").unwrap();
        assert_eq!(
            main_listener_location("/@warpgate#/login?next=%2Fa%3Fb", &main).as_deref(),
            Some("https://example.com:8888/@warpgate#/login?next=%2Fa%3Fb")
        );
        assert_eq!(
            main_listener_location("/@warpgate", &main).as_deref(),
            Some("https://example.com:8888/@warpgate")
        );
        assert_eq!(
            main_listener_location("/_warpgate/x?y", &main).as_deref(),
            Some("https://example.com:8888/_warpgate/x?y")
        );
        // A target's own redirects stay as they are
        assert_eq!(main_listener_location("/login", &main), None);
        assert_eq!(
            main_listener_location("https://elsewhere.example/", &main),
            None
        );
        assert_eq!(
            main_listener_location("//example.com/@warpgate", &main),
            None
        );
    }

    #[test]
    fn redirect_keeps_path_and_query() {
        let base = Url::parse("https://example.com:8889").unwrap();
        let uri = http::Uri::from_static("/app/page?warpgate-target=t&x=1");
        assert_eq!(
            same_path_on(&base, &uri),
            "https://example.com:8889/app/page?warpgate-target=t&x=1"
        );
        let uri = http::Uri::from_static("/");
        assert_eq!(same_path_on(&base, &uri), "https://example.com:8889/");
    }

    #[tokio::test]
    async fn error_pages_have_the_logo_only_on_the_main_listener() {
        #[poem::handler]
        fn always_fails() -> poem::Result<&'static str> {
            Err(warpgate_common::WarpgateError::UserNotFound("someone".into()).into())
        }
        let browser = || {
            Request::builder()
                .header("accept", "text/html,application/xhtml+xml,*/*;q=0.8")
                .finish()
        };
        let main = always_fails.around(render_errors).boxed();
        let targets = always_fails
            .around(render_errors)
            .data(TargetListener)
            .boxed();
        for (app, logo) in [(main, true), (targets, false)] {
            let response = app.call(browser()).await.unwrap();
            let body = response.into_body().into_string().await.unwrap();
            assert!(body.contains("<h1>Request failed</h1>"));
            assert_eq!(body.contains("/@warpgate/assets/brand.svg"), logo);
        }
    }
}
