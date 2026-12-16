//! Client-facing rendering of request errors.

use std::error::Error as StdError;
use std::sync::Arc;

use poem::http::{Method, Uri};
use poem::{Endpoint, IntoResponse, Request, Response};
use poem_openapi::payload::Json;
use uuid::Uuid;
use warpgate_common::{UserFacingReason, WarpgateError};

use crate::ext::is_navigation_request;
use crate::insert_security_headers;
use crate::internal_page::{internal_page, internal_page_without_logo};
use crate::logging::redacted_uri;

// Response-body JSON errors do not hit render_error and need manual logging here
pub fn bad_request(reason: impl Into<String>) -> Json<String> {
    let reason = reason.into();
    tracing::warn!("Rejecting request: {reason}");
    Json(reason)
}

pub fn invalid_field(field: &str, reason: &str) -> Json<String> {
    tracing::warn!("Rejecting request: {reason}");
    Json(field.to_owned())
}

pub fn render_error(error: poem::Error, method: &Method, uri: &Uri, as_document: bool) -> Response {
    render_error_page(error, method, uri, as_document, true)
}

fn render_error_page(
    error: poem::Error,
    method: &Method,
    uri: &Uri,
    as_document: bool,
    logo: bool,
) -> Response {
    let status = error.status();
    let reason = match error.downcast_ref::<WarpgateError>() {
        Some(error) => error.user_facing_reason(),
        None if status.is_server_error() => status.canonical_reason().unwrap_or("Error").to_owned(),
        None => return error.into_response(),
    };
    let message = if status.is_server_error() {
        let correlation_id = Uuid::new_v4();
        tracing::error!(
            correlation_id = %correlation_id,
            %method,
            uri = %redacted_uri(uri),
            error = %error_chain_text(&error),
            "Request failed with an internal error"
        );
        format!("{reason} (reference: {correlation_id})")
    } else {
        reason
    };
    if !as_document {
        return message.with_status(status).into_response();
    }
    let page = if logo {
        internal_page
    } else {
        internal_page_without_logo
    };
    page("Request failed", &message, None, None)
        .with_status(status)
        .into_response()
}

/// Errors read from one chain at most: real ones are a handful deep
/// (reqwest, hyper-util, hyper, io), and this also ends a `source()` cycle.
const MAX_CHAIN_DEPTH: usize = 10;
/// Bytes kept of one message, so that a long one (a request URL in a reqwest
/// error, say) cannot push the causes after it out of the text.
const MAX_MESSAGE_LEN: usize = 1024;
/// Bytes kept of the whole text.
const MAX_CHAIN_LEN: usize = 4096;
/// Appended wherever a message or the chain was cut.
const CUT_MARKER: &str = "[truncated]";

/// `error` and every cause under it, outermost first, joined by `: ` on one
/// line. A message that already contains the next cause's text (anyhow's
/// `{:#}`, thiserror's `"...: {0}"`) leaves that cause out. Only for logs:
/// the text can name the target and its URL.
pub fn error_chain_text(error: &(dyn StdError + 'static)) -> String {
    let mut text = String::new();
    let mut last_written = String::new();
    let mut current = Some(error);
    let mut depth = 0;
    let mut cut = false;
    while let Some(error) = current {
        if depth == MAX_CHAIN_DEPTH {
            cut = true;
            break;
        }
        depth += 1;
        // {:#} for single line format
        let message: String = format!("{error:#}")
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        if !message.is_empty() && !last_written.contains(&message) {
            if !text.is_empty() {
                text.push_str(": ");
            }
            if message.len() > MAX_MESSAGE_LEN {
                let end = floor_char_boundary(&message, MAX_MESSAGE_LEN);
                text.push_str(message.get(..end).unwrap_or_default());
                text.push_str(CUT_MARKER);
            } else {
                text.push_str(&message);
            }
            last_written = message;
        }
        if text.len() > MAX_CHAIN_LEN {
            cut = true;
            break;
        }
        current = error.source();
    }
    if text.len() > MAX_CHAIN_LEN {
        text.truncate(floor_char_boundary(&text, MAX_CHAIN_LEN));
    }
    if cut {
        text.push(' ');
        text.push_str(CUT_MARKER);
    }
    text
}

/// The largest index at most `index` that does not split a character
fn floor_char_boundary(text: &str, index: usize) -> usize {
    let mut index = index.min(text.len());
    while !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// [`render_error`] as a layer, for `.around()`.
///
/// Belongs at the very outside of an app: middleware that runs before
/// routing fails the same way handlers do, and an inner wrapper never sees
/// it. It can also sit inside a middleware that only runs its own
/// post-processing on `Ok` (poem's `ServerSession` persists nothing after an
/// `Err`), so that a handler's side effects survive its failure.
pub async fn render_errors<E: Endpoint + 'static>(
    ep: Arc<E>,
    req: Request,
) -> poem::Result<Response> {
    render_errors_with_logo(ep, req, true).await
}

/// [`render_errors`], with the page's Warpgate logo only if `logo` is set
pub async fn render_errors_with_logo<E: Endpoint + 'static>(
    ep: Arc<E>,
    req: Request,
    logo: bool,
) -> poem::Result<Response> {
    let as_document = is_navigation_request(&req);
    let method = req.method().clone();
    let uri = req.original_uri().clone();
    Ok(match ep.call(req).await {
        Ok(response) => response.into_response(),
        Err(error) => {
            let mut response = render_error_page(error, &method, &uri, as_document, logo);
            insert_security_headers(response.headers_mut());
            response
        }
    })
}

#[cfg(test)]
mod tests {
    use poem::error::ResponseError;
    use poem::http::StatusCode;
    use poem::{Endpoint, EndpointExt, Request, Response, handler};
    use warpgate_common::WarpgateError;

    use super::{
        CUT_MARKER, MAX_CHAIN_DEPTH, MAX_CHAIN_LEN, MAX_MESSAGE_LEN, Method, StdError, Uri,
        error_chain_text, render_error, render_errors,
    };

    const LEAK: &str = "no such table: credentials";

    fn root() -> Uri {
        Uri::from_static("/")
    }

    async fn body_of(response: poem::Response) -> String {
        response.into_body().into_string().await.unwrap()
    }

    /// The measured case: `GET /@warpgate/api/info` laundering a `DbErr`
    /// through `.context()` handed the whole chain to an anonymous caller.
    #[tokio::test]
    async fn a_laundered_foreign_error_is_flattened() {
        let laundered = || -> poem::Error {
            anyhow::anyhow!("{LEAK}")
                .context("loading LDAP servers")
                .into()
        };
        // Asserted first, or this test would pass on a fixture that never
        // carried the text and would prove nothing about the boundary.
        assert!(body_of(laundered().into_response()).await.contains(LEAK));

        let body = body_of(render_error(laundered(), &Method::GET, &root(), false)).await;
        assert!(
            !body.contains(LEAK),
            "the raw error reached the client: {body}"
        );
        assert!(
            body.starts_with("Internal Server Error (reference: "),
            "no correlation id to hand an operator: {body}"
        );
    }

    #[tokio::test]
    async fn a_warpgate_error_renders_its_canonical_reason() {
        let wrapped: poem::Error = WarpgateError::Other(LEAK.into()).into();
        let body = body_of(render_error(wrapped, &Method::GET, &root(), false)).await;
        assert!(
            !body.contains(LEAK),
            "the raw error reached the client: {body}"
        );
        assert!(body.starts_with("Internal Server Error (reference: "));

        let kept: poem::Error = WarpgateError::UserNotFound("alice".into()).into();
        let response = render_error(kept, &Method::GET, &root(), false);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(body_of(response).await, "user alice not found");
    }

    /// A 4xx body is where the API's contract lives -- poem-openapi's own
    /// parse and validation messages among it.
    #[tokio::test]
    async fn a_client_error_keeps_its_message() {
        let refused = poem::Error::from_string("field `name` is required", StatusCode::BAD_REQUEST);
        let body = body_of(render_error(refused, &Method::GET, &root(), false)).await;
        assert_eq!(body, "field `name` is required");
    }

    /// The MFA setup gate is a 403 that redirects navigations and carries a
    /// header the SPA keys off; both live in its `as_response`.
    #[tokio::test]
    async fn a_foreign_client_error_keeps_its_own_response() {
        #[derive(Debug, thiserror::Error)]
        #[error("setup required")]
        struct Gate;

        impl ResponseError for Gate {
            fn status(&self) -> StatusCode {
                StatusCode::FORBIDDEN
            }

            fn as_response(&self) -> Response {
                Response::builder()
                    .status(StatusCode::TEMPORARY_REDIRECT)
                    .header("x-marker", "1")
                    .header("location", "/setup")
                    .finish()
            }
        }

        let response = render_error(Gate.into(), &Method::GET, &root(), true);
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(response.header("x-marker"), Some("1"));
        assert_eq!(response.header("location"), Some("/setup"));
    }

    #[tokio::test]
    async fn each_failure_gets_its_own_reference() {
        let first = body_of(render_error(
            anyhow::anyhow!("{LEAK}").into(),
            &Method::GET,
            &root(),
            false,
        ))
        .await;
        let second = body_of(render_error(
            anyhow::anyhow!("{LEAK}").into(),
            &Method::GET,
            &root(),
            false,
        ))
        .await;
        assert_ne!(first, second, "the reference is not per-failure: {first}");
    }

    #[tokio::test]
    async fn the_status_survives_the_flattening() {
        let gateway: poem::Error = poem::error::BadGateway(std::io::Error::other(LEAK));
        let response = render_error(gateway, &Method::GET, &root(), false);
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(
            body_of(response)
                .await
                .starts_with("Bad Gateway (reference: ")
        );
    }

    /// An error with an optional cause, as deep as needed
    #[derive(Debug)]
    struct Layer {
        message: String,
        source: Option<Box<Layer>>,
    }

    impl std::fmt::Display for Layer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.message)
        }
    }

    impl StdError for Layer {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            self.source.as_deref().map(|e| e as _)
        }
    }

    /// Messages outermost first
    fn chain(messages: &[&str]) -> Layer {
        let mut layers = messages.iter().rev();
        let mut error = Layer {
            message: (*layers.next().unwrap()).to_owned(),
            source: None,
        };
        for message in layers {
            error = Layer {
                message: (*message).to_owned(),
                source: Some(Box::new(error)),
            };
        }
        error
    }

    const NESTED: [&str; 3] = [
        "error sending request for url (http://upstream.example/app)",
        "client error (SendRequest)",
        "connection closed before message completed",
    ];

    #[test]
    fn every_cause_is_logged_outermost_first() {
        assert_eq!(error_chain_text(&chain(&NESTED)), NESTED.join(": "));

        // As the proxy hands it over: no message twice for poem's wrapper
        let gateway = poem::error::BadGateway(chain(&NESTED));
        assert_eq!(error_chain_text(&gateway), NESTED.join(": "));
    }

    #[test]
    fn a_message_that_already_carries_its_cause_is_not_repeated() {
        let laundered: poem::Error = anyhow::anyhow!("{LEAK}")
            .context("loading LDAP servers")
            .into();
        assert_eq!(
            error_chain_text(&laundered),
            format!("loading LDAP servers: {LEAK}")
        );

        // thiserror's "IO error: {0}" with a #[from] source
        let io = chain(&["IO error: Connection refused", "Connection refused"]);
        assert_eq!(error_chain_text(&io), "IO error: Connection refused");
    }

    #[test]
    fn a_status_only_error_logs_its_status() {
        let gone = poem::Error::from_status(poem::http::StatusCode::BAD_GATEWAY);
        assert_eq!(error_chain_text(&gone), "502 Bad Gateway");
    }

    #[test]
    fn the_text_stays_on_one_line() {
        let text = error_chain_text(&chain(&["first\nsecond", "third\r\n"]));
        assert_eq!(text, "first second: third  ");
    }

    #[test]
    fn a_deep_chain_is_cut_visibly() {
        let names: Vec<String> = (0..MAX_CHAIN_DEPTH + 5)
            .map(|i| format!("cause{i}"))
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let exact: Vec<&str> = names.iter().copied().take(MAX_CHAIN_DEPTH).collect();
        assert_eq!(
            error_chain_text(&chain(&names)),
            format!("{} {CUT_MARKER}", exact.join(": "))
        );
        assert_eq!(error_chain_text(&chain(&exact)), exact.join(": "));
    }

    #[test]
    fn a_long_message_is_cut_and_the_causes_after_it_kept() {
        let long = "é".repeat(MAX_MESSAGE_LEN);
        let text = error_chain_text(&chain(&[&long, "connection refused"]));
        assert!(
            text.ends_with(&format!("{CUT_MARKER}: connection refused")),
            "{text}"
        );
        assert!(text.len() < MAX_MESSAGE_LEN + 64);
    }

    #[test]
    fn the_whole_text_is_bounded() {
        let long = "x".repeat(MAX_MESSAGE_LEN);
        let messages: Vec<String> = (0..MAX_CHAIN_DEPTH).map(|i| format!("{i}{long}")).collect();
        let messages: Vec<&str> = messages.iter().map(String::as_str).collect();
        let text = error_chain_text(&chain(&messages));
        assert!(
            text.len() <= MAX_CHAIN_LEN + 1 + CUT_MARKER.len(),
            "{}",
            text.len()
        );
        assert!(text.ends_with(&format!(" {CUT_MARKER}")));
    }

    #[tokio::test]
    async fn no_cause_reaches_the_client() {
        for as_document in [false, true] {
            let gateway = poem::error::BadGateway(chain(&NESTED));
            let response = render_error(gateway, &Method::GET, &root(), as_document);
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            let body = body_of(response).await;
            assert!(body.contains("Bad Gateway (reference: "), "{body}");
            for message in ["upstream.example", "SendRequest", "connection closed"] {
                assert!(
                    !body.contains(message),
                    "a cause reached the client: {body}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_document_request_gets_a_page_with_the_message_escaped() {
        let refused: poem::Error =
            WarpgateError::UserNotFound("<script>alert(1)</script>".into()).into();
        let response = render_error(refused, &Method::GET, &root(), true);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.content_type(), Some("text/html; charset=utf-8"));
        let body = body_of(response).await;
        assert!(body.contains("<h1>Request failed</h1>"));
        assert!(
            !body.contains("<script>"),
            "the message was not escaped: {body}"
        );
        assert!(body.contains("&lt;script&gt;"));
    }

    /// Only a client that asks for HTML gets a page; kubectl, curl and the
    /// SPA's `fetch` all send no `Accept: text/html`.
    #[tokio::test]
    async fn only_an_html_accepting_client_gets_a_page() {
        #[handler]
        fn always_fails() -> poem::Result<&'static str> {
            Err(WarpgateError::UserNotFound("someone".into()).into())
        }
        let app = always_fails.around(render_errors);

        let plain = app.call(Request::default()).await.unwrap();
        assert_ne!(plain.content_type(), Some("text/html; charset=utf-8"));
        assert_eq!(body_of(plain).await, "user someone not found");

        let browser = Request::builder()
            .header("accept", "text/html,application/xhtml+xml,*/*;q=0.8")
            .finish();
        let page = app.call(browser).await.unwrap();
        assert_eq!(page.content_type(), Some("text/html; charset=utf-8"));
        assert_eq!(page.header("x-content-type-options"), Some("nosniff"));
    }
}
