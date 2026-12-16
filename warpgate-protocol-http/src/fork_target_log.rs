//! Fork: one log line naming why a request for an HTTP target was turned
//! away or failed. The response to the client is not touched here.
//!
//! Every line is at most one per request. Fields are the reason, the target
//! name from the database, kinds, the status and the error's cause chain;
//! strings that come from the request go through [`untrusted`].

use poem::error::ResponseError;
use poem::http::HeaderValue;
use tracing::{Level, Span, info, warn};
use warpgate_common::{Target, TargetHTTPOptions, TargetId, TargetOptions, WarpgateError};
use warpgate_common_http::fork_error_chain::{CUT_MARKER, error_chain_text};
use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
use warpgate_core::{
    AuthorizedIdentity, ConfigProvider, TargetAuthorization, authorize_for_target,
};

/// Characters kept of a string from the request
const MAX_UNTRUSTED_CHARS: usize = 255;

/// A string that came with the request (a target name, a host), for a log
/// field: cut to 255 characters, then Debug-escaped (quoted, control
/// characters and quotes escaped), with [`CUT_MARKER`] after it when cut.
pub fn untrusted(value: &str) -> String {
    let mut chars = value.chars();
    let kept: String = chars.by_ref().take(MAX_UNTRUSTED_CHARS).collect();
    let mut text = format!("{kept:?}");
    if chars.next().is_some() {
        text.push_str(CUT_MARKER);
    }
    text
}

pub const fn target_kind(options: &TargetOptions) -> &'static str {
    match options {
        TargetOptions::Ssh(_) => "ssh",
        TargetOptions::Http(_) => "http",
        TargetOptions::Kubernetes(_) => "kubernetes",
        TargetOptions::MySql(_) => "mysql",
        TargetOptions::Postgres(_) => "postgres",
        TargetOptions::Vnc(_) => "vnc",
        TargetOptions::Rdp(_) => "rdp",
    }
}

pub const fn auth_kind(auth: &RequestAuthorization) -> &'static str {
    match auth {
        RequestAuthorization::Session(SessionAuthorization::User { .. }) => "user_session",
        RequestAuthorization::Session(SessionAuthorization::Ticket { .. }) => "ticket_session",
        RequestAuthorization::UserToken { .. } => "user_token",
        RequestAuthorization::AdminToken => "admin_token",
        RequestAuthorization::ClusterPeer => "cluster_peer",
        RequestAuthorization::AgentToken { .. } => "agent_token",
    }
}

/// Where the name of a requested target came from
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameSource {
    /// The `warpgate-target` query parameter
    Param,
    /// The target remembered in the session
    Session,
}

impl NameSource {
    pub const fn of(param_given: bool) -> Self {
        if param_given {
            Self::Param
        } else {
            Self::Session
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Param => "param",
            Self::Session => "session",
        }
    }
}

/// Why a request for a target was sent back to the target list
#[derive(Debug)]
pub enum TurnedAway<'a> {
    TicketTargetGone {
        target_id: TargetId,
    },
    TicketTargetOnOtherHost {
        target: &'a str,
        host: Option<&'a str>,
    },
    TicketTargetNotHttp {
        target: &'a str,
        kind: &'static str,
    },
    NoBrowserSession {
        auth: &'static str,
    },
    NotFound {
        name: &'a str,
        source: NameSource,
    },
    OnOtherHost {
        target: &'a str,
        host: Option<&'a str>,
    },
    NotAuthorized {
        target: &'a str,
    },
    NotHttp {
        target: &'a str,
        kind: &'static str,
    },
}

impl TurnedAway<'_> {
    const fn message(&self) -> &'static str {
        match self {
            Self::TicketTargetGone { .. } => "Ticket target no longer exists",
            Self::TicketTargetOnOtherHost { .. } => "Ticket target refused on this host",
            Self::TicketTargetNotHttp { .. } => "Ticket target is not an HTTP target",
            Self::NoBrowserSession { .. } => "Target request without a browser session",
            Self::NotFound { .. } => "Requested target not found",
            Self::OnOtherHost { .. } => "Target refused on this host",
            Self::NotAuthorized { .. } => "User not authorized for target",
            Self::NotHttp { .. } => "Target is not an HTTP target",
        }
    }

    /// warn for a refusal by policy, info for the rest
    const fn level(&self) -> Level {
        match self {
            Self::TicketTargetOnOtherHost { .. }
            | Self::OnOtherHost { .. }
            | Self::NotAuthorized { .. } => Level::WARN,
            Self::TicketTargetGone { .. }
            | Self::TicketTargetNotHttp { .. }
            | Self::NoBrowserSession { .. }
            | Self::NotFound { .. }
            | Self::NotHttp { .. } => Level::INFO,
        }
    }

    /// The line's fields; a `None` one is left out of the line
    fn fields(&self) -> Fields {
        let mut fields = Fields::default();
        match *self {
            Self::TicketTargetGone { target_id } => fields.target_id = Some(target_id),
            Self::TicketTargetOnOtherHost { target, host } | Self::OnOtherHost { target, host } => {
                fields.target = Some(target.to_owned());
                fields.host = Some(host.map_or_else(|| "<none>".into(), untrusted));
            }
            Self::TicketTargetNotHttp { target, kind } | Self::NotHttp { target, kind } => {
                fields.target = Some(target.to_owned());
                fields.kind = Some(kind);
            }
            Self::NoBrowserSession { auth } => fields.auth = Some(auth),
            Self::NotFound { name, source } => {
                fields.name = Some(untrusted(name));
                fields.source = Some(source.as_str());
            }
            Self::NotAuthorized { target } => fields.target = Some(target.to_owned()),
        }
        fields
    }

    pub fn log(&self) {
        let message = self.message();
        let Fields {
            target_id,
            target,
            kind,
            auth,
            name,
            source,
            host,
        } = self.fields();
        macro_rules! emit {
            ($level:ident) => {
                $level!(
                    target_id = target_id.map(display),
                    target = target.map(display),
                    kind,
                    auth,
                    name = name.map(display),
                    source,
                    host = host.map(display),
                    "{message}"
                )
            };
        }
        if self.level() == Level::WARN {
            emit!(warn);
        } else {
            emit!(info);
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Fields {
    target_id: Option<TargetId>,
    /// From the database
    target: Option<String>,
    kind: Option<&'static str>,
    auth: Option<&'static str>,
    /// From the request, through [`untrusted`]
    name: Option<String>,
    source: Option<&'static str>,
    /// From the request, through [`untrusted`]
    host: Option<String>,
}

/// [`TargetAuthorization::narrow`] to HTTP; a target of another kind is
/// logged once and turns into `None`
pub fn narrow_or_log(
    authorization: TargetAuthorization,
    ticket: bool,
) -> Option<TargetAuthorization<TargetHTTPOptions>> {
    let target = authorization.target().name.clone();
    let kind = target_kind(&authorization.target().options);
    let narrowed = authorization.narrow().ok();
    if narrowed.is_none() {
        let target = target.as_str();
        if ticket {
            TurnedAway::TicketTargetNotHttp { target, kind }.log();
        } else {
            TurnedAway::NotHttp { target, kind }.log();
        }
    }
    narrowed
}

/// [`authorize_for_target`]; a refusal is logged once
pub async fn authorize_or_log<C: ConfigProvider + ?Sized>(
    config_provider: &C,
    identity: &AuthorizedIdentity,
    target: Target,
) -> Result<Option<TargetAuthorization>, WarpgateError> {
    let name = target.name.clone();
    let authorization = authorize_for_target(config_provider, identity, target).await?;
    if authorization.is_none() {
        TurnedAway::NotAuthorized { target: &name }.log();
    }
    Ok(authorization)
}

pub fn session_ended(target: &str) {
    info!(target = %target, "Target request refused: user session ended");
}

/// A client error from starting the target session. A server error is
/// already logged with its causes when it is rendered.
pub fn session_refused(target: &str, error: &WarpgateError) {
    let status = error.status();
    if status.is_client_error() {
        info!(
            target = %target,
            status = status.as_u16(),
            error = %error_chain_text(error),
            "Target session refused"
        );
    }
}

/// warn, like the refusal line of the blocking approval path in
/// `warpgate_core::approvals::gate`; the poll path writes none
pub fn session_not_approved(target: &str) {
    warn!(target = %target, "Target session not approved");
}

pub fn session_closed() {
    info!("Target request ended: session closed");
}

/// For the target's streamed response body: logs its first error, in the
/// request's span (the body is sent after the handler has returned), and
/// passes every error on unchanged as an `io::Error`
pub fn body_error_logger(span: Span) -> impl FnMut(reqwest::Error) -> std::io::Error {
    let mut logged = false;
    move |error| {
        if !logged {
            logged = true;
            let _entered = span.enter();
            warn!(error = %error_chain_text(&error), "Target response body failed");
        }
        std::io::Error::other(error)
    }
}

/// The name of a dropped response cookie, for the log; `None` when the
/// header does not parse as a cookie. Never the cookie's value.
fn dropped_cookie_name(value: &HeaderValue) -> Option<String> {
    let cookie = cookie::Cookie::parse(value.to_str().ok()?).ok()?;
    Some(untrusted(cookie.name()))
}

pub fn log_dropped_cookie(value: &HeaderValue) {
    match dropped_cookie_name(value) {
        Some(cookie) => warn!(cookie = %cookie, "Dropped a response cookie"),
        None => warn!(unparsable = true, "Dropped a response cookie"),
    }
}

fn cookie_error_text(error: &anyhow::Error) -> String {
    error_chain_text(error.as_ref())
}

pub fn log_cookie_parse_error(error: &anyhow::Error) {
    warn!(error = %cookie_error_text(error), "Failed to parse response cookie");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_strings_are_escaped() {
        assert_eq!(untrusted("app"), r#""app""#);
        assert_eq!(untrusted("a\nb\r\x1b[31m"), r#""a\nb\r\u{1b}[31m""#);
        assert_eq!(untrusted(r#"say "hi""#), r#""say \"hi\"""#);
    }

    #[test]
    fn untrusted_strings_are_cut() {
        let exact = "x".repeat(MAX_UNTRUSTED_CHARS);
        assert_eq!(untrusted(&exact), format!("\"{exact}\""));

        let long = "x".repeat(MAX_UNTRUSTED_CHARS + 1);
        assert_eq!(untrusted(&long), format!("\"{exact}\"{CUT_MARKER}"));

        // Cut by characters, never inside one
        let wide = "é".repeat(MAX_UNTRUSTED_CHARS + 10);
        let text = untrusted(&wide);
        assert_eq!(
            text,
            format!("\"{}\"{CUT_MARKER}", "é".repeat(MAX_UNTRUSTED_CHARS))
        );
    }

    #[test]
    fn each_reason_has_its_line_and_level() {
        let target_id = TargetId::default();
        let cases = [
            (
                TurnedAway::TicketTargetGone { target_id },
                "Ticket target no longer exists",
                Level::INFO,
            ),
            (
                TurnedAway::TicketTargetOnOtherHost {
                    target: "app",
                    host: Some("h"),
                },
                "Ticket target refused on this host",
                Level::WARN,
            ),
            (
                TurnedAway::TicketTargetNotHttp {
                    target: "app",
                    kind: "ssh",
                },
                "Ticket target is not an HTTP target",
                Level::INFO,
            ),
            (
                TurnedAway::NoBrowserSession { auth: "user_token" },
                "Target request without a browser session",
                Level::INFO,
            ),
            (
                TurnedAway::NotFound {
                    name: "app",
                    source: NameSource::Param,
                },
                "Requested target not found",
                Level::INFO,
            ),
            (
                TurnedAway::OnOtherHost {
                    target: "app",
                    host: None,
                },
                "Target refused on this host",
                Level::WARN,
            ),
            (
                TurnedAway::NotAuthorized { target: "app" },
                "User not authorized for target",
                Level::WARN,
            ),
            (
                TurnedAway::NotHttp {
                    target: "app",
                    kind: "ssh",
                },
                "Target is not an HTTP target",
                Level::INFO,
            ),
        ];
        for (reason, message, level) in cases {
            assert_eq!(reason.message(), message, "{reason:?}");
            assert_eq!(reason.level(), level, "{reason:?}");
            reason.log();
        }
        let not_found = TurnedAway::NotFound {
            name: "a\nb",
            source: NameSource::Session,
        };
        assert_eq!(
            not_found.fields(),
            Fields {
                name: Some(r#""a\nb""#.into()),
                source: Some("session"),
                ..Fields::default()
            }
        );
        let on_other_host = TurnedAway::OnOtherHost {
            target: "app",
            host: Some("h\"x"),
        };
        assert_eq!(
            on_other_host.fields(),
            Fields {
                target: Some("app".into()),
                host: Some(r#""h\"x""#.into()),
                ..Fields::default()
            }
        );
        assert_eq!(NameSource::of(true), NameSource::Param);
        assert_eq!(NameSource::of(false), NameSource::Session);
    }

    const COOKIE_VALUE: &str = "s3cr3t-cookie-value";

    #[test]
    fn a_dropped_cookie_is_named_without_its_value() {
        let header = HeaderValue::from_str(&format!(
            "warpgate-http-session={COOKIE_VALUE}; Path=/; HttpOnly"
        ))
        .unwrap();
        let name = dropped_cookie_name(&header).unwrap();
        assert_eq!(name, r#""warpgate-http-session""#);
        assert!(!name.contains(COOKIE_VALUE));

        // No name/value pair: not a cookie, and nothing of it is kept
        let unparsable = HeaderValue::from_str(COOKIE_VALUE).unwrap();
        assert_eq!(dropped_cookie_name(&unparsable), None);
        let opaque = HeaderValue::from_bytes(b"a=\xff").unwrap();
        assert_eq!(dropped_cookie_name(&opaque), None);
    }

    #[test]
    fn a_cookie_parse_error_does_not_carry_the_value() {
        for header in [format!("={COOKIE_VALUE}"), COOKIE_VALUE.to_owned()] {
            let error = anyhow::Error::from(cookie::Cookie::parse(header).unwrap_err());
            let text = cookie_error_text(&error);
            assert!(!text.is_empty());
            assert!(!text.contains(COOKIE_VALUE), "{text}");
        }
    }
}
