//! Decisions for agent accounts (non-human identities), kept free of I/O and
//! of dependencies outside `std` so that they can be tested exhaustively and
//! loaded as-is by the Kani harness in `security/kani/agent_policy.rs`.
//!
//! An agent credential is deny-by-default: [`agent_endpoint`] is the only
//! place that lets an agent credential reach an HTTP endpoint.

/// Every agent credential secret starts with this, so the gateway can route it
/// to the agent credential table and secret scanners can recognise it.
pub const AGENT_TOKEN_PREFIX: &str = "wgagent_";

/// Agent usernames carry this prefix so that an agent is recognisable in every
/// place a username appears (logs, approval notifications, session lists).
pub const AGENT_USERNAME_PREFIX: &str = "agent-";

/// At most this many usable credentials per agent, counting those that do not
/// expire and those not yet expired: enough to rotate without downtime, few
/// enough that forgotten credentials do not accumulate. A credential that does
/// not expire counts until it is revoked.
pub const MAX_LIVE_CREDENTIALS_PER_AGENT: usize = 2;

/// Upper bound of the free-text reason an agent attaches to a request.
pub const MAX_REASON_CHARS: usize = 2000;

/// The self-service operations an agent credential may perform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AgentEndpoint {
    WhoAmI,
    ListTargets,
    ListRequests,
    CreateRequest,
    GetRequest,
    ListRequestableRoles,
    SubmitReport,
    ListReports,
    GetReport,
}

impl AgentEndpoint {
    pub const ALL: [Self; 9] = [
        Self::WhoAmI,
        Self::ListTargets,
        Self::ListRequests,
        Self::CreateRequest,
        Self::GetRequest,
        Self::ListRequestableRoles,
        Self::SubmitReport,
        Self::ListReports,
        Self::GetReport,
    ];

    /// Method and path template (relative to the user API mount) of the
    /// endpoint, as registered in the OpenAPI service.
    pub const fn route(self) -> (&'static str, &'static str) {
        match self {
            Self::WhoAmI => ("GET", "/agent/whoami"),
            Self::ListTargets => ("GET", "/agent/targets"),
            Self::ListRequests => ("GET", "/agent/ticket-requests"),
            Self::CreateRequest => ("POST", "/agent/ticket-requests"),
            Self::GetRequest => ("GET", "/agent/ticket-requests/{id}"),
            Self::ListRequestableRoles => ("GET", "/agent/requestable-roles"),
            Self::SubmitReport => ("POST", "/agent/reports"),
            Self::ListReports => ("GET", "/agent/reports"),
            Self::GetReport => ("GET", "/agent/reports/{id}"),
        }
    }
}

/// The endpoint an agent credential is allowed to call, or `None`.
///
/// `path` is the request path as received (no query string), for example
/// `/@warpgate/api/agent/whoami`. Matching is exact: no trailing slash, no
/// empty or dot segments, no percent-encoding, and ids must be canonical
/// UUIDs. Anything else is denied.
pub fn agent_endpoint(method: &str, path: &str) -> Option<AgentEndpoint> {
    let rest = path
        .strip_prefix("/@warpgate/api/agent/")
        .or_else(|| path.strip_prefix("/_warpgate/api/agent/"))?;
    let mut segments = rest.split('/');
    let first = segments.next()?;
    let second = segments.next();
    let third = segments.next();
    if segments.next().is_some() {
        return None;
    }
    match (method, first, second, third) {
        ("GET", "whoami", None, None) => Some(AgentEndpoint::WhoAmI),
        ("GET", "targets", None, None) => Some(AgentEndpoint::ListTargets),
        ("GET", "ticket-requests", None, None) => Some(AgentEndpoint::ListRequests),
        ("POST", "ticket-requests", None, None) => Some(AgentEndpoint::CreateRequest),
        ("GET", "ticket-requests", Some(id), None) if is_canonical_uuid(id) => {
            Some(AgentEndpoint::GetRequest)
        }
        ("GET", "requestable-roles", None, None) => Some(AgentEndpoint::ListRequestableRoles),
        ("POST", "reports", None, None) => Some(AgentEndpoint::SubmitReport),
        ("GET", "reports", None, None) => Some(AgentEndpoint::ListReports),
        ("GET", "reports", Some(id), None) if is_canonical_uuid(id) => {
            Some(AgentEndpoint::GetReport)
        }
        _ => None,
    }
}

/// Longest report title, in characters. Titles are one line.
pub const MAX_REPORT_TITLE_CHARS: usize = 200;

/// Largest report body, in bytes of UTF-8.
pub const MAX_REPORT_BODY_BYTES: usize = 32 * 1024;

/// Largest report body once encoded as a JSON string (see
/// [`json_string_bytes`]). Control characters take up to six bytes there, so
/// a body within [`MAX_REPORT_BODY_BYTES`] can still be long on the wire;
/// with this second bound a whole report request (the body, a title of at
/// most 200 characters, the other short fields) stays well under the
/// gateway's 64 KiB request limit, so an accepted body is never refused with
/// 413 instead.
pub const MAX_REPORT_BODY_JSON_BYTES: usize = 48 * 1024;

/// The length of `s` encoded as a JSON string, without the quotes, the way
/// standard encoders write it (serde_json; Python's `json` with
/// `ensure_ascii=False`): `"` `\` and `\n` `\r` `\t` `\b` `\f` take two
/// bytes, other characters below U+0020 six (`\u00XX`), everything else its
/// UTF-8 length.
pub fn json_string_bytes(s: &str) -> usize {
    s.chars()
        .map(|c| match c {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        })
        .sum()
}

/// What a report is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReportKind {
    /// A routine check run on a schedule.
    PeriodicCheck,
    /// An investigation of a vulnerability.
    Vulnerability,
    /// A record of work the agent did.
    WorkLog,
}

impl ReportKind {
    pub const ALL: [Self; 3] = [Self::PeriodicCheck, Self::Vulnerability, Self::WorkLog];

    /// The name stored in the database and used in the API.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeriodicCheck => "periodic_check",
            Self::Vulnerability => "vulnerability",
            Self::WorkLog => "work_log",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| k.as_str() == s)
    }
}

/// How urgent a report is, lowest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ReportSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl ReportSeverity {
    pub const ALL: [Self; 5] = [
        Self::Info,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Critical,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| k.as_str() == s)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportRejection {
    /// The title is empty or only whitespace.
    TitleMissing,
    TitleTooLong,
    /// The title has a line break or another control character.
    TitleNotOneLine,
    BodyTooLarge,
    /// The body has a NUL character, which databases cannot store as text.
    BodyHasNul,
    /// The agent already has as many reports stored as allowed.
    AtCapacity,
}

/// The shape of a report as measured by [`measure_report`], kept to booleans
/// and integers so that [`check_report`] can be proved for all inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportShape {
    pub title_blank: bool,
    pub title_chars: usize,
    pub title_has_control: bool,
    pub body_bytes: usize,
    /// [`json_string_bytes`] of the body.
    pub body_json_bytes: usize,
    pub body_has_nul: bool,
    /// Reports this agent already has stored.
    pub stored: u64,
    /// The configured per-agent limit.
    pub max_stored: u64,
}

pub fn measure_report(title: &str, body: &str, stored: u64, max_stored: u64) -> ReportShape {
    ReportShape {
        title_blank: title.trim().is_empty(),
        title_chars: title.chars().count(),
        title_has_control: title.chars().any(char::is_control),
        body_bytes: body.len(),
        body_json_bytes: json_string_bytes(body),
        body_has_nul: body.contains('\0'),
        stored,
        max_stored,
    }
}

/// Whether a report may be stored. The first problem found is reported.
pub const fn check_report(shape: ReportShape) -> Result<(), ReportRejection> {
    if shape.title_blank {
        Err(ReportRejection::TitleMissing)
    } else if shape.title_chars > MAX_REPORT_TITLE_CHARS {
        Err(ReportRejection::TitleTooLong)
    } else if shape.title_has_control {
        Err(ReportRejection::TitleNotOneLine)
    } else if shape.body_bytes > MAX_REPORT_BODY_BYTES
        || shape.body_json_bytes > MAX_REPORT_BODY_JSON_BYTES
    {
        Err(ReportRejection::BodyTooLarge)
    } else if shape.body_has_nul {
        Err(ReportRejection::BodyHasNul)
    } else if shape.stored >= shape.max_stored {
        Err(ReportRejection::AtCapacity)
    } else {
        Ok(())
    }
}

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` with ASCII hex digits.
pub fn is_canonical_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Whether a credential may be used at `now`. Both are UTC unix nanoseconds.
/// The expiry instant itself is excluded. A credential without an expiry
/// stays usable until it is revoked.
pub const fn credential_is_current(expiry: Option<i128>, now: i128) -> bool {
    let Some(expiry) = expiry else {
        return true;
    };
    now < expiry
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryRejection {
    /// No expiry was given, but the operator set a maximum lifetime.
    Required,
    /// The expiry is not in the future.
    NotInFuture,
    /// The expiry is further away than the configured maximum lifetime.
    BeyondMaximum,
}

/// Checks the expiry an administrator asks for when creating a credential.
/// All values are UTC unix seconds; `max_lifetime` is in seconds. Without a
/// maximum (`agents.credential_max_lifetime` unset, the default) an expiry is
/// optional; with one it is required and capped.
pub const fn check_credential_expiry(
    now: i64,
    expiry: Option<i64>,
    max_lifetime: Option<u64>,
) -> Result<(), ExpiryRejection> {
    let Some(expiry) = expiry else {
        return if max_lifetime.is_some() {
            Err(ExpiryRejection::Required)
        } else {
            Ok(())
        };
    };
    if expiry <= now {
        return Err(ExpiryRejection::NotInFuture);
    }
    let Some(max_lifetime) = max_lifetime else {
        return Ok(());
    };
    // `expiry > now`, so the difference is positive and fits in u64.
    let lifetime = expiry.abs_diff(now);
    if lifetime > max_lifetime {
        return Err(ExpiryRejection::BeyondMaximum);
    }
    Ok(())
}

// Which roles an agent may request, and for how long, is decided with
// everyone else's in `crate::ticket_request_policy`: the same rules apply to
// people and agents.

/// `agent-` followed by 1-58 lowercase letters, digits or hyphens, starting
/// with a letter or digit. The narrow alphabet keeps agent names inert in
/// logs, chat notifications and SSH selectors.
pub fn is_valid_agent_username(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(AGENT_USERNAME_PREFIX) else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.len() <= 58
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Usernames with the agent prefix are reserved for agents, compared
/// case-insensitively like all usernames.
pub fn is_reserved_for_agents(name: &str) -> bool {
    name.as_bytes()
        .get(..AGENT_USERNAME_PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(AGENT_USERNAME_PREFIX.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5b";

    #[test]
    fn every_endpoint_is_reachable_through_both_prefixes() {
        for prefix in ["/@warpgate/api", "/_warpgate/api"] {
            for endpoint in AgentEndpoint::ALL {
                let (method, template) = endpoint.route();
                let path = format!("{prefix}{}", template.replace("{id}", ID));
                assert_eq!(agent_endpoint(method, &path), Some(endpoint), "{path}");
            }
        }
    }

    #[test]
    fn everything_else_is_denied() {
        let denied = [
            ("GET", "/@warpgate/api/agent/whoami/".to_string()),
            ("GET", "/@warpgate/api/agent//whoami".to_string()),
            ("GET", "/@warpgate/api/agent/./whoami".to_string()),
            ("GET", "/@warpgate/api/agent/%77hoami".to_string()),
            ("GET", "/@warpgate/api/agent/WHOAMI".to_string()),
            ("GET", "/@warpgate/api/agent".to_string()),
            ("GET", "/@warpgate/api/agent/".to_string()),
            ("POST", "/@warpgate/api/agent/whoami".to_string()),
            ("HEAD", "/@warpgate/api/agent/whoami".to_string()),
            ("OPTIONS", "/@warpgate/api/agent/whoami".to_string()),
            (
                "DELETE",
                format!("/@warpgate/api/agent/ticket-requests/{ID}"),
            ),
            ("PUT", format!("/@warpgate/api/agent/ticket-requests/{ID}")),
            (
                "GET",
                format!("/@warpgate/api/agent/ticket-requests/{ID}/activate"),
            ),
            // Approval grants a role; there is nothing to activate
            (
                "POST",
                format!("/@warpgate/api/agent/ticket-requests/{ID}/activate"),
            ),
            ("POST", "/@warpgate/api/agent/requestable-roles".to_string()),
            (
                "POST",
                format!("/@warpgate/api/agent/ticket-requests/{ID}/activate/"),
            ),
            (
                "POST",
                format!("/@warpgate/api/agent/ticket-requests/{ID}/activate/x"),
            ),
            (
                "GET",
                "/@warpgate/api/agent/ticket-requests/not-a-uuid".to_string(),
            ),
            ("GET", "/@warpgate/api/agent/ticket-requests/..".to_string()),
            ("GET", format!("/@warpgate/api/agent/ticket-requests/{ID}x")),
            ("GET", "/api/agent/whoami".to_string()),
            ("GET", "/@warpgate/admin/api/agent/whoami".to_string()),
            ("GET", "/@warpgate/api/ticket-requests".to_string()),
            ("POST", "/@warpgate/api/ticket-requests".to_string()),
            ("GET", "/@warpgate/api/info".to_string()),
            ("GET", "/@warpgate/admin/api/users".to_string()),
            ("GET", "/".to_string()),
            ("GET", "/@warpgate/api/agent/whoami?x".to_string()),
        ];
        for (method, path) in denied {
            assert_eq!(agent_endpoint(method, &path), None, "{method} {path}");
        }
    }

    #[test]
    fn report_routes_are_exact() {
        for (method, path) in [
            ("GET", "/@warpgate/api/agent/reports/".to_string()),
            ("PUT", "/@warpgate/api/agent/reports".to_string()),
            ("DELETE", format!("/@warpgate/api/agent/reports/{ID}")),
            ("POST", format!("/@warpgate/api/agent/reports/{ID}")),
            ("PUT", format!("/@warpgate/api/agent/reports/{ID}")),
            ("GET", "/@warpgate/api/agent/reports/not-a-uuid".to_string()),
            ("GET", format!("/@warpgate/api/agent/reports/{ID}/body")),
            ("GET", "/@warpgate/admin/api/agent-reports".to_string()),
        ] {
            assert_eq!(agent_endpoint(method, &path), None, "{method} {path}");
        }
    }

    #[test]
    fn json_lengths_match_serde_json() {
        let mut samples: Vec<String> = vec![
            String::new(),
            "plain text".into(),
            "quote \" backslash \\ slash /".into(),
            "\n\r\t\u{8}\u{c}".into(),
            "\u{0}\u{1}\u{1b}[31mred\u{1f}\u{7f}".into(),
            "日本語 é 😀 \u{2028}\u{2029}".into(),
        ];
        samples.push((0u32..0x80).filter_map(char::from_u32).collect());
        for s in samples {
            let encoded = serde_json::to_string(&s).unwrap();
            assert_eq!(json_string_bytes(&s), encoded.len() - 2, "{s:?}");
        }
    }

    #[test]
    fn report_names_round_trip() {
        for kind in ReportKind::ALL {
            assert_eq!(ReportKind::parse(kind.as_str()), Some(kind));
        }
        for severity in ReportSeverity::ALL {
            assert_eq!(ReportSeverity::parse(severity.as_str()), Some(severity));
        }
        assert_eq!(ReportKind::parse("Work_Log"), None);
        assert_eq!(ReportSeverity::parse("HIGH"), None);
        assert!(ReportSeverity::Critical > ReportSeverity::Info);
    }

    #[test]
    fn report_bounds() {
        let ok = |title: &str, body: &str| check_report(measure_report(title, body, 0, 10));
        assert_eq!(ok("disk usage", ""), Ok(()));
        assert_eq!(ok("t", &"x".repeat(MAX_REPORT_BODY_BYTES)), Ok(()));
        assert_eq!(ok(&"é".repeat(MAX_REPORT_TITLE_CHARS), "b"), Ok(()));
        assert_eq!(ok("", "b"), Err(ReportRejection::TitleMissing));
        assert_eq!(ok(" \t ", "b"), Err(ReportRejection::TitleMissing));
        assert_eq!(
            ok(&"a".repeat(MAX_REPORT_TITLE_CHARS + 1), "b"),
            Err(ReportRejection::TitleTooLong)
        );
        assert_eq!(ok("a\nb", "b"), Err(ReportRejection::TitleNotOneLine));
        assert_eq!(ok("a\u{1b}[2J", "b"), Err(ReportRejection::TitleNotOneLine));
        assert_eq!(
            ok("t", &"x".repeat(MAX_REPORT_BODY_BYTES + 1)),
            Err(ReportRejection::BodyTooLarge)
        );
        // Multi-byte characters count by bytes
        assert_eq!(
            ok("t", &"é".repeat(MAX_REPORT_BODY_BYTES / 2 + 1)),
            Err(ReportRejection::BodyTooLarge)
        );
        assert_eq!(ok("t", "a\0b"), Err(ReportRejection::BodyHasNul));
        // Within 32 KiB, but over 48 KiB as JSON: ANSI escapes take six bytes each
        let ansi = "\u{1b}[0m".repeat(MAX_REPORT_BODY_BYTES / 4);
        assert!(ansi.len() <= MAX_REPORT_BODY_BYTES);
        assert_eq!(ok("t", &ansi), Err(ReportRejection::BodyTooLarge));
        // At the JSON bound exactly
        let edge = "\u{1}".repeat(MAX_REPORT_BODY_JSON_BYTES / 6);
        assert_eq!(ok("t", &edge), Ok(()));
        assert_eq!(
            ok("t", &format!("{edge}\u{1}")),
            Err(ReportRejection::BodyTooLarge)
        );
        assert_eq!(ok("t", "line\n\tindented\r\n"), Ok(()));
        assert_eq!(
            check_report(measure_report("t", "b", 10, 10)),
            Err(ReportRejection::AtCapacity)
        );
        assert_eq!(
            check_report(measure_report("t", "b", 0, 0)),
            Err(ReportRejection::AtCapacity)
        );
        assert_eq!(check_report(measure_report("t", "b", 9, 10)), Ok(()));
    }

    #[test]
    fn uuid_shape() {
        assert!(is_canonical_uuid(ID));
        assert!(is_canonical_uuid(&ID.to_uppercase()));
        assert!(!is_canonical_uuid(&ID.replace('-', "")));
        assert!(!is_canonical_uuid(&format!("{{{ID}}}")));
        assert!(!is_canonical_uuid("0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5g"));
        assert!(!is_canonical_uuid("0f9a1c34-5b6d-4e7f-8a9b-0c1d2e3f4a5"));
        assert!(!is_canonical_uuid("0f9a1c34x5b6d-4e7f-8a9b-0c1d2e3f4a5b"));
    }

    #[test]
    fn credential_currency_excludes_the_expiry_instant() {
        assert!(credential_is_current(Some(10), 9));
        assert!(!credential_is_current(Some(10), 10));
        assert!(!credential_is_current(Some(10), 11));
        assert!(credential_is_current(None, i128::MAX));
    }

    #[test]
    fn credential_expiry_bounds() {
        let cap = Some(50);
        assert_eq!(
            check_credential_expiry(100, Some(100), cap),
            Err(ExpiryRejection::NotInFuture)
        );
        assert_eq!(
            check_credential_expiry(100, Some(99), cap),
            Err(ExpiryRejection::NotInFuture)
        );
        assert_eq!(check_credential_expiry(100, Some(101), cap), Ok(()));
        assert_eq!(check_credential_expiry(100, Some(150), cap), Ok(()));
        assert_eq!(
            check_credential_expiry(100, Some(151), cap),
            Err(ExpiryRejection::BeyondMaximum)
        );
        assert_eq!(
            check_credential_expiry(i64::MIN, Some(i64::MAX), Some(u64::MAX)),
            Ok(())
        );
        assert_eq!(
            check_credential_expiry(i64::MIN, Some(i64::MAX), Some(u64::MAX - 1)),
            Err(ExpiryRejection::BeyondMaximum)
        );
        // With a maximum set, an expiry is required
        assert_eq!(
            check_credential_expiry(100, None, cap),
            Err(ExpiryRejection::Required)
        );
    }

    #[test]
    fn credential_expiry_without_a_maximum() {
        assert_eq!(check_credential_expiry(100, None, None), Ok(()));
        assert_eq!(check_credential_expiry(100, Some(i64::MAX), None), Ok(()));
        assert_eq!(
            check_credential_expiry(100, Some(100), None),
            Err(ExpiryRejection::NotInFuture)
        );
    }

    #[test]
    fn agent_usernames() {
        for ok in [
            "agent-ci",
            "agent-0",
            "agent-backup-runner-2",
            &format!("agent-{}", "a".repeat(58)),
        ] {
            assert!(is_valid_agent_username(ok), "{ok}");
        }
        for bad in [
            "agent-",
            "agent--x",
            "agent-CI",
            "Agent-ci",
            "ci",
            "agent_ci",
            "agent-ci:target",
            "agent-ci#t",
            "agent-ci bot",
            "agent-ci\n",
            "agent-<b>",
            &format!("agent-{}", "a".repeat(59)),
        ] {
            assert!(!is_valid_agent_username(bad), "{bad:?}");
        }
        assert!(is_reserved_for_agents("agent-x"));
        assert!(is_reserved_for_agents("AGENT-x"));
        assert!(is_reserved_for_agents("agent-"));
        assert!(!is_reserved_for_agents("agent"));
        assert!(!is_reserved_for_agents("agentx"));
        assert!(!is_reserved_for_agents("alice"));
        assert!(!is_reserved_for_agents("ägent-x"));
    }
}
