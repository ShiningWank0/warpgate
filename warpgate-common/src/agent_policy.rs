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

/// At most this many unexpired credentials per agent: enough to rotate without
/// downtime, few enough that forgotten credentials do not accumulate.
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
    ActivateRequest,
}

impl AgentEndpoint {
    pub const ALL: [Self; 6] = [
        Self::WhoAmI,
        Self::ListTargets,
        Self::ListRequests,
        Self::CreateRequest,
        Self::GetRequest,
        Self::ActivateRequest,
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
            Self::ActivateRequest => ("POST", "/agent/ticket-requests/{id}/activate"),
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
        ("POST", "ticket-requests", Some(id), Some("activate")) if is_canonical_uuid(id) => {
            Some(AgentEndpoint::ActivateRequest)
        }
        _ => None,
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
/// The expiry instant itself is excluded.
pub const fn credential_is_current(expiry: i128, now: i128) -> bool {
    now < expiry
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryRejection {
    /// The expiry is not in the future.
    NotInFuture,
    /// The expiry is further away than the configured maximum lifetime.
    BeyondMaximum,
}

/// Checks the expiry an administrator asks for when creating a credential.
/// All values are UTC unix seconds; `max_lifetime` is in seconds.
pub const fn check_credential_expiry(
    now: i64,
    expiry: i64,
    max_lifetime: u64,
) -> Result<(), ExpiryRejection> {
    if expiry <= now {
        return Err(ExpiryRejection::NotInFuture);
    }
    // `expiry > now`, so the difference is positive and fits in u64.
    let lifetime = expiry.abs_diff(now);
    if lifetime > max_lifetime {
        return Err(ExpiryRejection::BeyondMaximum);
    }
    Ok(())
}

/// Inputs of the auto-approval decision for a self-service ticket request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutoApproval {
    pub permanent: bool,
    /// The requester holds a role granting the target.
    pub has_role_access: bool,
    /// Global `ticket_auto_approve_existing_access`.
    pub auto_approve_existing_access: bool,
    /// Per-target `ticket_require_approval`.
    pub target_requires_approval: bool,
    pub requester_is_agent: bool,
    /// `agents.auto_approve` in the configuration file.
    pub agents_auto_approve: bool,
}

/// Whether a request is approved without a human. For a human this is the
/// gateway's existing rule; an agent additionally needs the operator's
/// `agents.auto_approve` opt-in, so the rule is never wider for agents.
pub const fn may_auto_approve(a: AutoApproval) -> bool {
    let existing_rule = !a.permanent
        && a.has_role_access
        && a.auto_approve_existing_access
        && !a.target_requires_approval;
    existing_rule && (!a.requester_is_agent || a.agents_auto_approve)
}

/// Whether an agent may file a request at all. An agent's roles bound what it
/// can ever reach: unlike a human it cannot ask for a target outside them, and
/// it can never ask for permanent access.
pub const fn agent_may_request(has_role_access: bool, permanent: bool) -> bool {
    has_role_access && !permanent
}

/// `agent-` followed by 1-58 lowercase letters, digits or hyphens, starting
/// with a letter or digit. The narrow alphabet keeps agent names inert in
/// logs, chat notifications and SSH selectors.
pub fn is_valid_agent_username(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(AGENT_USERNAME_PREFIX) else {
        return false;
    };
    let bytes = rest.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 58
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Usernames with the agent prefix are reserved for agents, compared
/// case-insensitively like all usernames.
pub fn is_reserved_for_agents(name: &str) -> bool {
    name.len() >= AGENT_USERNAME_PREFIX.len()
        && name.as_bytes()[..AGENT_USERNAME_PREFIX.len()]
            .eq_ignore_ascii_case(AGENT_USERNAME_PREFIX.as_bytes())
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
        assert!(credential_is_current(10, 9));
        assert!(!credential_is_current(10, 10));
        assert!(!credential_is_current(10, 11));
    }

    #[test]
    fn credential_expiry_bounds() {
        assert_eq!(
            check_credential_expiry(100, 100, 50),
            Err(ExpiryRejection::NotInFuture)
        );
        assert_eq!(
            check_credential_expiry(100, 99, 50),
            Err(ExpiryRejection::NotInFuture)
        );
        assert_eq!(check_credential_expiry(100, 101, 50), Ok(()));
        assert_eq!(check_credential_expiry(100, 150, 50), Ok(()));
        assert_eq!(
            check_credential_expiry(100, 151, 50),
            Err(ExpiryRejection::BeyondMaximum)
        );
        assert_eq!(
            check_credential_expiry(i64::MIN, i64::MAX, u64::MAX),
            Ok(())
        );
        assert_eq!(
            check_credential_expiry(i64::MIN, i64::MAX, u64::MAX - 1),
            Err(ExpiryRejection::BeyondMaximum)
        );
    }

    #[test]
    fn auto_approval_is_never_wider_for_agents() {
        for bits in 0u8..64 {
            let bit = |n: u8| bits & (1 << n) != 0;
            let input = AutoApproval {
                permanent: bit(0),
                has_role_access: bit(1),
                auto_approve_existing_access: bit(2),
                target_requires_approval: bit(3),
                requester_is_agent: bit(4),
                agents_auto_approve: bit(5),
            };
            let as_human = may_auto_approve(AutoApproval {
                requester_is_agent: false,
                ..input
            });
            if may_auto_approve(input) {
                assert!(as_human, "{input:?}");
                assert!(!input.target_requires_approval && !input.permanent);
            }
            if input.requester_is_agent && !input.agents_auto_approve {
                assert!(!may_auto_approve(input), "{input:?}");
            }
            if !input.requester_is_agent {
                // Unchanged for humans
                assert_eq!(
                    may_auto_approve(input),
                    !input.permanent
                        && input.has_role_access
                        && input.auto_approve_existing_access
                        && !input.target_requires_approval
                );
            }
        }
    }

    #[test]
    fn agents_request_only_within_their_roles() {
        assert!(agent_may_request(true, false));
        assert!(!agent_may_request(false, false));
        assert!(!agent_may_request(true, true));
        assert!(!agent_may_request(false, true));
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
