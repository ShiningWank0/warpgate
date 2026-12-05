//! Self-service ticket request decisions.
//!
//! Dependency-free so the Kani harness in `security/kani` can load this file
//! as is. The database work around these decisions lives in
//! `warpgate-core/src/ticket_requests.rs`.

/// Lifetime in seconds of a ticket from a permanent request that a reviewer
/// approved as temporary. Activation still applies the configured maxima.
pub const PERMANENT_AS_TEMPORARY_SECONDS: i64 = 300;

/// The shortest lifetime a requester may ask for
pub const MIN_REQUESTED_SECONDS: i64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestStatus {
    Pending,
    Approved,
    Denied,
}

/// Whether a user may see a target among the requestable targets and request
/// a ticket for it. Role holders always may. Everyone else only when the
/// global setting shows all targets and the target is not limited to role
/// holders. `ticket_requests_disabled` is checked separately.
pub const fn may_request_ticket_for(
    show_all_targets: bool,
    role_holders_only: bool,
    holds_role: bool,
) -> bool {
    holds_role || (show_all_targets && !role_holders_only)
}

/// Whether a new request is approved at once instead of waiting for an
/// administrator
pub const fn auto_approves(
    permanent: bool,
    holds_role: bool,
    auto_approve_existing_access: bool,
    target_requires_approval: bool,
) -> bool {
    !permanent && holds_role && auto_approve_existing_access && !target_requires_approval
}

/// Whether this requester may request a ticket for the target: the rule
/// above, and for an agent account additionally only within its own roles,
/// whatever the visibility setting. Never wider for an agent than for a
/// person.
pub const fn may_request_target(
    show_all_targets: bool,
    role_holders_only: bool,
    holds_role: bool,
    requester_is_agent: bool,
) -> bool {
    may_request_ticket_for(show_all_targets, role_holders_only, holds_role)
        && (!requester_is_agent || holds_role)
}

/// Whether this requester may ask for permanent access. Agents may not.
pub const fn may_request_permanent(requester_is_agent: bool) -> bool {
    !requester_is_agent
}

/// Whether this requester's new request is approved at once: the rule above,
/// and for an agent additionally only with the operator's `agents.auto_approve`
/// opt-in. Never wider for an agent than for a person.
pub const fn auto_approves_request(
    permanent: bool,
    holds_role: bool,
    auto_approve_existing_access: bool,
    target_requires_approval: bool,
    requester_is_agent: bool,
    agents_auto_approve: bool,
) -> bool {
    auto_approves(
        permanent,
        holds_role,
        auto_approve_existing_access,
        target_requires_approval,
    ) && (!requester_is_agent || agents_auto_approve)
}

/// Whether this requester may ask for a ticket that grants named operations
/// beyond the target's own allowed set (a bundle, or one operation). Only on a
/// target the requester can already use through one of its roles, and only
/// when the target has named operations: elevation raises what a usable
/// target permits, it never opens a target.
pub const fn may_request_elevation(holds_role: bool, target_has_operations: bool) -> bool {
    holds_role && target_has_operations
}

/// Whether a new request is approved at once: [`auto_approves_request`], and
/// never when it asks for a grant beyond the target's own set. Such a request
/// always waits for a human.
pub const fn auto_approves_with_grant(
    permanent: bool,
    holds_role: bool,
    auto_approve_existing_access: bool,
    target_requires_approval: bool,
    requester_is_agent: bool,
    agents_auto_approve: bool,
    elevated: bool,
) -> bool {
    !elevated
        && auto_approves_request(
            permanent,
            holds_role,
            auto_approve_existing_access,
            target_requires_approval,
            requester_is_agent,
            agents_auto_approve,
        )
}

/// The longest lifetime for a request: the ticket maximum `max`, and for a
/// request with a grant also the grant's own limit (the bundle's
/// `max-duration`, capped by the target's `max_elevation_seconds`)
pub const fn grant_cap(max: Option<i64>, grant_max: Option<i64>) -> Option<i64> {
    match (max, grant_max) {
        (Some(max), Some(grant)) => Some(if grant < max { grant } else { max }),
        (None, grant) => grant,
        (max, None) => max,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurationError {
    NotPositive,
    BelowMinimum,
    AboveMaximum { max: i64 },
}

/// The lifetime given to a request that names none: the configured default,
/// raised to the minimum and capped by `max`. `None` when no default is set.
pub const fn default_duration(default: Option<i64>, max: Option<i64>) -> Option<i64> {
    match default {
        None => None,
        Some(duration) => {
            let duration = if duration < MIN_REQUESTED_SECONDS {
                MIN_REQUESTED_SECONDS
            } else {
                duration
            };
            match max {
                Some(max) if duration > max => Some(max),
                _ => Some(duration),
            }
        }
    }
}

/// The lifetime stored with a new request, and minted at once when it is
/// auto-approved. `max` is the target's maximum, or else the global one. A
/// request that names no lifetime gets [`default_duration`], or the maximum
/// when no default is set. A permanent request stores none; its requested
/// lifetime is ignored
pub const fn requested_duration(
    requested: Option<i64>,
    permanent: bool,
    default: Option<i64>,
    max: Option<i64>,
) -> Result<Option<i64>, DurationError> {
    if permanent {
        return Ok(None);
    }
    match requested {
        Some(duration) => {
            if duration <= 0 {
                return Err(DurationError::NotPositive);
            }
            if duration < MIN_REQUESTED_SECONDS {
                return Err(DurationError::BelowMinimum);
            }
            // No let chain: Kani compiles this file as Rust 2021
            match max {
                Some(max) if duration > max => Err(DurationError::AboveMaximum { max }),
                _ => Ok(Some(duration)),
            }
        }
        None => match default_duration(default, max) {
            Some(duration) => Ok(Some(duration)),
            None => Ok(max),
        },
    }
}

/// The lifetime stored with a request when a reviewer decides it.
/// `approve_permanent` is the type the reviewer chose, `requested_permanent`
/// the type the request had until then
pub const fn resolved_duration(
    approve_permanent: bool,
    requested_permanent: bool,
    requested: Option<i64>,
) -> Option<i64> {
    if approve_permanent {
        None
    } else if requested_permanent {
        Some(PERMANENT_AS_TEMPORARY_SECONDS)
    } else {
        requested
    }
}

/// The lifetime of the ticket minted on activation: the stored lifetime,
/// capped again by the maximum in force at activation time
pub const fn activation_duration(stored: Option<i64>, max: Option<i64>) -> Option<i64> {
    match (stored, max) {
        (Some(duration), Some(max)) => Some(if duration < max { duration } else { max }),
        (Some(duration), None) => Some(duration),
        (None, max) => max,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activation {
    Allowed,
    /// Also the answer for someone else's request, so its existence is not
    /// revealed
    NotFound,
    AlreadyActivated,
    /// The requester may no longer request this target (a role was removed,
    /// the target was limited to role holders, ...): an approval is not a
    /// standing grant, and is used only while it could still be asked for.
    NoLongerEligible,
}

/// Whether the caller may turn a request into a ticket. `still_eligible` is
/// [`may_request_target`] evaluated again at activation, from the target's
/// current settings and the requester's current roles.
pub const fn activation(
    caller_is_requester: bool,
    status: RequestStatus,
    permanent: bool,
    already_activated: bool,
    still_eligible: bool,
) -> Activation {
    if !caller_is_requester || permanent || !matches!(status, RequestStatus::Approved) {
        return Activation::NotFound;
    }
    if already_activated {
        return Activation::AlreadyActivated;
    }
    if !still_eligible {
        return Activation::NoLongerEligible;
    }
    Activation::Allowed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requestable_targets() {
        assert!(may_request_ticket_for(false, false, true));
        assert!(may_request_ticket_for(true, true, true));
        assert!(may_request_ticket_for(true, false, false));
        assert!(!may_request_ticket_for(true, true, false));
        assert!(!may_request_ticket_for(false, false, false));
    }

    #[test]
    fn auto_approval() {
        assert!(auto_approves(false, true, true, false));
        assert!(!auto_approves(true, true, true, false));
        assert!(!auto_approves(false, false, true, false));
        assert!(!auto_approves(false, true, false, false));
        assert!(!auto_approves(false, true, true, true));
    }

    #[test]
    fn agents_are_never_wider_than_people() {
        for bits in 0u8..64 {
            let bit = |n: u8| bits & (1 << n) != 0;
            let (permanent, holds_role, enabled, requires, show_all, holders_only) =
                (bit(0), bit(1), bit(2), bit(3), bit(4), bit(5));
            for opt_in in [false, true] {
                let as_agent =
                    auto_approves_request(permanent, holds_role, enabled, requires, true, opt_in);
                let as_person =
                    auto_approves_request(permanent, holds_role, enabled, requires, false, opt_in);
                assert_eq!(
                    as_person,
                    auto_approves(permanent, holds_role, enabled, requires)
                );
                assert!(!as_agent || as_person);
                assert!(opt_in || !as_agent);
            }
            let agent = may_request_target(show_all, holders_only, holds_role, true);
            let person = may_request_target(show_all, holders_only, holds_role, false);
            assert_eq!(
                person,
                may_request_ticket_for(show_all, holders_only, holds_role)
            );
            assert_eq!(agent, holds_role);
        }
        assert!(may_request_permanent(false));
        assert!(!may_request_permanent(true));
    }

    #[test]
    fn grants_wait_for_a_human() {
        for bits in 0u8..64 {
            let bit = |n: u8| bits & (1 << n) != 0;
            let args = (bit(0), bit(1), bit(2), bit(3), bit(4), bit(5));
            assert!(!auto_approves_with_grant(
                args.0, args.1, args.2, args.3, args.4, args.5, true
            ));
            assert_eq!(
                auto_approves_with_grant(args.0, args.1, args.2, args.3, args.4, args.5, false),
                auto_approves_request(args.0, args.1, args.2, args.3, args.4, args.5)
            );
        }
        assert!(may_request_elevation(true, true));
        assert!(!may_request_elevation(false, true));
        assert!(!may_request_elevation(true, false));
        assert_eq!(grant_cap(Some(600), Some(1800)), Some(600));
        assert_eq!(grant_cap(Some(3600), Some(1800)), Some(1800));
        assert_eq!(grant_cap(None, Some(1800)), Some(1800));
        assert_eq!(grant_cap(Some(60), None), Some(60));
    }

    #[test]
    fn requested_durations() {
        assert_eq!(
            requested_duration(Some(300), false, None, Some(600)),
            Ok(Some(300))
        );
        assert_eq!(
            requested_duration(None, false, None, Some(600)),
            Ok(Some(600))
        );
        assert_eq!(requested_duration(None, false, None, None), Ok(None));
        assert_eq!(
            requested_duration(Some(9000), true, None, Some(600)),
            Ok(None)
        );
        assert_eq!(
            requested_duration(Some(0), false, None, None),
            Err(DurationError::NotPositive)
        );
        assert_eq!(
            requested_duration(Some(59), false, None, None),
            Err(DurationError::BelowMinimum)
        );
        assert_eq!(
            requested_duration(Some(601), false, None, Some(600)),
            Err(DurationError::AboveMaximum { max: 600 })
        );
    }

    #[test]
    fn default_durations() {
        assert_eq!(default_duration(None, Some(600)), None);
        assert_eq!(default_duration(Some(300), None), Some(300));
        assert_eq!(default_duration(Some(300), Some(600)), Some(300));
        assert_eq!(default_duration(Some(900), Some(600)), Some(600));
        assert_eq!(default_duration(Some(10), None), Some(60));
        // A maximum below the minimum still caps
        assert_eq!(default_duration(Some(10), Some(30)), Some(30));

        // Applied only when the request names no lifetime
        assert_eq!(
            requested_duration(None, false, Some(300), Some(600)),
            Ok(Some(300))
        );
        assert_eq!(
            requested_duration(None, false, Some(28800), Some(3600)),
            Ok(Some(3600))
        );
        assert_eq!(
            requested_duration(None, false, Some(300), None),
            Ok(Some(300))
        );
        assert_eq!(
            requested_duration(Some(120), false, Some(300), Some(600)),
            Ok(Some(120))
        );
        assert_eq!(
            requested_duration(Some(601), false, Some(300), Some(600)),
            Err(DurationError::AboveMaximum { max: 600 })
        );
        assert_eq!(requested_duration(None, true, Some(300), None), Ok(None));
    }

    #[test]
    fn resolved_and_activated_durations() {
        assert_eq!(resolved_duration(true, false, Some(600)), None);
        assert_eq!(resolved_duration(false, true, None), Some(300));
        assert_eq!(resolved_duration(false, false, Some(600)), Some(600));
        assert_eq!(activation_duration(Some(600), Some(300)), Some(300));
        assert_eq!(activation_duration(Some(200), Some(300)), Some(200));
        assert_eq!(activation_duration(Some(200), None), Some(200));
        assert_eq!(activation_duration(None, Some(300)), Some(300));
        assert_eq!(activation_duration(None, None), None);
    }

    #[test]
    fn activations() {
        use RequestStatus::*;
        assert_eq!(
            activation(true, Approved, false, false, true),
            Activation::Allowed
        );
        assert_eq!(
            activation(true, Approved, false, true, true),
            Activation::AlreadyActivated
        );
        assert_eq!(
            activation(false, Approved, false, false, true),
            Activation::NotFound
        );
        assert_eq!(
            activation(true, Approved, true, false, true),
            Activation::NotFound
        );
        assert_eq!(
            activation(true, Pending, false, false, true),
            Activation::NotFound
        );
        assert_eq!(
            activation(true, Denied, false, false, true),
            Activation::NotFound
        );
        assert_eq!(
            activation(true, Approved, false, false, false),
            Activation::NoLongerEligible
        );
        // Not revealed for someone else's request
        assert_eq!(
            activation(false, Approved, false, false, false),
            Activation::NotFound
        );
        // Someone else's activated request is still not found
        assert_eq!(
            activation(false, Approved, false, true, true),
            Activation::NotFound
        );
    }
}
