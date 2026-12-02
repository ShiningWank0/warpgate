#[path = "../../warpgate-common/src/ticket_request_policy.rs"]
mod ticket_request_policy;

use ticket_request_policy::{
    Activation, PERMANENT_AS_TEMPORARY_SECONDS, RequestStatus, activation, activation_duration,
    auto_approves, may_request_ticket_for, requested_duration, resolved_duration,
};

fn any_status() -> RequestStatus {
    match kani::any::<u8>() % 3 {
        0 => RequestStatus::Pending,
        1 => RequestStatus::Approved,
        _ => RequestStatus::Denied,
    }
}

/// docs/ssh-short-lived-access.md: "Users without one of the target's roles
/// then do not see it among the requestable targets, and a request for it is
/// refused" / "Role holders can still request a ticket for it."
#[kani::proof]
fn only_role_holders_may_request_a_role_holders_only_target() {
    let show_all: bool = kani::any();
    let role_holders_only: bool = kani::any();
    let holds_role: bool = kani::any();
    let may = may_request_ticket_for(show_all, role_holders_only, holds_role);

    if role_holders_only && !holds_role {
        assert!(!may);
    }
    if holds_role {
        assert!(may);
    }
    // Without the option, the global setting decides for everyone else
    if !role_holders_only && !holds_role {
        assert_eq!(may, show_all);
    }
    kani::cover!(may && !holds_role, "a non-holder may request an open target");
    kani::cover!(!may && show_all, "a non-holder is refused although all targets are shown");
}

/// docs/ssh-short-lived-access.md: "A ticket for a target outside a user's
/// roles needs an administrator's approval." / combine with "Always require
/// admin approval" (`ticket_require_approval`) "so such a request is never
/// auto-approved".
#[kani::proof]
fn auto_approval_needs_access_and_no_approval_requirement() {
    let permanent: bool = kani::any();
    let holds_role: bool = kani::any();
    let enabled: bool = kani::any();
    let requires_approval: bool = kani::any();
    let auto = auto_approves(permanent, holds_role, enabled, requires_approval);

    if auto {
        assert!(holds_role);
        assert!(!requires_approval);
        assert!(!permanent);
        assert!(enabled);
    }
    kani::cover!(auto, "some request is auto-approved");
    kani::cover!(
        !auto && holds_role && enabled && !permanent,
        "a role holder still waits for an approval-only target"
    );
}

/// docs/ssh-short-lived-access.md: "A pending or denied request cannot be
/// activated." / "Temporary approval enables self-service activation of a
/// ticket." / the flow "hands the bearer credential to the signed-in user".
#[kani::proof]
fn only_the_requester_activates_an_approved_temporary_request_once() {
    let is_requester: bool = kani::any();
    let status = any_status();
    let permanent: bool = kani::any();
    let activated: bool = kani::any();
    let decision = activation(is_requester, status, permanent, activated);

    if decision == Activation::Allowed {
        assert!(is_requester);
        assert_eq!(status, RequestStatus::Approved);
        assert!(!permanent);
        assert!(!activated);
    }
    // Someone else's request looks the same whatever its state
    if !is_requester {
        assert_eq!(decision, Activation::NotFound);
    }
    kani::cover!(decision == Activation::Allowed, "an activation is allowed");
    kani::cover!(
        decision == Activation::AlreadyActivated,
        "a second activation is reported"
    );
}

/// docs/ssh-short-lived-access.md: "If a permanent request is approved as
/// temporary, its ticket is capped at five minutes as well as the configured
/// maxima." The maxima in force at activation cap every ticket.
#[kani::proof]
fn an_issued_ticket_never_outlives_its_caps() {
    let requested: Option<i64> = kani::any();
    let requested_permanent: bool = kani::any();
    let max_at_request: Option<i64> = kani::any();
    let max_at_activation: Option<i64> = kani::any();

    // The pending path: create, a reviewer approves as temporary, activate
    let Ok(at_request) = requested_duration(requested, requested_permanent, max_at_request) else {
        return;
    };
    let stored = resolved_duration(false, requested_permanent, at_request);
    let issued = activation_duration(stored, max_at_activation);

    if let (Some(lifetime), Some(max)) = (issued, max_at_activation) {
        assert!(lifetime <= max);
    }
    if requested_permanent {
        let Some(lifetime) = issued else {
            panic!("a permanent request approved as temporary has a finite lifetime")
        };
        assert!(lifetime <= PERMANENT_AS_TEMPORARY_SECONDS);
    }
    kani::cover!(
        requested_permanent && issued == Some(PERMANENT_AS_TEMPORARY_SECONDS),
        "the five-minute cap applies"
    );
    kani::cover!(
        matches!((stored, max_at_activation), (Some(s), Some(m)) if s > m),
        "a lowered maximum shortens an approved ticket"
    );
}

/// The auto-approved path mints the ticket with the lifetime checked at
/// request time, which never exceeds the maximum.
#[kani::proof]
fn a_requested_lifetime_never_exceeds_the_maximum() {
    let requested: Option<i64> = kani::any();
    let permanent: bool = kani::any();
    let max: Option<i64> = kani::any();

    if let Ok(Some(lifetime)) = requested_duration(requested, permanent, max) {
        if let Some(max) = max {
            assert!(lifetime <= max);
        }
        if requested == Some(lifetime) {
            assert!(lifetime >= 60);
        }
    }
    if permanent {
        assert_eq!(requested_duration(requested, permanent, max), Ok(None));
    }
    kani::cover!(
        matches!(requested_duration(requested, permanent, max), Ok(Some(_))),
        "some request has a finite lifetime"
    );
    kani::cover!(
        requested_duration(requested, permanent, max).is_err(),
        "some request is refused"
    );
}

/// A decision does not fall back to approving a permanent request as
/// temporary: approving it as permanent stores no lifetime.
#[kani::proof]
fn approving_as_permanent_stores_no_lifetime() {
    let requested_permanent: bool = kani::any();
    let requested: Option<i64> = kani::any();
    assert_eq!(resolved_duration(true, requested_permanent, requested), None);
    kani::cover!(requested.is_some(), "a requested lifetime is dropped");
}
