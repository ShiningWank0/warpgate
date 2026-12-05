#[path = "../../warpgate-common/src/ticket_request_policy.rs"]
mod ticket_request_policy;

use ticket_request_policy::{
    Activation, MIN_REQUESTED_SECONDS, PERMANENT_AS_TEMPORARY_SECONDS, RequestStatus, activation,
    activation_duration, auto_approves, auto_approves_request, default_duration,
    may_request_permanent, may_request_target, may_request_ticket_for, requested_duration,
    requests_open, resolved_duration,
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
    let eligible: bool = kani::any();
    let decision = activation(is_requester, status, permanent, activated, eligible);

    if decision == Activation::Allowed {
        assert!(is_requester);
        assert_eq!(status, RequestStatus::Approved);
        assert!(!permanent);
        assert!(!activated);
        assert!(eligible);
    }
    if decision == Activation::NoLongerEligible {
        assert!(is_requester && !eligible);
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
    kani::cover!(
        decision == Activation::NoLongerEligible,
        "an approval outlived the requester's eligibility"
    );
}

/// docs/ssh-short-lived-access.md: "If a permanent request is approved as
/// temporary, its ticket is capped at five minutes as well as the configured
/// maxima." The maxima in force at activation cap every ticket.
#[kani::proof]
fn an_issued_ticket_never_outlives_its_caps() {
    let requested: Option<i64> = kani::any();
    let requested_permanent: bool = kani::any();
    let default: Option<i64> = kani::any();
    let max_at_request: Option<i64> = kani::any();
    let max_at_activation: Option<i64> = kani::any();

    // The pending path: create, a reviewer approves as temporary, activate
    let Ok(at_request) =
        requested_duration(requested, requested_permanent, default, max_at_request)
    else {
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
/// request time, which never exceeds the maximum, whatever the default.
#[kani::proof]
fn a_requested_lifetime_never_exceeds_the_maximum() {
    let requested: Option<i64> = kani::any();
    let permanent: bool = kani::any();
    let default: Option<i64> = kani::any();
    let max: Option<i64> = kani::any();
    let result = requested_duration(requested, permanent, default, max);

    if let Ok(Some(lifetime)) = result {
        if let Some(max) = max {
            assert!(lifetime <= max);
        }
        if requested == Some(lifetime) {
            assert!(lifetime >= 60);
        }
    }
    if permanent {
        assert_eq!(result, Ok(None));
    }
    kani::cover!(matches!(result, Ok(Some(_))), "some request has a finite lifetime");
    kani::cover!(result.is_err(), "some request is refused");
}

/// The configured default applies only to a temporary request that names no
/// lifetime. It is capped by the maximum (global or the target's), is never
/// below the minimum unless the maximum is, and never turns a request into an
/// unlimited one. A lifetime the requester names is decided as without a
/// default.
#[kani::proof]
fn the_default_lifetime_is_capped_and_only_fills_a_missing_one() {
    let requested: Option<i64> = kani::any();
    let permanent: bool = kani::any();
    let default: Option<i64> = kani::any();
    let max: Option<i64> = kani::any();
    let result = requested_duration(requested, permanent, default, max);

    if requested.is_some() || permanent {
        assert_eq!(result, requested_duration(requested, permanent, None, max));
    }
    if let (None, false, Some(_)) = (requested, permanent, default) {
        let Ok(Some(lifetime)) = result else {
            panic!("a configured default gives a finite lifetime")
        };
        assert_eq!(Some(lifetime), default_duration(default, max));
        if let Some(max) = max {
            assert!(lifetime <= max);
            assert!(lifetime >= MIN_REQUESTED_SECONDS || lifetime == max);
        } else {
            assert!(lifetime >= MIN_REQUESTED_SECONDS);
        }
        if let (Some(default), Some(max)) = (default, max) {
            if default >= MIN_REQUESTED_SECONDS && default <= max {
                assert_eq!(lifetime, default);
            }
        }
    }
    if default.is_none() && requested.is_none() && !permanent {
        assert_eq!(result, Ok(max));
    }
    kani::cover!(
        matches!((requested, default, max), (None, Some(d), Some(m)) if d > m),
        "a default above the maximum is capped"
    );
    kani::cover!(
        requested.is_none() && !permanent && default.is_some() && result == Ok(default),
        "the default is used as configured"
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

/// docs/agent-accounts.md: an agent's request is approved automatically only
/// if the same request from a person would be, and never once the operator
/// turns `agents.auto_approve` off. For a person the rule is exactly the one
/// above.
#[kani::proof]
fn agent_auto_approval_is_never_wider_than_for_a_person() {
    let permanent: bool = kani::any();
    let holds_role: bool = kani::any();
    let enabled: bool = kani::any();
    let requires_approval: bool = kani::any();
    let is_agent: bool = kani::any();
    let opt_in: bool = kani::any();
    let auto = auto_approves_request(permanent, holds_role, enabled, requires_approval, is_agent, opt_in);
    let as_person = auto_approves(permanent, holds_role, enabled, requires_approval);

    if auto {
        assert!(as_person);
    }
    if is_agent && !opt_in {
        assert!(!auto);
    }
    if !is_agent {
        assert_eq!(auto, as_person);
    }
    kani::cover!(auto && is_agent, "an opted-in agent request is auto-approved");
    kani::cover!(!auto && is_agent && as_person, "an agent waits where a person would not");
}

/// docs/agent-accounts.md: an agent can request only targets its roles grant,
/// even when people may request any target, and never permanent access.
#[kani::proof]
fn agents_request_only_within_their_roles_and_never_permanently() {
    let show_all: bool = kani::any();
    let role_holders_only: bool = kani::any();
    let holds_role: bool = kani::any();
    let is_agent: bool = kani::any();
    let may = may_request_target(show_all, role_holders_only, holds_role, is_agent);

    if is_agent {
        assert_eq!(may, holds_role);
        assert!(!may_request_permanent(true));
    } else {
        assert_eq!(may, may_request_ticket_for(show_all, role_holders_only, holds_role));
        assert!(may_request_permanent(false));
    }
    // For the target choice, never wider for an agent
    if may_request_target(show_all, role_holders_only, holds_role, true) {
        assert!(may_request_target(show_all, role_holders_only, holds_role, false));
    }
    kani::cover!(!may && is_agent && show_all && !role_holders_only, "an agent is refused a target people may request");
}

/// An approved request is activated only while its requester could still ask
/// for the target: an agent whose role was removed after approval, or a person
/// once the target is limited to role holders they are not, is refused.
#[kani::proof]
fn activation_needs_the_eligibility_that_a_new_request_would() {
    let show_all: bool = kani::any();
    let role_holders_only: bool = kani::any();
    let holds_role: bool = kani::any();
    let is_agent: bool = kani::any();
    let eligible = may_request_target(show_all, role_holders_only, holds_role, is_agent);
    let decision = activation(true, RequestStatus::Approved, false, false, eligible);

    if decision == Activation::Allowed {
        if is_agent {
            assert!(holds_role);
        }
        if role_holders_only {
            assert!(holds_role);
        }
    }
    kani::cover!(
        is_agent && !holds_role && decision == Activation::NoLongerEligible,
        "an agent without its role is refused"
    );
}

/// docs/agent-accounts.md: the self-service switch decides a person's
/// requests exactly as before; it does not apply to an agent, whose requests
/// are bounded by its roles instead (see the properties above). This is the
/// one rule under which an agent may do what a person may not.
#[kani::proof]
fn the_self_service_switch_governs_people_only() {
    let enabled: bool = kani::any();
    let is_agent: bool = kani::any();
    let open = requests_open(enabled, is_agent);

    if !is_agent {
        assert_eq!(open, enabled);
    }
    if is_agent {
        assert!(open);
    }
    kani::cover!(open && is_agent && !enabled, "an agent requests with self-service off");
    kani::cover!(!open, "a person is refused with self-service off");
}
