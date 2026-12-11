#[path = "../../warpgate-common/src/ticket_request_policy.rs"]
#[allow(dead_code)]
mod ticket_request_policy;

use ticket_request_policy::{
    Assignment, DurationError, GrantRefusal, MIN_REQUESTED_SECONDS, RoleRequestRefusal,
    default_duration, grant_duration, granted_expiry, max_duration, may_approve_role,
    may_request_role, may_save_audit_retention, requested_duration, shown_maximum,
};

fn any_assignment() -> Assignment {
    match kani::any::<u8>() % 3 {
        0 => Assignment::Inactive,
        1 => Assignment::Standing,
        _ => Assignment::Until(kani::any()),
    }
}

/// A request is filed only with requests switched on, for a role an
/// administrator made requestable, by someone who meets its requirement and
/// does not hold it already.
#[kani::proof]
fn a_request_is_filed_only_when_every_condition_holds() {
    let enabled: bool = kani::any();
    let requestable: bool = kani::any();
    let eligible: bool = kani::any();
    let holds: bool = kani::any();
    let result = may_request_role(enabled, requestable, eligible, holds);
    if result.is_ok() {
        assert!(enabled && requestable && eligible && !holds);
    }
    if !enabled {
        assert_eq!(result, Err(RoleRequestRefusal::Disabled));
    }
    kani::cover!(result.is_ok());
}

/// Approval reads the same settings again: whatever stops a new request,
/// other than already holding the role, stops the approval.
#[kani::proof]
fn approval_needs_what_filing_needed() {
    let enabled: bool = kani::any();
    let requestable: bool = kani::any();
    let eligible: bool = kani::any();
    let approved = may_approve_role(enabled, requestable, eligible);
    assert_eq!(approved.is_ok(), enabled && requestable && eligible);
    kani::cover!(approved.is_ok());
}

/// The maximum is never above either configured maximum.
#[kani::proof]
fn the_maximum_is_the_tighter_one() {
    let role: Option<i64> = kani::any();
    let global: Option<i64> = kani::any();
    let max = max_duration(role, global);
    if let Some(role) = role {
        assert!(max.is_some_and(|max| max <= role));
    }
    if let Some(global) = global {
        assert!(max.is_some_and(|max| max <= global));
    }
    if role.is_none() && global.is_none() {
        assert!(max.is_none());
    }
}

/// A stored duration is always positive, at least the minimum when the
/// requester named it, and never above the maximum or the audit log
/// retention: a grant from a request always ends, and no request asks for
/// longer than it is kept. A named duration above either is refused as
/// above the maximum.
#[kani::proof]
fn a_stored_duration_is_positive_and_within_the_maximum() {
    let requested: Option<i64> = kani::any();
    let default: Option<i64> = kani::any();
    let max: Option<i64> = kani::any();
    let retention: i64 = kani::any();
    match requested_duration(requested, default, max, retention) {
        Ok(duration) => {
            assert!(duration > 0);
            assert!(duration <= retention);
            if let Some(max) = max {
                assert!(duration <= max);
            }
            if let Some(asked) = requested {
                assert!(duration == asked);
                assert!(asked >= MIN_REQUESTED_SECONDS);
            }
        }
        Err(DurationError::Missing) => {
            assert!(requested.is_none() && default.is_none() && max.is_none());
        }
        Err(_) => {}
    }
    if let Some(asked) = requested {
        if asked >= MIN_REQUESTED_SECONDS && asked > shown_maximum(max, retention) {
            assert!(
                requested_duration(requested, default, max, retention)
                    == Err(DurationError::AboveMaximum {
                        max: shown_maximum(max, retention)
                    })
            );
        }
    }
    kani::cover!(
        requested.is_none() && requested_duration(requested, default, max, retention).is_ok()
    );
}

/// The maximum shown to requesters is never above the audit log retention
/// or the configured maximum, and is the retention when none is configured.
#[kani::proof]
fn the_shown_maximum_is_within_the_retention() {
    let max: Option<i64> = kani::any();
    let retention: i64 = kani::any();
    let shown = shown_maximum(max, retention);
    assert!(shown <= retention);
    match max {
        Some(max) => assert!(shown <= max && (shown == max || shown == retention)),
        None => assert!(shown == retention),
    }
}

/// The default only fills a missing duration and is capped like one.
#[kani::proof]
fn the_default_is_capped() {
    let default: Option<i64> = kani::any();
    let max: Option<i64> = kani::any();
    match default_duration(default, max) {
        Some(duration) => {
            assert!(default.is_some());
            if let Some(max) = max {
                assert!(duration <= max);
            }
        }
        None => assert!(default.is_none()),
    }
}

/// The grant at approval never lasts longer than what was asked for, the
/// maximum in force then, or the time left before the audit log retention
/// deletes the request, and is never unlimited. With less than the minimum
/// left, and only then, it is refused for the retention.
#[kani::proof]
fn a_grant_never_exceeds_the_request_or_the_cap() {
    let stored: Option<i64> = kani::any();
    let max: Option<i64> = kani::any();
    let left: i64 = kani::any();
    let granted = grant_duration(stored, max, left);
    assert!(
        (granted == Err(GrantRefusal::RetentionTooClose)) == (left < MIN_REQUESTED_SECONDS)
    );
    match granted {
        Ok(duration) => {
            assert!(duration > 0);
            assert!(duration <= left);
            assert!(stored.is_some_and(|stored| duration <= stored));
            if let Some(max) = max {
                assert!(duration <= max);
            }
        }
        Err(GrantRefusal::NoTimeUnderMaximum) => {
            assert!(
                stored.is_none_or(|stored| stored <= 0 || max.is_some_and(|max| max <= 0))
            );
        }
        Err(GrantRefusal::RetentionTooClose) => {}
    }
    kani::cover!(granted.is_ok_and(|d| d == left && stored.is_some_and(|s| s > left)));
}

/// An approval never shortens a grant, never makes a standing grant
/// time-limited and never makes a time-limited one standing: what it writes
/// is the grant's own end, and only when that is later.
#[kani::proof]
fn an_approval_never_shortens_or_unbounds_a_grant() {
    let existing = any_assignment();
    let ends: i64 = kani::any();
    match granted_expiry(existing, ends) {
        Some(written) => {
            assert!(written == ends);
            match existing {
                Assignment::Inactive => {}
                Assignment::Standing => panic!("a standing grant was given an end"),
                Assignment::Until(until) => assert!(until < ends),
            }
        }
        None => match existing {
            Assignment::Inactive => panic!("an approval granted nothing"),
            Assignment::Standing => {}
            Assignment::Until(until) => assert!(until >= ends),
        },
    }
}

/// While approvals are in force, the audit log retention is never shortened
/// below the longest of them (from the filing to the end of the grant), so
/// that no grant outlasts the audit log of its request. A retention that is
/// not shorter than the one in force is always accepted.
#[kani::proof]
fn a_shortened_audit_retention_covers_every_grant_in_force() {
    let new: i64 = kani::any();
    let current: i64 = kani::any();
    let needed: Option<i64> = kani::any();
    let accepted = may_save_audit_retention(new, current, needed);
    if accepted && new < current {
        if let Some(needed) = needed {
            assert!(new >= needed);
        }
    }
    if new >= current {
        assert!(accepted);
    }
    if needed.is_none() {
        assert!(accepted);
    }
    kani::cover!(!accepted);
    kani::cover!(accepted && new < current && needed.is_some());
}
