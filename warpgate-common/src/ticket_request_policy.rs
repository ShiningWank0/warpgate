//! Ticket request decisions. A ticket request asks for a role the requester
//! does not hold, for a limited time. Approving it grants the role until the
//! time is up; nothing is handed out and nothing has to be activated. The
//! same rules apply to people and agents.
//!
//! Dependency-free so the Kani harness in `security/kani` can load this file
//! as is. The database work around these decisions lives in
//! `warpgate-core/src/ticket_requests.rs`.

/// The shortest grant a requester may ask for
pub const MIN_REQUESTED_SECONDS: i64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleRequestRefusal {
    /// Ticket requests are switched off (`ticket_self_service_enabled`)
    Disabled,
    /// No administrator made the role requestable (or it does not exist);
    /// the two are not told apart
    NotRequestable,
    /// The role may be requested only by holders of another role, which
    /// the requester does not hold
    NotEligible,
    /// The requester already holds the role; nobody needs a request inside
    /// their roles
    AlreadyHeld,
}

/// Whether a request for a role may be filed. `holds_required_role` is true
/// when the role names no role its requesters must hold
#[allow(clippy::fn_params_excessive_bools)]
pub const fn may_request_role(
    self_service_enabled: bool,
    requestable: bool,
    holds_required_role: bool,
    holds_role: bool,
) -> Result<(), RoleRequestRefusal> {
    if !self_service_enabled {
        return Err(RoleRequestRefusal::Disabled);
    }
    if !requestable {
        return Err(RoleRequestRefusal::NotRequestable);
    }
    if !holds_required_role {
        return Err(RoleRequestRefusal::NotEligible);
    }
    if holds_role {
        return Err(RoleRequestRefusal::AlreadyHeld);
    }
    Ok(())
}

/// Whether a pending request may still be approved: the same settings as
/// when it was filed, read again at approval. Whether the requester has
/// gained the role in the meantime does not matter (see [`granted_expiry`]).
pub const fn may_approve_role(
    self_service_enabled: bool,
    requestable: bool,
    holds_required_role: bool,
) -> Result<(), RoleRequestRefusal> {
    may_request_role(
        self_service_enabled,
        requestable,
        holds_required_role,
        false,
    )
}

/// The longest grant for a role: the smaller of the role's own maximum and
/// the global one, whichever are set
pub const fn max_duration(role_max: Option<i64>, global_max: Option<i64>) -> Option<i64> {
    match (role_max, global_max) {
        (Some(role), Some(global)) => Some(if role < global { role } else { global }),
        (Some(role), None) => Some(role),
        (None, global) => global,
    }
}

/// The longest duration a requester may ask for: the configured maximum,
/// never longer than the audit log retention (seconds), after which the
/// request itself is deleted
pub const fn shown_maximum(max: Option<i64>, retention: i64) -> i64 {
    match max {
        Some(max) if max < retention => max,
        _ => retention,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurationError {
    NotPositive,
    BelowMinimum,
    AboveMaximum {
        max: i64,
    },
    /// No duration was asked for and none is configured: a grant always ends
    Missing,
}

/// The duration given to a request that names none: the configured default,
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

/// The duration stored with a new request. A request that names none gets
/// [`default_duration`], or the maximum when no default is set; with neither
/// it is refused, since a grant from a request always ends. The audit log
/// retention (seconds) caps it like a maximum ([`shown_maximum`]) but never
/// fills in a duration
pub const fn requested_duration(
    requested: Option<i64>,
    default: Option<i64>,
    max: Option<i64>,
    retention: i64,
) -> Result<i64, DurationError> {
    let configured = max.is_some();
    let max = Some(shown_maximum(max, retention));
    let duration = match requested {
        Some(duration) => {
            if duration <= 0 {
                return Err(DurationError::NotPositive);
            }
            if duration < MIN_REQUESTED_SECONDS {
                return Err(DurationError::BelowMinimum);
            }
            // No let chain: Kani compiles this file as Rust 2021
            match max {
                Some(max) if duration > max => return Err(DurationError::AboveMaximum { max }),
                _ => duration,
            }
        }
        None => match default_duration(default, max) {
            Some(duration) => duration,
            None => match max {
                Some(max) if configured => max,
                _ => return Err(DurationError::Missing),
            },
        },
    };
    if duration < 1 {
        // Only a maximum configured at zero or below gets here
        return Err(DurationError::NotPositive);
    }
    Ok(duration)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantRefusal {
    /// Nothing positive is left under the maximum in force
    NoTimeUnderMaximum,
    /// Less than [`MIN_REQUESTED_SECONDS`] is left before the audit log
    /// retention deletes the request
    RetentionTooClose,
}

/// How long the grant lasts when the request is approved: the stored
/// duration, capped again by the maximum in force at approval and by
/// `left`, the seconds until the audit log retention deletes the request,
/// so that the grant ends no later than that
pub const fn grant_duration(
    stored: Option<i64>,
    max: Option<i64>,
    left: i64,
) -> Result<i64, GrantRefusal> {
    if left < MIN_REQUESTED_SECONDS {
        return Err(GrantRefusal::RetentionTooClose);
    }
    let duration = match (stored, max) {
        (Some(duration), Some(max)) => {
            if duration < max {
                duration
            } else {
                max
            }
        }
        (Some(duration), None) => duration,
        (None, _) => return Err(GrantRefusal::NoTimeUnderMaximum),
    };
    let duration = if duration < left { duration } else { left };
    if duration > 0 {
        Ok(duration)
    } else {
        Err(GrantRefusal::NoTimeUnderMaximum)
    }
}

/// The requester's assignment of the role when a request is approved
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Assignment {
    /// None, or one that is revoked or expired
    Inactive,
    /// Active with no expiry: granted by settings
    Standing,
    /// Active until this time (seconds)
    Until(i64),
}

/// The expiry to write on the requester's assignment when a request is
/// approved with a grant ending at `grant_ends`, or `None` to leave the
/// assignment as it is. An approval never shortens a grant and never turns
/// a time-limited one into a standing one
pub const fn granted_expiry(existing: Assignment, grant_ends: i64) -> Option<i64> {
    match existing {
        Assignment::Inactive => Some(grant_ends),
        Assignment::Standing => None,
        Assignment::Until(until) => {
            if until < grant_ends {
                Some(grant_ends)
            } else {
                None
            }
        }
    }
}

/// Whether an administrator may save `new` as the audit log retention
/// (seconds) while `current` is in force. `needed` is the longest time from
/// the filing of a request to the end of its grant over the approvals in
/// force, `None` with none: a shorter retention would delete the audit log
/// of a grant before it ends. A retention that is not shorter than the one
/// in force is always accepted, even below `needed`
pub const fn may_save_audit_retention(new: i64, current: i64, needed: Option<i64>) -> bool {
    match needed {
        Some(needed) if new < needed => new >= current,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A retention longer than any duration these tests ask for
    const YEAR: i64 = 365 * 86400;

    #[test]
    fn filing_a_request() {
        assert_eq!(may_request_role(true, true, true, false), Ok(()));
        assert_eq!(
            may_request_role(false, true, true, false),
            Err(RoleRequestRefusal::Disabled)
        );
        assert_eq!(
            may_request_role(true, false, true, false),
            Err(RoleRequestRefusal::NotRequestable)
        );
        assert_eq!(
            may_request_role(true, true, false, false),
            Err(RoleRequestRefusal::NotEligible)
        );
        assert_eq!(
            may_request_role(true, true, true, true),
            Err(RoleRequestRefusal::AlreadyHeld)
        );
        assert_eq!(may_approve_role(true, true, true), Ok(()));
        assert!(may_approve_role(true, false, true).is_err());
    }

    #[test]
    fn maximum() {
        assert_eq!(max_duration(None, None), None);
        assert_eq!(max_duration(Some(600), None), Some(600));
        assert_eq!(max_duration(None, Some(600)), Some(600));
        assert_eq!(max_duration(Some(600), Some(300)), Some(300));
        assert_eq!(max_duration(Some(300), Some(600)), Some(300));
    }

    #[test]
    fn requested_durations() {
        assert_eq!(requested_duration(Some(600), None, None, YEAR), Ok(600));
        assert_eq!(
            requested_duration(Some(600), None, Some(600), YEAR),
            Ok(600)
        );
        assert_eq!(
            requested_duration(Some(601), None, Some(600), YEAR),
            Err(DurationError::AboveMaximum { max: 600 })
        );
        assert_eq!(
            requested_duration(Some(59), None, None, YEAR),
            Err(DurationError::BelowMinimum)
        );
        assert_eq!(
            requested_duration(Some(0), None, None, YEAR),
            Err(DurationError::NotPositive)
        );
        assert_eq!(
            requested_duration(None, Some(900), Some(600), YEAR),
            Ok(600)
        );
        assert_eq!(requested_duration(None, Some(10), None, YEAR), Ok(60));
        assert_eq!(requested_duration(None, None, Some(3600), YEAR), Ok(3600));
        assert_eq!(
            requested_duration(None, None, None, YEAR),
            Err(DurationError::Missing)
        );
        assert_eq!(
            requested_duration(None, None, Some(0), YEAR),
            Err(DurationError::NotPositive)
        );
    }

    #[test]
    fn the_retention_caps_but_never_fills() {
        assert_eq!(shown_maximum(None, 3600), 3600);
        assert_eq!(shown_maximum(Some(600), 3600), 600);
        assert_eq!(shown_maximum(Some(3600), 3600), 3600);
        assert_eq!(shown_maximum(Some(7200), 3600), 3600);

        assert_eq!(requested_duration(Some(3600), None, None, 3600), Ok(3600));
        assert_eq!(
            requested_duration(Some(3601), None, None, 3600),
            Err(DurationError::AboveMaximum { max: 3600 })
        );
        assert_eq!(
            requested_duration(Some(3601), None, Some(7200), 3600),
            Err(DurationError::AboveMaximum { max: 3600 })
        );
        assert_eq!(
            requested_duration(Some(601), None, Some(600), 3600),
            Err(DurationError::AboveMaximum { max: 600 })
        );
        assert_eq!(requested_duration(None, Some(7200), None, 3600), Ok(3600));
        assert_eq!(requested_duration(None, None, Some(7200), 3600), Ok(3600));
        // With no default and no configured maximum, nothing is filled in
        assert_eq!(
            requested_duration(None, None, None, 3600),
            Err(DurationError::Missing)
        );
    }

    #[test]
    fn default_durations() {
        assert_eq!(default_duration(None, Some(600)), None);
        assert_eq!(default_duration(Some(30), None), Some(60));
        assert_eq!(default_duration(Some(900), Some(600)), Some(600));
    }

    #[test]
    fn grant_durations() {
        assert_eq!(grant_duration(Some(600), None, YEAR), Ok(600));
        assert_eq!(grant_duration(Some(600), Some(300), YEAR), Ok(300));
        assert_eq!(grant_duration(Some(300), Some(600), YEAR), Ok(300));
        assert_eq!(
            grant_duration(None, Some(600), YEAR),
            Err(GrantRefusal::NoTimeUnderMaximum)
        );
        assert_eq!(
            grant_duration(Some(600), Some(0), YEAR),
            Err(GrantRefusal::NoTimeUnderMaximum)
        );
    }

    #[test]
    fn a_grant_ends_before_the_retention_deletes_its_request() {
        assert_eq!(grant_duration(Some(600), None, 900), Ok(600));
        assert_eq!(grant_duration(Some(600), None, 600), Ok(600));
        assert_eq!(grant_duration(Some(600), None, 300), Ok(300));
        assert_eq!(grant_duration(Some(600), Some(200), 300), Ok(200));
        assert_eq!(grant_duration(Some(600), None, 60), Ok(60));
        assert_eq!(
            grant_duration(Some(600), None, 59),
            Err(GrantRefusal::RetentionTooClose)
        );
        assert_eq!(
            grant_duration(Some(600), None, -5),
            Err(GrantRefusal::RetentionTooClose)
        );
    }

    #[test]
    fn granted_expiries() {
        assert_eq!(granted_expiry(Assignment::Inactive, 100), Some(100));
        assert_eq!(granted_expiry(Assignment::Standing, 100), None);
        assert_eq!(granted_expiry(Assignment::Until(50), 100), Some(100));
        assert_eq!(granted_expiry(Assignment::Until(100), 100), None);
        assert_eq!(granted_expiry(Assignment::Until(150), 100), None);
    }

    #[test]
    fn a_shorter_audit_retention_keeps_the_grants_in_force_logged() {
        // No approval in force: anything
        assert!(may_save_audit_retention(86400, YEAR, None));
        // Shorter, at or above the needed retention
        assert!(may_save_audit_retention(7 * 86400, YEAR, Some(7 * 86400)));
        assert!(may_save_audit_retention(8 * 86400, YEAR, Some(7 * 86400)));
        // Shorter and below it
        assert!(!may_save_audit_retention(
            7 * 86400 - 1,
            YEAR,
            Some(7 * 86400)
        ));
        // Not shorter: always, even below the needed retention
        assert!(may_save_audit_retention(86400, 86400, Some(7 * 86400)));
        assert!(may_save_audit_retention(2 * 86400, 86400, Some(7 * 86400)));
    }
}
