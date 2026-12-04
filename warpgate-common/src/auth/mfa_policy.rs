//! The decisions of `MfaEnforcementPolicy` (`policy.rs`) over booleans, so
//! that the Kani harness `security/kani/mfa_policy.rs` checks them for every
//! combination. This file uses only `core`.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct MissingMfaFactors {
    pub(super) required: bool,
    pub(super) primary: bool,
}

pub(super) const fn missing_mfa_factors(
    required_verified: bool,
    requires_totp: bool,
    primary_verified: bool,
) -> MissingMfaFactors {
    MissingMfaFactors {
        required: !required_verified,
        primary: requires_totp && !primary_verified,
    }
}

/// What the MFA policy answers for one protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MfaDecision {
    /// Nothing is missing for MFA: the account policy decides.
    Inner,
    /// Ask for more: the required factor (`factor`) and/or a factor other
    /// than TOTP (`separate`, taken from the factors the protocol and the
    /// user support), on top of what the account policy still needs.
    Need { factor: bool, separate: bool },
    /// A factor other than TOTP is required, but neither the account policy
    /// nor the protocol and the user offer one: the login can never succeed.
    Refuse,
}

/// `inner_offers_separate`: what the account policy still needs includes a
/// factor other than TOTP. `separate_available`: the protocol and the user
/// support a factor other than TOTP.
pub(super) const fn mfa_decision(
    missing: MissingMfaFactors,
    inner_offers_separate: bool,
    separate_available: bool,
) -> MfaDecision {
    if !missing.required && !missing.primary {
        return MfaDecision::Inner;
    }
    let separate = missing.primary && !inner_offers_separate;
    if separate && !separate_available {
        return MfaDecision::Refuse;
    }
    MfaDecision::Need {
        factor: missing.required,
        separate,
    }
}
