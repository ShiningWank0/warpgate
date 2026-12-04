#[path = "../../warpgate-common/src/auth/mfa_policy.rs"]
mod mfa_policy;

use mfa_policy::{MfaDecision, mfa_decision, missing_mfa_factors};

#[kani::proof]
fn enforced_totp_requires_a_separately_verified_primary() {
    let totp_verified: bool = kani::any();
    let primary_verified: bool = kani::any();
    let missing = missing_mfa_factors(totp_verified, true, primary_verified);

    assert_eq!(
        !missing.required && !missing.primary,
        totp_verified && primary_verified
    );
    assert_eq!(missing.required, !totp_verified);
    assert_eq!(missing.primary, !primary_verified);
}

#[kani::proof]
fn verified_browser_approval_can_satisfy_the_mfa_requirement() {
    let browser_verified: bool = kani::any();
    let primary_verified: bool = kani::any();
    let missing = missing_mfa_factors(browser_verified, false, primary_verified);

    assert_eq!(missing.required, !browser_verified);
    assert!(!missing.primary);
}

/// For every combination of what is verified and what can be offered: the
/// MFA policy leaves the decision to the account policy only when nothing
/// MFA requires is missing; when it asks for more, it always has something
/// to ask for; and it refuses exactly when a separate factor is required
/// but none can be offered.
#[kani::proof]
fn a_missing_factor_is_asked_for_or_the_login_refused() {
    let required_verified: bool = kani::any();
    let requires_totp: bool = kani::any();
    let primary_verified: bool = kani::any();
    let inner_offers_separate: bool = kani::any();
    let separate_available: bool = kani::any();
    let missing = missing_mfa_factors(required_verified, requires_totp, primary_verified);
    let decision = mfa_decision(missing, inner_offers_separate, separate_available);
    let complete = required_verified && (!requires_totp || primary_verified);

    match decision {
        MfaDecision::Inner => assert!(complete),
        MfaDecision::Need { factor, separate } => {
            assert!(!complete);
            // The response is never a request for nothing
            assert!(factor || separate || inner_offers_separate);
            assert_eq!(factor, !required_verified);
            assert!(!separate || separate_available);
        }
        MfaDecision::Refuse => {
            assert!(requires_totp && !primary_verified);
            assert!(!inner_offers_separate && !separate_available);
        }
    }
    assert_eq!(
        decision == MfaDecision::Refuse,
        requires_totp && !primary_verified && !inner_offers_separate && !separate_available
    );

    kani::cover!(decision == MfaDecision::Inner, "nothing missing");
    kani::cover!(
        decision
            == MfaDecision::Need {
                factor: false,
                separate: true
            },
        "TOTP given, a separate factor asked for"
    );
    kani::cover!(
        matches!(decision, MfaDecision::Need { factor: true, .. }),
        "the required factor asked for"
    );
    kani::cover!(
        matches!(
            decision,
            MfaDecision::Need {
                factor: false,
                separate: false
            }
        ),
        "the account policy already asks for a separate factor"
    );
    kani::cover!(
        decision == MfaDecision::Refuse && required_verified,
        "TOTP alone with nothing else to offer is refused"
    );
}
