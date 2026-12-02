#[path = "../../warpgate-common/src/agent_policy.rs"]
#[allow(dead_code)]
mod agent_policy;

use agent_policy::{ExpiryRejection, check_credential_expiry, credential_is_current};

// Which targets an agent may request and when it is auto-approved are proved
// with everyone else's rules in `ticket_requests.rs`.

#[kani::proof]
fn a_credential_is_unusable_from_its_expiry_instant() {
    let expiry: i128 = kani::any();
    let now: i128 = kani::any();
    assert_eq!(credential_is_current(expiry, now), now < expiry);
    kani::cover!(credential_is_current(expiry, now), "a credential in use");
}

#[kani::proof]
fn an_accepted_credential_expiry_is_in_the_future_and_within_the_maximum() {
    let now: i64 = kani::any();
    let expiry: i64 = kani::any();
    let max_lifetime: u64 = kani::any();
    match check_credential_expiry(now, expiry, max_lifetime) {
        Ok(()) => {
            assert!(now < expiry);
            assert!(i128::from(expiry) - i128::from(now) <= i128::from(max_lifetime));
        }
        Err(ExpiryRejection::NotInFuture) => assert!(expiry <= now),
        Err(ExpiryRejection::BeyondMaximum) => {
            assert!(i128::from(expiry) - i128::from(now) > i128::from(max_lifetime));
        }
    }
    kani::cover!(
        check_credential_expiry(now, expiry, max_lifetime).is_ok(),
        "an expiry is accepted"
    );
    kani::cover!(
        check_credential_expiry(now, expiry, max_lifetime) == Err(ExpiryRejection::BeyondMaximum),
        "an expiry beyond the maximum is refused"
    );
}
