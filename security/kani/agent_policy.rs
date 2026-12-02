#[path = "../../warpgate-common/src/agent_policy.rs"]
#[allow(dead_code)]
mod agent_policy;

use agent_policy::{
    ExpiryRejection, MAX_REPORT_BODY_BYTES, MAX_REPORT_BODY_JSON_BYTES, MAX_REPORT_TITLE_CHARS, ReportRejection, ReportShape,
    check_credential_expiry, check_report, credential_is_current,
};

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

fn any_report_shape() -> ReportShape {
    ReportShape {
        title_blank: kani::any(),
        title_chars: kani::any(),
        title_has_control: kani::any(),
        body_bytes: kani::any(),
        body_json_bytes: kani::any(),
        body_has_nul: kani::any(),
        stored: kani::any(),
        max_stored: kani::any(),
    }
}

#[kani::proof]
fn an_accepted_report_is_within_every_bound() {
    let shape = any_report_shape();
    if check_report(shape).is_ok() {
        assert!(!shape.title_blank);
        assert!(shape.title_chars <= MAX_REPORT_TITLE_CHARS);
        assert!(!shape.title_has_control);
        assert!(shape.body_bytes <= MAX_REPORT_BODY_BYTES);
        assert!(shape.body_json_bytes <= MAX_REPORT_BODY_JSON_BYTES);
        assert!(!shape.body_has_nul);
        assert!(shape.stored < shape.max_stored);
    }
    kani::cover!(check_report(shape).is_ok(), "a report is accepted");
}

#[kani::proof]
fn a_report_within_every_bound_is_accepted() {
    let shape = any_report_shape();
    kani::assume(!shape.title_blank);
    kani::assume(shape.title_chars <= MAX_REPORT_TITLE_CHARS);
    kani::assume(!shape.title_has_control);
    kani::assume(shape.body_bytes <= MAX_REPORT_BODY_BYTES);
    kani::assume(shape.body_json_bytes <= MAX_REPORT_BODY_JSON_BYTES);
    kani::assume(!shape.body_has_nul);
    kani::assume(shape.stored < shape.max_stored);
    assert_eq!(check_report(shape), Ok(()));
}

#[kani::proof]
fn a_full_agent_cannot_store_another_report() {
    let shape = any_report_shape();
    if shape.stored >= shape.max_stored {
        assert!(check_report(shape).is_err());
    }
    if check_report(shape) == Err(ReportRejection::AtCapacity) {
        assert!(shape.stored >= shape.max_stored);
    }
}
