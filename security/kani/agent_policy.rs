#[path = "../../warpgate-common/src/agent_policy.rs"]
#[allow(dead_code)]
mod agent_policy;

use agent_policy::{
    AutoApproval, ExpiryRejection, MAX_REPORT_BODY_BYTES, MAX_REPORT_TITLE_CHARS,
    ReportRejection, ReportShape, agent_may_request, check_credential_expiry, check_report,
    credential_is_current, may_auto_approve,
};

fn any_auto_approval() -> AutoApproval {
    AutoApproval {
        permanent: kani::any(),
        has_role_access: kani::any(),
        auto_approve_existing_access: kani::any(),
        target_requires_approval: kani::any(),
        requester_is_agent: kani::any(),
        agents_auto_approve: kani::any(),
    }
}

#[kani::proof]
fn agent_auto_approval_is_never_wider_than_for_a_human() {
    let input = any_auto_approval();
    if may_auto_approve(input) {
        assert!(may_auto_approve(AutoApproval {
            requester_is_agent: false,
            ..input
        }));
    }
}

#[kani::proof]
fn requests_needing_approval_or_permanence_are_never_auto_approved() {
    let input = any_auto_approval();
    if input.target_requires_approval || input.permanent || !input.has_role_access {
        assert!(!may_auto_approve(input));
    }
}

#[kani::proof]
fn agents_need_the_operator_opt_in() {
    let input = any_auto_approval();
    if input.requester_is_agent && !input.agents_auto_approve {
        assert!(!may_auto_approve(input));
    }
}

#[kani::proof]
fn the_human_rule_is_unchanged() {
    let input = AutoApproval {
        requester_is_agent: false,
        ..any_auto_approval()
    };
    assert_eq!(
        may_auto_approve(input),
        !input.permanent
            && input.has_role_access
            && input.auto_approve_existing_access
            && !input.target_requires_approval
    );
}

#[kani::proof]
fn agents_request_only_temporary_access_within_their_roles() {
    let has_role_access: bool = kani::any();
    let permanent: bool = kani::any();
    if agent_may_request(has_role_access, permanent) {
        assert!(has_role_access && !permanent);
    }
}

#[kani::proof]
fn a_credential_is_unusable_from_its_expiry_instant() {
    let expiry: i128 = kani::any();
    let now: i128 = kani::any();
    assert_eq!(credential_is_current(expiry, now), now < expiry);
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
}

fn any_report_shape() -> ReportShape {
    ReportShape {
        title_blank: kani::any(),
        title_chars: kani::any(),
        title_has_control: kani::any(),
        body_bytes: kani::any(),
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
        assert!(!shape.body_has_nul);
        assert!(shape.stored < shape.max_stored);
    }
}

#[kani::proof]
fn a_report_within_every_bound_is_accepted() {
    let shape = any_report_shape();
    kani::assume(!shape.title_blank);
    kani::assume(shape.title_chars <= MAX_REPORT_TITLE_CHARS);
    kani::assume(!shape.title_has_control);
    kani::assume(shape.body_bytes <= MAX_REPORT_BODY_BYTES);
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
