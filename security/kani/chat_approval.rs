#[path = "../../warpgate-common/src/chat_approval_policy.rs"]
#[allow(dead_code)]
mod chat_approval_policy;

use chat_approval_policy::{
    ChatDecider, ChatRefusal, ChatRequest, check_chat_decision, check_chat_request,
    duration_for_policy,
};

fn any_request() -> ChatRequest {
    ChatRequest {
        chat_approval_enabled: kani::any(),
        permanent: kani::any(),
        duration_seconds: kani::any(),
        pending: kani::any(),
    }
}

fn any_decider() -> ChatDecider {
    ChatDecider {
        linked: kani::any(),
        may_manage_requests: kani::any(),
    }
}

/// An accepted chat decision is a pending request for a limited time,
/// decided by a linked person with the permission to decide requests.
#[kani::proof]
fn a_chat_decision_needs_a_limited_pending_request_and_an_entitled_person() {
    let r = any_request();
    let d = any_decider();
    if check_chat_decision(r, d).is_ok() {
        assert!(r.chat_approval_enabled);
        assert!(!r.permanent);
        assert!(r.pending);
        match r.duration_seconds {
            Some(duration) => assert!(duration > 0),
            None => panic!("accepted without a duration"),
        }
        assert!(d.linked);
        assert!(d.may_manage_requests);
    }
    kani::cover!(check_chat_decision(r, d).is_ok());
}

/// Nobody unlinked, and nobody without the permission to decide requests,
/// decides a request from chat, whatever else holds.
#[kani::proof]
fn only_linked_people_with_the_permission_decide() {
    let r = any_request();
    let unlinked = ChatDecider {
        linked: false,
        ..any_decider()
    };
    assert!(check_chat_decision(r, unlinked).is_err());
    let without_permission = ChatDecider {
        may_manage_requests: false,
        ..any_decider()
    };
    assert!(check_chat_decision(r, without_permission).is_err());
}

/// With chat approval switched off (the default), nothing is decided from chat.
#[kani::proof]
fn off_by_default_means_off() {
    let r = ChatRequest {
        chat_approval_enabled: false,
        ..any_request()
    };
    assert_eq!(check_chat_request(r), Err(ChatRefusal::Disabled));
    assert!(check_chat_decision(r, any_decider()).is_err());
}

/// Buttons are offered (request side passes) whenever someone could use them,
/// and the decision adds conditions on the person only.
#[kani::proof]
fn the_decision_never_widens_the_request_check() {
    let r = any_request();
    let d = any_decider();
    if check_chat_decision(r, d).is_ok() {
        assert!(check_chat_request(r).is_ok());
    }
    if check_chat_request(r).is_ok() && d.linked && d.may_manage_requests {
        assert!(check_chat_decision(r, d).is_ok());
    }
    kani::cover!(check_chat_request(r).is_ok() && check_chat_decision(r, d).is_err());
}

/// Converting a stored duration is exact or refuses: it never turns a
/// duration into a different, allowed one.
#[kani::proof]
fn duration_conversion_is_exact_or_refuses() {
    let seconds: i64 = kani::any();
    match duration_for_policy(seconds) {
        None => assert!(seconds <= 0 || seconds > i64::from(u32::MAX)),
        Some(d) => assert!(i64::from(d) == seconds),
    }
}
