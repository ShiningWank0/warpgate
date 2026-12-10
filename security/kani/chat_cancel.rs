//! Who may cancel an approval (of a role request or a login) from Slack or
//! Discord.
//! Each harness in this file runs on its own; they and their mutants run
//! only with KANI_SUITE=login, in a job of their own.

#[path = "../../warpgate-common/src/chat_approval_policy.rs"]
#[allow(dead_code)]
mod chat_approval_policy;

use chat_approval_policy::{
    CancelRefusal, ChatCancel, ChatDecider, ChatLoginDecider, check_cancel_request,
    check_chat_cancel, check_login_cancel,
};

fn any_cancel() -> ChatCancel {
    ChatCancel {
        chat_enabled: kani::any(),
        approved: kani::any(),
        in_force: kani::any(),
    }
}

fn any_decider() -> ChatDecider {
    ChatDecider {
        linked: kani::any(),
        may_manage_requests: kani::any(),
    }
}

fn any_approver() -> ChatLoginDecider {
    ChatLoginDecider {
        linked: kani::any(),
        may_approve_sessions: kani::any(),
    }
}

/// An accepted cancel is of an approval that is still approved and in
/// force, with chat set up, by a linked person holding the permission that
/// approving needs (deciding requests for a role request, approving
/// sessions for a login).
#[kani::proof]
fn a_cancel_needs_an_approval_in_force_and_an_entitled_person() {
    let c = any_cancel();
    let d = any_decider();
    let a = any_approver();
    if check_chat_cancel(c, d).is_ok() {
        assert!(c.chat_enabled && c.approved && c.in_force);
        assert!(d.linked && d.may_manage_requests);
    }
    if check_login_cancel(c, a).is_ok() {
        assert!(c.chat_enabled && c.approved && c.in_force);
        assert!(a.linked && a.may_approve_sessions);
    }
    kani::cover!(check_chat_cancel(c, d).is_ok());
    kani::cover!(check_login_cancel(c, a).is_ok());
}

/// Nobody unlinked or without the permission cancels anything from chat,
/// and with chat switched off nothing is cancelled from it.
#[kani::proof]
fn only_linked_people_with_the_permission_cancel() {
    let c = any_cancel();
    let unlinked = ChatDecider {
        linked: false,
        ..any_decider()
    };
    assert!(check_chat_cancel(c, unlinked).is_err());
    let without = ChatDecider {
        may_manage_requests: false,
        ..any_decider()
    };
    assert!(check_chat_cancel(c, without).is_err());
    let unlinked = ChatLoginDecider {
        linked: false,
        ..any_approver()
    };
    assert!(check_login_cancel(c, unlinked).is_err());
    let without = ChatLoginDecider {
        may_approve_sessions: false,
        ..any_approver()
    };
    assert!(check_login_cancel(c, without).is_err());
    let off = ChatCancel {
        chat_enabled: false,
        ..any_cancel()
    };
    assert_eq!(check_cancel_request(off), Err(CancelRefusal::Disabled));
}

/// The button is offered (request side passes) whenever someone could use
/// it, and the press adds conditions on the person only.
#[kani::proof]
fn the_press_never_widens_the_button_check() {
    let c = any_cancel();
    let d = any_decider();
    let a = any_approver();
    if check_chat_cancel(c, d).is_ok() || check_login_cancel(c, a).is_ok() {
        assert!(check_cancel_request(c).is_ok());
    }
    if check_cancel_request(c).is_ok() && d.linked && d.may_manage_requests {
        assert!(check_chat_cancel(c, d).is_ok());
    }
    if check_cancel_request(c).is_ok() && a.linked && a.may_approve_sessions {
        assert!(check_login_cancel(c, a).is_ok());
    }
    kani::cover!(check_cancel_request(c).is_ok() && check_chat_cancel(c, d).is_err());
}
