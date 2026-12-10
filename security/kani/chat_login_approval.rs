//! Who may approve or reject a login (its browser approval) from Slack or
//! Discord.
//! Each harness in this file runs on its own; they and their mutants run
//! only with KANI_SUITE=login, in a job of their own.

#[path = "../../warpgate-common/src/chat_approval_policy.rs"]
#[allow(dead_code)]
mod chat_approval_policy;

use chat_approval_policy::{
    ChatLogin, ChatLoginDecider, LoginRefusal, check_login_decision, check_login_request,
};

fn any_login() -> ChatLogin {
    ChatLogin {
        login_approval_enabled: kani::any(),
        pending: kani::any(),
        only_approval_left: kani::any(),
        agent: kani::any(),
    }
}

fn any_approver() -> ChatLoginDecider {
    ChatLoginDecider {
        linked: kani::any(),
        may_approve_sessions: kani::any(),
    }
}

/// An accepted decision is on a pending login of a person (not an agent)
/// whose browser approval is all that is left, with login approvals switched
/// on, by a linked person with the permission to approve sessions.
#[kani::proof]
fn a_login_decision_needs_a_ready_pending_login_and_an_entitled_person() {
    let login = any_login();
    let approver = any_approver();
    if check_login_decision(login, approver).is_ok() {
        assert!(login.login_approval_enabled);
        assert!(login.pending);
        assert!(login.only_approval_left);
        assert!(!login.agent);
        assert!(approver.linked);
        assert!(approver.may_approve_sessions);
    }
    kani::cover!(check_login_decision(login, approver).is_ok());
}

/// Nobody unlinked, and nobody without the permission to approve sessions,
/// decides a login from chat, whatever else holds.
#[kani::proof]
fn only_linked_people_with_the_permission_decide_logins() {
    let login = any_login();
    let unlinked = ChatLoginDecider {
        linked: false,
        ..any_approver()
    };
    assert!(check_login_decision(login, unlinked).is_err());
    let without_permission = ChatLoginDecider {
        may_approve_sessions: false,
        ..any_approver()
    };
    assert!(check_login_decision(login, without_permission).is_err());
}

/// With login approvals switched off (the default), no login is decided
/// from chat.
#[kani::proof]
fn login_approvals_off_means_off() {
    let login = ChatLogin {
        login_approval_enabled: false,
        ..any_login()
    };
    assert_eq!(check_login_request(login), Err(LoginRefusal::Disabled));
    assert!(check_login_decision(login, any_approver()).is_err());
}

/// Buttons are offered (login side passes) whenever someone could use them,
/// and the decision adds conditions on the person only.
#[kani::proof]
fn the_login_decision_never_widens_the_login_check() {
    let login = any_login();
    let approver = any_approver();
    if check_login_decision(login, approver).is_ok() {
        assert!(check_login_request(login).is_ok());
    }
    if check_login_request(login).is_ok() && approver.linked && approver.may_approve_sessions {
        assert!(check_login_decision(login, approver).is_ok());
    }
    kani::cover!(
        check_login_request(login).is_ok() && check_login_decision(login, approver).is_err()
    );
}
