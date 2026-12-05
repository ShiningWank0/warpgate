//! Named operations a ticket grants beyond the target's own set (see
//! docs/named-operations.md). These harnesses and their mutants run only with
//! KANI_SUITE=grants, in a job of their own.

#[path = "../../warpgate-named-ops/src/decision.rs"]
#[allow(dead_code)]
mod decision;
#[path = "../../warpgate-common/src/ticket_request_policy.rs"]
#[allow(dead_code)]
mod ticket_request_policy;
#[path = "../../warpgate-common/src/chat_approval_policy.rs"]
#[allow(dead_code)]
mod chat_approval_policy;

use chat_approval_policy::{ChatDecider, ChatRequest, check_chat_decision};
use decision::{Class, class_permits, permits, ticket_grants, values_within};
use ticket_request_policy::{
    auto_approves_request, auto_approves_with_grant, grant_cap, may_request_elevation,
};

fn any_class() -> Class {
    if kani::any() { Class::Read } else { Class::Change }
}

fn any_request() -> ChatRequest {
    ChatRequest {
        chat_approval_enabled: kani::any(),
        target_listed: kani::any(),
        permanent: kani::any(),
        role_holders_only: kani::any(),
        duration_seconds: kani::any(),
        max_duration_seconds: kani::any(),
        pending: kani::any(),
        elevated: kani::any(),
        elevated_allowed: kani::any(),
    }
}

fn any_decider() -> ChatDecider {
    ChatDecider {
        linked: kani::any(),
        may_manage_requests: kani::any(),
        is_requester: kani::any(),
    }
}

/// docs/named-operations.md「チケットが許可するのは、承認したバンドル（または操作）に
/// 書かれた操作と値だけで、チケットの期限まで。」: whatever the target's own set
/// does not permit runs only when the session's own ticket carries a grant
/// that is live, names the operation and lists every restricted value.
#[kani::proof]
fn a_ticket_never_permits_outside_its_grant() {
    let class = any_class();
    let read_allowed: bool = kani::any();
    let standing: bool = kani::any();
    let present: bool = kani::any();
    let live: bool = kani::any();
    let named: bool = kani::any();
    let within: bool = kani::any();
    let result = permits(class, read_allowed, standing, ticket_grants(present, live, named, within));
    if result && !class_permits(class, read_allowed, standing) {
        assert!(present && live && named && within);
    }
    kani::cover!(result && class == Class::Change && !standing, "a ticket opens a change operation");
}

/// docs/named-operations.md「有効な付与のないセッションは、これまでとまったく同じに
/// 判定する。」: without a grant, or once the ticket has expired, the decision is
/// the one from before tickets could grant anything.
#[kani::proof]
fn without_a_live_grant_the_decision_is_unchanged() {
    let class = any_class();
    let read_allowed: bool = kani::any();
    let standing: bool = kani::any();
    let named: bool = kani::any();
    let within: bool = kani::any();
    let live: bool = kani::any();
    let before = class_permits(class, read_allowed, standing);
    assert_eq!(permits(class, read_allowed, standing, ticket_grants(false, live, named, within)), before);
    assert_eq!(permits(class, read_allowed, standing, ticket_grants(true, false, named, within)), before);
    kani::cover!(before && class == Class::Change, "a standing change still runs");
}

/// docs/named-operations.md「バンドルに値を書いた引数は、書いた値のどれかでなければ
/// ならない。」
#[kani::proof]
#[kani::unwind(5)]
fn restricted_values_are_listed_values() {
    let keys: [u8; 2] = kani::any();
    let first: [u8; 2] = kani::any();
    let second: [u8; 2] = kani::any();
    let first_len: usize = kani::any();
    let second_len: usize = kani::any();
    kani::assume(first_len <= 2 && second_len <= 2);
    let restricted_len: usize = kani::any();
    kani::assume(restricted_len <= 2);
    let restricted_all: [(u8, &[u8]); 2] = [(keys[0], &first[..first_len]), (keys[1], &second[..second_len])];
    let restricted = &restricted_all[..restricted_len];
    let provided_all: [(u8, u8); 3] = kani::any();
    let provided_len: usize = kani::any();
    kani::assume(provided_len <= 3);
    let provided = &provided_all[..provided_len];

    let result = values_within(restricted, provided);
    if result {
        for (param, allowed) in restricted {
            assert!(provided.iter().any(|(key, _)| key == param));
            for (key, value) in provided {
                if key == param {
                    assert!(allowed.contains(value));
                }
            }
        }
    } else {
        // Refused only for a reason: a restricted parameter is missing or
        // has a value outside its list
        assert!(restricted.iter().any(|(param, allowed)| {
            !provided.iter().any(|(key, _)| key == param)
                || provided.iter().any(|(key, value)| key == param && !allowed.contains(value))
        }));
    }
    kani::cover!(result && restricted_len == 2 && provided_len == 3, "two restricted parameters pass");
    kani::cover!(!result && provided_len > 0, "a value outside its list is refused");
}

/// docs/named-operations.md「操作の付与を求める申請は、自動では承認せず、必ず人が
/// 承認する。」 Without a grant the decision is the one before grants existed.
#[kani::proof]
fn a_request_with_a_grant_is_never_auto_approved() {
    let permanent: bool = kani::any();
    let holds_role: bool = kani::any();
    let enabled: bool = kani::any();
    let requires_approval: bool = kani::any();
    let agent: bool = kani::any();
    let opt_in: bool = kani::any();
    let elevated: bool = kani::any();
    let auto = auto_approves_with_grant(
        permanent, holds_role, enabled, requires_approval, agent, opt_in, elevated,
    );
    let before = auto_approves_request(permanent, holds_role, enabled, requires_approval, agent, opt_in);
    if elevated {
        assert!(!auto);
    } else {
        assert_eq!(auto, before);
    }
    kani::cover!(before && elevated && !auto, "an otherwise auto-approved request waits");
}

/// docs/named-operations.md「付与を求められるのは、ロールで使えるターゲットだけ。」
/// and the lifetime of a request with a grant never exceeds either limit.
#[kani::proof]
fn elevation_needs_a_role_and_stays_within_both_limits() {
    let holds_role: bool = kani::any();
    let has_operations: bool = kani::any();
    if may_request_elevation(holds_role, has_operations) {
        assert!(holds_role && has_operations);
    }
    let max: Option<i64> = kani::any();
    let grant: Option<i64> = kani::any();
    let cap = grant_cap(max, grant);
    if let Some(max) = max {
        assert!(cap.is_some_and(|c| c <= max));
    }
    if let Some(grant) = grant {
        assert!(cap.is_some_and(|c| c <= grant));
    }
    if max.is_none() && grant.is_none() {
        assert!(cap.is_none());
    }
    kani::cover!(matches!((max, grant, cap), (Some(m), Some(g), Some(c)) if g < m && c == g), "the grant's limit is lower");
}

/// docs/named-operations.md: a request that asks for named operations beyond
/// the target's own set is decided from chat only when `chat_approval.elevated`
/// allows it, and then under every other limit as well.
#[kani::proof]
fn an_elevated_request_needs_its_own_switch() {
    let r = ChatRequest {
        elevated: true,
        ..any_request()
    };
    let d = any_decider();
    if !r.elevated_allowed {
        assert!(check_chat_decision(r, d).is_err());
    }
    let plain = ChatRequest {
        elevated: false,
        ..r
    };
    // With the switch on, an elevated request is decided as a plain one
    if r.elevated_allowed {
        assert_eq!(check_chat_decision(r, d), check_chat_decision(plain, d));
    }
    kani::cover!(r.elevated_allowed && check_chat_decision(r, d).is_ok(), "an elevated request decided from chat");
}
