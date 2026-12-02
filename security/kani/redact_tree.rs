// Property 2: default deny. A scalar or key is shown in clear only when no
// dictionary entry is found in it, its text is fit to be shown, and a rule
// allows it (for a scalar: the rule's path matches, it has a type and the
// type accepts the value; for a key: the rule names it). Everything else is a
// token of the right class.
//
// `decide_scalar` and `decide_key` compute the inputs (dictionary lookup,
// clear text, path match, type acceptance) and pass them to `combine_scalar`
// and `combine_key`, which are verified here for every combination with up
// to four rules. The inputs themselves are covered elsewhere: path matching
// by redact_path.rs, the types by redact_types.rs, the dictionary lookup and
// the walk over the tree by exhaustive and randomised tests in the crate.
#[path = "../../warpgate-redact/src/core/matcher.rs"]
mod matcher;
#[path = "../../warpgate-redact/src/core/path.rs"]
mod path;
#[path = "../../warpgate-redact/src/core/tree.rs"]
mod tree;
#[path = "../../warpgate-redact/src/core/types.rs"]
mod types;

use matcher::Hit;
use tree::{Reason, RuleCheck, TokenClass, combine_key, combine_scalar};

const RULES: usize = 4;

fn any_hit() -> Hit {
    match kani::any::<u8>() % 3 {
        0 => Hit::None,
        1 => Hit::Contains,
        _ => Hit::Exact(kani::any()),
    }
}

fn any_len() -> usize {
    let len: usize = kani::any();
    kani::assume(len <= RULES);
    len
}

fn expected_class(hit: Hit) -> Option<TokenClass> {
    match hit {
        Hit::None => None,
        Hit::Exact(_) => Some(TokenClass::Secret),
        Hit::Contains => Some(TokenClass::ContainsSecret),
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn a_scalar_is_shown_only_when_clean_fit_and_allowed() {
    let hit = any_hit();
    let text_ok: bool = kani::any();
    let matches: [bool; RULES] = kani::any();
    let typed: [bool; RULES] = kani::any();
    let accepts: [bool; RULES] = kani::any();
    let len = any_len();
    let checks: [RuleCheck; RULES] = std::array::from_fn(|i| RuleCheck {
        path_matches: matches[i],
        typed: typed[i],
        accepts: accepts[i],
    });
    let reason = combine_scalar(hit, text_ok, checks[..len].iter().copied());

    let allows = |i: usize| matches[i] && typed[i] && accepts[i];
    let mut first_allowing = None;
    let mut first_covering = None;
    for i in (0..len).rev() {
        if allows(i) {
            first_allowing = Some(i);
        }
        if matches[i] && typed[i] {
            first_covering = Some(i);
        }
    }
    match reason {
        Reason::Allowed { rule } => {
            assert!(hit == Hit::None && text_ok);
            assert!(rule < len && allows(rule));
            assert_eq!(first_allowing, Some(rule));
            kani::cover!(rule == RULES - 1, "allowed by the last rule");
        }
        Reason::Secret | Reason::ContainsSecret => {
            assert_eq!(reason.token_class(), expected_class(hit));
            kani::cover!(first_allowing.is_some(), "a secret on the allow-list is hidden");
        }
        Reason::TypeRejected { rule } => {
            assert!(hit == Hit::None);
            assert!(first_allowing.is_none() || !text_ok);
            assert_eq!(first_covering, Some(rule));
            kani::cover!(first_allowing.is_some(), "allowed by type but not fit to be shown");
        }
        Reason::NoRule => {
            assert!(hit == Hit::None);
            assert!(first_covering.is_none());
            kani::cover!(len == RULES && matches.iter().any(|&m| m), "a matching rule without a type");
        }
    }
    // Default deny, stated directly: shown in clear exactly when clean, fit
    // and allowed by some rule; otherwise a token of the right class.
    assert_eq!(reason.token_class().is_none(), hit == Hit::None && text_ok && first_allowing.is_some());
    if hit != Hit::None {
        assert_eq!(reason.token_class(), expected_class(hit));
    } else if reason.token_class().is_some() {
        assert_eq!(reason.token_class(), Some(TokenClass::Redacted));
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn a_key_is_shown_only_when_clean_fit_and_named() {
    let hit = any_hit();
    let text_ok: bool = kani::any();
    let named: [bool; RULES] = kani::any();
    let len = any_len();
    let reason = combine_key(hit, text_ok, named[..len].iter().copied());

    let first_named = named[..len].iter().position(|&n| n);
    assert_eq!(reason.token_class().is_none(), hit == Hit::None && text_ok && first_named.is_some());
    match reason {
        Reason::Allowed { rule } => {
            assert_eq!(first_named, Some(rule));
            kani::cover!(rule > 0, "named by a later rule");
        }
        Reason::Secret | Reason::ContainsSecret => {
            assert_eq!(reason.token_class(), expected_class(hit));
            kani::cover!(first_named.is_some(), "a secret key named by a rule is hidden");
        }
        Reason::NoRule => {
            assert!(hit == Hit::None);
            kani::cover!(first_named.is_some() && !text_ok, "a named key with unfit text is hidden");
        }
        Reason::TypeRejected { .. } => panic!("keys have no types"),
    }
}
