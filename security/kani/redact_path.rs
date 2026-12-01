// Property 3: path matching never matches a path the rule does not cover
// (no prefix or wildcard confusion).
#[path = "../../warpgate-redact/src/core/path.rs"]
mod path;
#[path = "../../warpgate-redact/src/core/types.rs"]
mod types;

use path::{Pat, Seg, names_key, pattern_matches};
use types::ValueType;

const MAX_STEPS: usize = 2;

fn any_key() -> Vec<u8> {
    // Keys of one or two bytes over {a, b, .}: enough for equal and unequal
    // keys, a key that is a prefix of another, dotted keys, and keys a typed
    // step refuses.
    let first = match kani::any::<u8>() % 3 {
        0 => b'a',
        1 => b'b',
        _ => b'.',
    };
    if kani::any() { vec![first] } else { vec![first, b'a'] }
}

fn any_pat() -> Pat {
    match kani::any::<u8>() % 4 {
        0 => Pat::Literal(any_key()),
        1 => Pat::AnyKey,
        2 => Pat::AnyIndex,
        _ => Pat::TypedKey(ValueType::Identifier { max_len: 1 }),
    }
}

fn any_pattern() -> Vec<Pat> {
    let len: usize = kani::any();
    kani::assume(len <= MAX_STEPS);
    let mut out = Vec::new();
    for _ in 0..MAX_STEPS {
        if out.len() < len {
            out.push(any_pat());
        }
    }
    out
}

fn any_keys() -> Vec<Option<Vec<u8>>> {
    let len: usize = kani::any();
    kani::assume(len <= MAX_STEPS);
    let mut out = Vec::new();
    for _ in 0..MAX_STEPS {
        if out.len() < len {
            out.push(if kani::any() { Some(any_key()) } else { None });
        }
    }
    out
}

fn as_path(keys: &[Option<Vec<u8>>]) -> Vec<Seg<'_>> {
    keys.iter()
        .map(|key| match key {
            Some(key) => Seg::Key(key),
            None => Seg::Index,
        })
        .collect()
}

/// The specification of one step: a literal covers exactly that key, `*`
/// covers any key, a typed key covers a key of one letter, digit, `_` or `-`
/// (identifier of length 1), and `[]` covers any sequence element.
fn spec_step(pat: &Pat, step: &Option<Vec<u8>>) -> bool {
    match (pat, step) {
        (Pat::Literal(literal), Some(key)) => literal == key,
        (Pat::AnyKey, Some(_)) => true,
        (Pat::TypedKey(_), Some(key)) => {
            key.len() == 1 && (key[0].is_ascii_alphanumeric() || key[0] == b'_' || key[0] == b'-')
        }
        (Pat::AnyIndex, None) => true,
        _ => false,
    }
}

fn spec_matches(pattern: &[Pat], path: &[Option<Vec<u8>>]) -> bool {
    if pattern.len() != path.len() {
        return false;
    }
    let mut i = 0;
    while i < pattern.len() {
        if !spec_step(&pattern[i], &path[i]) {
            return false;
        }
        i += 1;
    }
    true
}

#[kani::proof]
#[kani::unwind(4)]
fn patterns_match_exactly_the_paths_they_cover() {
    let pattern = any_pattern();
    let keys = any_keys();
    let matched = pattern_matches(&pattern, &as_path(&keys));
    assert_eq!(matched, spec_matches(&pattern, &keys));
    if matched {
        // No prefix confusion: same number of steps.
        assert_eq!(pattern.len(), keys.len());
        // No wildcard confusion: every literal step is that exact key, and
        // keys and sequence elements are never mixed up.
        for (pat, key) in pattern.iter().zip(keys.iter()) {
            match pat {
                Pat::Literal(literal) => assert!(key.as_ref() == Some(literal)),
                Pat::AnyIndex => assert!(key.is_none()),
                Pat::AnyKey | Pat::TypedKey(_) => assert!(key.is_some()),
            }
        }
    }
    kani::cover!(matched && pattern.iter().any(|pat| *pat == Pat::AnyKey), "wildcard match");
    kani::cover!(matched && pattern.iter().any(|pat| matches!(pat, Pat::TypedKey(_))), "typed key match");
    kani::cover!(
        !matched
            && pattern.len() > keys.len()
            && spec_matches(&pattern[..keys.len()], &keys),
        "a longer pattern whose prefix matches is refused"
    );
    kani::cover!(
        !matched && pattern.len() < keys.len() && spec_matches(&pattern, &keys[..pattern.len()]),
        "a shorter pattern that matches a prefix is refused"
    );
}

#[kani::proof]
#[kani::unwind(4)]
fn keys_are_named_only_by_a_literal_or_typed_step() {
    let pattern = any_pattern();
    let parent = any_keys();
    let key = any_key();
    let named = names_key(&pattern, &as_path(&parent), &key);
    let spec = pattern.len() > parent.len()
        && spec_matches(&pattern[..parent.len()], &parent)
        && match &pattern[parent.len()] {
            Pat::Literal(literal) => *literal == key,
            typed @ Pat::TypedKey(_) => spec_step(typed, &Some(key.clone())),
            Pat::AnyKey | Pat::AnyIndex => false,
        };
    assert_eq!(named, spec);
    kani::cover!(named && matches!(pattern[parent.len()], Pat::Literal(_)), "named literally");
    kani::cover!(named && matches!(pattern[parent.len()], Pat::TypedKey(_)), "named by type");
    kani::cover!(
        !named && pattern.len() > parent.len() && pattern[parent.len()] == Pat::AnyKey,
        "a plain wildcard never names a key"
    );
}
