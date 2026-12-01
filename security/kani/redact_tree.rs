// Property 2: default deny. For any bounded tree and any rule set, every
// scalar and key emitted in clear was allowed by a rule, accepted by its
// type and holds no dictionary entry; everything else is a token of the
// right class.
//
// Proved in two parts so each harness stays small:
//   1. the per-item decisions (`decide_scalar`, `decide_key`) agree with a
//      plainly written specification for any path, rules, text and entry;
//   2. the walk calls them with each item's own path and applies the result
//      (clear text unchanged, otherwise a token of the decided class), and
//      keeps the shape of the tree.
#[path = "../../warpgate-redact/src/core/matcher.rs"]
mod matcher;
#[path = "../../warpgate-redact/src/core/path.rs"]
mod path;
#[path = "../../warpgate-redact/src/core/tree.rs"]
mod tree;
#[path = "../../warpgate-redact/src/core/types.rs"]
mod types;

use matcher::Matcher;
use path::Pat;
use path::Seg;
use tree::{NoObserver, Node, OutKey, OutNode, Reason, Redactor, Rule, TokenClass, Tokenizer, decide_key, decide_scalar};
use types::{ScalarKind, ValueType, accepts};

/// Stub tokenizer: the MAC is outside the proof; only the class matters.
struct Stub;

impl Tokenizer for Stub {
    fn token(&self, class: TokenClass, _input: &[u8]) -> Vec<u8> {
        match class {
            TokenClass::Secret => b"[s]".to_vec(),
            TokenClass::ContainsSecret => b"[x]".to_vec(),
            TokenClass::Redacted => b"[r]".to_vec(),
        }
    }
}

// ---------------------------------------------------------- generators

fn any_byte() -> u8 {
    match kani::any::<u8>() % 4 {
        0 => b'a',
        1 => b'B',
        2 => b'.',
        _ => b' ', // never allowed in clear
    }
}

fn any_text<const N: usize>() -> Vec<u8> {
    let len: usize = kani::any();
    kani::assume(len <= N);
    let buffer: [u8; N] = std::array::from_fn(|_| any_byte());
    buffer[..len].to_vec()
}

fn any_kind() -> ScalarKind {
    match kani::any::<u8>() % 3 {
        0 => ScalarKind::Str,
        1 => ScalarKind::Int,
        _ => ScalarKind::Null,
    }
}

fn any_scalar() -> Node {
    Node::Scalar(any_kind(), any_text::<2>())
}

fn any_value() -> Node {
    match kani::any::<u8>() % 3 {
        0 => any_scalar(),
        1 => Node::Seq(vec![any_scalar()]),
        _ => Node::Map(vec![(any_text::<1>(), any_scalar())]),
    }
}

/// A root mapping with up to two entries whose values are scalars, a
/// one-element sequence or a one-entry mapping (depth up to two).
fn any_tree() -> Node {
    let mut entries = Vec::new();
    let first = any_text::<1>();
    entries.push((first.clone(), any_value()));
    if kani::any() {
        let second = any_text::<1>();
        kani::assume(second != first);
        entries.push((second, any_value()));
    }
    Node::Map(entries)
}

fn any_type() -> ValueType {
    match kani::any::<u8>() % 3 {
        0 => ValueType::Identifier { max_len: 1 },
        1 => ValueType::Enum { values: vec![any_text::<2>()] },
        _ => ValueType::Null,
    }
}

fn any_pat() -> Pat {
    match kani::any::<u8>() % 4 {
        0 => Pat::Literal(any_text::<1>()),
        1 => Pat::AnyKey,
        2 => Pat::AnyIndex,
        _ => Pat::TypedKey(ValueType::Identifier { max_len: 1 }),
    }
}

fn any_rule() -> Rule {
    let mut pattern = vec![any_pat()];
    if kani::any() {
        pattern.push(any_pat());
    }
    Rule {
        pattern,
        value_type: if kani::any() { Some(any_type()) } else { None },
    }
}

// ---------------------------------------------------------------- spec

fn spec_strip(text: &[u8]) -> Vec<u8> {
    text.iter()
        .filter(|&&byte| byte != b'.' && byte != b'-' && byte != b'_')
        .map(|&byte| if byte >= b'A' && byte <= b'Z' { byte + 32 } else { byte })
        .collect()
}

fn spec_contains(haystack: &[u8], entry: &[u8]) -> bool {
    let target = spec_strip(entry);
    for start in 0..=haystack.len() {
        for end in start..=haystack.len() {
            if spec_strip(&haystack[start..end]) == target {
                return true;
            }
        }
    }
    false
}

/// The dictionary has one undotted entry, so no reversed spelling exists.
fn spec_class(entry: &[u8], text: &[u8]) -> Option<TokenClass> {
    if spec_strip(text) == spec_strip(entry) {
        Some(TokenClass::Secret)
    } else if spec_contains(text, entry) {
        Some(TokenClass::ContainsSecret)
    } else {
        None
    }
}

fn spec_clear_text(text: &[u8]) -> bool {
    !text.is_empty()
        && text.iter().all(|&byte| {
            byte.is_ascii_alphanumeric() || b"._:/@+-".contains(&byte)
        })
}

/// One step of a path: `Some(key)` or `None` for a sequence element.
type Step = Option<Vec<u8>>;

fn spec_step(pat: &Pat, step: &Step) -> bool {
    match (pat, step) {
        (Pat::Literal(literal), Some(key)) => literal == key,
        (Pat::AnyKey, Some(_)) => true,
        (Pat::TypedKey(key_type), Some(key)) => accepts(key_type, ScalarKind::Str, key),
        (Pat::AnyIndex, None) => true,
        _ => false,
    }
}

fn spec_matches(pattern: &[Pat], path: &[Step]) -> bool {
    pattern.len() == path.len() && pattern.iter().zip(path).all(|(pat, step)| spec_step(pat, step))
}

fn spec_value_allowed(rules: &[Rule], path: &[Step], kind: ScalarKind, text: &[u8]) -> bool {
    rules.iter().any(|rule| {
        spec_matches(&rule.pattern, path)
            && match &rule.value_type {
                Some(value_type) => {
                    accepts(value_type, kind, text) && (kind == ScalarKind::Null || spec_clear_text(text))
                }
                None => false,
            }
    })
}

fn spec_key_named(rules: &[Rule], parent: &[Step], key: &[u8]) -> bool {
    spec_clear_text(key)
        && rules.iter().any(|rule| {
            rule.pattern.len() > parent.len()
                && spec_matches(&rule.pattern[..parent.len()], parent)
                && match &rule.pattern[parent.len()] {
                    Pat::Literal(literal) => literal.as_slice() == key,
                    Pat::TypedKey(key_type) => accepts(key_type, ScalarKind::Str, key),
                    Pat::AnyKey | Pat::AnyIndex => false,
                }
        })
}

fn any_steps() -> Vec<Step> {
    let mut out = Vec::new();
    for _ in 0..2 {
        if kani::any() {
            out.push(if kani::any() { Some(any_text::<1>()) } else { None });
        }
    }
    out
}

fn as_path(steps: &[Step]) -> Vec<Seg<'_>> {
    steps
        .iter()
        .map(|step| match step {
            Some(key) => Seg::Key(key),
            None => Seg::Index,
        })
        .collect()
}

/// Part 1: the decisions.
#[kani::proof]
#[kani::unwind(4)]
fn decisions_are_default_deny() {
    let rules = vec![any_rule(), any_rule()];
    let steps = any_steps();
    let path = as_path(&steps);
    let entry = any_text::<2>();
    kani::assume(!entry.contains(&b'.'));
    let Ok(matcher) = Matcher::new(&[entry.clone()], 1) else {
        return;
    };
    let kind = any_kind();
    let text = any_text::<2>();

    let reason = decide_scalar(&rules, &matcher, &path, kind, &text);
    match reason.token_class() {
        None => {
            assert!(spec_class(&entry, &text).is_none());
            assert!(spec_value_allowed(&rules, &steps, kind, &text));
            if let Reason::Allowed { rule } = reason {
                assert!(spec_value_allowed(&rules[rule..rule + 1], &steps, kind, &text));
            }
            kani::cover!(kind != ScalarKind::Null, "a value shown");
        }
        Some(class) => {
            match spec_class(&entry, &text) {
                Some(expected) => assert!(class == expected),
                None => {
                    assert!(class == TokenClass::Redacted);
                    assert!(!spec_value_allowed(&rules, &steps, kind, &text));
                }
            }
            kani::cover!(class == TokenClass::Redacted && !text.is_empty(), "a value hidden");
        }
    }

    let key = any_text::<2>();
    let reason = decide_key(&rules, &matcher, &path, &key);
    match reason.token_class() {
        None => {
            assert!(spec_class(&entry, &key).is_none());
            assert!(spec_key_named(&rules, &steps, &key));
            kani::cover!(!steps.is_empty(), "a nested key shown");
        }
        Some(class) => match spec_class(&entry, &key) {
            Some(expected) => assert!(class == expected),
            None => {
                assert!(class == TokenClass::Redacted);
                assert!(!spec_key_named(&rules, &steps, &key));
            }
        },
    }
}

/// Walks input and output side by side; every item must carry the decision
/// made for its own path.
fn check_walk(rules: &[Rule], matcher: &Matcher, input: &Node, output: &OutNode, steps: &mut Vec<Step>, shown: &mut usize) {
    match (input, output) {
        (Node::Scalar(kind, text), out) => {
            let reason = decide_scalar(rules, matcher, &as_path(steps), *kind, text);
            match (reason.token_class(), out) {
                (None, OutNode::Clear(out_kind, out_text)) => {
                    assert!(out_kind == kind);
                    assert!(*out_text == if *kind == ScalarKind::Null { b"null".to_vec() } else { text.clone() });
                    *shown += 1;
                }
                (Some(class), OutNode::Token(out_class, _)) => assert!(class == *out_class),
                _ => panic!("the output disagrees with the decision"),
            }
        }
        (Node::Seq(items), OutNode::Seq(out_items)) => {
            assert_eq!(items.len(), out_items.len());
            for (item, out_item) in items.iter().zip(out_items) {
                steps.push(None);
                check_walk(rules, matcher, item, out_item, steps, shown);
                steps.pop();
            }
        }
        (Node::Map(entries), OutNode::Map(out_entries)) => {
            assert_eq!(entries.len(), out_entries.len());
            for ((key, value), (out_key, out_value)) in entries.iter().zip(out_entries) {
                let reason = decide_key(rules, matcher, &as_path(steps), key);
                match (reason.token_class(), out_key) {
                    (None, OutKey::Clear(text)) => {
                        assert!(text == key);
                        *shown += 1;
                    }
                    (Some(class), OutKey::Token(out_class, _)) => assert!(class == *out_class),
                    _ => panic!("the key disagrees with the decision"),
                }
                steps.push(Some(key.clone()));
                check_walk(rules, matcher, value, out_value, steps, shown);
                steps.pop();
            }
        }
        _ => panic!("the output has a different shape"),
    }
}

/// Part 2: the walk.
#[kani::proof]
#[kani::unwind(4)]
fn the_walk_applies_each_decision_at_its_own_path() {
    let tree = any_tree();
    let rules = vec![any_rule()];
    let entry = any_text::<2>();
    let Ok(matcher) = Matcher::new(&[entry.clone()], 1) else {
        return;
    };
    let redactor = Redactor {
        rules: &rules,
        matcher: &matcher,
        tokenizer: &Stub,
    };
    let output = redactor.redact(&tree, &mut NoObserver);
    let mut shown = 0;
    check_walk(&rules, &matcher, &tree, &output, &mut Vec::new(), &mut shown);
    kani::cover!(shown >= 2, "a key and a nested item shown");
}
