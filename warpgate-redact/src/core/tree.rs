//! The parsed document tree and the default-deny redaction walk.
//!
//! This file depends only on `std` and its sibling modules so that the Kani
//! harnesses in `security/kani` can load it unchanged.

use super::matcher::{Hit, Matcher};
use super::path::{Pat, Seg, names_key, pattern_matches};
use super::types::{ScalarKind, ValueType, accepts, is_clear_text};

/// A parsed document. Mapping keys are unique and always strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    /// A scalar with its kind and source text.
    Scalar(ScalarKind, Vec<u8>),
    /// A sequence.
    Seq(Vec<Self>),
    /// A mapping, in source order.
    Map(Vec<(Vec<u8>, Self)>),
}

/// One allow rule. A rule without a type only names the keys on its path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The path the rule covers.
    pub pattern: Vec<Pat>,
    /// The type a value at that path must have to be shown in clear.
    pub value_type: Option<ValueType>,
}

/// The kind of an opaque token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TokenClass {
    /// The text is exactly a dictionary entry (under the documented
    /// transformations). Its token depends only on the entry.
    Secret,
    /// The text contains a dictionary entry and more.
    ContainsSecret,
    /// The text is not on the allow-list.
    Redacted,
}

/// Turns text into an opaque token. The real implementation is a keyed MAC;
/// it is outside the proofs, which use a stub.
pub trait Tokenizer {
    /// The token for `input` of the given class. Tokens must only contain
    /// bytes allowed in published files and never `"` or `\`.
    fn token(&self, class: TokenClass, input: &[u8]) -> Vec<u8>;
}

/// A redacted mapping key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutKey {
    /// Shown as written.
    Clear(Vec<u8>),
    /// Replaced by a token.
    Token(TokenClass, Vec<u8>),
}

impl OutKey {
    /// The bytes that will be written for this key.
    pub fn text(&self) -> &[u8] {
        match self {
            Self::Clear(text) | Self::Token(_, text) => text,
        }
    }
}

/// A redacted document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutNode {
    /// A scalar shown as written (a null is always written `null`).
    Clear(ScalarKind, Vec<u8>),
    /// A scalar replaced by a token (always written as a string).
    Token(TokenClass, Vec<u8>),
    /// A sequence.
    Seq(Vec<Self>),
    /// A mapping.
    Map(Vec<(OutKey, Self)>),
}

/// Why a key or scalar was shown or hidden.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Shown in clear because of rule `rule` (0-based, in file order).
    Allowed {
        /// The first rule that allowed it.
        rule: usize,
    },
    /// Exactly a dictionary entry.
    Secret,
    /// Contains a dictionary entry.
    ContainsSecret,
    /// A rule covers the path, but no covering rule's type accepts the value.
    TypeRejected {
        /// The first rule whose path matched.
        rule: usize,
    },
    /// No rule covers the path (or names the key).
    NoRule,
}

impl Reason {
    /// The token class for a hidden item, or `None` if it is shown.
    pub const fn token_class(self) -> Option<TokenClass> {
        match self {
            Self::Allowed { .. } => None,
            Self::Secret => Some(TokenClass::Secret),
            Self::ContainsSecret => Some(TokenClass::ContainsSecret),
            Self::TypeRejected { .. } | Self::NoRule => Some(TokenClass::Redacted),
        }
    }
}

/// Whether a key or a value is being decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    /// A mapping key.
    Key,
    /// A scalar value.
    Value,
}

/// What one allow rule says about one scalar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleCheck {
    /// The rule's pattern matches the scalar's path exactly.
    pub path_matches: bool,
    /// The rule has a value type.
    pub typed: bool,
    /// The rule's type accepts the scalar.
    pub accepts: bool,
}

/// The decision for a scalar, from the dictionary lookup, whether its text is
/// fit to be shown (a null, or only clear bytes), and what each rule says,
/// in rule order. Kept separate from the string handling so that Kani can
/// verify the combination itself.
pub fn combine_scalar(
    hit: Hit,
    text_ok: bool,
    checks: impl IntoIterator<Item = RuleCheck>,
) -> Reason {
    match hit {
        Hit::Exact(_) => return Reason::Secret,
        Hit::Contains => return Reason::ContainsSecret,
        Hit::None => {}
    }
    let mut first_match = None;
    for (index, check) in checks.into_iter().enumerate() {
        if !(check.path_matches && check.typed) {
            continue;
        }
        first_match.get_or_insert(index);
        if check.accepts && text_ok {
            return Reason::Allowed { rule: index };
        }
    }
    match first_match {
        Some(rule) => Reason::TypeRejected { rule },
        None => Reason::NoRule,
    }
}

/// The decision for a mapping key, from the dictionary lookup, whether it
/// only has clear bytes, and whether each rule names it, in rule order.
pub fn combine_key(hit: Hit, text_ok: bool, named: impl IntoIterator<Item = bool>) -> Reason {
    match hit {
        Hit::Exact(_) => return Reason::Secret,
        Hit::Contains => return Reason::ContainsSecret,
        Hit::None => {}
    }
    if !text_ok {
        return Reason::NoRule;
    }
    match named.into_iter().position(|named| named) {
        Some(rule) => Reason::Allowed { rule },
        None => Reason::NoRule,
    }
}

/// Decides a scalar at `path`. It is shown only if no dictionary entry is
/// found in it, some rule's pattern matches the path exactly, that rule has a
/// type accepting the scalar, and (unless it is a null) the text only has
/// clear bytes.
pub fn decide_scalar(
    rules: &[Rule],
    matcher: &Matcher,
    path: &[Seg<'_>],
    kind: ScalarKind,
    text: &[u8],
) -> Reason {
    let checks = rules.iter().map(|rule| {
        let path_matches = pattern_matches(&rule.pattern, path);
        RuleCheck {
            path_matches,
            typed: rule.value_type.is_some(),
            accepts: path_matches
                && rule
                    .value_type
                    .as_ref()
                    .is_some_and(|value_type| accepts(value_type, kind, text)),
        }
    });
    let text_ok = kind == ScalarKind::Null || is_clear_text(text);
    combine_scalar(matcher.find(text), text_ok, checks)
}

/// Decides a mapping key found in the mapping at `parent`. It is shown only
/// if no dictionary entry is found in it, some rule names it (literally or by
/// a typed key) right after a prefix matching `parent`, and it only has clear
/// bytes.
pub fn decide_key(rules: &[Rule], matcher: &Matcher, parent: &[Seg<'_>], key: &[u8]) -> Reason {
    let named = rules
        .iter()
        .map(|rule| names_key(&rule.pattern, parent, key));
    combine_key(matcher.find(key), is_clear_text(key), named)
}

/// The token input for a hidden item: the folded entry for secrets, the text
/// otherwise.
fn token_for<T: Tokenizer>(
    tokenizer: &T,
    matcher: &Matcher,
    class: TokenClass,
    text: &[u8],
) -> Vec<u8> {
    let entry = match (class, matcher.find(text)) {
        (TokenClass::Secret, Hit::Exact(index)) => matcher.canonical(index),
        _ => None,
    };
    tokenizer.token(class, entry.unwrap_or(text))
}

/// Receives every decision made during redaction, with the path as it will
/// be published (clear keys or tokens, `[]` for sequence elements).
pub trait Observer {
    /// Called once per key and per scalar.
    fn observe(&mut self, path: &[Vec<u8>], item: Item, reason: Reason);
}

/// An observer that ignores everything.
pub struct NoObserver;

impl Observer for NoObserver {
    fn observe(&mut self, _path: &[Vec<u8>], _item: Item, _reason: Reason) {}
}

/// The redaction context.
pub struct Redactor<'r, T: Tokenizer> {
    /// The allow rules.
    pub rules: &'r [Rule],
    /// The dictionary.
    pub matcher: &'r Matcher,
    /// The tokenizer.
    pub tokenizer: &'r T,
}

impl<T: Tokenizer> Redactor<'_, T> {
    /// Redacts `node`. Mapping order is kept; see [`canonical_order`].
    pub fn redact<O: Observer>(&self, node: &Node, observer: &mut O) -> OutNode {
        let mut path = Vec::new();
        let mut shown = Vec::new();
        self.walk(node, &mut path, &mut shown, observer)
    }

    fn walk<'n, O: Observer>(
        &self,
        node: &'n Node,
        path: &mut Vec<Seg<'n>>,
        shown: &mut Vec<Vec<u8>>,
        observer: &mut O,
    ) -> OutNode {
        match node {
            Node::Scalar(kind, text) => {
                let reason = decide_scalar(self.rules, self.matcher, path, *kind, text);
                observer.observe(shown, Item::Value, reason);
                match reason.token_class() {
                    None if *kind == ScalarKind::Null => {
                        OutNode::Clear(ScalarKind::Null, b"null".to_vec())
                    }
                    None => OutNode::Clear(*kind, text.clone()),
                    Some(class) => {
                        OutNode::Token(class, token_for(self.tokenizer, self.matcher, class, text))
                    }
                }
            }
            Node::Seq(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    path.push(Seg::Index);
                    shown.push(b"[]".to_vec());
                    out.push(self.walk(item, path, shown, observer));
                    shown.pop();
                    path.pop();
                }
                OutNode::Seq(out)
            }
            Node::Map(entries) => {
                let mut out = Vec::with_capacity(entries.len());
                for (key, value) in entries {
                    let reason = decide_key(self.rules, self.matcher, path, key);
                    let out_key = match reason.token_class() {
                        None => OutKey::Clear(key.clone()),
                        Some(class) => OutKey::Token(
                            class,
                            token_for(self.tokenizer, self.matcher, class, key),
                        ),
                    };
                    shown.push(out_key.text().to_vec());
                    observer.observe(shown, Item::Key, reason);
                    path.push(Seg::Key(key));
                    let out_value = self.walk(value, path, shown, observer);
                    path.pop();
                    shown.pop();
                    out.push((out_key, out_value));
                }
                OutNode::Map(out)
            }
        }
    }
}

/// Two keys of one mapping were published identically (for example two
/// spellings of the same secret).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DuplicateKey;

/// Puts every mapping into a fixed order that does not depend on the source:
/// clear keys sorted bytewise, then tokens sorted bytewise. Sequences keep
/// their order. Fails if two keys of one mapping would be written the same.
pub fn canonical_order(node: &mut OutNode) -> Result<(), DuplicateKey> {
    match node {
        OutNode::Clear(..) | OutNode::Token(..) => Ok(()),
        OutNode::Seq(items) => items.iter_mut().try_for_each(canonical_order),
        OutNode::Map(entries) => {
            entries.sort_by(|(a, _), (b, _)| {
                let rank = |key: &OutKey| u8::from(matches!(key, OutKey::Token(..)));
                rank(a).cmp(&rank(b)).then_with(|| a.text().cmp(b.text()))
            });
            if entries
                .windows(2)
                .any(|pair| matches!(pair, [(a, _), (b, _)] if a.text() == b.text()))
            {
                return Err(DuplicateKey);
            }
            entries
                .iter_mut()
                .try_for_each(|(_, value)| canonical_order(value))
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    struct Stub;

    impl Tokenizer for Stub {
        fn token(&self, class: TokenClass, _input: &[u8]) -> Vec<u8> {
            format!("[{class:?}]").into_bytes()
        }
    }

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
        fn text(&mut self, max: u64) -> Vec<u8> {
            (0..self.below(max + 1))
                .map(|_| b"aB. -"[self.below(5) as usize])
                .collect()
        }
        fn kind(&mut self) -> ScalarKind {
            [ScalarKind::Str, ScalarKind::Int, ScalarKind::Null][self.below(3) as usize]
        }
        fn node(&mut self, depth: u32) -> Node {
            match if depth >= 3 { 0 } else { self.below(3) } {
                0 => Node::Scalar(self.kind(), self.text(2)),
                1 => Node::Seq((0..self.below(3)).map(|_| self.node(depth + 1)).collect()),
                _ => {
                    let mut entries: Vec<(Vec<u8>, Node)> = Vec::new();
                    for _ in 0..self.below(3) {
                        let key = self.text(2);
                        if !entries.iter().any(|(existing, _)| *existing == key) {
                            entries.push((key, self.node(depth + 1)));
                        }
                    }
                    Node::Map(entries)
                }
            }
        }
        fn pat(&mut self) -> Pat {
            match self.below(4) {
                0 => Pat::Literal(self.text(1)),
                1 => Pat::AnyKey,
                2 => Pat::AnyIndex,
                _ => Pat::TypedKey(ValueType::Identifier { max_len: 2 }),
            }
        }
        fn rule(&mut self) -> Rule {
            Rule {
                pattern: (0..=self.below(3)).map(|_| self.pat()).collect(),
                value_type: match self.below(4) {
                    0 => None,
                    1 => Some(ValueType::Null),
                    2 => Some(ValueType::Enum {
                        values: vec![self.text(2)],
                    }),
                    _ => Some(ValueType::Identifier { max_len: 2 }),
                },
            }
        }
    }

    fn check_walk(
        rules: &[Rule],
        matcher: &Matcher,
        input: &Node,
        output: &OutNode,
        path: &mut Vec<Option<Vec<u8>>>,
        shown: &mut usize,
    ) {
        let segs = |path: &[Option<Vec<u8>>]| -> Vec<Vec<u8>> {
            path.iter()
                .map(|step| step.clone().unwrap_or_default())
                .collect()
        };
        let owned = segs(path);
        let as_path: Vec<Seg<'_>> = path
            .iter()
            .zip(&owned)
            .map(|(step, key)| {
                if step.is_some() {
                    Seg::Key(key)
                } else {
                    Seg::Index
                }
            })
            .collect();
        match (input, output) {
            (Node::Scalar(kind, text), out) => match (
                decide_scalar(rules, matcher, &as_path, *kind, text).token_class(),
                out,
            ) {
                (None, OutNode::Clear(out_kind, out_text)) => {
                    assert_eq!(out_kind, kind);
                    let expected = if *kind == ScalarKind::Null {
                        b"null".to_vec()
                    } else {
                        text.clone()
                    };
                    assert_eq!(*out_text, expected);
                    *shown += 1;
                }
                (Some(class), OutNode::Token(out_class, _)) => assert_eq!(class, *out_class),
                other => panic!("scalar disagrees with its decision: {other:?}"),
            },
            (Node::Seq(items), OutNode::Seq(out_items)) => {
                assert_eq!(items.len(), out_items.len());
                for (item, out_item) in items.iter().zip(out_items) {
                    path.push(None);
                    check_walk(rules, matcher, item, out_item, path, shown);
                    path.pop();
                }
            }
            (Node::Map(entries), OutNode::Map(out_entries)) => {
                assert_eq!(entries.len(), out_entries.len());
                for ((key, value), (out_key, out_value)) in entries.iter().zip(out_entries) {
                    match (
                        decide_key(rules, matcher, &as_path, key).token_class(),
                        out_key,
                    ) {
                        (None, OutKey::Clear(text)) => {
                            assert_eq!(text, key);
                            *shown += 1;
                        }
                        (Some(class), OutKey::Token(out_class, _)) => assert_eq!(class, *out_class),
                        other => panic!("key disagrees with its decision: {other:?}"),
                    }
                    path.push(Some(key.clone()));
                    check_walk(rules, matcher, value, out_value, path, shown);
                    path.pop();
                }
            }
            other => panic!("shape differs: {other:?}"),
        }
    }

    /// The walk decides every item at its own path and applies the decision.
    #[test]
    fn the_walk_applies_each_decision_at_its_own_path() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let mut shown = 0;
        for _ in 0..60_000 {
            let tree = rng.node(0);
            let rules: Vec<Rule> = (0..=rng.below(2)).map(|_| rng.rule()).collect();
            let matcher = Matcher::new(&[b"aa".to_vec()], 1).unwrap();
            let redactor = Redactor {
                rules: &rules,
                matcher: &matcher,
                tokenizer: &Stub,
            };
            let output = redactor.redact(&tree, &mut NoObserver);
            check_walk(
                &rules,
                &matcher,
                &tree,
                &output,
                &mut Vec::new(),
                &mut shown,
            );
        }
        assert!(shown > 1000, "too few items shown: {shown}");
    }

    #[test]
    fn canonical_order_sorts_and_refuses_duplicates() {
        let mut node = OutNode::Map(vec![
            (
                OutKey::Token(TokenClass::Redacted, b"[r:b]".to_vec()),
                OutNode::Clear(ScalarKind::Int, b"1".to_vec()),
            ),
            (OutKey::Clear(b"z".to_vec()), OutNode::Seq(vec![])),
            (OutKey::Clear(b"a".to_vec()), OutNode::Seq(vec![])),
        ]);
        canonical_order(&mut node).unwrap();
        let OutNode::Map(entries) = &node else {
            panic!()
        };
        let keys: Vec<&[u8]> = entries.iter().map(|(key, _)| key.text()).collect();
        assert_eq!(keys, vec![&b"a"[..], b"z", b"[r:b]"]);
        let mut duplicate = OutNode::Map(vec![
            (
                OutKey::Token(TokenClass::Secret, b"[s:x]".to_vec()),
                OutNode::Seq(vec![]),
            ),
            (
                OutKey::Token(TokenClass::Secret, b"[s:x]".to_vec()),
                OutNode::Seq(vec![]),
            ),
        ]);
        assert_eq!(canonical_order(&mut duplicate), Err(DuplicateKey));
    }
}
