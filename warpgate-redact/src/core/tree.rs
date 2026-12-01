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

fn dictionary_reason(matcher: &Matcher, text: &[u8]) -> Option<Reason> {
    match matcher.find(text) {
        Hit::None => None,
        Hit::Exact(_) => Some(Reason::Secret),
        Hit::Contains => Some(Reason::ContainsSecret),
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
    if let Some(reason) = dictionary_reason(matcher, text) {
        return reason;
    }
    let mut first_match = None;
    for (index, rule) in rules.iter().enumerate() {
        if !pattern_matches(&rule.pattern, path) {
            continue;
        }
        if let Some(value_type) = &rule.value_type {
            first_match.get_or_insert(index);
            if accepts(value_type, kind, text) && (kind == ScalarKind::Null || is_clear_text(text))
            {
                return Reason::Allowed { rule: index };
            }
        }
    }
    match first_match {
        Some(rule) => Reason::TypeRejected { rule },
        None => Reason::NoRule,
    }
}

/// Decides a mapping key found in the mapping at `parent`. It is shown only
/// if no dictionary entry is found in it, some rule names it (literally or by
/// a typed key) right after a prefix matching `parent`, and it only has clear
/// bytes.
pub fn decide_key(rules: &[Rule], matcher: &Matcher, parent: &[Seg<'_>], key: &[u8]) -> Reason {
    if let Some(reason) = dictionary_reason(matcher, key) {
        return reason;
    }
    if !is_clear_text(key) {
        return Reason::NoRule;
    }
    match rules
        .iter()
        .position(|rule| names_key(&rule.pattern, parent, key))
    {
        Some(rule) => Reason::Allowed { rule },
        None => Reason::NoRule,
    }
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
