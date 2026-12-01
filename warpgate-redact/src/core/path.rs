//! Key paths and rule patterns.
//!
//! This file depends only on `std` and the sibling `types` module so that the
//! Kani harnesses in `security/kani` can load it unchanged.

use super::types::{ScalarKind, ValueType, accepts};

/// One step of a path through a parsed document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seg<'a> {
    /// A mapping key, as written in the source.
    Key(&'a [u8]),
    /// A sequence element. The position is irrelevant to matching.
    Index,
}

/// One step of a rule pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pat {
    /// Exactly this mapping key (compared byte for byte).
    Literal(Vec<u8>),
    /// Any mapping key. The key itself is not shown in clear.
    AnyKey,
    /// Any mapping key accepted by the type. Such keys are shown in clear;
    /// keys the type refuses are not matched at all.
    TypedKey(ValueType),
    /// Any sequence element.
    AnyIndex,
}

/// Whether a single pattern step matches a single path step.
pub fn segment_matches(pat: &Pat, seg: &Seg<'_>) -> bool {
    match (pat, seg) {
        (Pat::Literal(literal), Seg::Key(key)) => literal.as_slice() == *key,
        (Pat::AnyKey, Seg::Key(_)) | (Pat::AnyIndex, Seg::Index) => true,
        (Pat::TypedKey(key_type), Seg::Key(key)) => accepts(key_type, ScalarKind::Str, key),
        (Pat::Literal(_) | Pat::AnyKey | Pat::TypedKey(_), Seg::Index)
        | (Pat::AnyIndex, Seg::Key(_)) => false,
    }
}

/// Whether `pattern` matches `path` exactly: same length, every step
/// matching. A pattern never matches a longer or shorter path.
pub fn pattern_matches(pattern: &[Pat], path: &[Seg<'_>]) -> bool {
    pattern.len() == path.len()
        && pattern
            .iter()
            .zip(path.iter())
            .all(|(pat, seg)| segment_matches(pat, seg))
}

/// Whether `pattern` names `key`, found in the mapping at `parent`, so that
/// the key may be shown in clear: the pattern continues past `parent`, its
/// first `parent.len()` steps match `parent`, and the next step is either the
/// literal key or a typed key whose type accepts it. A plain wildcard never
/// names a key.
pub fn names_key(pattern: &[Pat], parent: &[Seg<'_>], key: &[u8]) -> bool {
    let Some(prefix) = pattern.get(..parent.len()) else {
        return false;
    };
    let Some(next) = pattern.get(parent.len()) else {
        return false;
    };
    pattern_matches(prefix, parent)
        && match next {
            Pat::Literal(literal) => literal.as_slice() == key,
            Pat::TypedKey(key_type) => accepts(key_type, ScalarKind::Str, key),
            Pat::AnyKey | Pat::AnyIndex => false,
        }
}
