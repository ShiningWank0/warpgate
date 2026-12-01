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

/// Whether a pattern matches a path, given how single steps match: the same
/// number of steps and every step matching. Generic so that Kani can verify
/// this combination without strings; `pattern_matches` is this function with
/// [`segment_matches`].
pub fn steps_match<P, S>(pattern: &[P], path: &[S], step: impl Fn(&P, &S) -> bool) -> bool {
    pattern.len() == path.len()
        && pattern
            .iter()
            .zip(path.iter())
            .all(|(pat, seg)| step(pat, seg))
}

/// Whether a pattern names a key in the mapping at `parent`: the pattern is
/// longer than `parent`, its first `parent.len()` steps match `parent`, and
/// `names` accepts its next step. Generic for the same reason as
/// [`steps_match`].
pub fn names_with<P, S>(
    pattern: &[P],
    parent: &[S],
    step: impl Fn(&P, &S) -> bool,
    names: impl Fn(&P) -> bool,
) -> bool {
    let Some(prefix) = pattern.get(..parent.len()) else {
        return false;
    };
    let Some(next) = pattern.get(parent.len()) else {
        return false;
    };
    steps_match(prefix, parent, step) && names(next)
}

/// Whether `pattern` matches `path` exactly: same length, every step
/// matching. A pattern never matches a longer or shorter path.
pub fn pattern_matches(pattern: &[Pat], path: &[Seg<'_>]) -> bool {
    steps_match(pattern, path, segment_matches)
}

/// Whether `pattern` names `key`, found in the mapping at `parent`, so that
/// the key may be shown in clear: the pattern continues past `parent`, its
/// first `parent.len()` steps match `parent`, and the next step is either the
/// literal key or a typed key whose type accepts it. A plain wildcard never
/// names a key.
pub fn names_key(pattern: &[Pat], parent: &[Seg<'_>], key: &[u8]) -> bool {
    names_with(pattern, parent, segment_matches, |next| match next {
        Pat::Literal(literal) => literal.as_slice() == key,
        Pat::TypedKey(key_type) => accepts(key_type, ScalarKind::Str, key),
        Pat::AnyKey | Pat::AnyIndex => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every combination of step kinds, with equal and unequal keys and keys
    /// a typed step accepts and refuses.
    #[test]
    fn single_steps() {
        let typed = Pat::TypedKey(ValueType::Identifier { max_len: 1 });
        let cases: [(&Pat, Seg<'_>, bool); 12] = [
            (&Pat::Literal(b"a".to_vec()), Seg::Key(b"a"), true),
            (&Pat::Literal(b"a".to_vec()), Seg::Key(b"aa"), false),
            (&Pat::Literal(b"a".to_vec()), Seg::Key(b"A"), false),
            (&Pat::Literal(b"a".to_vec()), Seg::Index, false),
            (&Pat::AnyKey, Seg::Key(b"x.y"), true),
            (&Pat::AnyKey, Seg::Index, false),
            (&typed, Seg::Key(b"a"), true),
            (&typed, Seg::Key(b"ab"), false),
            (&typed, Seg::Key(b"."), false),
            (&typed, Seg::Index, false),
            (&Pat::AnyIndex, Seg::Index, true),
            (&Pat::AnyIndex, Seg::Key(b"0"), false),
        ];
        for (pat, seg, expected) in cases {
            assert_eq!(segment_matches(pat, &seg), expected, "{pat:?} {seg:?}");
        }
    }

    #[test]
    fn keys_are_named_only_literally_or_by_type() {
        let pattern = [
            Pat::Literal(b"s".to_vec()),
            Pat::AnyKey,
            Pat::Literal(b"image".to_vec()),
        ];
        let typed = [
            Pat::Literal(b"s".to_vec()),
            Pat::TypedKey(ValueType::Identifier { max_len: 8 }),
        ];
        assert!(names_key(&pattern, &[], b"s"));
        assert!(!names_key(&pattern, &[Seg::Key(b"s")], b"web"));
        assert!(names_key(
            &pattern,
            &[Seg::Key(b"s"), Seg::Key(b"web")],
            b"image"
        ));
        assert!(!names_key(
            &pattern,
            &[Seg::Key(b"t"), Seg::Key(b"web")],
            b"image"
        ));
        assert!(!names_key(
            &pattern,
            &[Seg::Key(b"s"), Seg::Key(b"web"), Seg::Key(b"image")],
            b"x"
        ));
        assert!(names_key(&typed, &[Seg::Key(b"s")], b"web"));
        assert!(!names_key(&typed, &[Seg::Key(b"s")], b"a.b"));
    }
}
