// Property 1: whatever the final gate lets through contains no dictionary
// entry under the documented transformations, and nothing is published
// unless the gate passed.
//
// The property is proved in small pieces so that each harness stays cheap:
//   a. `fold` is "lowercase ASCII letters, delete . - _";
//   b. `folded_match_at(h, i, n)` holds exactly when some substring of `h`
//      starting at `i` folds to `n` (the per-position property);
//   c. the gate scan holds exactly when some needle matches at some position;
//   d. the needles of an entry are exactly its folded spelling and, for a
//      dotted entry, its folded reversed-label spelling;
//   e. the gate approves only bytes on which the scan finds nothing and that
//      are printable ASCII or newline, and approves exactly those bytes;
//   f. a source is published only with bytes and a name the gate approved.
// Together: approved bytes contain no substring that folds to a spelling of
// an entry. Bounds are listed in security/README.md.
#[path = "../../warpgate-redact/src/core/matcher.rs"]
mod matcher;

use matcher::{Decision, Hit, Matcher, decide, folded_match_at, gate};

// ---------------------------------------------------------------- spec

fn spec_keep(byte: &&u8) -> bool {
    **byte != b'.' && **byte != b'-' && **byte != b'_'
}

fn spec_lower(byte: &u8) -> u8 {
    if *byte >= b'A' && *byte <= b'Z' { *byte + 32 } else { *byte }
}

/// Whether `text`, with . - _ deleted and A-Z lowercased, is `folded`.
fn spec_folds_to(text: &[u8], folded: &[u8]) -> bool {
    text.iter().filter(spec_keep).map(spec_lower).eq(folded.iter().copied())
}

fn spec_publishable(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == b'\n' || (byte >= 0x20 && byte <= 0x7e))
}

// ---------------------------------------------------------- generators

/// A fixed buffer with a symbolic length: no allocation of symbolic size.
struct Text<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Text<N> {
    /// Bytes from {a, A, b, ., -, _}: both letter cases, a second letter and
    /// every separator. Matching does not treat other bytes specially
    /// (proof `fold_lowercases_and_drops_separators` covers all 256 values).
    fn small() -> Self {
        let bytes: [u8; N] = std::array::from_fn(|_| match kani::any::<u8>() % 6 {
            0 => b'a',
            1 => b'A',
            2 => b'b',
            3 => b'.',
            4 => b'-',
            _ => b'_',
        });
        let len: usize = kani::any();
        kani::assume(len <= N);
        Self { bytes, len }
    }

    fn arbitrary() -> Self {
        let len: usize = kani::any();
        kani::assume(len <= N);
        Self { bytes: kani::any(), len }
    }

    fn get(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

// -------------------------------------------------------------- proofs

/// (a) Folding, for every byte value.
#[kani::proof]
#[kani::unwind(5)]
fn fold_lowercases_and_drops_separators() {
    let text = Text::<4>::arbitrary();
    let folded = matcher::fold(text.get());
    assert!(spec_folds_to(text.get(), &folded));
    kani::cover!(folded.len() < text.len, "a separator was dropped");
}

/// (b) The per-position property.
#[kani::proof]
#[kani::unwind(6)]
fn a_match_at_a_position_is_a_substring_that_folds_to_the_needle() {
    let haystack = Text::<4>::small();
    let haystack = haystack.get();
    let needle = Text::<3>::small();
    let needle = needle.get();
    // Needles are folded: no separators, no capitals, never empty.
    kani::assume(!needle.is_empty() && needle.iter().all(|&byte| byte == b'a' || byte == b'b'));
    let start: usize = kani::any();
    kani::assume(start <= haystack.len());
    let matched = folded_match_at(haystack, start, needle);
    let mut spec = false;
    for end in start..=haystack.len() {
        spec |= spec_folds_to(&haystack[start..end], needle);
    }
    assert_eq!(matched, spec);
    kani::cover!(matched && haystack[start..].iter().any(|&b| b == b'.' || b == b'A'), "match through a separator or capital");
    kani::cover!(!matched && start < haystack.len(), "no match");
}

/// (c) The gate scan is "some needle matches at some position".
#[kani::proof]
#[kani::unwind(6)]
fn the_scan_tries_every_needle_at_every_position() {
    let entry = Text::<3>::small();
    let haystack = Text::<4>::small();
    let haystack = haystack.get();
    let Ok(matcher) = Matcher::new(&[entry.get().to_vec()], 1) else {
        return;
    };
    let mut spec = false;
    for needle in matcher.needles() {
        assert!(!needle.is_empty());
        for start in 0..=haystack.len() {
            spec |= folded_match_at(haystack, start, needle);
        }
    }
    let found = matcher.found_anywhere(haystack);
    assert_eq!(found, spec);
    kani::cover!(found, "found");
    kani::cover!(!found && !haystack.is_empty(), "not found");
}

/// (d) An entry's needles are its folded spelling and, if it has a dot, its
/// folded reversed-label spelling; entries that fold shorter than the
/// minimum are refused.
#[kani::proof]
#[kani::unwind(5)]
fn needles_are_the_documented_spellings() {
    let entry = Text::<3>::small();
    let entry = entry.get();
    let min: usize = kani::any();
    kani::assume(min >= 1 && min <= 3);
    let folded = matcher::fold(entry);
    let Ok(matcher) = Matcher::new(&[entry.to_vec()], min) else {
        assert!(folded.len() < min);
        return;
    };
    assert!(folded.len() >= min);
    assert_eq!(matcher.canonical(0), Some(folded.as_slice()));
    // Reversed labels of an entry with at most one dot: "x.y" -> "y.x".
    let reversed: Option<Vec<u8>> = entry.iter().position(|&byte| byte == b'.').map(|dot| {
        let mut out = entry[dot + 1..].to_vec();
        out.push(b'.');
        out.extend_from_slice(&entry[..dot]);
        out
    });
    let dots = entry.iter().filter(|&&byte| byte == b'.').count();
    let needles: Vec<&[u8]> = matcher.needles().collect();
    assert!(needles.contains(&folded.as_slice()));
    if dots == 1 {
        let reversed = matcher::fold(&reversed.unwrap());
        assert!(needles.contains(&reversed.as_slice()));
        assert!(needles.iter().all(|needle| *needle == folded.as_slice() || *needle == reversed.as_slice()));
        kani::cover!(reversed != folded, "a distinct reversed spelling");
    } else if dots == 0 {
        assert!(needles == [folded.as_slice()]);
    }
}

/// (e) The gate.
#[kani::proof]
#[kani::unwind(6)]
fn the_gate_approves_exactly_the_clean_bytes() {
    let entry = Text::<3>::small();
    let haystack = Text::<3>::arbitrary();
    let haystack = haystack.get();
    let Ok(matcher) = Matcher::new(&[entry.get().to_vec()], 1) else {
        return;
    };
    let clean = !matcher.found_anywhere(haystack) && spec_publishable(haystack);
    match gate(&matcher, haystack) {
        Ok(approved) => {
            assert!(clean);
            assert!(approved.bytes() == haystack);
            kani::cover!(!haystack.is_empty(), "approved");
        }
        Err(_) => {
            assert!(!clean);
            kani::cover!(spec_publishable(haystack), "refused for a secret alone");
            kani::cover!(!spec_publishable(haystack), "refused for a byte");
        }
    }
}

/// (f) Publication requires rendering to succeed and the gate to approve
/// both the name and the exact bytes.
#[kani::proof]
#[kani::unwind(6)]
fn nothing_is_published_unless_the_gate_passed() {
    let entry = Text::<2>::small();
    let name = Text::<2>::small();
    let bytes = Text::<3>::small();
    let bytes = bytes.get().to_vec();
    let rendered: Result<Vec<u8>, ()> = if kani::any() { Ok(bytes.clone()) } else { Err(()) };
    let Ok(matcher) = Matcher::new(&[entry.get().to_vec()], 1) else {
        return;
    };
    match decide(&matcher, name.get(), &rendered) {
        Decision::Publish(approved) => {
            assert!(rendered.is_ok());
            assert!(approved.bytes() == bytes.as_slice());
            assert!(gate(&matcher, &bytes).is_ok());
            assert!(gate(&matcher, name.get()).is_ok());
            kani::cover!(!bytes.is_empty(), "published");
        }
        Decision::Withdraw => {
            assert!(rendered.is_err() || gate(&matcher, &bytes).is_err() || gate(&matcher, name.get()).is_err());
            kani::cover!(rendered.is_ok(), "withdrawn after rendering");
        }
    }
}

/// The redactor's per-string lookup agrees with the needles: an exact hit
/// means the whole string folds to a needle; any hit means some needle is
/// found in it.
#[kani::proof]
#[kani::unwind(6)]
fn the_redactor_lookup_agrees_with_the_scan() {
    let entry = Text::<3>::small();
    let text = Text::<3>::small();
    let text = text.get();
    let Ok(matcher) = Matcher::new(&[entry.get().to_vec()], 1) else {
        return;
    };
    let hit = matcher.find(text);
    assert_eq!(hit != Hit::None, matcher.found_anywhere(text));
    if let Hit::Exact(index) = hit {
        assert_eq!(index, 0);
        assert!(matcher.needles().any(|needle| spec_folds_to(text, needle)));
    }
    kani::cover!(matches!(hit, Hit::Exact(_)), "exact");
    kani::cover!(hit == Hit::Contains, "contains");
}
