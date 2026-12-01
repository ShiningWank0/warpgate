//! Dictionary matching and the final publication gate.
//!
//! This file has no dependencies outside `std` so that the Kani harnesses in
//! `security/kani` can load it unchanged.
//!
//! # Documented transformations
//!
//! A dictionary entry `e` is *found* in a byte string `h` when some contiguous
//! substring `t` of `h` satisfies `fold(t) == fold(v)` for `v` = `e` or, when
//! `e` contains a `.`, `v` = `e` with its dot-separated labels in reverse
//! order. `fold` is:
//!
//! 1. ASCII letters are lowercased (other bytes, including non-ASCII, are
//!    compared exactly);
//! 2. every `.`, `-` and `_` is removed.
//!
//! So `Example.Invalid`, `example-invalid`, `EXAMPLE_INVALID`,
//! `exampleinvalid`, `ex.ample-inv_alid` and `invalid.example` all match the
//! entry `example.invalid`. Entries whose folded form is shorter than
//! [`MIN_ENTRY_LEN`] bytes are rejected by the caller.

/// The shortest folded dictionary entry that may be used. Shorter entries
/// would also hit unrelated text (and tokens) too often to be useful, and are
/// refused rather than silently ignored.
pub const MIN_ENTRY_LEN: usize = 6;

/// Bytes ignored by matching.
pub const fn is_separator(byte: u8) -> bool {
    matches!(byte, b'.' | b'-' | b'_')
}

/// Bytes that may appear in a published file: printable ASCII and newline.
pub const fn is_publishable_byte(byte: u8) -> bool {
    matches!(byte, b'\n' | 0x20..=0x7e)
}

/// The folded form of a byte string (see the module documentation).
pub fn fold(text: &[u8]) -> Vec<u8> {
    text.iter()
        .filter(|byte| !is_separator(**byte))
        .map(u8::to_ascii_lowercase)
        .collect()
}

/// `text` with its `.`-separated labels in reverse order, if it has a dot.
pub fn reversed_labels(text: &[u8]) -> Option<Vec<u8>> {
    if !text.contains(&b'.') {
        return None;
    }
    let mut out = Vec::with_capacity(text.len());
    for (i, label) in text.rsplit(|byte| *byte == b'.').enumerate() {
        if i > 0 {
            out.push(b'.');
        }
        out.extend_from_slice(label);
    }
    Some(out)
}

/// Whether `needle` occurs in `haystack` as a contiguous byte substring.
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Whether the folded `needle` (non-empty) starts at a position of `haystack`
/// whose byte is not a separator, reading `haystack` through the folding.
/// Written independently from [`fold`] so that the gate does not share its
/// matching code with the redactor.
pub(crate) fn folded_match_at(haystack: &[u8], start: usize, needle: &[u8]) -> bool {
    let mut rest = haystack.iter().skip(start);
    for wanted in needle {
        loop {
            match rest.next() {
                None => return false,
                Some(byte) if is_separator(*byte) => {}
                Some(byte) => {
                    if byte.to_ascii_lowercase() != *wanted {
                        return false;
                    }
                    break;
                }
            }
        }
    }
    true
}

/// How a string relates to the dictionary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hit {
    /// No entry is found in the string.
    None,
    /// The folded string equals the folded form of entry `index` (or of its
    /// reversed-label variant).
    Exact(usize),
    /// Some entry is found inside the string, but the string is longer.
    Contains,
}

/// Why a dictionary entry was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryError {
    /// The folded entry is shorter than the minimum length.
    TooShort,
}

/// A set of dictionary entries, stored in folded form together with their
/// reversed-label variants.
#[derive(Clone, Debug, Default)]
pub struct Matcher {
    /// Folded forms of the entries, without duplicates.
    canonical: Vec<Vec<u8>>,
    /// Folded forms to search for, each with the index of its canonical entry.
    needles: Vec<(Vec<u8>, usize)>,
}

impl Matcher {
    /// Builds a matcher. Every entry's folded form must be at least
    /// `min_len` bytes long (and never empty).
    pub fn new(entries: &[Vec<u8>], min_len: usize) -> Result<Self, EntryError> {
        let mut matcher = Self::default();
        for entry in entries {
            let folded = fold(entry);
            if folded.is_empty() || folded.len() < min_len {
                return Err(EntryError::TooShort);
            }
            let known = matcher.canonical.iter().position(|known| *known == folded);
            let index = known.unwrap_or(matcher.canonical.len());
            if known.is_none() {
                matcher.canonical.push(folded.clone());
            }
            // Folding removes dots, so the reversed-label spelling has the
            // same folded length and is never too short.
            let reversed = reversed_labels(entry).map(|reversed| fold(&reversed));
            for needle in std::iter::once(folded).chain(reversed) {
                if !matcher.needles.iter().any(|(known, _)| *known == needle) {
                    matcher.needles.push((needle, index));
                }
            }
        }
        Ok(matcher)
    }

    /// The number of distinct entries.
    pub const fn len(&self) -> usize {
        self.canonical.len()
    }

    /// Whether the matcher has no entries.
    pub const fn is_empty(&self) -> bool {
        self.canonical.is_empty()
    }

    /// The folded form of entry `index`, used as the input of secret tokens.
    pub fn canonical(&self, index: usize) -> Option<&[u8]> {
        self.canonical.get(index).map(Vec::as_slice)
    }

    /// The folded spellings searched for (entries and reversed-label
    /// variants), without duplicates.
    pub fn needles(&self) -> impl Iterator<Item = &[u8]> {
        self.needles.iter().map(|(needle, _)| needle.as_slice())
    }

    /// How `text` relates to the dictionary. Used by the redactor for every
    /// string that could otherwise be emitted in clear.
    pub fn find(&self, text: &[u8]) -> Hit {
        let folded = fold(text);
        for (needle, index) in &self.needles {
            if folded == *needle {
                return Hit::Exact(*index);
            }
        }
        for (needle, _) in &self.needles {
            if contains_bytes(&folded, needle) {
                return Hit::Contains;
            }
        }
        Hit::None
    }

    /// Whether any entry is found anywhere in `bytes`. This is the scan used
    /// by the final gate; it reads the bytes in place instead of folding a
    /// copy first.
    pub fn found_anywhere(&self, bytes: &[u8]) -> bool {
        for (needle, _) in &self.needles {
            for start in 0..bytes.len() {
                if folded_match_at(bytes, start, needle) {
                    return true;
                }
            }
        }
        false
    }
}

/// Bytes that passed the final gate. Only [`gate`] can construct this value,
/// and the publisher only accepts this type, so nothing is published without
/// passing the gate.
#[derive(Debug)]
pub struct Approved<'a> {
    bytes: &'a [u8],
}

impl<'a> Approved<'a> {
    /// The approved bytes, exactly as they were checked.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// Why the final gate refused a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateError {
    /// A byte outside printable ASCII and newline.
    ForbiddenByte,
    /// A dictionary entry was found.
    SecretFound,
}

/// The final gate: checks the exact bytes to be published.
pub fn gate<'a>(matcher: &Matcher, bytes: &'a [u8]) -> Result<Approved<'a>, GateError> {
    if !bytes.iter().all(|byte| is_publishable_byte(*byte)) {
        return Err(GateError::ForbiddenByte);
    }
    if matcher.found_anywhere(bytes) {
        return Err(GateError::SecretFound);
    }
    Ok(Approved { bytes })
}

/// What to do with one source after rendering.
#[derive(Debug)]
pub enum Decision<'a> {
    /// Publish exactly these approved bytes.
    Publish(Approved<'a>),
    /// Remove any earlier copy and mark the source unavailable.
    Withdraw,
}

/// Decides the fate of a rendered source: rendering errors and gate failures
/// both withdraw it; the file name is checked by the gate as well.
pub fn decide<'a, E>(
    matcher: &Matcher,
    name: &[u8],
    rendered: &'a Result<Vec<u8>, E>,
) -> Decision<'a> {
    let Ok(bytes) = rendered else {
        return Decision::Withdraw;
    };
    if gate(matcher, name).is_err() {
        return Decision::Withdraw;
    }
    match gate(matcher, bytes) {
        Ok(approved) => Decision::Publish(approved),
        Err(_) => Decision::Withdraw,
    }
}

/// Exhaustive bounded checks of the matcher and the gate against a plainly
/// written specification. These replace model checking for the string
/// scanning code: every input within the bounds below is tried.
#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Both letter cases, a second letter and every separator.
    const ALPHABET: &[u8] = b"aAb.-_";

    fn all_strings(max_len: usize) -> Vec<Vec<u8>> {
        let mut out = vec![Vec::new()];
        let mut layer = vec![Vec::new()];
        for _ in 0..max_len {
            let mut next = Vec::new();
            for prefix in &layer {
                for &byte in ALPHABET {
                    let mut text = prefix.clone();
                    text.push(byte);
                    next.push(text);
                }
            }
            out.extend(next.iter().cloned());
            layer = next;
        }
        out
    }

    /// Lowercase A-Z, delete `.`, `-` and `_`.
    fn spec_strip(text: &[u8]) -> Vec<u8> {
        text.iter()
            .filter(|byte| !b".-_".contains(byte))
            .map(|byte| {
                if byte.is_ascii_uppercase() {
                    byte + 32
                } else {
                    *byte
                }
            })
            .collect()
    }

    /// The entry and, when it has a dot, its labels in reverse order.
    fn spec_spellings(entry: &[u8]) -> Vec<Vec<u8>> {
        let mut out = vec![entry.to_vec()];
        if entry.contains(&b'.') {
            let mut labels: Vec<&[u8]> = entry.split(|byte| *byte == b'.').collect();
            labels.reverse();
            out.push(labels.join(&b'.'));
        }
        out
    }

    /// Some substring of `text` strips to the stripped form of a spelling.
    fn spec_found(text: &[u8], entry: &[u8]) -> bool {
        spec_spellings(entry).iter().any(|spelling| {
            let target = spec_strip(spelling);
            (0..=text.len()).any(|start| {
                (start..=text.len()).any(|end| spec_strip(&text[start..end]) == target)
            })
        })
    }

    /// Every text of up to 6 bytes against every entry of up to 3 bytes.
    #[test]
    fn scan_lookup_and_gate_match_the_specification() {
        let texts = all_strings(6);
        let mut found_count = 0;
        for entry in all_strings(3).into_iter().filter(|entry| !entry.is_empty()) {
            let Ok(matcher) = Matcher::new(std::slice::from_ref(&entry), 1) else {
                assert_eq!(spec_strip(&entry), Vec::<u8>::new());
                continue;
            };
            for text in &texts {
                let expected = spec_found(text, &entry);
                assert_eq!(
                    matcher.found_anywhere(text),
                    expected,
                    "scan {entry:?} in {text:?}"
                );
                found_count += usize::from(expected);
                match matcher.find(text) {
                    Hit::None => assert!(!expected, "lookup {entry:?} in {text:?}"),
                    Hit::Contains => assert!(expected),
                    Hit::Exact(index) => {
                        assert_eq!(index, 0);
                        assert!(
                            spec_spellings(&entry)
                                .iter()
                                .any(|spelling| spec_strip(spelling) == spec_strip(text))
                        );
                    }
                }
                match gate(&matcher, text) {
                    Ok(approved) => {
                        assert!(!expected);
                        assert_eq!(approved.bytes(), text.as_slice());
                    }
                    Err(error) => {
                        assert!(expected);
                        assert_eq!(error, GateError::SecretFound);
                    }
                }
            }
            assert_eq!(matcher.canonical(0), Some(spec_strip(&entry).as_slice()));
        }
        assert!(found_count > 0);
    }

    /// The gate refuses any byte outside printable ASCII and newline, alone
    /// or next to any other byte.
    #[test]
    fn the_gate_refuses_unprintable_bytes() {
        let matcher = Matcher::new(&[b"secret".to_vec()], 1).unwrap();
        for first in 0..=255u8 {
            let printable = first == b'\n' || (0x20..=0x7e).contains(&first);
            assert_eq!(gate(&matcher, &[first]).is_ok(), printable, "{first}");
            for second in [b'a', b'\n', 0, 0x7f, 0xff] {
                let both = printable && (second == b'\n' || (0x20..=0x7e).contains(&second));
                assert_eq!(gate(&matcher, &[first, second]).is_ok(), both);
            }
        }
    }

    #[test]
    fn short_entries_are_refused() {
        assert_eq!(
            Matcher::new(&[b"a.b-c".to_vec()], MIN_ENTRY_LEN).err(),
            Some(EntryError::TooShort)
        );
        assert_eq!(
            Matcher::new(&[b"--".to_vec()], 1).err(),
            Some(EntryError::TooShort)
        );
        assert!(Matcher::new(&[b"ex.ample".to_vec()], MIN_ENTRY_LEN).is_ok());
    }

    /// Publication needs a rendered file, and both the name and the bytes
    /// must pass the gate.
    #[test]
    fn publication_requires_every_check() {
        let matcher = Matcher::new(&[b"example.invalid".to_vec()], MIN_ENTRY_LEN).unwrap();
        let clean: Result<Vec<u8>, ()> = Ok(b"a: 1\n".to_vec());
        let dirty: Result<Vec<u8>, ()> = Ok(b"a: Example-Invalid\n".to_vec());
        let failed: Result<Vec<u8>, ()> = Err(());
        assert!(
            matches!(decide(&matcher, b"ok.yaml", &clean), Decision::Publish(a) if a.bytes() == b"a: 1\n")
        );
        assert!(matches!(
            decide(&matcher, b"ok.yaml", &dirty),
            Decision::Withdraw
        ));
        assert!(matches!(
            decide(&matcher, b"ok.yaml", &failed),
            Decision::Withdraw
        ));
        assert!(matches!(
            decide(&matcher, b"invalid.example.yaml", &clean),
            Decision::Withdraw
        ));
        assert!(matches!(
            decide(&matcher, b"ok\x01.yaml", &clean),
            Decision::Withdraw
        ));
    }
}
