//! Masking of registered secret values in a byte stream.
//!
//! Every byte of the input that lies inside an occurrence of a registered
//! value is withheld; each maximal run of such bytes is replaced by one
//! [`MARKER`]. Occurrences may overlap or touch: their union is masked.
//! Bytes outside every occurrence pass unchanged and in order.
//!
//! The output depends only on the whole stream, never on how it was cut into
//! chunks: [`Masker`] holds back exactly the tail that is still a prefix of
//! some value (the depth of the Aho-Corasick state) and releases everything
//! before it. [`Masker::finish`] releases the tail at the end of the stream.
//!
//! Only `std` is used here, so the Kani harnesses in
//! `security/kani/secret_mask.rs` can include this file as it is. The
//! masker is generic over its automaton ([`Automaton`]), where it holds
//! bytes ([`Held`]) and where it releases them ([`Out`]): in use these are
//! [`Patterns`], a `VecDeque` and a `Vec`; the proofs run the same masker
//! over fixed-size arrays.

use std::collections::VecDeque;

/// What replaces each masked run
pub const MARKER: &[u8] = b"[MASKED]";
/// Shortest value that may be registered, in bytes
pub const MIN_VALUE_LEN: usize = 8;
/// Longest value that may be registered, in bytes
pub const MAX_VALUE_LEN: usize = 4096;
/// Most values that may be registered
pub const MAX_VALUES: usize = 256;
/// Most bytes all registered values may hold together
pub const MAX_TOTAL_LEN: usize = 64 * 1024;

const ROOT: u32 = 0;

#[derive(Clone, Debug, Default)]
struct Node {
    /// Children sorted by byte
    next: Vec<(u8, u32)>,
    fail: u32,
    /// Length of the path from the root
    depth: u32,
    /// Length of the longest pattern that is a suffix of this path, or 0
    longest: u32,
}

/// An Aho-Corasick automaton over the patterns to mask.
#[derive(Clone, Debug)]
pub struct Patterns {
    nodes: Vec<Node>,
}

impl Default for Patterns {
    fn default() -> Self {
        Self::new(std::iter::empty::<&[u8]>())
    }
}

#[allow(
    clippy::indexing_slicing,
    reason = "node ids are only ever indexes of pushed nodes"
)]
impl Patterns {
    /// Empty patterns are ignored.
    pub fn new<'a>(patterns: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut nodes = vec![Node::default()];
        for pattern in patterns {
            if pattern.is_empty() {
                continue;
            }
            let mut at = ROOT;
            for &byte in pattern {
                at = match child(&nodes[at as usize], byte) {
                    Some(next) => next,
                    None => {
                        let id = nodes.len() as u32;
                        let depth = nodes[at as usize].depth + 1;
                        nodes.push(Node {
                            depth,
                            ..Node::default()
                        });
                        let next = &mut nodes[at as usize].next;
                        let index = next.partition_point(|(b, _)| *b < byte);
                        next.insert(index, (byte, id));
                        id
                    }
                };
            }
            let node = &mut nodes[at as usize];
            node.longest = node.depth;
        }

        // Failure links and the longest pattern ending at each node, in
        // breadth-first order so that a node's failure target is done first
        let mut queue: VecDeque<u32> = nodes[ROOT as usize].next.iter().map(|(_, n)| *n).collect();
        while let Some(at) = queue.pop_front() {
            let children = nodes[at as usize].next.clone();
            for (byte, next) in children {
                let mut fail = nodes[at as usize].fail;
                let target = loop {
                    if let Some(found) = child(&nodes[fail as usize], byte) {
                        break found;
                    }
                    if fail == ROOT {
                        break ROOT;
                    }
                    fail = nodes[fail as usize].fail;
                };
                let inherited = nodes[target as usize].longest;
                let node = &mut nodes[next as usize];
                node.fail = target;
                node.longest = node.longest.max(inherited);
                queue.push_back(next);
            }
        }
        Self { nodes }
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.len() == 1
    }

    /// The whole of `input` masked at once. Borrowed when nothing matched.
    pub fn mask<'a>(&self, input: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
        if self.is_empty() {
            return input.into();
        }
        let mut masker = Masker::new();
        let mut out = Vec::with_capacity(input.len());
        masker.push(self, input, &mut out);
        masker.finish(&mut out);
        if out == input {
            input.into()
        } else {
            out.into()
        }
    }

    /// [`Self::mask`] for text. A cut inside a multi-byte character becomes
    /// U+FFFD, which only happens when a value starts or ends mid-character.
    pub fn mask_str<'a>(&self, input: &'a str) -> std::borrow::Cow<'a, str> {
        match self.mask(input.as_bytes()) {
            std::borrow::Cow::Borrowed(_) => input.into(),
            std::borrow::Cow::Owned(bytes) => match String::from_utf8(bytes) {
                Ok(text) => text.into(),
                Err(error) => String::from_utf8_lossy(error.as_bytes())
                    .into_owned()
                    .into(),
            },
        }
    }
}

/// What the masker needs of the automaton over the values: [`Patterns`] in
/// use. State 0 is the start.
pub trait Automaton {
    /// No values: every byte passes
    fn is_empty(&self) -> bool;
    /// The state after `byte`
    fn step(&self, state: u32, byte: u8) -> u32;
    /// How many of the last bytes the state stands for: the longest tail of
    /// the stream that is still the start of some value
    fn depth(&self, state: u32) -> usize;
    /// Length of the longest value that ends here, or 0
    fn longest(&self, state: u32) -> usize;
}

#[allow(
    clippy::indexing_slicing,
    reason = "node ids are only ever indexes of pushed nodes"
)]
impl Automaton for Patterns {
    fn is_empty(&self) -> bool {
        self.nodes.len() == 1
    }

    fn step(&self, mut at: u32, byte: u8) -> u32 {
        loop {
            if let Some(next) = child(&self.nodes[at as usize], byte) {
                return next;
            }
            if at == ROOT {
                return ROOT;
            }
            at = self.nodes[at as usize].fail;
        }
    }

    fn depth(&self, at: u32) -> usize {
        self.nodes[at as usize].depth as usize
    }

    fn longest(&self, at: u32) -> usize {
        self.nodes[at as usize].longest as usize
    }
}

/// Where the masker keeps the bytes it has not released yet, each with
/// whether it is masked
pub trait Held: Default {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn push_back(&mut self, entry: (u8, bool));
    fn pop_front(&mut self) -> Option<(u8, bool)>;
    /// Masks every entry from `start` on
    fn mark_from(&mut self, start: usize);
}

impl Held for VecDeque<(u8, bool)> {
    fn len(&self) -> usize {
        Self::len(self)
    }

    fn push_back(&mut self, entry: (u8, bool)) {
        Self::push_back(self, entry);
    }

    fn pop_front(&mut self) -> Option<(u8, bool)> {
        Self::pop_front(self)
    }

    fn mark_from(&mut self, start: usize) {
        for entry in self.range_mut(start..) {
            entry.1 = true;
        }
    }
}

/// Where the masker releases bytes
pub trait Out {
    /// A byte outside every value
    fn byte(&mut self, byte: u8);
    /// The start of a masked run
    fn marker(&mut self);
    /// Bytes outside every value
    fn bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.byte(byte);
        }
    }
}

impl Out for Vec<u8> {
    fn byte(&mut self, byte: u8) {
        self.push(byte);
    }

    fn marker(&mut self) {
        self.extend_from_slice(MARKER);
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

fn child(node: &Node, byte: u8) -> Option<u32> {
    node.next
        .binary_search_by_key(&byte, |(b, _)| *b)
        .ok()
        .and_then(|index| node.next.get(index))
        .map(|(_, next)| *next)
}

/// The masking state of one stream.
#[derive(Clone, Debug, Default)]
pub struct Masker<H = VecDeque<(u8, bool)>> {
    state: u32,
    /// Bytes not yet released, and whether each is masked
    held: H,
    /// Whether the last released byte was masked (its run's marker is out)
    in_run: bool,
}

impl Masker {
    pub const fn new() -> Self {
        Self {
            state: ROOT,
            held: VecDeque::new(),
            in_run: false,
        }
    }
}

impl<H: Held> Masker<H> {
    /// Bytes held back, waiting to see whether they start a value
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// Masks `input` and appends what can be released to `out`.
    pub fn push<A: Automaton + ?Sized, O: Out + ?Sized>(
        &mut self,
        patterns: &A,
        input: &[u8],
        out: &mut O,
    ) {
        if patterns.is_empty() && self.held.is_empty() {
            // Nothing to match: what follows ends any masked run
            if !input.is_empty() {
                self.in_run = false;
            }
            out.bytes(input);
            return;
        }
        for &byte in input {
            self.feed(patterns, byte, false, out);
        }
    }

    fn feed<A: Automaton + ?Sized, O: Out + ?Sized>(
        &mut self,
        patterns: &A,
        byte: u8,
        masked: bool,
        out: &mut O,
    ) {
        self.state = patterns.step(self.state, byte);
        self.held.push_back((byte, masked));
        let longest = patterns.longest(self.state);
        // The matched value is a suffix of what is held: everything since
        // the state's start is held, and the value is no longer than it
        let start = self.held.len() - longest;
        self.held.mark_from(start);
        let keep = patterns.depth(self.state);
        while self.held.len() > keep {
            if let Some((byte, masked)) = self.held.pop_front() {
                self.release(byte, masked, out);
            }
        }
    }

    fn release<O: Out + ?Sized>(&mut self, byte: u8, masked: bool, out: &mut O) {
        if masked {
            if !self.in_run {
                out.marker();
            }
        } else {
            out.byte(byte);
        }
        self.in_run = masked;
    }

    /// The end of the stream: releases what is held.
    pub fn finish<O: Out + ?Sized>(&mut self, out: &mut O) {
        while let Some((byte, masked)) = self.held.pop_front() {
            self.release(byte, masked, out);
        }
        self.state = ROOT;
        self.in_run = false;
    }

    /// Continues with other patterns (the registry changed). The bytes held
    /// are matched again against the new patterns; what they were masked by
    /// stays masked. Anything released before is not looked at again.
    pub fn rebase<A: Automaton + ?Sized, O: Out + ?Sized>(&mut self, patterns: &A, out: &mut O) {
        let mut held = std::mem::take(&mut self.held);
        self.state = ROOT;
        while let Some((byte, masked)) = held.pop_front() {
            self.feed(patterns, byte, masked, out);
        }
    }
}

/// The patterns one registered value is matched as. The value itself, and
/// when it spans lines: the value with every lone `\n` written `\r\n` (as a
/// terminal shows it), and each of its lines (without the line break) that
/// is at least [`MIN_VALUE_LEN`] bytes long, so that a part of it shown on
/// its own is masked too.
pub fn patterns_of(value: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![value.to_vec()];
    if !value.contains(&b'\n') {
        return out;
    }
    let mut crlf = Vec::with_capacity(value.len() + 16);
    for (i, &byte) in value.iter().enumerate() {
        if byte == b'\n' && i.checked_sub(1).and_then(|j| value.get(j)) != Some(&b'\r') {
            crlf.push(b'\r');
        }
        crlf.push(byte);
    }
    if crlf != value {
        out.push(crlf);
    }
    for line in value.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() >= MIN_VALUE_LEN && !out.iter().any(|p| p == line) {
            out.push(line.to_vec());
        }
    }
    out
}

/// Why a value cannot be registered
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueProblem {
    TooShort,
    TooLong,
    /// Nothing but spaces and line breaks
    Blank,
}

impl ValueProblem {
    pub const fn message(self) -> &'static str {
        match self {
            Self::TooShort => "the value must be at least 8 bytes long",
            Self::TooLong => "the value must be at most 4096 bytes long",
            Self::Blank => "the value must not be only whitespace",
        }
    }
}

pub fn check_value(value: &[u8]) -> Result<(), ValueProblem> {
    if value.len() < MIN_VALUE_LEN {
        return Err(ValueProblem::TooShort);
    }
    if value.len() > MAX_VALUE_LEN {
        return Err(ValueProblem::TooLong);
    }
    if value.iter().all(u8::is_ascii_whitespace) {
        return Err(ValueProblem::Blank);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Masks by definition: marks every byte inside any occurrence of any
    /// pattern, then writes one marker per run of marked bytes
    fn reference(patterns: &[&[u8]], input: &[u8]) -> Vec<u8> {
        let mut covered = vec![false; input.len()];
        for pattern in patterns.iter().filter(|p| !p.is_empty()) {
            if pattern.len() > input.len() {
                continue;
            }
            for start in 0..=input.len() - pattern.len() {
                if &input[start..start + pattern.len()] == *pattern {
                    for c in &mut covered[start..start + pattern.len()] {
                        *c = true;
                    }
                }
            }
        }
        let mut out = vec![];
        for (i, &byte) in input.iter().enumerate() {
            if covered[i] {
                if i == 0 || !covered[i - 1] {
                    out.extend_from_slice(MARKER);
                }
            } else {
                out.push(byte);
            }
        }
        out
    }

    /// A small deterministic generator, so the tests need no new crate and
    /// a failure repeats
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }

        fn bytes(&mut self, alphabet: &[u8], len: usize) -> Vec<u8> {
            (0..len)
                .map(|_| alphabet[self.below(alphabet.len())])
                .collect()
        }
    }

    fn chunked(patterns: &Patterns, input: &[u8], cuts: &[usize]) -> Vec<u8> {
        let mut masker = Masker::new();
        let mut out = vec![];
        let mut at = 0;
        for &cut in cuts {
            masker.push(patterns, &input[at..cut], &mut out);
            at = cut;
        }
        masker.push(patterns, &input[at..], &mut out);
        masker.finish(&mut out);
        out
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn simple_cases() {
        let p = Patterns::new([&b"hunter22"[..], b"s3cr3t-token"]);
        assert_eq!(&*p.mask(b"pw=hunter22;"), b"pw=[MASKED];");
        assert_eq!(&*p.mask(b"hunter22hunter22"), b"[MASKED]");
        assert_eq!(&*p.mask(b"hunter2 hunter22"), b"hunter2 [MASKED]");
        assert_eq!(&*p.mask(b"nothing here"), b"nothing here");
        assert!(matches!(
            p.mask(b"nothing here"),
            std::borrow::Cow::Borrowed(_)
        ));
        // Overlapping values: their union is masked
        let p = Patterns::new([&b"abcdef"[..], b"defghi"]);
        assert_eq!(&*p.mask(b"xabcdefghiy"), b"x[MASKED]y");
        assert_eq!(&*p.mask(b"xdefghiy"), b"x[MASKED]y");
        assert_eq!(p.mask_str("x abcdef y"), "x [MASKED] y");
    }

    #[test]
    fn the_tail_is_held_only_while_it_can_still_become_a_value() {
        let p = Patterns::new([&b"password1"[..]]);
        let mut m = Masker::new();
        let mut out = vec![];
        m.push(&p, b"$ pass", &mut out);
        assert_eq!(out, b"$ ");
        assert_eq!(m.held(), 4);
        m.push(&p, b"port\n", &mut out);
        assert_eq!(out, b"$ passport\n");
        assert_eq!(m.held(), 0);
        m.push(&p, b"passw", &mut out);
        m.finish(&mut out);
        assert_eq!(out, b"$ passport\npassw");
    }

    #[test]
    fn rebase_rematches_what_is_held() {
        let old = Patterns::new([&b"abcdefgh"[..]]);
        let new = Patterns::new([&b"abcdXYZW"[..]]);
        let mut m = Masker::new();
        let mut out = vec![];
        m.push(&old, b"--abcd", &mut out);
        m.rebase(&new, &mut out);
        m.push(&new, b"XYZW--", &mut out);
        m.finish(&mut out);
        assert_eq!(out, b"--[MASKED]--");
    }

    /// For any patterns, input and cuts: the stream is masked exactly as
    /// the whole input by definition, unrelated bytes pass unchanged and in
    /// order, and no value survives in the output
    #[test]
    fn any_chunking_masks_like_the_definition() {
        let cases: usize = std::env::var("SECRET_MASK_CASES")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(3000);
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        // Few letters, so values overlap, repeat and share prefixes often
        let alphabet = b"abcx\n\r";
        for _ in 0..cases {
            let values: Vec<Vec<u8>> = (0..1 + rng.below(4))
                .map(|_| {
                    let len = 1 + rng.below(6);
                    rng.bytes(alphabet, len)
                })
                .collect();
            let refs: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
            let patterns = Patterns::new(refs.iter().copied());
            let len = rng.below(40);
            let input = rng.bytes(alphabet, len);
            let mut cuts: Vec<usize> = (0..rng.below(6)).map(|_| rng.below(len + 1)).collect();
            cuts.sort_unstable();

            let expected = reference(&refs, &input);
            let out = chunked(&patterns, &input, &cuts);
            assert_eq!(
                out, expected,
                "values {values:?} input {input:?} cuts {cuts:?}"
            );
            // Byte by byte, the worst chunking
            let every: Vec<usize> = (0..=len).collect();
            assert_eq!(chunked(&patterns, &input, &every), expected);

            // No value is left. (A value sharing bytes with the marker
            // could be formed by the marker and its neighbours; these use
            // none of the marker's bytes.)
            for value in &values {
                assert!(!contains(&out, value), "{value:?} in {out:?}");
            }
        }
    }

    /// Every set of one or two values of one to three bytes over two
    /// letters, every input of up to five bytes over those letters and a
    /// third, and every cut in two: the output is the definition's. This
    /// covers the automaton (`Patterns::new` and its steps), which the Kani
    /// proofs replace with a table.
    #[test]
    fn every_small_case_masks_like_the_definition() {
        fn words(alphabet: &[u8], len: usize) -> Vec<Vec<u8>> {
            let mut all = vec![vec![]];
            for _ in 0..len {
                all = all
                    .into_iter()
                    .flat_map(|w| {
                        alphabet.iter().map(move |&b| {
                            let mut w = w.clone();
                            w.push(b);
                            w
                        })
                    })
                    .collect();
            }
            all
        }
        let values: Vec<Vec<u8>> = (1..=3).flat_map(|n| words(b"ab", n)).collect();
        let inputs: Vec<Vec<u8>> = (0..=5).flat_map(|n| words(b"abz", n)).collect();
        let mut sets: Vec<Vec<&[u8]>> = values.iter().map(|v| vec![v.as_slice()]).collect();
        for a in &values {
            for b in &values {
                sets.push(vec![a.as_slice(), b.as_slice()]);
            }
        }
        for set in &sets {
            let patterns = Patterns::new(set.iter().copied());
            for input in &inputs {
                let expected = reference(set, input);
                for cut in 0..=input.len() {
                    assert_eq!(
                        chunked(&patterns, input, &[cut]),
                        expected,
                        "values {set:?} input {input:?} cut {cut}"
                    );
                }
            }
        }
    }

    #[test]
    fn bytes_outside_values_pass_unchanged_and_in_order() {
        let mut rng = Rng(7);
        let patterns = Patterns::new([&b"Zq9!Zq9!x"[..], b"\x00\xffSECRETS"]);
        for _ in 0..500 {
            // No byte of either value: nothing may change
            let len = rng.below(200);
            let input = rng.bytes(b"abc def\r\n\x1b[0m", len);
            let mut cuts: Vec<usize> = (0..rng.below(8)).map(|_| rng.below(len + 1)).collect();
            cuts.sort_unstable();
            assert_eq!(chunked(&patterns, &input, &cuts), input);
        }
    }

    #[test]
    fn multi_line_values() {
        let key = b"-----BEGIN KEY-----\nAAAAB3NzaC1yc2E\nshort\n-----END KEY-----";
        let all = patterns_of(key);
        assert!(all.iter().any(|p| p == key));
        assert!(all.iter().any(|p| p.as_slice() == b"AAAAB3NzaC1yc2E"));
        assert!(!all.iter().any(|p| p.as_slice() == b"short"));
        assert!(
            all.iter()
                .any(|p| p.windows(2).any(|w| w == b"\r\n") && p.len() == key.len() + 3)
        );
        let refs: Vec<&[u8]> = all.iter().map(Vec::as_slice).collect();
        let p = Patterns::new(refs);
        let shown = b"$ cat key\r\n-----BEGIN KEY-----\r\nAAAAB3NzaC1yc2E\r\nshort\r\n-----END KEY-----\r\n$ ";
        assert_eq!(&*p.mask(shown), b"$ cat key\r\n[MASKED]\r\n$ ");
        // A single line of it on its own
        assert_eq!(&*p.mask(b"x AAAAB3NzaC1yc2E y"), b"x [MASKED] y");
        assert_eq!(patterns_of(b"no newline"), vec![b"no newline".to_vec()]);
    }

    #[test]
    fn values_are_checked() {
        assert_eq!(check_value(b"1234567"), Err(ValueProblem::TooShort));
        assert_eq!(check_value(b"12345678"), Ok(()));
        assert_eq!(check_value(b"  \n\t    "), Err(ValueProblem::Blank));
        assert_eq!(
            check_value(&vec![b'a'; MAX_VALUE_LEN + 1]),
            Err(ValueProblem::TooLong)
        );
    }

    #[test]
    fn a_run_ends_when_the_patterns_are_gone() {
        let some = Patterns::new([&b"secret-value"[..]]);
        let none = Patterns::default();
        let mut masker = Masker::new();
        let mut out = vec![];
        masker.push(&some, b"secret-value", &mut out);
        masker.rebase(&none, &mut out);
        masker.push(&none, b"plain", &mut out);
        masker.rebase(&some, &mut out);
        masker.push(&some, b"secret-value", &mut out);
        masker.finish(&mut out);
        assert_eq!(out, b"[MASKED]plain[MASKED]");
    }

    #[test]
    fn no_patterns_change_nothing() {
        let p = Patterns::default();
        assert!(p.is_empty());
        let mut m = Masker::new();
        let mut out = vec![];
        m.push(&p, b"anything", &mut out);
        assert_eq!(out, b"anything");
        assert_eq!(m.held(), 0);
    }
}
