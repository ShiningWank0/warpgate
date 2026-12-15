//! Masking of registered secret values in a byte stream.
//!
//! Every byte of the input that lies inside an occurrence of a registered
//! value is withheld; each maximal run of such bytes is replaced once.
//! Occurrences may overlap or touch: their union is masked. Bytes outside
//! every occurrence pass unchanged and in order.
//!
//! Each value may have its own replacement text. A run is replaced by that
//! text when every occurrence in it has the same one, and by [`MARKER`] when
//! they differ or have none. The run's replacement is written when the run is
//! known to have ended: at the first byte after it that is released, or at
//! the end of the stream.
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

/// What replaces a masked run whose values have no replacement text, or
/// different ones
pub const MARKER: &[u8] = b"[MASKED]";
/// Longest replacement text an administrator may set, in bytes
pub const MAX_REPLACEMENT_LEN: usize = 32;
/// Longest name of a registered secret, in bytes. The replacement made from
/// a name ([`name_replacement`]) is two bytes longer.
pub const MAX_NAME_LEN: usize = 64;
/// Shortest value that may be registered, in bytes
pub const MIN_VALUE_LEN: usize = 8;
/// Longest value that may be registered, in bytes
pub const MAX_VALUE_LEN: usize = 4096;
/// Most values that may be registered
pub const MAX_VALUES: usize = 256;
/// Most bytes all registered values may hold together
pub const MAX_TOTAL_LEN: usize = 64 * 1024;

const ROOT: u32 = 0;

/// How a byte or a run is covered, as a number: [`NOT_MASKED`], [`MARKED`],
/// or a replacement text of the automaton ([`Automaton::replacement`])
pub type Cover = u32;
/// Outside every occurrence
pub const NOT_MASKED: Cover = 0;
/// Replaced by [`MARKER`]: a value without a replacement text, or values
/// with different ones
pub const MARKED: Cover = 1;

/// The cover of two occurrences in one run: the same replacement text, or
/// [`MARKED`] when they differ. [`NOT_MASKED`] adds nothing.
pub const fn join(a: Cover, b: Cover) -> Cover {
    if a == NOT_MASKED {
        b
    } else if b == NOT_MASKED || a == b {
        a
    } else {
        MARKED
    }
}

#[derive(Clone, Debug, Default)]
struct Node {
    /// Children sorted by byte
    next: Vec<(u8, u32)>,
    fail: u32,
    /// Length of the path from the root
    depth: u32,
    /// Length of the longest pattern that is a suffix of this path, or 0
    longest: u32,
    /// The join of the covers of every pattern that is a suffix of this path
    cover: Cover,
}

/// An Aho-Corasick automaton over the patterns to mask.
#[derive(Clone, Debug)]
pub struct Patterns {
    nodes: Vec<Node>,
    /// The replacement texts; cover `n` (from 2) is `replacements[n - 2]`
    replacements: Vec<Vec<u8>>,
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
    /// Patterns without replacement texts: every run becomes [`MARKER`].
    /// Empty patterns are ignored.
    pub fn new<'a>(patterns: impl IntoIterator<Item = &'a [u8]>) -> Self {
        Self::with_replacements(patterns.into_iter().map(|pattern| (pattern, None)))
    }

    /// Patterns, each with its replacement text or none ([`MARKER`]). The
    /// texts are taken as they are: check them with [`check_replacement`].
    /// Equal texts are the same replacement. Empty patterns are ignored.
    pub fn with_replacements<'a>(
        patterns: impl IntoIterator<Item = (&'a [u8], Option<&'a [u8]>)>,
    ) -> Self {
        let mut nodes = vec![Node::default()];
        let mut replacements: Vec<Vec<u8>> = vec![];
        for (pattern, replacement) in patterns {
            if pattern.is_empty() {
                continue;
            }
            let cover = replacement.map_or(MARKED, |text| {
                if let Some(index) = replacements.iter().position(|r| r == text) {
                    index as Cover + 2
                } else {
                    replacements.push(text.to_vec());
                    replacements.len() as Cover + 1
                }
            });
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
            node.cover = join(node.cover, cover);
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
                let inherited_cover = nodes[target as usize].cover;
                let node = &mut nodes[next as usize];
                node.fail = target;
                node.longest = node.longest.max(inherited);
                node.cover = join(node.cover, inherited_cover);
                queue.push_back(next);
            }
        }
        Self {
            nodes,
            replacements,
        }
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
        masker.finish(self, &mut out);
        if out == input {
            input.into()
        } else {
            out.into()
        }
    }

    /// [`Self::mask`] for the start of a longer stream whose rest is cut
    /// off ([`Masker::cut`]): what may be the start of a value at its end is
    /// left out.
    pub fn mask_start(&self, input: &[u8]) -> Vec<u8> {
        let mut masker = Masker::new();
        let mut out = Vec::with_capacity(input.len());
        masker.push(self, input, &mut out);
        masker.cut(self, &mut out);
        out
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
    /// The join of the covers of every value that ends here
    /// ([`NOT_MASKED`] when none does)
    fn cover(&self, state: u32) -> Cover;
    /// The text a run with this cover is replaced by: [`MARKER`] for
    /// [`MARKED`] and for a cover it does not know
    fn replacement(&self, cover: Cover) -> &[u8];
    /// The cover of a replacement text, or [`MARKED`] when no value has it
    fn cover_of(&self, replacement: &[u8]) -> Cover;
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

    fn cover(&self, at: u32) -> Cover {
        self.nodes[at as usize].cover
    }

    fn replacement(&self, cover: Cover) -> &[u8] {
        cover
            .checked_sub(2)
            .and_then(|index| self.replacements.get(index as usize))
            .map_or(MARKER, Vec::as_slice)
    }

    fn cover_of(&self, replacement: &[u8]) -> Cover {
        self.replacements
            .iter()
            .position(|r| r == replacement)
            .map_or(MARKED, |index| index as Cover + 2)
    }
}

/// Where the masker keeps the bytes it has not released yet, each with its
/// cover
pub trait Held: Default {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn push_back(&mut self, entry: (u8, Cover));
    fn pop_front(&mut self) -> Option<(u8, Cover)>;
    /// Joins `cover` into every entry from `start` on
    fn cover_from(&mut self, start: usize, cover: Cover);
}

impl Held for VecDeque<(u8, Cover)> {
    fn len(&self) -> usize {
        Self::len(self)
    }

    fn push_back(&mut self, entry: (u8, Cover)) {
        Self::push_back(self, entry);
    }

    fn pop_front(&mut self) -> Option<(u8, Cover)> {
        Self::pop_front(self)
    }

    fn cover_from(&mut self, start: usize, cover: Cover) {
        for entry in self.range_mut(start..) {
            entry.1 = join(entry.1, cover);
        }
    }
}

/// Where the masker releases bytes
pub trait Out {
    /// A byte outside every value
    fn byte(&mut self, byte: u8);
    /// What replaces a masked run, written once the run has ended
    fn replacement(&mut self, text: &[u8]);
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

    fn replacement(&mut self, text: &[u8]) {
        self.extend_from_slice(text);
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
pub struct Masker<H = VecDeque<(u8, Cover)>> {
    state: u32,
    /// Bytes not yet released, each with its cover
    held: H,
    /// The cover of the masked run released so far, whose replacement is
    /// not written yet, or [`NOT_MASKED`]
    run: Cover,
}

impl Masker {
    pub const fn new() -> Self {
        Self {
            state: ROOT,
            held: VecDeque::new(),
            run: NOT_MASKED,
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
                self.end_run(patterns, out);
            }
            out.bytes(input);
            return;
        }
        for &byte in input {
            self.feed(patterns, byte, NOT_MASKED, out);
        }
    }

    fn feed<A: Automaton + ?Sized, O: Out + ?Sized>(
        &mut self,
        patterns: &A,
        byte: u8,
        cover: Cover,
        out: &mut O,
    ) {
        self.state = patterns.step(self.state, byte);
        self.held.push_back((byte, cover));
        let longest = patterns.longest(self.state);
        // The matched value is a suffix of what is held: everything since
        // the state's start is held, and the value is no longer than it.
        // Whether a byte is masked depends on `longest` alone: a matched
        // value whose cover is missing still masks, as `MARKED`.
        let start = self.held.len() - longest;
        let matched = patterns.cover(self.state).max(MARKED);
        self.held.cover_from(start, matched);
        let keep = patterns.depth(self.state);
        while self.held.len() > keep {
            if let Some((byte, cover)) = self.held.pop_front() {
                self.release(patterns, byte, cover, out);
            }
        }
    }

    fn release<A: Automaton + ?Sized, O: Out + ?Sized>(
        &mut self,
        patterns: &A,
        byte: u8,
        cover: Cover,
        out: &mut O,
    ) {
        if cover == NOT_MASKED {
            self.end_run(patterns, out);
            out.byte(byte);
        } else {
            self.run = join(self.run, cover);
        }
    }

    /// Writes the replacement of the run released so far, if any
    fn end_run<A: Automaton + ?Sized, O: Out + ?Sized>(&mut self, patterns: &A, out: &mut O) {
        if self.run != NOT_MASKED {
            out.replacement(patterns.replacement(self.run));
        }
        self.run = NOT_MASKED;
    }

    /// The end of the stream: releases what is held, and the replacement of
    /// a run at the end.
    pub fn finish<A: Automaton + ?Sized, O: Out + ?Sized>(&mut self, patterns: &A, out: &mut O) {
        while let Some((byte, cover)) = self.held.pop_front() {
            self.release(patterns, byte, cover, out);
        }
        self.end_run(patterns, out);
        self.state = ROOT;
    }

    /// The stream is cut off here, before its end (only its start is kept).
    /// Held bytes that are inside an occurrence join the masked run; from
    /// the first held byte that is not, the rest is dropped unreleased: it
    /// may be the start of a value whose end was cut off. Then the
    /// replacement of a run at the end is written.
    pub fn cut<A: Automaton + ?Sized, O: Out + ?Sized>(&mut self, patterns: &A, out: &mut O) {
        while let Some((held, cover)) = self.held.pop_front() {
            if cover == NOT_MASKED {
                while self.held.pop_front().is_some() {}
                break;
            }
            // Masked: nothing is written but the run's cover
            self.release(patterns, held, cover, out);
        }
        self.end_run(patterns, out);
        self.state = ROOT;
    }

    /// Continues with other patterns (the registry changed). The bytes held
    /// are matched again against the new patterns; what they were masked by
    /// stays masked. A replacement text kept from the old patterns stays
    /// when the new ones have it too, and becomes [`MARKER`] when they do
    /// not. Anything released before is not looked at again.
    pub fn rebase<A: Automaton + ?Sized, B: Automaton + ?Sized, O: Out + ?Sized>(
        &mut self,
        old: &A,
        patterns: &B,
        out: &mut O,
    ) {
        let carry = |cover: Cover| {
            if cover <= MARKED {
                cover
            } else {
                patterns.cover_of(old.replacement(cover))
            }
        };
        self.run = carry(self.run);
        let mut held = std::mem::take(&mut self.held);
        self.state = ROOT;
        while let Some((byte, cover)) = held.pop_front() {
            self.feed(patterns, byte, carry(cover), out);
        }
    }
}

/// The hexadecimal digit of `n` (below 16): upper-case, as browsers write
/// percent-encoding, or lower-case, as JSON encoders write `\u00XX`
const fn hex_digit(n: u8, upper: bool) -> u8 {
    if n < 10 {
        b'0' + n
    } else if upper {
        b'A' + n - 10
    } else {
        b'a' + n - 10
    }
}

/// `byte` as a URL carries it, appended to `out`. With `form`, as an HTML
/// form sends it (`application/x-www-form-urlencoded`): letters, digits and
/// `*-._` as they are, a space as `+`. Without, as `encodeURIComponent`
/// writes it: letters, digits and `-_.!~*'()` as they are. Every other byte
/// is `%` and two upper-case hexadecimal digits.
pub fn url_encode_byte(byte: u8, form: bool, out: &mut Vec<u8>) {
    let plain = byte.is_ascii_alphanumeric()
        || matches!(byte, b'*' | b'-' | b'.' | b'_')
        || (!form && matches!(byte, b'!' | b'~' | b'\'' | b'(' | b')'));
    if plain {
        out.push(byte);
    } else if form && byte == b' ' {
        out.push(b'+');
    } else {
        out.push(b'%');
        out.push(hex_digit(byte >> 4, true));
        out.push(hex_digit(byte & 0x0f, true));
    }
}

/// `value` as a URL carries it ([`url_encode_byte`])
pub fn url_encoded(value: &[u8], form: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    for &byte in value {
        url_encode_byte(byte, form, &mut out);
    }
    out
}

/// `byte` as it is written inside a JSON string, appended to `out`, as
/// `JSON.stringify` and `serde_json` write it: `"` and `\` after a `\`, the
/// control characters that have a short escape as it (`\b` `\f` `\n` `\r`
/// `\t`), other control characters below 0x20 as `\u00` and two lower-case
/// hexadecimal digits, and every other byte as it is.
pub fn json_escape_byte(byte: u8, out: &mut Vec<u8>) {
    let short = match byte {
        b'"' => b'"',
        b'\\' => b'\\',
        0x08 => b'b',
        0x0c => b'f',
        b'\n' => b'n',
        b'\r' => b'r',
        b'\t' => b't',
        0x00..=0x1f => {
            out.extend_from_slice(b"\\u00");
            out.push(hex_digit(byte >> 4, false));
            out.push(hex_digit(byte & 0x0f, false));
            return;
        }
        _ => {
            out.push(byte);
            return;
        }
    };
    out.push(b'\\');
    out.push(short);
}

/// `value` as it is written inside a JSON string ([`json_escape_byte`])
pub fn json_escaped(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    for &byte in value {
        json_escape_byte(byte, &mut out);
    }
    out
}

/// The patterns one registered value is matched as. The value itself; as a
/// URL carries it, both as a form sends it and as `encodeURIComponent`
/// writes it ([`url_encoded`]); and as it is written inside a JSON string
/// ([`json_escaped`]). And when it spans lines: the value with every lone
/// `\n` written `\r\n` (as a terminal shows it), and each of its lines
/// (without the line break) that is at least [`MIN_VALUE_LEN`] bytes long,
/// so that a part of it shown on its own is masked too. Each pattern is
/// listed once.
pub fn patterns_of(value: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![value.to_vec()];
    for encoded in [
        url_encoded(value, true),
        url_encoded(value, false),
        json_escaped(value),
    ] {
        if !out.contains(&encoded) {
            out.push(encoded);
        }
    }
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

/// Why a replacement text cannot be used
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplacementProblem {
    TooLong,
    /// A character other than letters, digits and `.` `_` `-` `<` `>` `[` `]`
    Character,
}

impl ReplacementProblem {
    pub const fn message(self) -> &'static str {
        match self {
            Self::TooLong => "the replacement must be at most 32 characters long",
            Self::Character => "the replacement may only hold letters, digits and . _ - < > [ ]",
        }
    }
}

/// Checks a replacement text an administrator sets:
/// `^[A-Za-z0-9._<>\[\]-]{1,32}$`. Empty (or none) is no replacement text
/// (the secret's name is used, see [`Replacement::of`]); it is `Ok(None)`.
pub fn check_replacement(text: Option<&str>) -> Result<Option<&str>, ReplacementProblem> {
    let Some(text) = text.filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    if text.len() > MAX_REPLACEMENT_LEN {
        return Err(ReplacementProblem::TooLong);
    }
    let allowed = |b: &u8| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'<' | b'>' | b'[' | b']')
    };
    if !text.as_bytes().iter().all(allowed) {
        return Err(ReplacementProblem::Character);
    }
    Ok(Some(text))
}

/// The text that replaces a secret's values when it has no replacement text
/// of its own: its name in capitals, in square brackets (`wifi-main` gives
/// `[WIFI-MAIN]`). None when the name is not `^[A-Za-z0-9._-]{1,64}$`, the
/// rule the admin API keeps names to.
pub fn name_replacement(name: &str) -> Option<String> {
    let allowed = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    if name.is_empty() || name.len() > MAX_NAME_LEN || !name.as_bytes().iter().all(allowed) {
        return None;
    }
    Some(format!("[{}]", name.to_ascii_uppercase()))
}

/// Where the text that replaces a secret's values comes from
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Replacement {
    /// The secret's own replacement text
    Set(String),
    /// Made from the secret's name ([`name_replacement`])
    Name(String),
    /// [`MARKER`]: the secret's own text fails [`check_replacement`], or it
    /// has none and its name gives none
    Marker,
}

impl Replacement {
    /// The secret's own replacement text if it passes the check, else the
    /// one made from its name. A text that fails the check is not replaced
    /// by the name's: it gives [`MARKER`].
    pub fn of(name: &str, replacement: Option<&str>) -> Self {
        match check_replacement(replacement) {
            Ok(Some(text)) => Self::Set(text.to_owned()),
            Ok(None) => name_replacement(name).map_or(Self::Marker, Self::Name),
            Err(_) => Self::Marker,
        }
    }

    /// The text, or none for [`MARKER`]
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Set(text) | Self::Name(text) => Some(text),
            Self::Marker => None,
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

    /// Masks by definition: finds every occurrence of every pattern, and
    /// writes each run of bytes inside occurrences as one replacement: the
    /// occurrences' replacement text when they all have the same one (no
    /// text counts as one), else the marker
    fn reference_with(patterns: &[(&[u8], Option<&[u8]>)], input: &[u8]) -> Vec<u8> {
        // Each byte: the replacement texts of the occurrences covering it
        let mut covered: Vec<Vec<Option<&[u8]>>> = vec![vec![]; input.len()];
        for (pattern, replacement) in patterns.iter().filter(|(p, _)| !p.is_empty()) {
            if pattern.len() > input.len() {
                continue;
            }
            for start in 0..=input.len() - pattern.len() {
                if &input[start..start + pattern.len()] == *pattern {
                    for c in &mut covered[start..start + pattern.len()] {
                        c.push(*replacement);
                    }
                }
            }
        }
        let mut out = vec![];
        let mut run: Vec<Option<&[u8]>> = vec![];
        for (i, &byte) in input.iter().enumerate() {
            if covered[i].is_empty() {
                write_run(&mut out, &mut run);
                out.push(byte);
            } else {
                run.extend(covered[i].iter().copied());
            }
        }
        write_run(&mut out, &mut run);
        out
    }

    fn write_run(out: &mut Vec<u8>, run: &mut Vec<Option<&[u8]>>) {
        if let Some(first) = run.first() {
            match first {
                Some(text) if run.iter().all(|r| r == first) => out.extend_from_slice(text),
                _ => out.extend_from_slice(MARKER),
            }
        }
        run.clear();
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
        masker.finish(patterns, &mut out);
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
        m.finish(&p, &mut out);
        assert_eq!(out, b"$ passport\npassw");
    }

    #[test]
    fn rebase_rematches_what_is_held() {
        let old = Patterns::new([&b"abcdefgh"[..]]);
        let new = Patterns::new([&b"abcdXYZW"[..]]);
        let mut m = Masker::new();
        let mut out = vec![];
        m.push(&old, b"--abcd", &mut out);
        m.rebase(&old, &new, &mut out);
        m.push(&new, b"XYZW--", &mut out);
        m.finish(&new, &mut out);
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
            // None, or one of two texts, so that runs mix them often
            let texts: [Option<&[u8]>; 3] = [None, Some(b"<one>"), Some(b"<two>")];
            let refs: Vec<(&[u8], Option<&[u8]>)> = values
                .iter()
                .map(|v| (v.as_slice(), texts[rng.below(3)]))
                .collect();
            let patterns = Patterns::with_replacements(refs.iter().copied());
            let len = rng.below(40);
            let input = rng.bytes(alphabet, len);
            let mut cuts: Vec<usize> = (0..rng.below(6)).map(|_| rng.below(len + 1)).collect();
            cuts.sort_unstable();

            let expected = reference_with(&refs, &input);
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
    /// third, and every cut in two: the output is the definition's, with no
    /// replacement texts and with each way of giving the two values none,
    /// the same or different ones. This covers the automaton
    /// (`Patterns::with_replacements` and its steps), which the Kani proofs
    /// replace with a table.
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
        let texts: [[Option<&[u8]>; 2]; 5] = [
            [None, None],
            [Some(b"<p>"), Some(b"<p>")],
            [Some(b"<p>"), Some(b"<q>")],
            [None, Some(b"<p>")],
            [Some(b"<p>"), None],
        ];
        for set in &sets {
            for pair in &texts {
                let with: Vec<(&[u8], Option<&[u8]>)> =
                    set.iter().zip(pair).map(|(v, t)| (*v, *t)).collect();
                let patterns = Patterns::with_replacements(with.iter().copied());
                for input in &inputs {
                    let expected = reference_with(&with, input);
                    for cut in 0..=input.len() {
                        assert_eq!(
                            chunked(&patterns, input, &[cut]),
                            expected,
                            "values {with:?} input {input:?} cut {cut}"
                        );
                    }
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
        assert_eq!(
            patterns_of(b"no newline"),
            vec![
                b"no newline".to_vec(),
                b"no+newline".to_vec(),
                b"no%20newline".to_vec()
            ]
        );
    }

    #[test]
    fn url_and_json_forms() {
        assert_eq!(patterns_of(b"plainvalue1"), vec![b"plainvalue1".to_vec()]);
        let value = b"p@ss w/rd\\\"(1)~*";
        let all = patterns_of(value);
        assert!(all.contains(&b"p%40ss+w%2Frd%5C%22%281%29%7E*".to_vec()));
        assert!(all.contains(&b"p%40ss%20w%2Frd%5C%22(1)~*".to_vec()));
        assert!(all.contains(&b"p@ss w/rd\\\\\\\"(1)~*".to_vec()));
        assert_eq!(
            json_escaped(b"a\x01\x08\x0c\n\r\t\x1f\x7f\xe6\x97\xa5"),
            b"a\\u0001\\b\\f\\n\\r\\t\\u001f\x7f\xe6\x97\xa5".to_vec()
        );
        assert_eq!(url_encoded("日".as_bytes(), false), b"%E6%97%A5".to_vec());

        let refs: Vec<&[u8]> = all.iter().map(Vec::as_slice).collect();
        let p = Patterns::new(refs);
        // A form body, a query string, a JSON body
        assert_eq!(
            &*p.mask(b"user=me&pass=p%40ss+w%2Frd%5C%22%281%29%7E*&x=1"),
            b"user=me&pass=[MASKED]&x=1"
        );
        assert_eq!(
            &*p.mask(b"/login?p=p%40ss%20w%2Frd%5C%22(1)~*"),
            b"/login?p=[MASKED]"
        );
        assert_eq!(
            &*p.mask(b"{\"password\":\"p@ss w/rd\\\\\\\"(1)~*\"}"),
            b"{\"password\":\"[MASKED]\"}"
        );
    }

    #[test]
    fn the_cut_start_of_a_stream_leaves_out_what_may_start_a_value() {
        let p = Patterns::new([&b"secret-value"[..]]);
        // The end may be the start of the value: left out
        assert_eq!(p.mask_start(b"abc secret-va"), b"abc ");
        // A whole value at the end: its replacement
        assert_eq!(p.mask_start(b"abc secret-value"), b"abc [MASKED]");
        // Nothing held
        assert_eq!(p.mask_start(b"abc def"), b"abc def");
        assert_eq!(Patterns::default().mask_start(b"abc"), b"abc");
        // A value, then the start of another
        assert_eq!(p.mask_start(b"secret-valuesecret"), b"[MASKED]");
        // Overlapping values that end held: the held covered bytes join
        // the run, the rest is dropped
        let q = Patterns::new([&b"abcdefgh"[..], &b"defghijklmno"[..]]);
        assert_eq!(q.mask_start(b"x abcdefgh"), b"x [MASKED]");
        assert_eq!(q.mask_start(b"x abcdefghij"), b"x [MASKED]");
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
        masker.rebase(&some, &none, &mut out);
        masker.push(&none, b"plain", &mut out);
        masker.rebase(&none, &some, &mut out);
        masker.push(&some, b"secret-value", &mut out);
        masker.finish(&some, &mut out);
        assert_eq!(out, b"[MASKED]plain[MASKED]");
    }

    fn named(values: &[(&'static [u8], Option<&'static [u8]>)]) -> Patterns {
        Patterns::with_replacements(values.iter().copied())
    }

    #[test]
    fn a_run_of_one_replacement_text_is_written_once() {
        let p = named(&[
            (b"10.1.2.3", Some(b"<ip>")),
            (b"10.9.8.7", Some(b"<ip>")),
            (b"tok-abcdef", Some(b"<token>")),
        ]);
        assert_eq!(&*p.mask(b"ssh 10.1.2.3 ok"), b"ssh <ip> ok");
        // Touching, of one value and of two values with the same text
        assert_eq!(&*p.mask(b"x10.1.2.310.1.2.3y"), b"x<ip>y");
        assert_eq!(&*p.mask(b"x10.1.2.310.9.8.7y"), b"x<ip>y");
        // Apart: one text each
        assert_eq!(&*p.mask(b"10.1.2.3 tok-abcdef"), b"<ip> <token>");
        assert_eq!(p.mask_str("at 10.9.8.7"), "at <ip>");
    }

    #[test]
    fn a_run_of_different_texts_is_the_marker() {
        let p = named(&[
            (b"abcdef12", Some(b"<a>")),
            (b"ef12gh34", Some(b"<b>")),
            (b"zzzz9999", None),
        ]);
        // Overlapping
        assert_eq!(&*p.mask(b"-abcdef12gh34-"), b"-[MASKED]-");
        // Touching
        assert_eq!(&*p.mask(b"-abcdef12ef12gh34-"), b"-[MASKED]-");
        // A text next to no text
        assert_eq!(&*p.mask(b"-abcdef12zzzz9999-"), b"-[MASKED]-");
        assert_eq!(&*p.mask(b"-zzzz9999zzzz9999-"), b"-[MASKED]-");
        // Overlapping, with the same text: one
        let same = named(&[(b"abcdef12", Some(b"<a>")), (b"ef12gh34", Some(b"<a>"))]);
        assert_eq!(&*same.mask(b"-abcdef12gh34-"), b"-<a>-");
        // One pattern registered twice with different texts
        let twice = named(&[(b"abcdef12", Some(b"<a>")), (b"abcdef12", Some(b"<b>"))]);
        assert_eq!(&*twice.mask(b"-abcdef12-"), b"-[MASKED]-");
    }

    #[test]
    fn the_replacement_waits_for_the_end_of_the_run_across_chunks() {
        let p = named(&[(b"abcdef12", Some(b"<a>")), (b"12345678", Some(b"<b>"))]);
        for (input, expected) in [
            (&b"<<abcdef12>>"[..], &b"<<<a>>>"[..]),
            (b"<<abcdef12abcdef12>>", b"<<<a>>>"),
            (b"<<abcdef1212345678>>", b"<<[MASKED]>>"),
            (b"<<abcdef12", b"<<<a>"),
        ] {
            for cut in 0..=input.len() {
                for second in cut..=input.len() {
                    assert_eq!(
                        chunked(&p, input, &[cut, second]),
                        expected,
                        "{input:?} {cut} {second}"
                    );
                }
            }
        }
        // The run's text is not out while the run may still go on
        let mut m = Masker::new();
        let mut out = vec![];
        m.push(&p, b"abcdef12a", &mut out);
        assert_eq!(out, b"");
        m.push(&p, b"bcdef12", &mut out);
        assert_eq!(out, b"");
        m.push(&p, b"1", &mut out);
        assert_eq!(out, b"");
        m.push(&p, b"x", &mut out);
        assert_eq!(out, b"<a>1x");
    }

    #[test]
    fn rebase_keeps_a_text_only_when_the_new_patterns_have_it() {
        let a = named(&[(b"abcdef12", Some(b"<a>"))]);
        let renamed = named(&[(b"abcdef12", Some(b"<b>"))]);
        let other = named(&[(b"zzzz9999", None), (b"abcdef12", Some(b"<a>"))]);

        // The run's text is changed while the run is held: the old text
        // and the new one differ
        let mut m = Masker::new();
        let mut out = vec![];
        m.push(&a, b"-abcdef12", &mut out);
        m.rebase(&a, &renamed, &mut out);
        m.push(&renamed, b"abcdef12-", &mut out);
        m.finish(&renamed, &mut out);
        assert_eq!(out, b"-[MASKED]-");

        // A run released but not ended (the `a` after it may start the
        // value again) keeps its text across an unrelated change
        let mut m = Masker::new();
        let mut out = vec![];
        m.push(&a, b"-abcdef12a", &mut out);
        assert_eq!(out, b"-");
        m.rebase(&a, &other, &mut out);
        m.push(&other, b"-", &mut out);
        m.finish(&other, &mut out);
        assert_eq!(out, b"-<a>a-");

        // The text is gone from the new patterns: the marker
        let mut m = Masker::new();
        let mut out = vec![];
        m.push(&a, b"-abcdef12a", &mut out);
        m.rebase(&a, &renamed, &mut out);
        m.push(&renamed, b"-", &mut out);
        m.finish(&renamed, &mut out);
        assert_eq!(out, b"-[MASKED]a-");

        // No patterns left: the run still ends with its replacement
        let none = Patterns::default();
        let mut m = Masker::new();
        let mut out = vec![];
        m.push(&a, b"-abcdef12a", &mut out);
        m.rebase(&a, &none, &mut out);
        m.push(&none, b"-", &mut out);
        m.finish(&none, &mut out);
        assert_eq!(out, b"-[MASKED]a-");
    }

    #[test]
    fn replacements_are_checked() {
        assert_eq!(check_replacement(None), Ok(None));
        assert_eq!(check_replacement(Some("")), Ok(None));
        assert_eq!(
            check_replacement(Some("<db-password>")),
            Ok(Some("<db-password>"))
        );
        assert_eq!(check_replacement(Some("[A.b_c-9]")), Ok(Some("[A.b_c-9]")));
        let longest = "x".repeat(MAX_REPLACEMENT_LEN);
        assert_eq!(
            check_replacement(Some(&longest)),
            Ok(Some(longest.as_str()))
        );
        assert_eq!(
            check_replacement(Some(&"x".repeat(MAX_REPLACEMENT_LEN + 1))),
            Err(ReplacementProblem::TooLong)
        );
        for bad in [
            "a b", "<ip>\x1b", "\x1b[31m", "a\nb", "a\rb", "é", "a/b", "a:b", "{x}", "\t",
        ] {
            assert_eq!(
                check_replacement(Some(bad)),
                Err(ReplacementProblem::Character),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_secret_without_a_text_is_replaced_by_its_name() {
        assert_eq!(name_replacement("wifi-main"), Some("[WIFI-MAIN]".into()));
        assert_eq!(name_replacement("Db_1.x"), Some("[DB_1.X]".into()));
        let longest = "a".repeat(MAX_NAME_LEN);
        assert_eq!(
            name_replacement(&longest).map(|text| text.len()),
            Some(MAX_NAME_LEN + 2)
        );
        for bad in [
            "",
            "a b",
            "é",
            "a\x1b",
            "<x>",
            &"a".repeat(MAX_NAME_LEN + 1),
        ] {
            assert_eq!(name_replacement(bad), None, "{bad:?}");
        }

        assert_eq!(
            Replacement::of("db", None),
            Replacement::Name("[DB]".into())
        );
        assert_eq!(
            Replacement::of("db", Some("")),
            Replacement::Name("[DB]".into())
        );
        assert_eq!(
            Replacement::of("db", Some("<pw>")),
            Replacement::Set("<pw>".into())
        );
        assert_eq!(
            Replacement::of("db", Some("[MASKED]")).text(),
            Some("[MASKED]")
        );
        // A text that fails the check is the marker, not the name
        assert_eq!(Replacement::of("db", Some("\x1b[2J")), Replacement::Marker);
        assert_eq!(Replacement::of("a b", None), Replacement::Marker);

        // A text longer than an administrator may set is used as it is
        let name = "n".repeat(MAX_NAME_LEN);
        let text = name_replacement(&name).unwrap_or_default();
        let p = Patterns::with_replacements([
            (&b"value-one-1"[..], Some(text.as_bytes())),
            (b"value-two-2", Some(text.as_bytes())),
            (b"value-three", None),
        ]);
        assert_eq!(
            p.mask(b"<value-one-1value-two-2>").into_owned(),
            format!("<{text}>").into_bytes()
        );
        assert_eq!(&*p.mask(b"<value-one-1value-three>"), b"<[MASKED]>");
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
