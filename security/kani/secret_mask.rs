#[path = "../../warpgate-common/src/secret_mask.rs"]
#[allow(dead_code)]
mod secret_mask;

use secret_mask::{Automaton, Held, Masker, Out};

// What is proved: the masker itself (`Masker::push`, `feed`, `release`,
// `finish` in `secret_mask.rs`, as they are) decides which bytes are
// released, which are held and which are replaced by the marker exactly as
// the definition says. It runs here over fixed-size arrays instead of the
// heap: the automaton is a table built once from fixed values (`Table`),
// held bytes wait in a four-entry ring (`Ring`), and the output is a list of
// tokens, one per byte or marker (`Tokens`).
//
// Bounds: three sets of two values of one to three bytes, chosen for the
// automaton shapes that are easy to get wrong, and every input of five
// bytes over the values' letters and a third letter found in no value,
// pushed one byte at a time and, in one harness, cut in two at every point.
//
// Not proved here: the automaton the masker uses in Warpgate (`Patterns`,
// built on `Vec` with failure links) and the `VecDeque` and `Vec` it holds
// and releases into. The table here is built naively, as "the longest tail
// that starts a value", which is what `Patterns` must compute. `Patterns` is
// covered by the Rust tests in `secret_mask.rs`: every set of one or two
// values of up to three bytes over two letters with every input of up to
// five bytes and every cut, and random values, inputs and cuts.

const INPUT: usize = 5;
const LETTERS: [u8; 3] = [b'a', b'b', b'z'];
/// The empty start and every prefix of two values of up to three bytes
const STATES: usize = 7;
/// A marker in `Tokens`
const MARK: u16 = 256;

fn input_letter() -> u8 {
    let b: u8 = kani::any();
    kani::assume(b == b'a' || b == b'b' || b == b'z');
    b
}

/// The automaton for fixed values, as a table. State `s` stands for the
/// prefix `prefixes[s]` of some value; state 0 is the empty one.
struct Table {
    count: usize,
    depth: [usize; STATES],
    longest: [usize; STATES],
    next: [[u32; 3]; STATES],
}

impl Table {
    fn new(values: &[&[u8]]) -> Self {
        let mut prefixes = [[0u8; 3]; STATES];
        let mut lens = [0usize; STATES];
        let mut count = 1;
        for value in values {
            for len in 1..=value.len() {
                let prefix = &value[..len];
                if !(0..count).any(|s| &prefixes[s][..lens[s]] == prefix) {
                    prefixes[count][..len].copy_from_slice(prefix);
                    lens[count] = len;
                    count += 1;
                }
            }
        }
        let mut table = Self {
            count,
            depth: [0; STATES],
            longest: [0; STATES],
            next: [[0; 3]; STATES],
        };
        for s in 0..count {
            let prefix = &prefixes[s][..lens[s]];
            table.depth[s] = lens[s];
            for value in values {
                if prefix.ends_with(value) && value.len() > table.longest[s] {
                    table.longest[s] = value.len();
                }
            }
            for (l, &letter) in LETTERS.iter().enumerate() {
                let mut word = [0u8; 4];
                word[..lens[s]].copy_from_slice(prefix);
                word[lens[s]] = letter;
                let word = &word[..lens[s] + 1];
                // The longest tail of the word that starts a value
                let mut best = 0;
                for t in 1..count {
                    if lens[t] > lens[best] && word.ends_with(&prefixes[t][..lens[t]]) {
                        best = t;
                    }
                }
                table.next[s][l] = best as u32;
            }
        }
        table
    }
}

impl Automaton for Table {
    fn is_empty(&self) -> bool {
        self.count == 1
    }

    fn step(&self, state: u32, byte: u8) -> u32 {
        let letter = if byte == b'a' {
            0
        } else if byte == b'b' {
            1
        } else {
            2
        };
        self.next[state as usize][letter]
    }

    fn depth(&self, state: u32) -> usize {
        self.depth[state as usize]
    }

    fn longest(&self, state: u32) -> usize {
        self.longest[state as usize]
    }
}

/// Held bytes in a ring of four: one more than the longest value
#[derive(Default)]
struct Ring {
    items: [(u8, bool); 4],
    start: usize,
    len: usize,
}

impl Held for Ring {
    fn len(&self) -> usize {
        self.len
    }

    fn push_back(&mut self, entry: (u8, bool)) {
        assert!(self.len < 4);
        self.items[(self.start + self.len) % 4] = entry;
        self.len += 1;
    }

    fn pop_front(&mut self) -> Option<(u8, bool)> {
        if self.len == 0 {
            return None;
        }
        let entry = self.items[self.start];
        self.start = (self.start + 1) % 4;
        self.len -= 1;
        Some(entry)
    }

    fn mark_from(&mut self, start: usize) {
        for i in start..self.len {
            self.items[(self.start + i) % 4].1 = true;
        }
    }
}

/// The output as tokens: a byte, or `MARK` for a marker. Each input byte
/// gives at most one token.
#[derive(Default, PartialEq)]
struct Tokens {
    items: [u16; INPUT],
    len: usize,
}

impl Tokens {
    fn push(&mut self, token: u16) {
        assert!(self.len < INPUT);
        self.items[self.len] = token;
        self.len += 1;
    }
}

impl Out for Tokens {
    fn byte(&mut self, byte: u8) {
        self.push(u16::from(byte));
    }

    fn marker(&mut self) {
        self.push(MARK);
    }
}

/// Masked by definition: every byte inside an occurrence is covered, and
/// each run of covered bytes becomes one marker
fn reference(values: &[&[u8]], input: &[u8; INPUT]) -> Tokens {
    let mut covered = [false; INPUT];
    for value in values {
        for start in 0..=INPUT - value.len() {
            if &input[start..start + value.len()] == *value {
                for c in &mut covered[start..start + value.len()] {
                    *c = true;
                }
            }
        }
    }
    let mut out = Tokens::default();
    for i in 0..INPUT {
        if covered[i] {
            if i == 0 || !covered[i - 1] {
                out.push(MARK);
            }
        } else {
            out.push(u16::from(input[i]));
        }
    }
    out
}

fn any_input() -> [u8; INPUT] {
    [
        input_letter(),
        input_letter(),
        input_letter(),
        input_letter(),
        input_letter(),
    ]
}

/// The input pushed one byte at a time gives the definition's output:
/// every byte inside a value is withheld, every other byte passes unchanged
/// and in order. No more than the longest value is ever held, and nothing
/// is held after the end.
fn masks_like_the_definition(values: &[&[u8]]) -> ([u8; INPUT], Tokens) {
    let table = Table::new(values);
    let input = any_input();
    let longest = values.iter().map(|v| v.len()).max().unwrap_or(0);

    let mut masker: Masker<Ring> = Masker::default();
    let mut out = Tokens::default();
    for i in 0..INPUT {
        masker.push(&table, &input[i..i + 1], &mut out);
        assert!(masker.held() <= longest);
    }
    masker.finish(&mut out);
    assert!(masker.held() == 0);

    assert!(out == reference(values, &input));
    (input, out)
}

fn is_input(out: &Tokens, input: &[u8; INPUT]) -> bool {
    out.len == INPUT && (0..INPUT).all(|i| out.items[i] == u16::from(input[i]))
}

/// `b` is found while `aba` is still unfinished: its match is inherited
/// from the tail `b` of `ab`. `aba` overlaps itself in `ababa`.
#[kani::proof]
#[kani::unwind(8)]
fn a_value_inside_an_unfinished_longer_one() {
    let (input, out) = masks_like_the_definition(&[b"aba", b"b"]);
    kani::cover!(is_input(&out, &input), "nothing masked");
    kani::cover!(out.len == 1 && out.items[0] == MARK, "everything masked in one run");
    kani::cover!(input[..3] == *b"abz", "a value inside an unfinished longer one");
    kani::cover!(input == *b"ababa", "a value overlapping itself");
    kani::cover!(input[3..] == *b"ab", "a held tail released at the end");
}

/// After `aa`, an `a` falls back to `aa`, so `aab` is still found in `aaab`.
#[kani::proof]
#[kani::unwind(8)]
fn a_value_found_after_a_fallback() {
    let (input, out) = masks_like_the_definition(&[b"aab", b"ba"]);
    kani::cover!(input[..4] == *b"aaab", "a value found after a fallback");
    kani::cover!(out.len == 1 && out.items[0] == MARK, "everything masked in one run");
}

/// `ba` starts inside `abb` before `abb` is given up: `abaz` masks `ba`.
#[kani::proof]
#[kani::unwind(8)]
fn a_value_starting_inside_an_unfinished_longer_one() {
    let (input, _) = masks_like_the_definition(&[b"abb", b"ba"]);
    kani::cover!(input[..4] == *b"abaz", "a value starting inside an unfinished longer one");
}

/// The input cut in two at any point, each part pushed whole, gives the
/// definition's output too.
#[kani::proof]
#[kani::unwind(8)]
fn every_cut_masks_like_the_definition() {
    let values: [&[u8]; 2] = [b"aba", b"b"];
    let table = Table::new(&values);
    let input = any_input();
    let expected = reference(&values, &input);
    for cut in 0..=INPUT {
        let mut masker: Masker<Ring> = Masker::default();
        let mut out = Tokens::default();
        masker.push(&table, &input[..cut], &mut out);
        masker.push(&table, &input[cut..], &mut out);
        masker.finish(&mut out);
        assert!(out == expected);
    }
    kani::cover!(input[..3] == *b"aba", "a value the cut can split");
}
