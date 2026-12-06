#[path = "../../warpgate-common/src/secret_mask.rs"]
#[allow(dead_code)]
mod secret_mask;

use secret_mask::{Automaton, Held, Masker, Out};

// What is proved: the masker itself (`Masker::push`, `feed`, `release`,
// `finish` in `secret_mask.rs`, as they are) decides which bytes are
// released, which are held and which are replaced by the marker exactly as
// the definition says. It runs here over fixed-size arrays instead of the
// heap: the automaton is a table built once from fixed values (`Table`),
// held bytes wait on a four-slot shelf (`Shelf`), and the output is a list of
// tokens, one per byte or marker (`Tokens`). The values and tables are
// literals in the code, so the solver sees them as constants, and every
// loop outside the masker has a fixed trip count.
//
// Bounds: three sets of two values of one to three bytes, chosen for the
// automaton shapes that are easy to get wrong, and every input of four
// bytes over the values' letters and a third letter found in no value,
// pushed one byte at a time. (With values registered, `push` handles each
// byte alike whatever the chunks; the Rust tests check every cut.)
//
// Not proved here: the automaton the masker uses in Warpgate (`Patterns`,
// built on `Vec` with failure links) and the `VecDeque` and `Vec` it holds
// and releases into. Each table here was built naively, as "the longest tail
// that starts a value" (what `Patterns` must compute), and the proof checks
// it: a wrong table would give a wrong output for some input. `Patterns` is
// covered by the Rust tests in `secret_mask.rs`: every set of one or two
// values of up to three bytes over two letters with every input of up to
// five bytes and every cut, and random values, inputs and cuts.

const INPUT: usize = 4;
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

/// `aba` and `b`. States: "", a, ab, aba, b
fn aba_b() -> ([u8; 3], [u8; 1], Table) {
    let table = Table {
        count: 5,
        depth: [0, 1, 2, 3, 1, 0, 0],
        longest: [0, 0, 1, 3, 1, 0, 0],
        next: [[1, 4, 0], [1, 2, 0], [3, 4, 0], [1, 2, 0], [1, 4, 0], [0, 0, 0], [0, 0, 0]],
    };
    ([b'a', b'b', b'a'], [b'b'], table)
}

/// `aab` and `ba`. States: "", a, aa, aab, b, ba
fn aab_ba() -> ([u8; 3], [u8; 2], Table) {
    let table = Table {
        count: 6,
        depth: [0, 1, 2, 3, 1, 2, 0],
        longest: [0, 0, 0, 3, 0, 2, 0],
        next: [[1, 4, 0], [2, 4, 0], [2, 3, 0], [5, 4, 0], [5, 4, 0], [2, 4, 0], [0, 0, 0]],
    };
    ([b'a', b'a', b'b'], [b'b', b'a'], table)
}

/// `abb` and `ba`. States: "", a, ab, abb, b, ba
fn abb_ba() -> ([u8; 3], [u8; 2], Table) {
    let table = Table {
        count: 6,
        depth: [0, 1, 2, 3, 1, 2, 0],
        longest: [0, 0, 0, 3, 0, 2, 0],
        next: [[1, 4, 0], [1, 2, 0], [5, 3, 0], [5, 4, 0], [5, 4, 0], [1, 2, 0], [0, 0, 0]],
    };
    ([b'a', b'b', b'b'], [b'b', b'a'], table)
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

/// Held bytes on a shelf of four slots, one more than the longest value.
/// The front is slot 0; every loop runs over all four slots.
#[derive(Default)]
struct Shelf {
    items: [(u8, bool); 4],
    len: usize,
}

impl Held for Shelf {
    fn len(&self) -> usize {
        self.len
    }

    fn push_back(&mut self, entry: (u8, bool)) {
        assert!(self.len < 4);
        self.items[self.len] = entry;
        self.len += 1;
    }

    fn pop_front(&mut self) -> Option<(u8, bool)> {
        if self.len == 0 {
            return None;
        }
        let entry = self.items[0];
        for i in 0..3 {
            self.items[i] = self.items[i + 1];
        }
        self.len -= 1;
        Some(entry)
    }

    fn mark_from(&mut self, start: usize) {
        for i in 0..4 {
            if start <= i && i < self.len {
                self.items[i].1 = true;
            }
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
    [input_letter(), input_letter(), input_letter(), input_letter()]
}

/// The input pushed one byte at a time gives the definition's output:
/// every byte inside a value is withheld, every other byte passes unchanged
/// and in order. No more than the longest value is ever held, and nothing
/// is held after the end.
fn masks_like_the_definition(values: &[&[u8]], table: &Table) -> ([u8; INPUT], Tokens) {
    let input = any_input();
    let longest = values.iter().map(|v| v.len()).max().unwrap_or(0);

    let mut masker: Masker<Shelf> = Masker::default();
    let mut out = Tokens::default();
    for i in 0..INPUT {
        masker.push(table, &input[i..i + 1], &mut out);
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
/// from the tail `b` of `ab`.
#[kani::proof]
#[kani::unwind(10)]
fn a_value_inside_an_unfinished_longer_one() {
    let (long, short, table) = aba_b();
    let (input, out) = masks_like_the_definition(&[&long, &short], &table);
    kani::cover!(is_input(&out, &input), "nothing masked");
    kani::cover!(out.len == 1 && out.items[0] == MARK, "everything masked in one run");
    kani::cover!(input[..3] == *b"abz", "a value inside an unfinished longer one");
    kani::cover!(input == *b"abab", "values overlapping and touching");
    kani::cover!(input[2..] == *b"ab", "a held tail released at the end");
}

/// After `aa`, an `a` falls back to `aa`, so `aab` is still found in `aaab`.
#[kani::proof]
#[kani::unwind(10)]
fn a_value_found_after_a_fallback() {
    let (long, short, table) = aab_ba();
    let (input, out) = masks_like_the_definition(&[&long, &short], &table);
    kani::cover!(input == *b"aaab", "a value found after a fallback");
    kani::cover!(out.len == 1 && out.items[0] == MARK, "everything masked in one run");
}

/// `ba` starts inside `abb` before `abb` is given up: `abaz` masks `ba`.
#[kani::proof]
#[kani::unwind(10)]
fn a_value_starting_inside_an_unfinished_longer_one() {
    let (long, short, table) = abb_ba();
    let (input, _) = masks_like_the_definition(&[&long, &short], &table);
    kani::cover!(input == *b"abaz", "a value starting inside an unfinished longer one");
}
