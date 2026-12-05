#[path = "../../warpgate-common/src/secret_mask.rs"]
#[allow(dead_code)]
mod secret_mask;

use secret_mask::{MARKER, Masker, Patterns};

// Each harness fixes a small set of values whose automaton has one of the
// shapes that are easy to get wrong, and checks every input of four bytes
// over the values' letters and a third letter found in no value. With the
// values fixed, building the automaton costs the solver nothing.
//
// The input is pushed one byte per chunk. With patterns registered, `push`
// handles its input one byte at a time whatever the chunks, so this is every
// cut at once; keeping the cuts concrete keeps every loop's trip count known
// to the solver. The property tests in `secret_mask.rs` cut at random and
// choose the values at random too.
const INPUT: usize = 4;

fn input_letter() -> u8 {
    let b: u8 = kani::any();
    kani::assume(b == b'a' || b == b'b' || b == b'z');
    b
}

/// Masked by definition: every byte inside an occurrence is covered, and
/// each run of covered bytes becomes one marker
fn reference(values: &[&[u8]], input: &[u8; INPUT]) -> Vec<u8> {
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
    let mut out = vec![];
    for i in 0..INPUT {
        if covered[i] {
            if i == 0 || !covered[i - 1] {
                out.extend_from_slice(MARKER);
            }
        } else {
            out.push(input[i]);
        }
    }
    out
}

/// The output is the definition's: every byte inside a value is withheld,
/// every other byte passes unchanged and in order. No more than the longest
/// value is ever held, and nothing is held after the end.
fn masks_like_the_definition(values: &[&[u8]]) -> ([u8; INPUT], Vec<u8>) {
    let input = [input_letter(), input_letter(), input_letter(), input_letter()];
    let longest = values.iter().map(|v| v.len()).max().unwrap_or(0);

    let patterns = Patterns::new(values.iter().copied());
    let mut masker = Masker::new();
    let mut out = vec![];
    for i in 0..INPUT {
        masker.push(&patterns, &input[i..i + 1], &mut out);
        assert!(masker.held() <= longest);
    }
    masker.finish(&mut out);
    assert!(masker.held() == 0);

    assert!(out == reference(values, &input));
    (input, out)
}

/// `b` is found while `aba` is still unfinished: its match is inherited
/// through the failure link of `ab`.
#[kani::proof]
#[kani::unwind(6)]
fn a_value_inside_an_unfinished_longer_one() {
    let (input, out) = masks_like_the_definition(&[b"aba", b"b"]);
    kani::cover!(out.as_slice() == input.as_slice(), "nothing masked");
    kani::cover!(out.as_slice() == MARKER, "everything masked in one run");
    kani::cover!(input[..3] == *b"abz", "a value inside an unfinished longer one");
    kani::cover!(input[1..] == *b"aba", "a value in the middle of the input");
    kani::cover!(input[2..] == *b"ab", "a held tail released at the end");
}

/// After `aa`, an `a` falls back to `aa` through the failure links, so
/// `aab` is still found in `aaab`.
#[kani::proof]
#[kani::unwind(6)]
fn a_value_found_through_failure_links() {
    let (input, out) = masks_like_the_definition(&[b"aab", b"ba"]);
    kani::cover!(input == *b"aaab", "a value found after a fallback");
    kani::cover!(out.as_slice() == MARKER, "everything masked in one run");
}

/// `ba` starts inside `abb` before `abb` is given up: `abaz` masks `ba`.
#[kani::proof]
#[kani::unwind(6)]
fn a_value_starting_inside_an_unfinished_longer_one() {
    let (input, _) = masks_like_the_definition(&[b"abb", b"ba"]);
    kani::cover!(input == *b"abaz", "a value starting inside an unfinished longer one");
}
