#[path = "../../warpgate-common/src/secret_mask.rs"]
#[allow(dead_code)]
mod secret_mask;

use secret_mask::{MARKER, Masker, Patterns};

// Each harness fixes a small set of values whose automaton has one of the
// shapes that are easy to get wrong, and checks every input of five bytes
// over the values' letters and a third letter found in no value, cut into
// three chunks at any two points. With the values fixed, building the
// automaton costs the solver nothing; the input and the cuts stay free.
// The property tests in `secret_mask.rs` cover values chosen at random.
const INPUT: usize = 5;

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

/// The input cut in three at any two points gives the output of the
/// definition: every byte inside a value is withheld, every other byte
/// passes unchanged and in order, and the cuts change nothing. What has
/// been released is final, and no more than the longest value is held.
fn masks_like_the_definition(values: &[&[u8]]) -> ([u8; INPUT], usize, Vec<u8>) {
    let input = [
        input_letter(),
        input_letter(),
        input_letter(),
        input_letter(),
        input_letter(),
    ];
    let first: usize = kani::any();
    let second: usize = kani::any();
    kani::assume(first <= second && second <= INPUT);
    let longest = values.iter().map(|v| v.len()).max().unwrap_or(0);

    let patterns = Patterns::new(values.iter().copied());
    let mut masker = Masker::new();
    let mut out = vec![];
    masker.push(&patterns, &input[..first], &mut out);
    assert!(masker.held() <= longest);
    let released = out.clone();
    masker.push(&patterns, &input[first..second], &mut out);
    assert!(masker.held() <= longest);
    assert!(out.starts_with(&released));
    masker.push(&patterns, &input[second..], &mut out);
    masker.finish(&mut out);
    assert!(masker.held() == 0);

    assert!(out == reference(values, &input));
    (input, first, out)
}

/// `b` is found while `aba` is still unfinished: its match is inherited
/// through the failure link of `ab`. `aba` overlaps itself in `ababa`.
#[kani::proof]
#[kani::unwind(10)]
fn a_value_inside_an_unfinished_longer_one() {
    let (input, first, out) = masks_like_the_definition(&[b"aba", b"b"]);
    kani::cover!(out.as_slice() == input.as_slice(), "nothing masked");
    kani::cover!(out.as_slice() == MARKER, "everything masked in one run");
    kani::cover!(input[..3] == *b"abz", "a value inside an unfinished longer one");
    kani::cover!(first == 1 && input[..3] == *b"aba", "a value split by a cut");
    kani::cover!(input[3..] == *b"ab", "a held tail released at the end");
}

/// After `aa`, an `a` falls back to `aa` through the failure links, so
/// `aab` is still found in `aaab`.
#[kani::proof]
#[kani::unwind(10)]
fn a_value_found_through_failure_links() {
    let (input, _, out) = masks_like_the_definition(&[b"aab", b"ba"]);
    kani::cover!(input[..4] == *b"aaab", "a value found after a fallback");
    kani::cover!(out.as_slice() == MARKER, "everything masked in one run");
}

/// `ba` starts inside `abb` before `abb` is given up: `abaz` masks `ba`.
#[kani::proof]
#[kani::unwind(10)]
fn a_value_starting_inside_an_unfinished_longer_one() {
    let (input, _, _) = masks_like_the_definition(&[b"abb", b"ba"]);
    kani::cover!(input[..4] == *b"abaz", "a value starting inside an unfinished longer one");
}
