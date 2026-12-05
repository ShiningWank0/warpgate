#[path = "../../warpgate-common/src/secret_mask.rs"]
#[allow(dead_code)]
mod secret_mask;

use secret_mask::{MARKER, Masker, Patterns};

// Two values of one to three bytes over a two-letter alphabet, and an input
// of four bytes that may also hold a third byte found in no value: small
// enough for the solver, large enough for overlapping, nested, adjacent and
// repeated occurrences, a value that is a suffix of another's prefix, a
// value split by the cut, and a held tail released at the end.
const INPUT: usize = 4;
const LONGEST: usize = 3;

struct Value {
    bytes: [u8; LONGEST],
    len: usize,
}

impl Value {
    fn any() -> Self {
        let len: usize = kani::any();
        kani::assume((1..=LONGEST).contains(&len));
        let bytes = [value_letter(), value_letter(), value_letter()];
        Self { bytes, len }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn value_letter() -> u8 {
    let b: u8 = kani::any();
    kani::assume(b == b'a' || b == b'b');
    b
}

fn input_letter() -> u8 {
    let b: u8 = kani::any();
    kani::assume(b == b'a' || b == b'b' || b == b'z');
    b
}

/// Masked by definition: every byte inside an occurrence is covered, and
/// each run of covered bytes becomes one marker
fn reference(values: &[Value; 2], input: &[u8; INPUT]) -> Vec<u8> {
    let mut covered = [false; INPUT];
    for value in values {
        let value = value.as_slice();
        for start in 0..=INPUT - value.len() {
            if &input[start..start + value.len()] == value {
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

/// The stream cut in two at any point gives the output of the definition:
/// every byte inside a value is withheld, every other byte passes unchanged
/// and in order, and the cut changes nothing.
#[kani::proof]
#[kani::unwind(10)]
fn any_cut_masks_like_the_definition() {
    let values = [Value::any(), Value::any()];
    let input = [input_letter(), input_letter(), input_letter(), input_letter()];
    let cut: usize = kani::any();
    kani::assume(cut <= INPUT);

    let patterns = Patterns::new([values[0].as_slice(), values[1].as_slice()]);
    let mut masker = Masker::new();
    let mut out = vec![];
    masker.push(&patterns, &input[..cut], &mut out);
    masker.push(&patterns, &input[cut..], &mut out);
    masker.finish(&mut out);

    let expected = reference(&values, &input);
    assert!(out == expected);

    kani::cover!(out.as_slice() == input.as_slice(), "nothing masked");
    kani::cover!(out.as_slice() == MARKER, "everything masked in one run");
    kani::cover!(
        cut == 1 && values[0].len == 2 && input[..2] == values[0].bytes[..2],
        "a value split by the cut"
    );
    kani::cover!(
        values[0].as_slice() == b"aba" && values[1].as_slice() == b"b" && input == *b"abzz",
        "a value inside an unfinished longer one"
    );
    kani::cover!(
        values[0].as_slice() == b"abb" && values[1].as_slice() == b"ba" && input == *b"abaz",
        "a value starting inside an unfinished longer one"
    );
}

/// What has been released is final: more input only appends to it, and
/// what is held is never longer than the longest value.
#[kani::proof]
#[kani::unwind(10)]
fn released_bytes_are_final() {
    let values = [Value::any(), Value::any()];
    let input = [input_letter(), input_letter(), input_letter()];
    let patterns = Patterns::new([values[0].as_slice(), values[1].as_slice()]);
    let mut masker = Masker::new();
    let mut out = vec![];
    masker.push(&patterns, &input, &mut out);
    let released = out.clone();
    let held = masker.held();
    assert!(held <= LONGEST);

    masker.push(&patterns, &[input_letter()], &mut out);
    masker.finish(&mut out);
    assert!(out.len() >= released.len());
    assert!(out[..released.len()] == released[..]);
    assert!(masker.held() == 0);

    kani::cover!(held > 0, "a tail was held");
    kani::cover!(held == LONGEST, "a whole value was held");
}
