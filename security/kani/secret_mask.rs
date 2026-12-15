#[path = "../../warpgate-common/src/secret_mask.rs"]
#[allow(dead_code)]
mod secret_mask;

use secret_mask::{
    Automaton, Cover, Held, MARKED, MARKER, Masker, NOT_MASKED, Out, join, json_escaped, url_encoded,
};

// What is proved: the masker itself (`Masker::push`, `feed`, `release`,
// `end_run`, `finish` and `join` in `secret_mask.rs`, as they are) decides
// which bytes are released, which are held, and what replaces each run of
// masked bytes exactly as the definition says: no byte inside an occurrence
// is released, every other byte is released unchanged and in order, and
// each run is replaced once, by its occurrences' replacement text when they
// all have the same one and by the marker when they differ or have none. It
// runs here over fixed-size arrays instead of the heap: the automaton is a
// table built once from fixed values (`Table`), held bytes wait on a
// four-slot shelf (`Shelf`), and the output is a list of tokens, one per byte
// or replacement (`Tokens`). The values and tables are literals in the code,
// so the solver sees them as constants, and every loop outside the masker
// has a fixed trip count.
//
// Bounds: three sets of two values of one to three bytes, chosen for the
// automaton shapes that are easy to get wrong; each value is replaced by the
// marker or by one of two texts (every combination); and every input
// of four bytes over the values' letters and a third letter found in no
// value, pushed one byte at a time. (With values registered, `push` handles
// each byte alike whatever the chunks; the Rust tests check every cut.)
//
// Not proved here: the automaton the masker uses in Warpgate (`Patterns`,
// built on `Vec` with failure links, and its replacement texts), the
// `VecDeque` and `Vec` it holds and releases into, and `Masker::rebase`.
// Each table here was built naively, as "the longest tail that starts a
// value" and "the covers of the values that end here" (what `Patterns` must
// compute), and the proof checks it: a wrong table would give a wrong output
// for some input. `Patterns` and `rebase` are covered by the Rust tests in
// `secret_mask.rs`: every set of one or two values of up to three bytes
// over two letters, with no, the same or different replacement texts, with
// every input of up to five bytes and every cut, random values, texts,
// inputs and cuts, and the cases of a registry change.

const INPUT: usize = 4;
/// The empty start and every prefix of two values of up to three bytes
const STATES: usize = 7;
/// A replacement in `Tokens`: `MARK + cover`
const MARK: u16 = 256;
/// The replacement texts by cover: none for `NOT_MASKED`, the marker for
/// `MARKED`, then two texts
const TEXTS: [&[u8]; 4] = [b"", MARKER, b"<x>", b"<y>"];

/// A value's cover: no replacement text (`MARKED`) or one of the two
fn any_cover() -> Cover {
    let cover: Cover = kani::any();
    kani::assume(MARKED <= cover && cover <= 3);
    cover
}

fn input_letter() -> u8 {
    let b: u8 = kani::any();
    kani::assume(b == b'a' || b == b'b' || b == b'z');
    b
}

/// The automaton for fixed values, as a table. State `s` stands for the
/// prefix `prefixes[s]` of some value; state 0 is the empty one. `cover[s]`
/// joins the covers of the values that end there (the long value's cover is
/// `long`, the short one's `short`).
struct Table {
    count: usize,
    depth: [usize; STATES],
    longest: [usize; STATES],
    cover: [Cover; STATES],
    next: [[u32; 3]; STATES],
}

/// `aba` and `b`. States: "", a, ab, aba, b. `ab` ends with `b`; `aba`
/// ends with `aba` only
fn aba_b(long: Cover, short: Cover) -> ([u8; 3], [u8; 1], Table) {
    let table = Table {
        count: 5,
        depth: [0, 1, 2, 3, 1, 0, 0],
        longest: [0, 0, 1, 3, 1, 0, 0],
        cover: [0, 0, short, long, short, 0, 0],
        next: [[1, 4, 0], [1, 2, 0], [3, 4, 0], [1, 2, 0], [1, 4, 0], [0, 0, 0], [0, 0, 0]],
    };
    ([b'a', b'b', b'a'], [b'b'], table)
}

/// `aab` and `ba`. States: "", a, aa, aab, b, ba
fn aab_ba(long: Cover, short: Cover) -> ([u8; 3], [u8; 2], Table) {
    let table = Table {
        count: 6,
        depth: [0, 1, 2, 3, 1, 2, 0],
        longest: [0, 0, 0, 3, 0, 2, 0],
        cover: [0, 0, 0, long, 0, short, 0],
        next: [[1, 4, 0], [2, 4, 0], [2, 3, 0], [5, 4, 0], [5, 4, 0], [2, 4, 0], [0, 0, 0]],
    };
    ([b'a', b'a', b'b'], [b'b', b'a'], table)
}

/// `abb` and `ba`. States: "", a, ab, abb, b, ba
fn abb_ba(long: Cover, short: Cover) -> ([u8; 3], [u8; 2], Table) {
    let table = Table {
        count: 6,
        depth: [0, 1, 2, 3, 1, 2, 0],
        longest: [0, 0, 0, 3, 0, 2, 0],
        cover: [0, 0, 0, long, 0, short, 0],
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

    fn cover(&self, state: u32) -> Cover {
        self.cover[state as usize]
    }

    fn replacement(&self, cover: Cover) -> &[u8] {
        if MARKED < cover && cover <= 3 {
            TEXTS[cover as usize]
        } else {
            MARKER
        }
    }

    // Used by `rebase` only, which is not proved here
    fn cover_of(&self, _replacement: &[u8]) -> Cover {
        MARKED
    }
}

/// Held bytes on a shelf of four slots, one more than the longest value.
/// The front is slot 0; every loop runs over all four slots.
#[derive(Default)]
struct Shelf {
    items: [(u8, Cover); 4],
    len: usize,
}

impl Held for Shelf {
    fn len(&self) -> usize {
        self.len
    }

    fn push_back(&mut self, entry: (u8, Cover)) {
        assert!(self.len < 4);
        self.items[self.len] = entry;
        self.len += 1;
    }

    fn pop_front(&mut self) -> Option<(u8, Cover)> {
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

    fn cover_from(&mut self, start: usize, cover: Cover) {
        for i in 0..4 {
            if start <= i && i < self.len {
                self.items[i].1 = join(self.items[i].1, cover);
            }
        }
    }
}

/// The output as tokens: a byte, or `MARK + cover` for a replacement text
/// (`MARK + MARKED` for the marker). Each input byte gives at most one token.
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

    fn replacement(&mut self, text: &[u8]) {
        let mut token = 0;
        for cover in 1..4 {
            if TEXTS[cover] == text {
                token = MARK + cover as u16;
            }
        }
        // Only the texts of the table are ever written
        assert!(token != 0);
        self.push(token);
    }
}

/// Masked by definition: every byte inside an occurrence is covered, and
/// each run of covered bytes becomes one token at its end: the replacement
/// text of its occurrences when they all have the same one, else the marker.
/// Written without `join`, which the masker uses: each byte keeps the first
/// cover found and whether a different one was found too.
fn reference(values: &[&[u8]], covers: &[Cover], input: &[u8; INPUT]) -> Tokens {
    let mut first = [NOT_MASKED; INPUT];
    let mut mixed = [false; INPUT];
    for v in 0..values.len() {
        let value = values[v];
        for start in 0..=INPUT - value.len() {
            if &input[start..start + value.len()] == value {
                for i in start..start + value.len() {
                    if first[i] == NOT_MASKED {
                        first[i] = covers[v];
                    } else if first[i] != covers[v] {
                        mixed[i] = true;
                    }
                }
            }
        }
    }
    let mut out = Tokens::default();
    let mut run = NOT_MASKED;
    let mut run_mixed = false;
    for i in 0..INPUT {
        if first[i] == NOT_MASKED {
            if run != NOT_MASKED {
                out.push(MARK + if run_mixed { MARKED as u16 } else { run as u16 });
            }
            run = NOT_MASKED;
            run_mixed = false;
            out.push(u16::from(input[i]));
        } else {
            if run != NOT_MASKED && run != first[i] {
                run_mixed = true;
            }
            if run == NOT_MASKED {
                run = first[i];
            }
            run_mixed |= mixed[i];
        }
    }
    if run != NOT_MASKED {
        out.push(MARK + if run_mixed { MARKED as u16 } else { run as u16 });
    }
    out
}

fn any_input() -> [u8; INPUT] {
    [input_letter(), input_letter(), input_letter(), input_letter()]
}

/// The input pushed one byte at a time gives the definition's output:
/// every byte inside a value is withheld, every other byte passes unchanged
/// and in order, and each run is replaced as the definition chooses. No more
/// than the longest value is ever held, and nothing is held after the end.
fn masks_like_the_definition(
    values: &[&[u8]],
    covers: &[Cover],
    table: &Table,
) -> ([u8; INPUT], Tokens) {
    let input = any_input();
    let longest = values.iter().map(|v| v.len()).max().unwrap_or(0);

    let mut masker: Masker<Shelf> = Masker::default();
    let mut out = Tokens::default();
    for i in 0..INPUT {
        masker.push(table, &input[i..i + 1], &mut out);
        assert!(masker.held() <= longest);
    }
    masker.finish(table, &mut out);
    assert!(masker.held() == 0);

    assert!(out == reference(values, covers, &input));
    (input, out)
}

fn is_input(out: &Tokens, input: &[u8; INPUT]) -> bool {
    out.len == INPUT && (0..INPUT).all(|i| out.items[i] == u16::from(input[i]))
}

fn is_one(out: &Tokens, token: u16) -> bool {
    out.len == 1 && out.items[0] == token
}

/// `b` is found while `aba` is still unfinished: its match is inherited
/// from the tail `b` of `ab`.
#[kani::proof]
#[kani::unwind(10)]
fn a_value_inside_an_unfinished_longer_one() {
    let (long, short) = (any_cover(), any_cover());
    let (aba, b, table) = aba_b(long, short);
    let (input, out) = masks_like_the_definition(&[&aba, &b], &[long, short], &table);
    kani::cover!(is_input(&out, &input), "nothing masked");
    kani::cover!(is_one(&out, MARK + MARKED as u16), "everything masked in one run, as the marker");
    kani::cover!(input[..3] == *b"abz", "a value inside an unfinished longer one");
    kani::cover!(input == *b"abab", "values overlapping and touching");
    kani::cover!(input[2..] == *b"ab", "a held tail released at the end");
    kani::cover!(
        input == *b"abab" && long == short && long != MARKED && is_one(&out, MARK + long as u16),
        "overlapping and touching values with one text: the text once"
    );
    kani::cover!(
        input == *b"abab" && long != short && is_one(&out, MARK + MARKED as u16),
        "overlapping values with different texts: the marker"
    );
    kani::cover!(
        input == *b"baba" && long != short && is_one(&out, MARK + MARKED as u16),
        "a value touching another with a different text: the marker"
    );
    kani::cover!(
        input == *b"bbzz" && short != MARKED && out.len == 3 && out.items[0] == MARK + short as u16,
        "touching occurrences of one value: its text once"
    );
}

/// After `aa`, an `a` falls back to `aa`, so `aab` is still found in `aaab`.
#[kani::proof]
#[kani::unwind(10)]
fn a_value_found_after_a_fallback() {
    let (long, short) = (any_cover(), any_cover());
    let (aab, ba, table) = aab_ba(long, short);
    let (input, out) = masks_like_the_definition(&[&aab, &ba], &[long, short], &table);
    kani::cover!(input == *b"aaab", "a value found after a fallback");
    kani::cover!(out.len == 1 && out.items[0] >= MARK, "everything masked in one run");
    kani::cover!(
        input == *b"baab" && long != short && is_one(&out, MARK + MARKED as u16),
        "overlapping values with different texts: the marker"
    );
    kani::cover!(
        input == *b"zaab" && long != MARKED && out.len == 2 && out.items[1] == MARK + long as u16,
        "a run at the end of the stream: its text at the end"
    );
}

/// `ba` starts inside `abb` before `abb` is given up: `abaz` masks `ba`.
#[kani::proof]
#[kani::unwind(10)]
fn a_value_starting_inside_an_unfinished_longer_one() {
    let (long, short) = (any_cover(), any_cover());
    let (abb, ba, table) = abb_ba(long, short);
    let (input, out) = masks_like_the_definition(&[&abb, &ba], &[long, short], &table);
    kani::cover!(input == *b"abaz", "a value starting inside an unfinished longer one");
    kani::cover!(
        input == *b"baba" && short != MARKED && out.len == 1 && out.items[0] == MARK + short as u16,
        "touching occurrences with one text: the text once"
    );
    kani::cover!(
        input == *b"abba" && long != short && is_one(&out, MARK + MARKED as u16),
        "a value overlapping another's end with a different text: the marker"
    );
}

// The forms a registered value is also matched as (`url_encoded` and
// `json_escaped` in `secret_mask.rs`, as they are, which `patterns_of`
// adds). What is proved: each form decodes back to exactly the value, and
// is written exactly as a browser's form, `encodeURIComponent` and
// `JSON.stringify` write it: only the bytes they leave as they are appear
// as they are, every other byte is escaped the one way they escape it, with
// upper-case percent digits and lower-case `\u00XX` digits.
//
// Bounds: every one-byte value, in both URL forms. Each byte is encoded
// on its own and no form of a byte is the start of another byte's form,
// so longer values are the same steps repeated; the Rust tests check
// longer values and that `patterns_of` lists the forms. (Values of two
// bytes ran past the memory and time limits of the CI job.)

/// Most bytes of a value whose forms are checked
const FORM_VALUE: usize = 1;

fn any_value() -> [u8; FORM_VALUE] {
    kani::any()
}

/// The bytes a URL form leaves as they are: letters, digits and `*-._`,
/// and for `encodeURIComponent` also `!~'()`
fn url_plain(byte: u8, form: bool) -> bool {
    byte.is_ascii_alphanumeric()
        || byte == b'*'
        || byte == b'-'
        || byte == b'.'
        || byte == b'_'
        || (!form && (byte == b'!' || byte == b'~' || byte == b'\'' || byte == b'(' || byte == b')'))
}

/// An upper-case hexadecimal digit's value
fn upper_hex(byte: u8) -> Option<u8> {
    if byte.is_ascii_digit() {
        Some(byte - b'0')
    } else if (b'A'..=b'F').contains(&byte) {
        Some(byte - b'A' + 10)
    } else {
        None
    }
}

/// A lower-case hexadecimal digit's value
fn lower_hex(byte: u8) -> Option<u8> {
    if byte.is_ascii_digit() {
        Some(byte - b'0')
    } else if (b'a'..=b'f').contains(&byte) {
        Some(byte - b'a' + 10)
    } else {
        None
    }
}

/// A URL form, read back byte by byte: a plain byte is itself, `+` a space
/// (in a form only), `%` and two upper-case digits a byte that is not
/// plain. Anything else is not that form: `false`.
fn url_decodes_to(encoded: &[u8], value: &[u8], form: bool) -> bool {
    let mut at = 0;
    let mut decoded = 0;
    for _ in 0..FORM_VALUE {
        if at == encoded.len() {
            break;
        }
        let byte = encoded[at];
        let got = if url_plain(byte, form) {
            at += 1;
            byte
        } else if form && byte == b'+' {
            at += 1;
            b' '
        } else if byte == b'%' && at + 2 < encoded.len() {
            let (Some(high), Some(low)) = (upper_hex(encoded[at + 1]), upper_hex(encoded[at + 2]))
            else {
                return false;
            };
            at += 3;
            let got = high * 16 + low;
            // A byte that has a shorter form is never escaped
            if url_plain(got, form) || (form && got == b' ') {
                return false;
            }
            got
        } else {
            return false;
        };
        if decoded == value.len() || value[decoded] != got {
            return false;
        }
        decoded += 1;
    }
    at == encoded.len() && decoded == value.len()
}

/// Every one-byte value, in both URL forms, decodes back to itself and is
/// written as browsers write it.
#[kani::proof]
#[kani::unwind(8)]
fn url_forms_decode_to_the_value() {
    let bytes = any_value();
    let value = &bytes[..];
    let form: bool = kani::any();

    let encoded = url_encoded(value, form);

    assert!(url_decodes_to(&encoded, value, form));
    kani::cover!(form && encoded.as_slice() == b"+", "a space in a form");
    kani::cover!(!form && encoded.as_slice() == b"%20", "a space in a URL component");
    kani::cover!(!form && encoded.as_slice() == b"~", "kept by encodeURIComponent");
    kani::cover!(form && encoded.as_slice() == b"%7E", "escaped in a form");
    kani::cover!(encoded.as_slice() == b"%FF", "a high byte");
    kani::cover!(encoded.as_slice() == b"%0A", "a low byte");
}

/// A JSON string body, read back: a byte other than `"`, `\` and the
/// control characters is itself; `\` and one of `"\bfnrt` is that byte;
/// `\u00` and two lower-case digits is a control character without a short
/// escape. Anything else is not that form: `false`.
fn json_decodes_to(encoded: &[u8], value: &[u8]) -> bool {
    let mut at = 0;
    let mut decoded = 0;
    for _ in 0..FORM_VALUE {
        if at == encoded.len() {
            break;
        }
        let byte = encoded[at];
        let got = if byte == b'\\' {
            if at + 1 >= encoded.len() {
                return false;
            }
            let short = match encoded[at + 1] {
                b'"' => Some(b'"'),
                b'\\' => Some(b'\\'),
                b'b' => Some(0x08),
                b'f' => Some(0x0c),
                b'n' => Some(b'\n'),
                b'r' => Some(b'\r'),
                b't' => Some(b'\t'),
                _ => None,
            };
            if let Some(short) = short {
                at += 2;
                short
            } else {
                if at + 5 >= encoded.len() || &encoded[at + 1..at + 4] != b"u00" {
                    return false;
                }
                let (Some(high), Some(low)) = (lower_hex(encoded[at + 4]), lower_hex(encoded[at + 5]))
                else {
                    return false;
                };
                at += 6;
                let got = high * 16 + low;
                // Only a control character without a short escape
                if got >= 0x20 || got == 0x08 || got == 0x0c || got == b'\n' || got == b'\r' || got == b'\t' {
                    return false;
                }
                got
            }
        } else if byte == b'"' || byte < 0x20 {
            return false;
        } else {
            at += 1;
            byte
        };
        if decoded == value.len() || value[decoded] != got {
            return false;
        }
        decoded += 1;
    }
    at == encoded.len() && decoded == value.len()
}

/// Every one-byte value, written inside a JSON string, decodes back to
/// itself and is written as `JSON.stringify` writes it.
#[kani::proof]
#[kani::unwind(8)]
fn json_form_decodes_to_the_value() {
    let bytes = any_value();
    let value = &bytes[..];

    let encoded = json_escaped(value);

    assert!(json_decodes_to(&encoded, value));
    kani::cover!(encoded.as_slice() == b"\\\"", "a quote");
    kani::cover!(encoded.as_slice() == b"\\\\", "a backslash");
    kani::cover!(encoded.as_slice() == b"\\n", "a short escape");
    kani::cover!(encoded.as_slice() == b"\\u001f", "a long escape");
    kani::cover!(encoded.as_slice() == b"\x7f", "DEL as it is");
    kani::cover!(encoded.as_slice() == b"\xff", "a high byte as it is");
}
