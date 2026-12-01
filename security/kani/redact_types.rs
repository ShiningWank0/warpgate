// Property 4: each built-in type accepts only strings within its stated
// alphabet and length.
#[path = "../../warpgate-redact/src/core/types.rs"]
mod types;

use types::{ScalarKind, ValueType, accepts, is_clear_byte};

/// Strings up to this many bytes, each byte any of the 256 values.
const MAX: usize = 7;

/// A string of up to `N` arbitrary bytes, as a fixed buffer and a length so
/// that no allocation of symbolic size is needed.
struct Text<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Text<N> {
    fn any() -> Self {
        let len: usize = kani::any();
        kani::assume(len <= N);
        Self { bytes: kani::any(), len }
    }
    fn get(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn any_kind() -> ScalarKind {
    match kani::any::<u8>() % 6 {
        0 => ScalarKind::Str,
        1 => ScalarKind::Int,
        2 => ScalarKind::Float,
        3 => ScalarKind::Bool,
        4 => ScalarKind::Null,
        _ => ScalarKind::Datetime,
    }
}

fn all(text: &[u8], ok: impl Fn(u8) -> bool) -> bool {
    text.iter().all(|&byte| ok(byte))
}

fn digit(byte: u8) -> bool {
    byte >= b'0' && byte <= b'9'
}

fn letter(byte: u8) -> bool {
    (byte >= b'a' && byte <= b'z') || (byte >= b'A' && byte <= b'Z')
}

/// Plain decimal value of a digit string (no overflow within the bound).
fn value(text: &[u8]) -> i64 {
    let mut out = 0i64;
    for &byte in text {
        out = out * 10 + i64::from(byte - b'0');
    }
    out
}

/// Common to every non-null type: nulls are refused, and accepted text is
/// non-empty and only has bytes allowed in clear.
fn common(value_type: &ValueType, kind: ScalarKind, text: &[u8]) {
    if accepts(value_type, kind, text) {
        assert!(kind != ScalarKind::Null);
        assert!(!text.is_empty());
        assert!(all(text, is_clear_byte));
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn bool_accepts_only_true_and_false() {
    let kind = any_kind();
    let text = Text::<MAX>::any();
    let text = text.get();
    common(&ValueType::Bool, kind, text);
    let accepted = accepts(&ValueType::Bool, kind, text);
    assert_eq!(accepted, kind != ScalarKind::Null && (text == b"true" || text == b"false"));
    kani::cover!(accepted, "accepted");
}

#[kani::proof]
#[kani::unwind(8)]
fn int_accepts_only_decimal_integers_in_range() {
    let kind = any_kind();
    let text = Text::<MAX>::any();
    let text = text.get();
    let min: i64 = kani::any();
    let max: i64 = kani::any();
    let value_type = ValueType::Int { min, max };
    common(&value_type, kind, text);
    if accepts(&value_type, kind, text) {
        let (negative, digits) = match text.first() {
            Some(b'-') => (true, &text[1..]),
            _ => (false, text),
        };
        assert!(!digits.is_empty() && digits.len() <= 19 && all(digits, digit));
        assert!(digits.len() == 1 || digits[0] != b'0');
        let parsed = if negative { -value(digits) } else { value(digits) };
        assert!(!(negative && parsed == 0));
        assert!(min <= parsed && parsed <= max);
        kani::cover!(negative, "negative accepted");
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn port_accepts_only_1_to_65535() {
    let kind = any_kind();
    let text = Text::<MAX>::any();
    let text = text.get();
    common(&ValueType::Port, kind, text);
    if accepts(&ValueType::Port, kind, text) {
        assert!(text.len() >= 1 && text.len() <= 5 && all(text, digit));
        assert!(text[0] != b'0');
        assert!(value(text) >= 1 && value(text) <= 65535);
        kani::cover!(text.len() == 5, "five digits");
    }
}

#[kani::proof]
#[kani::unwind(7)]
fn port_mapping_alphabet_and_length() {
    let kind = any_kind();
    let text = Text::<4>::any();
    let text = text.get();
    common(&ValueType::PortMapping, kind, text);
    if accepts(&ValueType::PortMapping, kind, text) {
        assert!(text.len() >= 1 && text.len() <= 32);
        assert!(all(text, |byte| digit(byte) || b":/-tcpuds".contains(&byte)));
        // No host address: at most one ':'.
        assert!(text.iter().filter(|&&byte| byte == b':').count() <= 1);
        kani::cover!(text.contains(&b':'), "host and container ports");
    }
}

#[kani::proof]
#[kani::unwind(7)]
fn version_alphabet_and_length() {
    let kind = any_kind();
    let text = Text::<4>::any();
    let text = text.get();
    common(&ValueType::Version, kind, text);
    if accepts(&ValueType::Version, kind, text) {
        assert!(text.len() >= 1 && text.len() <= 64);
        assert!(all(text, |byte| digit(byte) || letter(byte) || byte == b'.' || byte == b'-'));
        kani::cover!(text.contains(&b'-'), "pre-release");
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn identifier_alphabet_and_length() {
    let kind = any_kind();
    let text = Text::<MAX>::any();
    let text = text.get();
    let max_len: usize = kani::any();
    kani::assume(max_len >= 1 && max_len <= MAX);
    let value_type = ValueType::Identifier { max_len };
    common(&value_type, kind, text);
    if accepts(&value_type, kind, text) {
        assert!(text.len() >= 1 && text.len() <= max_len);
        assert!(all(text, |byte| digit(byte) || letter(byte) || byte == b'_' || byte == b'-'));
        kani::cover!(text.len() == max_len, "at the limit");
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn enum_accepts_only_listed_values() {
    let kind = any_kind();
    let text = Text::<4>::any();
    let text = text.get();
    let values = vec![Text::<3>::any().get().to_vec(), Text::<3>::any().get().to_vec()];
    let value_type = ValueType::Enum { values: values.clone() };
    if accepts(&value_type, kind, text) {
        assert!(kind != ScalarKind::Null);
        assert!(values.iter().any(|value| value.as_slice() == text));
        kani::cover!(!text.is_empty(), "accepted");
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn duration_alphabet_and_length() {
    let kind = any_kind();
    let text = Text::<MAX>::any();
    let text = text.get();
    common(&ValueType::Duration, kind, text);
    if accepts(&ValueType::Duration, kind, text) {
        assert!(text.len() >= 2 && text.len() <= 32);
        assert!(all(text, |byte| digit(byte) || b"nsumhd".contains(&byte)));
        assert!(digit(text[0]) && !digit(text[text.len() - 1]));
        kani::cover!(text.len() == MAX, "long duration");
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn null_accepts_only_nulls() {
    let kind = any_kind();
    let text = Text::<3>::any();
    let text = text.get();
    let accepted = accepts(&ValueType::Null, kind, text);
    assert_eq!(accepted, kind == ScalarKind::Null);
    kani::cover!(accepted, "accepted");
}

#[kani::proof]
#[kani::unwind(7)]
fn image_alphabet_length_and_registry() {
    let kind = any_kind();
    let text = Text::<5>::any();
    let text = text.get();
    let registry = Text::<1>::any().get().to_vec();
    let registries = vec![registry.clone()];
    let value_type = ValueType::Image { registries };
    common(&value_type, kind, text);
    if accepts(&value_type, kind, text) {
        assert!(text.len() >= 1 && text.len() <= 255);
        assert!(all(text, |byte| digit(byte) || letter(byte) || b"._/:@-".contains(&byte)));
        // Either the reference names the listed registry, or it names none
        // and docker.io is the listed registry (never true within the bound).
        let mut prefix = registry.clone();
        prefix.push(b'/');
        assert!(text.starts_with(&prefix) || registry == b"docker.io");
        kani::cover!(text.len() == 5, "a registry, a name and a tag");
    }
}
