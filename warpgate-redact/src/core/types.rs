//! Built-in value types for allow rules.
//!
//! This file has no dependencies outside `std` so that the Kani harnesses in
//! `security/kani` can load it unchanged. Each type accepts only strings
//! within its stated alphabet and length (see `docs/redact-rules.md`), and all
//! of those alphabets are subsets of [`is_clear_byte`].

/// The kind of a parsed scalar, as written in the source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScalarKind {
    /// A string.
    Str,
    /// An integer.
    Int,
    /// A floating point number.
    Float,
    /// A boolean.
    Bool,
    /// An explicit null (YAML `~`, `null`, an empty value; JSON `null`).
    Null,
    /// A TOML date or time.
    Datetime,
}

/// A built-in type. Parameters are checked when the rules file is loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValueType {
    /// `true` or `false`.
    Bool,
    /// A decimal integer without leading zeros within `min..=max`.
    Int {
        /// Smallest accepted value.
        min: i64,
        /// Largest accepted value.
        max: i64,
    },
    /// A decimal port number `1..=65535`.
    Port,
    /// A Compose port mapping without a host address:
    /// `[PORT[-PORT]:]PORT[-PORT][/tcp|/udp|/sctp]`.
    PortMapping,
    /// A version string: `[v]N[.N[.N[.N]]][-X[.X[.X[.X]]]]`, `N` up to nine
    /// digits, `X` one to sixteen ASCII letters or digits.
    Version,
    /// A container image reference whose registry is on the list. A
    /// reference without a registry means `docker.io`.
    Image {
        /// Allowed registries, for example `docker.io` or `ghcr.io`.
        registries: Vec<Vec<u8>>,
    },
    /// One to `max_len` ASCII letters, digits, `_` or `-`.
    Identifier {
        /// The maximum length, `1..=64`.
        max_len: usize,
    },
    /// One of the listed literals, compared exactly.
    Enum {
        /// The accepted literals.
        values: Vec<Vec<u8>>,
    },
    /// A duration such as `30s` or `1h30m`: one or more groups of one to six
    /// digits followed by `ns`, `us`, `ms`, `s`, `m`, `h` or `d`.
    Duration,
    /// An explicit null.
    Null,
}

/// The longest identifier length a rule may configure.
pub const MAX_IDENTIFIER_LEN: usize = 64;
/// The longest enum literal or literal key a rule may configure.
pub const MAX_LITERAL_LEN: usize = 128;
/// The longest accepted image reference.
pub const MAX_IMAGE_LEN: usize = 255;
/// The longest accepted version string.
pub const MAX_VERSION_LEN: usize = 64;
/// The longest accepted duration.
pub const MAX_DURATION_LEN: usize = 32;
/// The longest accepted port mapping.
pub const MAX_PORT_MAPPING_LEN: usize = 32;

/// Bytes that may ever be emitted in clear: ASCII letters, digits and
/// `. _ : / @ + -`. Every built-in type's alphabet is a subset.
pub const fn is_clear_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'@' | b'+' | b'-')
}

/// Whether `text` is non-empty and only has clear bytes.
pub fn is_clear_text(text: &[u8]) -> bool {
    !text.is_empty() && text.iter().all(|byte| is_clear_byte(*byte))
}

/// Whether `text` may be used as a literal key or enum literal in a rule.
pub fn is_valid_literal(text: &[u8]) -> bool {
    text.len() <= MAX_LITERAL_LEN && is_clear_text(text)
}

/// Whether `text` may be listed as an image registry: lowercase letters,
/// digits, `.` and `-`, optionally followed by `:` and a port.
pub fn is_valid_registry(text: &[u8]) -> bool {
    let (host, port) = match text.iter().position(|byte| *byte == b':') {
        Some(at) => (text.get(..at).unwrap_or(&[]), text.get(at + 1..)),
        None => (text, None),
    };
    let host_ok = !host.is_empty()
        && host.len() <= 64
        && host.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        });
    host_ok && port.is_none_or(|port| parse_port(port).is_some())
}

/// Whether the parameters of `value_type` are acceptable in a rules file.
pub fn is_valid_type(value_type: &ValueType) -> bool {
    match value_type {
        ValueType::Int { min, max } => min <= max,
        ValueType::Image { registries } => {
            !registries.is_empty()
                && registries
                    .iter()
                    .all(|registry| is_valid_registry(registry))
        }
        ValueType::Identifier { max_len } => (1..=MAX_IDENTIFIER_LEN).contains(max_len),
        ValueType::Enum { values } => {
            !values.is_empty() && values.iter().all(|value| is_valid_literal(value))
        }
        ValueType::Bool
        | ValueType::Port
        | ValueType::PortMapping
        | ValueType::Version
        | ValueType::Duration
        | ValueType::Null => true,
    }
}

/// Whether `value_type` accepts a scalar of `kind` with source text `text`.
pub fn accepts(value_type: &ValueType, kind: ScalarKind, text: &[u8]) -> bool {
    if matches!(value_type, ValueType::Null) {
        return kind == ScalarKind::Null;
    }
    if kind == ScalarKind::Null {
        return false;
    }
    match value_type {
        ValueType::Bool => text == b"true" || text == b"false",
        ValueType::Int { min, max } => {
            parse_int(text).is_some_and(|value| *min <= value && value <= *max)
        }
        ValueType::Port => parse_port(text).is_some(),
        ValueType::PortMapping => is_port_mapping(text),
        ValueType::Version => is_version(text),
        ValueType::Image { registries } => is_image(text, registries),
        ValueType::Identifier { max_len } => {
            !text.is_empty()
                && text.len() <= *max_len
                && text.len() <= MAX_IDENTIFIER_LEN
                && text
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        }
        ValueType::Enum { values } => values.iter().any(|value| value.as_slice() == text),
        ValueType::Duration => is_duration(text),
        ValueType::Null => false,
    }
}

/// A run of ASCII digits without a leading zero (except `0` itself), at most
/// `max_digits` long.
fn is_plain_number(text: &[u8], max_digits: usize) -> bool {
    !text.is_empty()
        && text.len() <= max_digits
        && text.iter().all(u8::is_ascii_digit)
        && (text.len() == 1 || text.first() != Some(&b'0'))
}

fn digits_value(text: &[u8]) -> Option<i64> {
    let mut value: i64 = 0;
    for byte in text {
        let digit = i64::from(byte.checked_sub(b'0')?);
        value = value.checked_mul(10)?.checked_add(digit)?;
    }
    Some(value)
}

/// A decimal integer: optional `-`, then one to nineteen digits without a
/// leading zero. `-0` is refused.
fn parse_int(text: &[u8]) -> Option<i64> {
    let (negative, digits) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, text),
    };
    if !is_plain_number(digits, 19) || (negative && digits == b"0") {
        return None;
    }
    let value = digits_value(digits)?;
    if negative {
        value.checked_neg()
    } else {
        Some(value)
    }
}

fn parse_port(text: &[u8]) -> Option<u16> {
    if !is_plain_number(text, 5) {
        return None;
    }
    let value = digits_value(text)?;
    if (1..=65535).contains(&value) {
        <u16 as std::convert::TryFrom<i64>>::try_from(value).ok()
    } else {
        None
    }
}

fn is_port_range(text: &[u8]) -> bool {
    match text.iter().position(|byte| *byte == b'-') {
        None => parse_port(text).is_some(),
        Some(at) => {
            let first = text.get(..at).and_then(parse_port);
            let second = text.get(at + 1..).and_then(parse_port);
            matches!((first, second), (Some(a), Some(b)) if a <= b)
        }
    }
}

fn is_port_mapping(text: &[u8]) -> bool {
    if text.is_empty() || text.len() > MAX_PORT_MAPPING_LEN {
        return false;
    }
    let (ports, protocol) = match text.iter().position(|byte| *byte == b'/') {
        Some(at) => (text.get(..at).unwrap_or(&[]), text.get(at + 1..)),
        None => (text, None),
    };
    if protocol.is_some_and(|protocol| !matches!(protocol, b"tcp" | b"udp" | b"sctp")) {
        return false;
    }
    let mut parts = ports.split(|byte| *byte == b':');
    let first = parts.next();
    let second = parts.next();
    if parts.next().is_some() {
        return false;
    }
    match (first, second) {
        (Some(container), None) => is_port_range(container),
        (Some(host), Some(container)) => is_port_range(host) && is_port_range(container),
        _ => false,
    }
}

fn is_dotted_groups(text: &[u8], max_groups: usize, group_ok: impl Fn(&[u8]) -> bool) -> bool {
    let mut count = 0;
    for group in text.split(|byte| *byte == b'.') {
        count += 1;
        if count > max_groups || !group_ok(group) {
            return false;
        }
    }
    count >= 1
}

fn is_version(text: &[u8]) -> bool {
    if text.is_empty() || text.len() > MAX_VERSION_LEN {
        return false;
    }
    let text = match text.split_first() {
        Some((b'v', rest)) => rest,
        _ => text,
    };
    let (release, pre) = match text.iter().position(|byte| *byte == b'-') {
        Some(at) => (text.get(..at).unwrap_or(&[]), text.get(at + 1..)),
        None => (text, None),
    };
    let number_ok = |group: &[u8]| {
        !group.is_empty() && group.len() <= 9 && group.iter().all(u8::is_ascii_digit)
    };
    let ident_ok = |group: &[u8]| {
        !group.is_empty() && group.len() <= 16 && group.iter().all(u8::is_ascii_alphanumeric)
    };
    is_dotted_groups(release, 4, number_ok)
        && pre.is_none_or(|pre| is_dotted_groups(pre, 4, ident_ok))
}

/// A repository path component: lowercase letters and digits, separated by
/// single `.`, `_` or `-` (as well as `__` or runs of `-`), starting and
/// ending with a letter or digit.
fn is_path_component(text: &[u8]) -> bool {
    let first_ok = text
        .first()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    let last_ok = text
        .last()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    first_ok
        && last_ok
        && text.len() <= 128
        && text.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

fn is_tag(text: &[u8]) -> bool {
    text.first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && text.len() <= 128
        && text
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn is_digest(text: &[u8]) -> bool {
    match text.strip_prefix(b"sha256:") {
        Some(hex) => {
            hex.len() == 64
                && hex
                    .iter()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        }
        None => false,
    }
}

fn is_image(text: &[u8], registries: &[Vec<u8>]) -> bool {
    if text.is_empty() || text.len() > MAX_IMAGE_LEN {
        return false;
    }
    let (reference, digest) = match text.iter().position(|byte| *byte == b'@') {
        Some(at) => (text.get(..at).unwrap_or(&[]), text.get(at + 1..)),
        None => (text, None),
    };
    if digest.is_some_and(|digest| !is_digest(digest)) {
        return false;
    }
    let last_slash = reference.iter().rposition(|byte| *byte == b'/');
    let tag_colon = reference
        .iter()
        .rposition(|byte| *byte == b':')
        .filter(|colon| last_slash.is_none_or(|slash| *colon > slash));
    let (name, tag) = match tag_colon {
        Some(at) => (reference.get(..at).unwrap_or(&[]), reference.get(at + 1..)),
        None => (reference, None),
    };
    if tag.is_some_and(|tag| !is_tag(tag)) {
        return false;
    }
    let mut components: Vec<&[u8]> = name.split(|byte| *byte == b'/').collect();
    let has_registry = components.len() > 1
        && components.first().is_some_and(|first| {
            first.contains(&b'.') || first.contains(&b':') || *first == b"localhost"
        });
    let registry: &[u8] = if has_registry {
        components.remove(0)
    } else {
        b"docker.io"
    };
    if !registries
        .iter()
        .any(|allowed| allowed.as_slice() == registry)
    {
        return false;
    }
    if has_registry && !is_valid_registry(registry) {
        return false;
    }
    !components.is_empty()
        && components
            .iter()
            .all(|component| is_path_component(component))
}

fn is_duration(text: &[u8]) -> bool {
    if text.is_empty() || text.len() > MAX_DURATION_LEN {
        return false;
    }
    let mut rest = text;
    while !rest.is_empty() {
        let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
        if digits == 0 || digits > 6 {
            return false;
        }
        rest = rest.get(digits..).unwrap_or(&[]);
        let unit = match rest {
            [b'n' | b'u' | b'm', b's', ..] => 2,
            [b's' | b'm' | b'h' | b'd', ..] => 1,
            _ => return false,
        };
        rest = rest.get(unit..).unwrap_or(&[]);
    }
    true
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::items_after_statements,
    clippy::naive_bytecount
)]
mod tests {
    use super::*;

    fn ok(value_type: &ValueType, text: &str) -> bool {
        accepts(value_type, ScalarKind::Str, text.as_bytes())
    }

    /// The length limits lie beyond the Kani bounds, so they are tested here.
    #[test]
    fn length_limits() {
        let image = ValueType::Image {
            registries: vec![b"docker.io".to_vec()],
        };
        // 128 + 1 + 126 = 255 bytes, every component within its own limit.
        let longest = format!("{}/{}", "a".repeat(128), "b".repeat(126));
        assert_eq!(longest.len(), MAX_IMAGE_LEN);
        assert!(ok(&image, &longest));
        assert!(!ok(&image, &format!("{longest}b")));
        assert!(!ok(&image, &"c".repeat(129)));
        assert!(ok(&ValueType::Version, &format!("1-{}", "a".repeat(16))));
        assert!(!ok(&ValueType::Version, &format!("1-{}", "a".repeat(17))));
        assert!(!ok(&ValueType::Version, &"1.".repeat(40)));
        assert!(ok(&ValueType::Duration, &"1s".repeat(16)));
        assert!(!ok(&ValueType::Duration, &"1s".repeat(17)));
        assert!(!ok(&ValueType::Duration, "1234567s"));
        let identifier = ValueType::Identifier { max_len: 64 };
        assert!(ok(&identifier, &"a".repeat(64)));
        assert!(!ok(&identifier, &"a".repeat(65)));
        let int = ValueType::Int {
            min: i64::MIN,
            max: i64::MAX,
        };
        assert!(ok(&int, "-9223372036854775807"));
        assert!(!ok(&int, "9223372036854775808"));
        assert!(!ok(&int, "-0"));
        assert!(!ok(
            &ValueType::PortMapping,
            "65535-65535:65535-65535/sctp0000"
        ));
        assert!(ok(&ValueType::PortMapping, "65535-65535:65535-65535/sctp"));
    }

    /// The image reference type (not model checked: its parser was too large
    /// for a CI runner). Every accepted string stays within the stated
    /// alphabet and length and names a listed registry, or names none while
    /// `docker.io` is listed.
    fn check_image(text: &[u8], registries: &[Vec<u8>]) -> bool {
        let value_type = ValueType::Image {
            registries: registries.to_vec(),
        };
        if !accepts(&value_type, ScalarKind::Str, text) {
            return false;
        }
        assert!(!text.is_empty() && text.len() <= MAX_IMAGE_LEN, "{text:?}");
        assert!(
            text.iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._/:@-".contains(byte)),
            "{text:?}"
        );
        let names_listed = registries.iter().any(|registry| {
            let mut prefix = registry.clone();
            prefix.push(b'/');
            text.starts_with(&prefix)
        });
        let first = text.split(|byte| *byte == b'/').next().unwrap_or_default();
        let names_none = !text.contains(&b'/')
            || !(first.contains(&b'.') || first.contains(&b':') || first == b"localhost");
        assert!(
            names_listed
                || (names_none && registries.iter().any(|registry| registry == b"docker.io")),
            "{text:?} with {registries:?}"
        );
        true
    }

    #[test]
    fn image_references_stay_in_alphabet_length_and_registry() {
        const ALPHABET: &[u8] = b"a1/:@.-_A";
        let listings = [
            vec![b"a".to_vec()],
            vec![b"a.b".to_vec()],
            vec![b"docker.io".to_vec()],
        ];
        // Every string of up to six bytes over a small alphabet.
        let mut layer = vec![Vec::new()];
        let mut accepted = 0;
        for _ in 0..6 {
            let mut next = Vec::with_capacity(layer.len() * ALPHABET.len());
            for prefix in &layer {
                for &byte in ALPHABET {
                    let mut text: Vec<u8> = prefix.clone();
                    text.push(byte);
                    for registries in &listings {
                        accepted += usize::from(check_image(&text, registries));
                    }
                    next.push(text);
                }
            }
            layer = next;
        }
        assert!(accepted > 1000, "{accepted}");
        // Random strings: arbitrary bytes, and pieces of real references.
        const PIECES: &[&[u8]] = &[
            b"docker.io",
            b"ghcr.io",
            b"localhost",
            b"a.b",
            b":5000",
            b"/",
            b":",
            b"@",
            b"sha256:",
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            b"app",
            b"v1.2",
            b"..",
            b"-",
            b"_",
            b"A",
            b"\xff",
            b" ",
            b"\n",
        ];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        let listings = [
            vec![b"docker.io".to_vec(), b"ghcr.io".to_vec()],
            vec![b"localhost:5000".to_vec()],
        ];
        let mut accepted = 0;
        for _ in 0..300_000 {
            let mut text = Vec::new();
            for _ in 0..next(8) {
                if next(4) == 0 {
                    text.push(u8::try_from(next(256)).unwrap_or(0));
                } else {
                    text.extend_from_slice(PIECES[next(PIECES.len())]);
                }
            }
            for registries in &listings {
                accepted += usize::from(check_image(&text, registries));
            }
        }
        assert!(accepted > 100, "{accepted}");
    }

    /// The port mapping type (not model checked: it did not fit the CI
    /// runner's memory limit). Every accepted string stays within its
    /// alphabet and length and has at most one `:`, so no host address.
    #[test]
    fn port_mappings_stay_in_alphabet_and_length() {
        const ALPHABET: &[u8] = b"019:/-tcpudsx.";
        let check = |text: &[u8]| {
            if !accepts(&ValueType::PortMapping, ScalarKind::Str, text) {
                return false;
            }
            assert!(
                !text.is_empty() && text.len() <= MAX_PORT_MAPPING_LEN,
                "{text:?}"
            );
            assert!(
                text.iter()
                    .all(|byte| byte.is_ascii_digit() || b":/-tcpuds".contains(byte)),
                "{text:?}"
            );
            assert!(
                text.iter().filter(|byte| **byte == b':').count() <= 1,
                "{text:?}"
            );
            true
        };
        let mut layer = vec![Vec::new()];
        let mut accepted = 0;
        for _ in 0..6 {
            let mut next = Vec::with_capacity(layer.len() * ALPHABET.len());
            for prefix in &layer {
                for &byte in ALPHABET {
                    let mut text: Vec<u8> = prefix.clone();
                    text.push(byte);
                    accepted += usize::from(check(&text));
                    next.push(text);
                }
            }
            layer = next;
        }
        assert!(accepted > 100, "{accepted}");
        let mut state: u64 = 0x1234_5678_9abc_def1;
        let mut next = move |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        const PIECES: &[&[u8]] = &[
            b"65535",
            b"8080",
            b"0",
            b"1",
            b":",
            b"-",
            b"/tcp",
            b"/udp",
            b"/sctp",
            b"127.0.0.1",
            b"::",
        ];
        let mut accepted = 0;
        for _ in 0..300_000 {
            let mut text = Vec::new();
            for _ in 0..next(7) {
                if next(5) == 0 {
                    text.push(u8::try_from(next(256)).unwrap_or(0));
                } else {
                    text.extend_from_slice(PIECES[next(PIECES.len())]);
                }
            }
            accepted += usize::from(check(&text));
        }
        assert!(accepted > 100, "{accepted}");
    }

    #[test]
    fn examples() {
        let image = ValueType::Image {
            registries: vec![b"docker.io".to_vec(), b"ghcr.io".to_vec()],
        };
        for good in [
            "nginx",
            "library/nginx:1.25",
            "ghcr.io/acme/app:v2",
            "docker.io/fosrl/pangolin:1.2.0",
        ] {
            assert!(ok(&image, good), "{good}");
        }
        for bad in [
            "registry.example.invalid/app:1",
            "Nginx",
            "a//b",
            "ghcr.io/",
            "app@sha256:00",
        ] {
            assert!(!ok(&image, bad), "{bad}");
        }
        assert!(ok(&ValueType::PortMapping, "8080:80/tcp"));
        assert!(!ok(&ValueType::PortMapping, "127.0.0.1:8080:80"));
        assert!(!ok(&ValueType::PortMapping, "90-80"));
        assert!(ok(&ValueType::Duration, "1h30m"));
        assert!(ok(&ValueType::Duration, "250ms"));
        assert!(!ok(&ValueType::Duration, "1.5s"));
    }
}
