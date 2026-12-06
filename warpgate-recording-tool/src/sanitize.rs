//! Which characters of a recording are shown as they are.
//!
//! A recording holds whatever the session printed, so it is untrusted data.
//! The tool shows only printable text: every control character other than
//! newline and tab, and every invisible formatting character that can change
//! how the text around it reads (bidirectional overrides, zero-width
//! characters, line and paragraph separators), is replaced by a visible mark.

/// Unicode format characters (general category Cf) and the line and
/// paragraph separators (Zl, Zp), as inclusive ranges.
const INVISIBLE: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

/// Whether `c` is shown as it is (newline and tab are handled by the caller)
pub fn is_shown(c: char) -> bool {
    if c.is_control() {
        return false;
    }
    let code = u32::from(c);
    !INVISIBLE
        .iter()
        .any(|&(low, high)| (low..=high).contains(&code))
}

/// The visible mark for a character that is not shown
pub fn mark(c: char) -> String {
    format!("\\u{{{:x}}}", u32::from(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_shown() {
        for c in ['a', 'Z', ' ', '~', 'é', '鍵', '🙂'] {
            assert!(is_shown(c), "{c:?}");
        }
    }

    #[test]
    fn controls_and_invisible_characters_are_not() {
        for c in [
            '\u{0}',
            '\u{7}',
            '\u{8}',
            '\r',
            '\u{1b}',
            '\u{7f}',
            '\u{85}',
            '\u{9b}',
            '\u{ad}',
            '\u{200b}',
            '\u{200e}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0041}',
        ] {
            assert!(!is_shown(c), "{c:?}");
        }
        assert_eq!(mark('\u{202e}'), "\\u{202e}");
        assert_eq!(mark('\u{1b}'), "\\u{1b}");
    }
}
