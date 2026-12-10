//! Turning untrusted strings (agent-written reasons and titles, usernames,
//! target names) into Discord message text that shows as written: no
//! mentions, no markdown, no links, no layout tricks, and a bounded length.
//!
//! Messages are also sent with `allowed_mentions: {"parse": []}` so that
//! nothing pings even if something slipped through here.

use warpgate_core::secret_masking::mask_str;

/// Characters Discord's markdown gives a meaning to. Each is escaped with a
/// backslash.
const MARKDOWN: &[char] = &[
    '\\', '*', '_', '~', '`', '|', '>', '<', '[', ']', '(', ')', '#', '-', '+', '.', '!', ':',
];

/// Zero-width space: placed after `@` so that `@everyone`, `@here` and
/// `<@id>` never read as mentions, and after `/` in `://` so that nothing
/// reads as a link.
const BREAK: char = '\u{200b}';

/// One line of untrusted text, at most `max_chars` characters (an ellipsis
/// marks a cut). Control characters and line breaks become spaces;
/// bidirectional overrides and other invisible format characters are
/// dropped, so the text cannot reorder or hide what follows it.
pub fn inline(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut chars = text.chars().peekable();
    let mut truncated = false;
    while let Some(c) = chars.next() {
        if count >= max_chars {
            truncated = true;
            break;
        }
        count += 1;
        if c.is_control() {
            out.push(' ');
            continue;
        }
        if is_invisible_format(c) {
            continue;
        }
        if MARKDOWN.contains(&c) {
            out.push('\\');
            out.push(c);
            continue;
        }
        out.push(c);
        if c == '@' {
            out.push(BREAK);
        }
        if c == '/' && chars.peek() == Some(&'/') {
            out.push(BREAK);
        }
    }
    if truncated {
        out.push('…');
    }
    out
}

/// Untrusted text as a message shows it. The steps run in this order, here
/// only, so that no call site can run them in another: invisible format
/// characters are removed, then registered secret values are masked, then
/// [`inline`] makes the text one line and cuts it to `max_chars`. Removing
/// first means a value written with an invisible character in it is still
/// found; cutting last means a value the cut would split is already
/// replaced.
pub fn shown_text(text: &str, max_chars: usize) -> String {
    inline(&masked(text), max_chars)
}

/// `text` without invisible format characters, with registered secret
/// values masked; not made one line or cut. For text that is reshaped
/// before [`inline`]; everything else uses [`shown_text`].
pub fn masked(text: &str) -> String {
    let visible: String = text.chars().filter(|c| !is_invisible_format(*c)).collect();
    mask_str(&visible).into_owned()
}

/// Unicode format characters (category Cf) that change how surrounding text
/// is shown without being visible: bidirectional controls, zero-width
/// joiners, the byte order mark and similar.
const fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
    )
}

/// The whole message, cut to Discord's limit of 2000 characters.
pub fn message(lines: &[String]) -> String {
    const LIMIT: usize = 2000;
    let joined = lines.join("\n");
    if joined.chars().count() <= LIMIT {
        return joined;
    }
    let mut cut: String = joined.chars().take(LIMIT - 1).collect();
    cut.push('…');
    cut
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mentions_do_not_form() {
        for hostile in ["@everyone", "@here", "<@123>", "<@&456>", "<#789>"] {
            let shown = inline(hostile, 100);
            assert!(!shown.contains("@everyone"), "{shown}");
            assert!(!shown.contains("@here"), "{shown}");
            // Every `@` is broken off from what follows, and `<` is escaped
            let chars: Vec<char> = shown.chars().collect();
            for (i, c) in chars.iter().enumerate() {
                if *c == '@' {
                    assert_eq!(chars.get(i + 1), Some(&BREAK), "{shown}");
                }
                if *c == '<' {
                    assert_eq!(
                        i.checked_sub(1).and_then(|j| chars.get(j)),
                        Some(&'\\'),
                        "{shown}"
                    );
                }
            }
        }
    }

    #[test]
    fn markdown_and_links_are_inert() {
        let shown = inline(
            "**bold** [x](https://example.invalid) `code` ||spoiler||",
            200,
        );
        assert!(!shown.contains("**"));
        assert!(!shown.contains("]("));
        assert!(!shown.contains("://"));
        assert!(!shown.contains('`') || shown.contains("\\`"));
        assert!(!shown.contains("||"));
        assert_eq!(inline("# heading", 100), "\\# heading");
        assert_eq!(inline("> quote", 100), "\\> quote");
    }

    #[test]
    fn one_line_without_invisible_tricks() {
        assert_eq!(inline("a\nb\r\tc", 100), "a b  c");
        assert_eq!(inline("ab\u{202e}cd\u{200b}e\u{feff}", 100), "abcde");
        assert_eq!(inline("\u{1b}[31mred", 100), " \\[31mred");
    }

    #[test]
    fn length_is_bounded() {
        assert_eq!(inline("abcdef", 3), "abc…");
        assert_eq!(inline("abc", 3), "abc");
        assert_eq!(inline("", 3), "");
        // Escapes do not count against the limit, but are bounded by it
        let shown = inline(&"*".repeat(1000), 10);
        assert_eq!(shown, format!("{}…", "\\*".repeat(10)));
        let long = message(&["x".repeat(3000)]);
        assert_eq!(long.chars().count(), 2000);
        assert!(long.ends_with('…'));
        assert_eq!(message(&["a".into(), "b".into()]), "a\nb");
    }

    #[test]
    fn ordinary_text_stays_readable() {
        assert_eq!(inline("disk usage on db1", 100), "disk usage on db1");
        assert_eq!(inline("ログを確認", 100), "ログを確認");
        assert_eq!(inline("agent-ci", 100), "agent\\-ci");
    }
}
