//! Turning untrusted strings (agent-written reasons, usernames, target names)
//! into Slack message text that shows as written: no mentions, no links, no
//! layout tricks, and a bounded length.
//!
//! Untrusted text only ever goes into `plain_text` objects, which Slack does
//! not format. As a second line of defence, `@` and `://` are broken with a
//! zero-width space and `<`, `>`, `&` are escaped the way Slack documents,
//! so even text that ended up in `mrkdwn` could not form a mention or link.
//! The message's fallback `text` (used in notifications) holds no untrusted
//! text at all.
//!
//! Formatting: <https://docs.slack.dev/messaging/formatting-message-text>

use serde_json::{Value, json};
use warpgate_core::secret_masking::mask_str;

/// Zero-width space.
const BREAK: char = '\u{200b}';

/// One line of untrusted text, at most `max_chars` characters (an ellipsis
/// marks a cut). Control characters and line breaks become spaces;
/// bidirectional overrides and other invisible format characters are
/// dropped.
pub fn inline(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    let mut count = 0;
    while let Some(c) = chars.next() {
        if count >= max_chars {
            out.push('…');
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
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
        if c == '@' {
            out.push(BREAK);
        }
        if c == '/' && chars.peek() == Some(&'/') {
            out.push(BREAK);
        }
    }
    out
}

/// Untrusted text as a post shows it. The steps run in this order, here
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
/// is shown without being visible.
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

pub fn plain(text: &str) -> Value {
    json!({"type": "plain_text", "text": text, "emoji": false})
}

/// A section of short `label: value` lines, each a plain text field.
pub fn fields(lines: &[String]) -> Value {
    json!({
        "type": "section",
        "fields": lines.iter().take(10).map(|l| plain(l)).collect::<Vec<_>>(),
    })
}

/// A link into the admin interface. The URL comes from the configuration
/// and the label from the message table; the characters Slack gives a
/// meaning to are escaped anyway.
pub fn admin_link(url: &str, label: &str) -> Value {
    let url = url
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('|', "%7C");
    let label = label
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    json!({
        "type": "context",
        "elements": [{"type": "mrkdwn", "text": format!("<{url}|{label}>"), "verbatim": true}],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mentions_and_links_do_not_form() {
        for hostile in [
            "@everyone",
            "@here",
            "<@U123>",
            "<!here>",
            "<!channel>",
            "<#C123>",
        ] {
            let shown = inline(hostile, 100);
            assert!(!shown.contains('<') && !shown.contains('>'), "{shown}");
            assert!(
                !shown.contains("@here") && !shown.contains("@everyone"),
                "{shown}"
            );
        }
        let shown = inline(
            "see https://example.invalid/x <https://e.invalid|click>",
            200,
        );
        assert!(!shown.contains("://"), "{shown}");
        assert!(!shown.contains('<'), "{shown}");
        assert_eq!(inline("a & b", 100), "a &amp; b");
    }

    #[test]
    fn one_line_without_invisible_tricks() {
        assert_eq!(inline("a\nb\r\tc", 100), "a b  c");
        assert_eq!(inline("ab\u{202e}cd\u{200b}e\u{feff}", 100), "abcde");
    }

    #[test]
    fn length_is_bounded() {
        assert_eq!(inline("abcdef", 3), "abc…");
        assert_eq!(inline("abc", 3), "abc");
        assert_eq!(inline("", 3), "");
        assert_eq!(
            inline(&"<".repeat(1000), 10),
            format!("{}…", "&lt;".repeat(10))
        );
        assert_eq!(inline("ログを確認", 100), "ログを確認");
    }

    #[test]
    fn links() {
        let link = admin_link(
            "https://gw.example.invalid/@warpgate/admin#/x?a=1&b=<2>|3",
            "Open in Warpgate",
        );
        let text = link["elements"][0]["text"].as_str().unwrap();
        assert_eq!(
            text,
            "<https://gw.example.invalid/@warpgate/admin#/x?a=1&amp;b=&lt;2&gt;%7C3|Open in Warpgate>"
        );
    }
}
