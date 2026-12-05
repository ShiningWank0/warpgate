//! Texts the chat integrations (Discord, Slack) show people, in each
//! language `ChatLanguage` offers. Each integration keeps its own table,
//! written with [`chat_messages!`]: one line per message with every
//! language's text, so a message cannot be added in one language only.
//!
//! A text may hold placeholders such as `{id}`; [`fill`] replaces them.
//! Every language's text of one message names the same placeholders
//! ([`check_table`] checks it in each integration's tests).

pub use crate::ChatLanguage;

/// Defines `enum Msg` with one variant per line and `Msg::text(language)`.
///
/// ```ignore
/// chat_messages! {
///     Approve => "Approve", "承認";
/// }
/// ```
#[macro_export]
macro_rules! chat_messages {
    ($($name:ident => $en:literal, $ja:literal;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Msg {
            $($name,)*
        }

        impl Msg {
            #[cfg(test)]
            pub const ALL: &[Self] = &[$(Self::$name,)*];

            pub const fn text(self, language: $crate::ChatLanguage) -> &'static str {
                match (self, language) {
                    $(
                        (Self::$name, $crate::ChatLanguage::En) => $en,
                        (Self::$name, $crate::ChatLanguage::Ja) => $ja,
                    )*
                }
            }
        }
    };
}

/// `template` with each `{name}` replaced by its value. Values are inserted
/// as they are, after all names were found, so a value that itself contains
/// `{…}` is never expanded.
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some((before, after)) = rest.split_once('{') {
        out.push_str(before);
        let value = after.split_once('}').and_then(|(name, tail)| {
            values
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| (*v, tail))
        });
        if let Some((value, tail)) = value {
            out.push_str(value);
            rest = tail;
        } else {
            out.push('{');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// The placeholder names in `template`, sorted.
pub fn placeholders(template: &str) -> Vec<&str> {
    let mut names = vec![];
    let mut rest = template;
    while let Some((_, after)) = rest.split_once('{') {
        let Some((name, tail)) = after.split_once('}') else {
            break;
        };
        names.push(name);
        rest = tail;
    }
    names.sort_unstable();
    names
}

/// Problems with one table: a text missing (empty) in a language, Japanese
/// left in English, or languages that disagree on placeholders. `messages`
/// is `(name, english, japanese)` for every message.
pub fn check_table(messages: &[(String, &str, &str)]) -> Vec<String> {
    let mut problems = vec![];
    for (name, en, ja) in messages {
        if en.trim().is_empty() {
            problems.push(format!("{name}: no English text"));
        }
        if ja.trim().is_empty() {
            problems.push(format!("{name}: no Japanese text"));
        }
        // Every Japanese text has Japanese in it (kana or kanji), so an
        // English text copied over is caught
        if !ja
            .chars()
            .any(|c| matches!(c, '\u{3040}'..='\u{30ff}' | '\u{4e00}'..='\u{9fff}'))
        {
            problems.push(format!("{name}: Japanese text has no Japanese"));
        }
        if placeholders(en) != placeholders(ja) {
            problems.push(format!("{name}: placeholders differ"));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filling() {
        assert_eq!(fill("a {x} b {y}", &[("x", "1"), ("y", "2")]), "a 1 b 2");
        assert_eq!(fill("{x}{x}", &[("x", "1")]), "11");
        // Values are not expanded again
        assert_eq!(fill("{x}", &[("x", "{y}"), ("y", "no")]), "{y}");
        // Unknown names and stray braces stay
        assert_eq!(fill("{z} { {", &[("x", "1")]), "{z} { {");
        assert_eq!(fill("ログ {x}", &[("x", "値")]), "ログ 値");
    }

    #[test]
    fn placeholder_names() {
        assert_eq!(placeholders("{b} x {a} {"), vec!["a", "b"]);
        assert_eq!(placeholders("none"), Vec::<&str>::new());
    }

    #[test]
    fn table_checks() {
        assert_eq!(
            check_table(&[("ok".into(), "Approve {id}", "{id} を承認")]),
            Vec::<String>::new()
        );
        assert_eq!(check_table(&[("a".into(), "Approve", "")]).len(), 2);
        assert_eq!(check_table(&[("a".into(), "Approve", "Approve")]).len(), 1);
        assert_eq!(check_table(&[("a".into(), "{id}", "承認")]).len(), 1);
    }
}
