//! Fork: the text of an error and its causes, for logs.

use std::error::Error as StdError;

/// Errors read from one chain at most: real ones are a handful deep
/// (reqwest, hyper-util, hyper, io), and this also ends a `source()` cycle.
const MAX_CHAIN_DEPTH: usize = 10;
/// Bytes kept of one message, so that a long one (a request URL in a reqwest
/// error, say) cannot push the causes after it out of the text.
const MAX_MESSAGE_LEN: usize = 1024;
/// Bytes kept of the whole text.
const MAX_CHAIN_LEN: usize = 4096;
/// Appended wherever a message or the chain was cut.
pub const CUT_MARKER: &str = "[truncated]";

/// `error` and every cause under it, outermost first, joined by `: ` on one
/// line. A message that already contains the next cause's text (anyhow's
/// `{:#}`, thiserror's `"...: {0}"`) leaves that cause out. Only for logs:
/// the text can name the target and its URL.
pub fn error_chain_text(error: &(dyn StdError + 'static)) -> String {
    let mut text = String::new();
    let mut last_written = String::new();
    let mut current = Some(error);
    let mut depth = 0;
    let mut cut = false;
    while let Some(error) = current {
        if depth == MAX_CHAIN_DEPTH {
            cut = true;
            break;
        }
        depth += 1;
        // {:#} for single line format
        let message: String = format!("{error:#}")
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        if !message.is_empty() && !last_written.contains(&message) {
            if !text.is_empty() {
                text.push_str(": ");
            }
            if message.len() > MAX_MESSAGE_LEN {
                let end = floor_char_boundary(&message, MAX_MESSAGE_LEN);
                text.push_str(message.get(..end).unwrap_or_default());
                text.push_str(CUT_MARKER);
            } else {
                text.push_str(&message);
            }
            last_written = message;
        }
        if text.len() > MAX_CHAIN_LEN {
            cut = true;
            break;
        }
        current = error.source();
    }
    if text.len() > MAX_CHAIN_LEN {
        text.truncate(floor_char_boundary(&text, MAX_CHAIN_LEN));
    }
    if cut {
        text.push(' ');
        text.push_str(CUT_MARKER);
    }
    text
}

/// The largest index at most `index` that does not split a character
pub fn floor_char_boundary(text: &str, index: usize) -> usize {
    let mut index = index.min(text.len());
    while !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

#[cfg(test)]
pub(crate) mod test_support {
    /// An error with an optional cause, as deep as needed
    #[derive(Debug)]
    pub struct Layer {
        message: String,
        source: Option<Box<Layer>>,
    }

    impl std::fmt::Display for Layer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.message)
        }
    }

    impl std::error::Error for Layer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.source.as_deref().map(|e| e as _)
        }
    }

    /// Messages outermost first
    pub fn chain(messages: &[&str]) -> Layer {
        let mut layers = messages.iter().rev();
        let mut error = Layer {
            message: (*layers.next().unwrap()).to_owned(),
            source: None,
        };
        for message in layers {
            error = Layer {
                message: (*message).to_owned(),
                source: Some(Box::new(error)),
            };
        }
        error
    }

    pub const NESTED: [&str; 3] = [
        "error sending request for url (http://upstream.example/app)",
        "client error (SendRequest)",
        "connection closed before message completed",
    ];
}

#[cfg(test)]
mod tests {
    use super::test_support::{NESTED, chain};
    use super::{CUT_MARKER, MAX_CHAIN_DEPTH, MAX_CHAIN_LEN, MAX_MESSAGE_LEN, error_chain_text};

    const LEAK: &str = "no such table: credentials";

    #[test]
    fn every_cause_is_logged_outermost_first() {
        assert_eq!(error_chain_text(&chain(&NESTED)), NESTED.join(": "));

        // As the proxy hands it over: no message twice for poem's wrapper
        let gateway = poem::error::BadGateway(chain(&NESTED));
        assert_eq!(error_chain_text(&gateway), NESTED.join(": "));
    }

    #[test]
    fn a_message_that_already_carries_its_cause_is_not_repeated() {
        let laundered: poem::Error = anyhow::anyhow!("{LEAK}")
            .context("loading LDAP servers")
            .into();
        assert_eq!(
            error_chain_text(&laundered),
            format!("loading LDAP servers: {LEAK}")
        );

        // thiserror's "IO error: {0}" with a #[from] source
        let io = chain(&["IO error: Connection refused", "Connection refused"]);
        assert_eq!(error_chain_text(&io), "IO error: Connection refused");
    }

    #[test]
    fn a_status_only_error_logs_its_status() {
        let gone = poem::Error::from_status(poem::http::StatusCode::BAD_GATEWAY);
        assert_eq!(error_chain_text(&gone), "502 Bad Gateway");
    }

    #[test]
    fn the_text_stays_on_one_line() {
        let text = error_chain_text(&chain(&["first\nsecond", "third\r\n"]));
        assert_eq!(text, "first second: third  ");
    }

    #[test]
    fn a_deep_chain_is_cut_visibly() {
        let names: Vec<String> = (0..MAX_CHAIN_DEPTH + 5)
            .map(|i| format!("cause{i}"))
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let exact: Vec<&str> = names.iter().copied().take(MAX_CHAIN_DEPTH).collect();
        assert_eq!(
            error_chain_text(&chain(&names)),
            format!("{} {CUT_MARKER}", exact.join(": "))
        );
        assert_eq!(error_chain_text(&chain(&exact)), exact.join(": "));
    }

    #[test]
    fn a_long_message_is_cut_and_the_causes_after_it_kept() {
        let long = "é".repeat(MAX_MESSAGE_LEN);
        let text = error_chain_text(&chain(&[&long, "connection refused"]));
        assert!(
            text.ends_with(&format!("{CUT_MARKER}: connection refused")),
            "{text}"
        );
        assert!(text.len() < MAX_MESSAGE_LEN + 64);
    }

    #[test]
    fn the_whole_text_is_bounded() {
        let long = "x".repeat(MAX_MESSAGE_LEN);
        let messages: Vec<String> = (0..MAX_CHAIN_DEPTH).map(|i| format!("{i}{long}")).collect();
        let messages: Vec<&str> = messages.iter().map(String::as_str).collect();
        let text = error_chain_text(&chain(&messages));
        assert!(
            text.len() <= MAX_CHAIN_LEN + 1 + CUT_MARKER.len(),
            "{}",
            text.len()
        );
        assert!(text.ends_with(&format!(" {CUT_MARKER}")));
    }
}
