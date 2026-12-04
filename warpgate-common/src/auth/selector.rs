use std::fmt::Debug;

use crate::Secret;
use crate::consts::TICKET_SELECTOR_PREFIX;

pub enum AuthSelector {
    User {
        username: String,
        target_name: String,
    },
    Ticket {
        secret: Secret<String>,
    },
}

impl<T: AsRef<str>> From<T> for AuthSelector {
    fn from(selector: T) -> Self {
        if let Some(secret) = selector.as_ref().strip_prefix(TICKET_SELECTOR_PREFIX) {
            let secret = Secret::new(secret.into());
            return Self::Ticket { secret };
        }

        let separator = if selector.as_ref().contains('#') {
            '#'
        } else {
            ':'
        };

        let mut parts = selector.as_ref().splitn(2, separator);
        let username = parts.next().unwrap_or("").to_string();
        let target_name = parts.next().unwrap_or("").to_string();
        Self::User {
            username,
            target_name,
        }
    }
}

// for logs
pub fn redacted_selector(selector: &str) -> &str {
    if selector.starts_with(TICKET_SELECTOR_PREFIX) {
        "ticket-<redacted>"
    } else {
        selector
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_selector_is_redacted() {
        assert_eq!(redacted_selector("ticket-s3cret"), "ticket-<redacted>");
        assert_eq!(redacted_selector("alice:db"), "alice:db");
    }

    fn user_and_target(selector: &str) -> (String, String) {
        match AuthSelector::from(selector) {
            AuthSelector::User {
                username,
                target_name,
            } => (username, target_name),
            AuthSelector::Ticket { .. } => panic!("not a user selector"),
        }
    }

    #[test]
    fn japanese_names_split_at_the_ascii_separators_only() {
        assert_eq!(
            user_and_target("田中太郎:本番サーバー"),
            ("田中太郎".into(), "本番サーバー".into())
        );
        assert_eq!(
            user_and_target("田中太郎#本番データベース"),
            ("田中太郎".into(), "本番データベース".into())
        );
        // Full-width ： and ＃ are part of the name
        assert_eq!(
            user_and_target("田中太郎：本番サーバー"),
            ("田中太郎：本番サーバー".into(), String::new())
        );
        assert_eq!(
            user_and_target("田中＃本番"),
            ("田中＃本番".into(), String::new())
        );
    }
}

impl Debug for AuthSelector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User {
                username,
                target_name,
            } => write!(f, "<{username} for {target_name}>"),
            Self::Ticket { .. } => write!(f, "<ticket>"),
        }
    }
}
