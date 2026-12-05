//! Slack's object IDs as Warpgate accepts them: an uppercase letter that
//! says what the object is, then uppercase letters and digits. Anything else
//! (lowercase, punctuation, whitespace, overly long values) is refused, so
//! an ID can be stored, compared and logged as it is.

const MAX_LEN: usize = 32;

fn id_with_prefix(s: &str, prefixes: &[u8]) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes.len() <= MAX_LEN
        && bytes.first().is_some_and(|b| prefixes.contains(b))
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// A workspace (team) ID, such as `T0123ABCD`.
pub fn is_team_id(s: &str) -> bool {
    id_with_prefix(s, b"T")
}

/// A public (`C…`) or private (`G…`) channel ID. Direct messages (`D…`) are
/// not accepted.
pub fn is_channel_id(s: &str) -> bool {
    id_with_prefix(s, b"CG")
}

/// A user ID (`U…`, or `W…` for Enterprise Grid users).
pub fn is_user_id(s: &str) -> bool {
    id_with_prefix(s, b"UW")
}

/// An app ID, such as `A0123ABCD`.
pub fn is_app_id(s: &str) -> bool {
    id_with_prefix(s, b"A")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert!(is_team_id("T0123ABCD"));
        assert!(is_channel_id("C0123ABCD"));
        assert!(is_channel_id("G0123ABCD"));
        assert!(is_user_id("U0123ABCD"));
        assert!(is_user_id("W0123ABCD"));
        assert!(is_app_id("A0123ABCD"));
        for bad in [
            "",
            "T",
            "T1",
            "t0123ABCD",
            "T0123abcd",
            "T0123 ABCD",
            "T0123-ABCD",
            "U0123ABCD",
            "T0123ABCD\n",
            "TÄ123",
        ] {
            assert!(!is_team_id(bad), "{bad:?}");
        }
        assert!(!is_team_id(&format!("T{}", "0".repeat(32))));
        assert!(!is_channel_id("D0123ABCD"));
        assert!(!is_channel_id("U0123ABCD"));
        assert!(!is_user_id("C0123ABCD"));
        assert!(!is_user_id("<@U0123>"));
    }
}
