//! What the gateway tells a client about the end of its access to the
//! target: when the access ends, at every exec or shell request on access
//! that has an end, and that it ended, when the session is closed for that.
//!
//! On a channel without a terminal it is one line on the channel's stderr,
//! shaped like the refusal lines (`refusal_notice`) but starting with
//! [`PREFIX`], which `warpgate-agent` does not take for a refusal. Its stdout
//! is never touched. On a terminal it is a service message.
//!
//! The only variable part is the end, written by
//! [`warpgate_core::access_end::format_end`].

use time::OffsetDateTime;
use warpgate_core::access_end::format_end;

/// What every notice line starts with
pub const PREFIX: &str = "warpgate: notice: ";

/// The stderr line and the service message stating when the access ends.
/// `None` when the end cannot be written
pub fn ends(end: OffsetDateTime) -> Option<(String, String)> {
    let end = format_end(end)?;
    Some((
        format!("{PREFIX}access_ends: Access to this target ends at {end} unless changed.\n"),
        format!("Access to this target ends at {end} unless changed"),
    ))
}

/// The stderr line of a session closed because its access expired
pub const EXPIRED_LINE: &str =
    "warpgate: notice: access_expired: Session closed: access to this target expired.\n";

/// The service message of a session closed because its access expired
pub const EXPIRED_MESSAGE: &str = "Session closed: access to this target expired";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::refusal_notice;

    /// 2026-12-06T12:00:00Z
    fn end() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_796_558_400).unwrap()
    }

    #[test]
    fn the_texts_are_exact() {
        let (line, message) = ends(end()).unwrap();
        assert_eq!(
            line,
            "warpgate: notice: access_ends: Access to this target ends at 2026-12-06T12:00:00Z unless changed.\n"
        );
        assert_eq!(
            message,
            "Access to this target ends at 2026-12-06T12:00:00Z unless changed"
        );
        assert!(EXPIRED_LINE.starts_with(PREFIX));
    }

    #[test]
    fn lines_are_one_line_of_printable_ascii_and_never_a_refusal() {
        let (line, message) = ends(end()).unwrap();
        for text in [line.as_str(), EXPIRED_LINE] {
            let body = text.strip_suffix('\n').unwrap();
            assert!(body.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
            assert!(text.starts_with(PREFIX), "{text}");
            assert!(!text.starts_with(refusal_notice::PREFIX), "{text}");
        }
        for text in [message.as_str(), EXPIRED_MESSAGE] {
            assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
        }
    }
}
