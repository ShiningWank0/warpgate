//! Whether a ticket request asks for heavy access, and the fixed marker
//! shown at the very top of its approval views (the admin request list, the
//! Slack and Discord posts). The web interface has the same wording in its
//! own translations.

use crate::ChatLanguage;

/// What makes the requested role heavy
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestWeight {
    /// The role allows any command on its targets
    pub any_command: bool,
    /// The role shows secrets unmasked
    pub secrets_unmasked: bool,
    /// An administrator marked the role heavy
    pub heavy: bool,
}

impl RequestWeight {
    /// Everything: what a caller that showed nothing about the weight may
    /// not pass for, but a test that approves regardless can
    pub const ALL: Self = Self {
        any_command: true,
        secrets_unmasked: true,
        heavy: true,
    };

    /// The weight of a role. The only place that decides whether a role is
    /// heavy: marked heavy by hand, or allowing any command, or showing
    /// secrets unmasked. Computed, never stored, so no path that writes a
    /// role can miss it; the stored mark is only the administrator's own.
    pub const fn of_role(any_command: bool, secrets_unmasked: bool, marked_heavy: bool) -> Self {
        Self {
            any_command,
            secrets_unmasked,
            heavy: marked_heavy || any_command || secrets_unmasked,
        }
    }

    /// Whether the marker is shown. A request with several roles would be
    /// heavy when any one of them is.
    pub const fn is_heavy(self) -> bool {
        self.heavy
    }

    /// Whether this weight allows something `shown` did not show. An
    /// approval is refused then: the approver did not see what they would
    /// grant. The `heavy` mark grants nothing and is not compared here; a
    /// chat approval compares it with the rest of what its post showed
    /// (`ShownRole::digest`).
    pub const fn exceeds(self, shown: Self) -> bool {
        (self.any_command && !shown.any_command)
            || (self.secrets_unmasked && !shown.secrets_unmasked)
    }

    /// One digit for a button: 0 to 7
    pub const fn code(self) -> u8 {
        (self.any_command as u8) | ((self.secrets_unmasked as u8) << 1) | ((self.heavy as u8) << 2)
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        if code > 7 {
            return None;
        }
        Some(Self {
            any_command: code & 1 != 0,
            secrets_unmasked: code & 2 != 0,
            heavy: code & 4 != 0,
        })
    }

    /// The marker, or `None` for a request that is not heavy. Fixed text
    /// with no reasons: nothing from the request goes into it
    pub const fn marker(self, language: ChatLanguage) -> Option<&'static str> {
        if !self.is_heavy() {
            return None;
        }
        Some(match language {
            ChatLanguage::En => "⚠️ Heavy request",
            ChatLanguage::Ja => "⚠️ 重い申請",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heavier_than_shown() {
        for code in 0..8 {
            let w = RequestWeight::from_code(code).unwrap();
            assert_eq!(w.code(), code);
            assert!(!w.exceeds(w));
            assert!(!w.exceeds(RequestWeight::ALL));
            assert_eq!(
                w.exceeds(RequestWeight::default()),
                w.any_command || w.secrets_unmasked
            );
        }
        assert_eq!(RequestWeight::from_code(8), None);
        // The mark grants nothing: it is compared with the rest of the post
        assert!(
            !RequestWeight::from_code(4)
                .unwrap()
                .exceeds(RequestWeight::default())
        );
        let any = RequestWeight::from_code(1).unwrap();
        let secrets = RequestWeight::from_code(2).unwrap();
        assert!(any.exceeds(secrets));
        assert!(secrets.exceeds(any));
        assert!(!any.exceeds(RequestWeight::ALL));
    }

    /// Any command or unmasked secrets make a role heavy whatever its own
    /// mark; with neither, the mark decides
    #[test]
    fn a_role_is_heavy_when_marked_or_allowing_more() {
        for any_command in [false, true] {
            for secrets_unmasked in [false, true] {
                for marked in [false, true] {
                    let w = RequestWeight::of_role(any_command, secrets_unmasked, marked);
                    assert_eq!(w.any_command, any_command);
                    assert_eq!(w.secrets_unmasked, secrets_unmasked);
                    assert_eq!(w.heavy, marked || any_command || secrets_unmasked);
                    assert_eq!(w.marker(ChatLanguage::En).is_some(), w.heavy);
                }
            }
        }
    }

    #[test]
    fn only_heavy_roles_are_marked() {
        for language in [ChatLanguage::En, ChatLanguage::Ja] {
            for weight in (0..8).filter_map(RequestWeight::from_code) {
                assert_eq!(weight.is_heavy(), weight.heavy);
                assert_eq!(weight.marker(language).is_some(), weight.heavy);
            }
        }
    }

    #[test]
    fn the_wording_is_fixed() {
        let w = |code| RequestWeight::from_code(code).unwrap();
        for code in [1, 2, 3] {
            assert_eq!(w(code).marker(ChatLanguage::En), None);
        }
        for code in [4, 5, 6, 7] {
            assert_eq!(w(code).marker(ChatLanguage::En), Some("⚠️ Heavy request"));
            assert_eq!(w(code).marker(ChatLanguage::Ja), Some("⚠️ 重い申請"));
        }
    }
}
