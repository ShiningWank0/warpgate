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

    pub const fn is_heavy(self) -> bool {
        self.any_command || self.secrets_unmasked || self.heavy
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

    /// The marker, or `None` for a request that is not heavy. Fixed text:
    /// nothing from the request goes into it
    pub fn marker(self, language: ChatLanguage) -> Option<String> {
        if !self.is_heavy() {
            return None;
        }
        let (head, separator, heavy, any, secrets) = match language {
            ChatLanguage::En => (
                "⚠️ Heavy request: ",
                ", ",
                "marked heavy",
                "any command",
                "secrets not masked",
            ),
            ChatLanguage::Ja => (
                "⚠️ 重い申請：",
                "・",
                "重いロールに指定",
                "任意のコマンド",
                "シークレットのマスクなし",
            ),
        };
        let parts: Vec<&str> = [
            (self.heavy, heavy),
            (self.any_command, any),
            (self.secrets_unmasked, secrets),
        ]
        .into_iter()
        .filter_map(|(on, text)| on.then_some(text))
        .collect();
        Some(format!("{head}{}", parts.join(separator)))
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

    #[test]
    fn only_heavy_requests_are_marked() {
        for language in [ChatLanguage::En, ChatLanguage::Ja] {
            assert_eq!(RequestWeight::default().marker(language), None);
            for weight in (1..8).filter_map(RequestWeight::from_code) {
                assert!(weight.is_heavy());
                let marker = weight.marker(language).unwrap();
                assert!(marker.starts_with("⚠️ "));
                assert!(!marker.contains('\n'));
            }
        }
    }

    #[test]
    fn the_wording_is_fixed() {
        let w = |code| RequestWeight::from_code(code).unwrap();
        assert_eq!(
            w(1).marker(ChatLanguage::En).as_deref(),
            Some("⚠️ Heavy request: any command")
        );
        assert_eq!(
            w(3).marker(ChatLanguage::En).as_deref(),
            Some("⚠️ Heavy request: any command, secrets not masked")
        );
        assert_eq!(
            w(3).marker(ChatLanguage::Ja).as_deref(),
            Some("⚠️ 重い申請：任意のコマンド・シークレットのマスクなし")
        );
        assert_eq!(
            w(4).marker(ChatLanguage::En).as_deref(),
            Some("⚠️ Heavy request: marked heavy")
        );
        assert_eq!(
            w(7).marker(ChatLanguage::Ja).as_deref(),
            Some("⚠️ 重い申請：重いロールに指定・任意のコマンド・シークレットのマスクなし")
        );
    }
}
