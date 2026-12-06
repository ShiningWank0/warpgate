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
}

impl RequestWeight {
    /// Both: what a caller that showed nothing about the weight may not pass
    /// for, but a test that approves regardless can
    pub const ALL: Self = Self {
        any_command: true,
        secrets_unmasked: true,
    };

    pub const fn is_heavy(self) -> bool {
        self.any_command || self.secrets_unmasked
    }

    /// Whether this weight has something `shown` did not show. An approval
    /// is refused then: the approver did not see what they would grant
    pub const fn exceeds(self, shown: Self) -> bool {
        (self.any_command && !shown.any_command)
            || (self.secrets_unmasked && !shown.secrets_unmasked)
    }

    /// One digit for a button: 0 to 3
    pub const fn code(self) -> u8 {
        (self.any_command as u8) | ((self.secrets_unmasked as u8) << 1)
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        if code > 3 {
            return None;
        }
        Some(Self {
            any_command: code & 1 != 0,
            secrets_unmasked: code & 2 != 0,
        })
    }

    /// The marker, or `None` for a request that is not heavy. Fixed text:
    /// nothing from the request goes into it
    pub const fn marker(self, language: ChatLanguage) -> Option<&'static str> {
        Some(match (language, self.any_command, self.secrets_unmasked) {
            (_, false, false) => return None,
            (ChatLanguage::En, true, false) => "⚠️ Heavy request: any command",
            (ChatLanguage::En, false, true) => "⚠️ Heavy request: secrets not masked",
            (ChatLanguage::En, true, true) => "⚠️ Heavy request: any command, secrets not masked",
            (ChatLanguage::Ja, true, false) => "⚠️ 重い申請：任意のコマンド",
            (ChatLanguage::Ja, false, true) => "⚠️ 重い申請：シークレットのマスクなし",
            (ChatLanguage::Ja, true, true) => {
                "⚠️ 重い申請：任意のコマンド・シークレットのマスクなし"
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heavier_than_shown() {
        for code in 0..4 {
            let w = RequestWeight::from_code(code).unwrap();
            assert_eq!(w.code(), code);
            assert!(!w.exceeds(w));
            assert!(!w.exceeds(RequestWeight::ALL));
            assert_eq!(w.exceeds(RequestWeight::default()), w.is_heavy());
        }
        assert_eq!(RequestWeight::from_code(4), None);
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
            for weight in [
                RequestWeight {
                    any_command: true,
                    secrets_unmasked: false,
                },
                RequestWeight {
                    any_command: false,
                    secrets_unmasked: true,
                },
                RequestWeight {
                    any_command: true,
                    secrets_unmasked: true,
                },
            ] {
                assert!(weight.is_heavy());
                let marker = weight.marker(language).unwrap();
                assert!(marker.starts_with("⚠️ "));
                assert!(!marker.contains('\n'));
            }
        }
    }
}
