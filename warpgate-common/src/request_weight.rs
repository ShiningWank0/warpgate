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
    pub const fn is_heavy(self) -> bool {
        self.any_command || self.secrets_unmasked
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
