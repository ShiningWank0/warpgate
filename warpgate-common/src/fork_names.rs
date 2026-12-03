//! One rule for the names of users, access roles, admin roles, targets and
//! target groups, and for their descriptions, applied wherever such a name is
//! created or renamed and wherever a typed name is looked up.
//!
//! * Names are stored in NFC, the form keyboards and IMEs produce.
//! * Two names that read the same — equal after NFKC, case folding and
//!   folding of dashes and runs of spaces ([`fold_key`]) — cannot coexist.
//! * Characters that have no place in a name are refused, by Unicode
//!   property rather than by script, so names in any language stay valid.
//! * Lookups accept the stored row in whichever normalisation form it was
//!   written ([`lookup_forms`]), so rows written before this rule keep working.
//!
//! Agent usernames have their own, stricter ASCII rule in
//! [`crate::agent_policy`]; this module only keeps other names away from it.

use std::fmt;

use unicode_normalization::UnicodeNormalization;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

use crate::agent_policy::AGENT_USERNAME_PREFIX;
use crate::consts::TICKET_SELECTOR_PREFIX;

/// A name may have at most this many characters (Unicode scalar values)…
pub const MAX_NAME_CHARS: usize = 128;
/// …and at most this many bytes in UTF-8, which keeps it inside a
/// `VARCHAR(255)` on every backend and inside a 255-byte file name.
pub const MAX_NAME_BYTES: usize = 255;
/// A description may have at most this many characters.
pub const MAX_DESCRIPTION_CHARS: usize = 4000;

/// Names the code treats specially, per kind. A different name that reads the
/// same as one of these is refused; the name itself stays valid.
const RESERVED_USER_NAMES: &[&str] = &["admin"];
const RESERVED_ROLE_NAMES: &[&str] = &["admin"];
const RESERVED_ADMIN_ROLE_NAMES: &[&str] = &["warpgate:admin"];

/// Characters that separate parts of a selector, a path or an address. Their
/// compatibility look-alikes (full-width forms and the like) are refused in
/// every name; the ASCII characters themselves only where [`NameKind`] says.
const SEPARATORS: &[char] = &[':', '#', '/', '\\', '@', '?', '%', '&', '='];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameKind {
    User,
    Role,
    AdminRole,
    Target,
    TargetGroup,
}

impl NameKind {
    fn noun(self) -> &'static str {
        match self {
            Self::User => "username",
            Self::Role => "role name",
            Self::AdminRole => "admin role name",
            Self::Target => "target name",
            Self::TargetGroup => "target group name",
        }
    }

    /// ASCII separators refused in this kind of name: a username is the left
    /// half of a `user:target` / `user#target` selector, so it cannot hold
    /// either separator and still be selectable.
    fn refused_ascii(self) -> &'static [char] {
        match self {
            Self::User => &[':', '#'],
            _ => &[],
        }
    }

    fn reserved(self) -> &'static [&'static str] {
        match self {
            Self::User => RESERVED_USER_NAMES,
            Self::Role => RESERVED_ROLE_NAMES,
            Self::AdminRole => RESERVED_ADMIN_ROLE_NAMES,
            Self::Target | Self::TargetGroup => &[],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameError {
    Empty,
    TooLong { max_chars: usize, max_bytes: usize },
    EdgeWhitespace,
    Whitespace(char),
    Control(char),
    LineBreak(char),
    Invisible(char),
    Unassigned(char),
    PrivateUse(char),
    Separator(char),
    SeparatorLookalike(char),
    ReservedPrefix(&'static str),
    ReservedLookalike(&'static str),
}

fn code(c: char) -> String {
    format!("U+{:04X}", c as u32)
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "must not be empty"),
            Self::TooLong {
                max_chars,
                max_bytes,
            } => write!(
                f,
                "must be at most {max_chars} characters and {max_bytes} bytes in UTF-8"
            ),
            Self::EdgeWhitespace => write!(f, "must not start or end with a space"),
            Self::Whitespace(c) => write!(
                f,
                "contains a space character other than the ordinary space ({})",
                code(*c)
            ),
            Self::Control(c) => write!(f, "contains a control character ({})", code(*c)),
            Self::LineBreak(c) => write!(f, "contains a line break ({})", code(*c)),
            Self::Invisible(c) => write!(
                f,
                "contains an invisible or text-direction character ({})",
                code(*c)
            ),
            Self::Unassigned(c) => {
                write!(f, "contains an unassigned code point ({})", code(*c))
            }
            Self::PrivateUse(c) => {
                write!(f, "contains a private-use character ({})", code(*c))
            }
            Self::Separator(c) => write!(f, "must not contain {c:?}"),
            Self::SeparatorLookalike(c) => write!(
                f,
                "contains {c:?} ({}), which reads as a separator",
                code(*c)
            ),
            Self::ReservedPrefix(p) => write!(f, "names starting with {p:?} are reserved"),
            Self::ReservedLookalike(n) => write!(f, "reads the same as the reserved name {n:?}"),
        }
    }
}

impl std::error::Error for NameError {}

/// The stored form of a name or description: NFC.
pub fn canonical(s: &str) -> String {
    s.nfc().collect()
}

/// The key on which two names count as the same: NFKC, full case folding
/// (through upper case, so that `ß` and `ss` meet), every dash and minus
/// sign as `-`, and every run of spaces as one space.
pub fn fold_key(s: &str) -> String {
    let nfkc: String = s.nfkc().collect();
    let folded: String = nfkc.to_uppercase().to_lowercase().nfkc().collect();
    let mut out = String::with_capacity(folded.len());
    let mut last_space = false;
    for c in folded.chars() {
        let c = if is_dash(c) { '-' } else { c };
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
            }
            last_space = true;
        } else {
            out.push(c);
            last_space = false;
        }
    }
    out
}

fn is_dash(c: char) -> bool {
    c == '\u{2212}' || (c != '-' && c.general_category() == GeneralCategory::DashPunctuation)
}

/// The forms in which a typed name may match a stored one: as typed, NFC and
/// NFD (deduplicated). Rows written before names were normalised may be in
/// either form, so lookups try all of them rather than lock anybody out.
pub fn lookup_forms(s: &str) -> Vec<String> {
    let mut out = vec![s.to_string()];
    for form in [s.nfc().collect::<String>(), s.nfd().collect::<String>()] {
        if !out.contains(&form) {
            out.push(form);
        }
    }
    out
}

/// Case-insensitive, normalisation-insensitive equality used to match a
/// typed username against a stored one.
pub fn same_login_name(a: &str, b: &str) -> bool {
    a == b || login_key(a) == login_key(b)
}

/// NFC of the lower-cased name: the key of [`same_login_name`].
pub fn login_key(s: &str) -> String {
    s.nfc().collect::<String>().to_lowercase().nfc().collect()
}

/// Default_Ignorable_Code_Point (Unicode 16 DerivedCoreProperties), plus the
/// interlinear annotation characters: everything that renders as nothing.
fn is_invisible(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F | 0x061C | 0x115F..=0x1160 | 0x17B4..=0x17B5
        | 0x180B..=0x180F | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F
        | 0x3164 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB
        | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF)
}

fn is_bidi_control(c: char) -> bool {
    matches!(c as u32, 0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069)
}

fn check_char(kind: NameKind, c: char) -> Result<(), NameError> {
    use GeneralCategory as G;
    if kind.refused_ascii().contains(&c) {
        return Err(NameError::Separator(c));
    }
    if c == ' ' {
        return Ok(());
    }
    match c.general_category() {
        G::Control => {
            return Err(if c == '\n' || c == '\r' || c == '\u{85}' {
                NameError::LineBreak(c)
            } else if c.is_whitespace() {
                NameError::Whitespace(c)
            } else {
                NameError::Control(c)
            });
        }
        G::LineSeparator | G::ParagraphSeparator => return Err(NameError::LineBreak(c)),
        G::SpaceSeparator => return Err(NameError::Whitespace(c)),
        G::Format | G::Surrogate => return Err(NameError::Invisible(c)),
        G::PrivateUse => return Err(NameError::PrivateUse(c)),
        G::Unassigned => return Err(NameError::Unassigned(c)),
        _ => {}
    }
    if is_invisible(c) {
        return Err(NameError::Invisible(c));
    }
    if !c.is_ascii() {
        let compat: String = c.nfkc().collect();
        if compat.chars().any(|d| SEPARATORS.contains(&d))
            || compat.chars().any(|d| d.is_whitespace())
        {
            return Err(NameError::SeparatorLookalike(c));
        }
    }
    Ok(())
}

/// Validates a new or changed name and returns it in its stored form (NFC).
/// Never changes the name in any other way: a name that would need more than
/// normalisation is refused instead.
pub fn validate_name(kind: NameKind, name: &str) -> Result<String, NameError> {
    let name = canonical(name);
    if name.is_empty() {
        return Err(NameError::Empty);
    }
    if name.chars().count() > MAX_NAME_CHARS || name.len() > MAX_NAME_BYTES {
        return Err(NameError::TooLong {
            max_chars: MAX_NAME_CHARS,
            max_bytes: MAX_NAME_BYTES,
        });
    }
    if name.starts_with(char::is_whitespace) || name.ends_with(char::is_whitespace) {
        return Err(NameError::EdgeWhitespace);
    }
    for c in name.chars() {
        check_char(kind, c)?;
    }
    let key = fold_key(&name);
    if kind == NameKind::User {
        for prefix in [AGENT_USERNAME_PREFIX, TICKET_SELECTOR_PREFIX] {
            if key.starts_with(prefix) {
                return Err(NameError::ReservedPrefix(prefix));
            }
        }
    }
    for reserved in kind.reserved() {
        if name != *reserved && key == fold_key(reserved) {
            return Err(NameError::ReservedLookalike(reserved));
        }
    }
    Ok(name)
}

/// Like [`validate_name`], with the error worded for an API response.
pub fn check_name(kind: NameKind, name: &str) -> Result<String, String> {
    validate_name(kind, name).map_err(|e| format!("{} {e}", kind.noun()))
}

/// Validates a description (free text) and returns it in its stored form.
/// Line breaks and tabs stay allowed; other control characters, line and
/// paragraph separators and text-direction overrides are refused.
pub fn validate_description(text: &str) -> Result<String, NameError> {
    let text = canonical(text);
    if text.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(NameError::TooLong {
            max_chars: MAX_DESCRIPTION_CHARS,
            max_bytes: MAX_DESCRIPTION_CHARS * 4,
        });
    }
    for c in text.chars() {
        if matches!(c, '\n' | '\r' | '\t') {
            continue;
        }
        match c.general_category() {
            GeneralCategory::Control => return Err(NameError::Control(c)),
            GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator => {
                return Err(NameError::LineBreak(c));
            }
            _ => {}
        }
        if is_bidi_control(c) {
            return Err(NameError::Invisible(c));
        }
    }
    Ok(text)
}

/// Like [`validate_description`], with the error worded for an API response.
pub fn check_description(text: &str) -> Result<String, String> {
    validate_description(text).map_err(|e| format!("description {e}"))
}

/// A stored name made safe to put on one line of a message or log: control
/// characters, line breaks and other separators become spaces, invisible and
/// text-direction characters are dropped. For output only; names written
/// under this rule never contain them, older rows may.
pub fn one_line(s: &str) -> String {
    use GeneralCategory as G;
    s.chars()
        .filter(|c| !is_invisible(*c) && !is_bidi_control(*c))
        .map(|c| match c.general_category() {
            G::Control | G::LineSeparator | G::ParagraphSeparator | G::SpaceSeparator => ' ',
            _ => c,
        })
        .collect()
}

/// Why [`admit`] refused a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The message is worded for an API response
    Invalid(String),
    /// Reads the same as the name of another object of the same kind
    Taken,
}

/// A name, and a description if one was given and changed, in stored form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admitted {
    pub name: String,
    pub description: Option<String>,
}

/// The whole rule for a name and description being written. `before` is the
/// stored `(name, description)` when updating: an unchanged value is kept as
/// it is, so that rows written before this rule stay editable. `others` are
/// the names of the other objects of the same kind (the object being updated
/// left out).
pub fn admit<'a>(
    kind: NameKind,
    name: &str,
    description: Option<&str>,
    before: Option<(&str, &str)>,
    others: impl IntoIterator<Item = &'a str>,
) -> Result<Admitted, Refusal> {
    let description = match description {
        Some(text) if before.is_none_or(|(_, stored)| stored != text) => {
            Some(check_description(text).map_err(Refusal::Invalid)?)
        }
        _ => None,
    };
    if before.is_some_and(|(stored, _)| stored == name) {
        return Ok(Admitted {
            name: name.to_string(),
            description,
        });
    }
    let name = check_name(kind, name).map_err(Refusal::Invalid)?;
    let key = fold_key(&name);
    if others.into_iter().any(|other| fold_key(other) == key) {
        return Err(Refusal::Taken);
    }
    Ok(Admitted { name, description })
}

/// Whether `name` reads the same as one of `existing` (excluding the entry
/// whose id is `excluding`, i.e. the object being renamed).
pub fn folded_clash<'a, Id: PartialEq + 'a>(
    name: &str,
    existing: impl IntoIterator<Item = (&'a Id, &'a str)>,
    excluding: Option<&Id>,
) -> Option<&'a str> {
    let key = fold_key(name);
    existing
        .into_iter()
        .filter(|(id, _)| Some(*id) != excluding)
        .find(|(_, other)| fold_key(other) == key)
        .map(|(_, other)| other)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [NameKind; 5] = [
        NameKind::User,
        NameKind::Role,
        NameKind::AdminRole,
        NameKind::Target,
        NameKind::TargetGroup,
    ];

    // が as one code point and as か + combining voiced sound mark
    const GA_NFC: &str = "\u{304C}";
    const GA_NFD: &str = "\u{304B}\u{3099}";

    #[test]
    fn accepts_names_in_any_language_and_todays_names() {
        for kind in ALL {
            for ok in [
                "田中太郎",
                "本番サーバー",
                "開発 チーム",
                "ﾀﾅｶ",
                "ＴＡＲＯ",
                "Ünïcödé",
                "Ελένη",
                "Анна",
                "محمد",
                "김민수",
                "alice",
                "db-01.prod",
                "web_server (eu)",
                "alice.smith@example.com",
                "o'brien",
                "a+b",
                "👍",
            ] {
                assert_eq!(validate_name(kind, ok).as_deref(), Ok(ok), "{kind:?} {ok}");
            }
        }
        // Separators are fine outside usernames
        for kind in [NameKind::Target, NameKind::Role, NameKind::TargetGroup] {
            assert!(validate_name(kind, "host:22").is_ok());
            assert!(validate_name(kind, "build#2").is_ok());
        }
        assert!(validate_name(NameKind::AdminRole, "warpgate:admin").is_ok());
    }

    #[test]
    fn stores_nfc_and_folds_nfd() {
        let nfd = format!("{GA_NFD}くせい");
        let stored = validate_name(NameKind::User, &nfd).unwrap();
        assert_eq!(stored, format!("{GA_NFC}くせい"));
        assert_ne!(nfd, stored);
        assert_eq!(fold_key(&nfd), fold_key(&stored));
        assert!(same_login_name(&nfd, &stored));
        assert_eq!(lookup_forms(&stored), vec![stored.clone(), nfd.clone()]);
        assert_eq!(lookup_forms(&nfd), vec![nfd.clone(), stored.clone()]);
        assert_eq!(lookup_forms("alice"), vec!["alice".to_string()]);
    }

    #[test]
    fn full_width_and_half_width_read_the_same() {
        for (a, b) in [
            ("ＴＡＲＯ", "taro"),
            ("ｔａｒｏ", "ＴＡＲＯ"),
            ("ﾀﾅｶ", "タナカ"),
            ("ﾀﾞｲｽｹ", "ダイスケ"),
            ("サーバー１２３", "サーバー123"),
            ("Straße", "STRASSE"),
            ("db—01", "db-01"),
            ("a  b", "a b"),
            ("Ⅻ", "xii"),
            ("ﬁle", "file"),
        ] {
            assert_eq!(fold_key(a), fold_key(b), "{a} / {b}");
        }
        for (a, b) in [("ひらがな", "ヒラガナ"), ("はし", "ばし"), ("田中", "田仲")]
        {
            assert_ne!(fold_key(a), fold_key(b), "{a} / {b}");
        }
        // Login matches case and normalisation, not compatibility forms
        assert!(same_login_name("Alice", "alice"));
        assert!(same_login_name("ＴＡＲＯ", "ｔａｒｏ"));
        assert!(!same_login_name("ＴＡＲＯ", "taro"));
    }

    #[test]
    fn refuses_invisible_and_direction_characters() {
        for (bad, expect) in [
            ("ta\u{200B}ro", NameError::Invisible('\u{200B}')),
            ("ta\u{200D}ro", NameError::Invisible('\u{200D}')),
            ("\u{FEFF}taro", NameError::Invisible('\u{FEFF}')),
            ("abc\u{202E}gpj.exe", NameError::Invisible('\u{202E}')),
            ("abc\u{2066}x\u{2069}", NameError::Invisible('\u{2066}')),
            ("a\u{200E}b", NameError::Invisible('\u{200E}')),
            ("a\u{00AD}b", NameError::Invisible('\u{00AD}')),
            ("葛\u{E0100}城", NameError::Invisible('\u{E0100}')),
            ("a\u{FE0F}b", NameError::Invisible('\u{FE0F}')),
            ("\u{3164}", NameError::Invisible('\u{3164}')),
        ] {
            for kind in ALL {
                assert_eq!(validate_name(kind, bad), Err(expect.clone()), "{bad:?}");
            }
        }
    }

    #[test]
    fn refuses_control_whitespace_and_unassigned() {
        for (bad, expect) in [
            ("", NameError::Empty),
            (" taro", NameError::EdgeWhitespace),
            ("taro ", NameError::EdgeWhitespace),
            ("\u{3000}田中", NameError::EdgeWhitespace),
            ("田中\u{3000}太郎", NameError::Whitespace('\u{3000}')),
            ("a\u{00A0}b", NameError::Whitespace('\u{00A0}')),
            ("a\tb", NameError::Whitespace('\t')),
            ("a\nb", NameError::LineBreak('\n')),
            ("a\rb", NameError::LineBreak('\r')),
            ("a\u{2028}b", NameError::LineBreak('\u{2028}')),
            ("a\u{2029}b", NameError::LineBreak('\u{2029}')),
            ("a\u{0}b", NameError::Control('\u{0}')),
            ("a\u{1B}[31mb", NameError::Control('\u{1B}')),
            ("a\u{7F}b", NameError::Control('\u{7F}')),
            ("a\u{E000}b", NameError::PrivateUse('\u{E000}')),
            ("a\u{F0000}b", NameError::PrivateUse('\u{F0000}')),
            ("a\u{0378}b", NameError::Unassigned('\u{0378}')),
            ("a\u{FFFF}b", NameError::Unassigned('\u{FFFF}')),
        ] {
            for kind in ALL {
                assert_eq!(validate_name(kind, bad), Err(expect.clone()), "{bad:?}");
            }
        }
    }

    #[test]
    fn refuses_separator_lookalikes() {
        for c in [
            '：', '＃', '／', '＼', '＠', '？', '％', '＆', '＝', '﹕', '﹟', '﹫', '︓',
        ] {
            let name = format!("田中{c}本番");
            for kind in ALL {
                assert!(
                    matches!(
                        validate_name(kind, &name),
                        Err(NameError::SeparatorLookalike(_))
                    ),
                    "{kind:?} {name}"
                );
            }
        }
        // ㏂ (A.M.) and ℀ (a/c) contain separators after NFKC
        assert!(validate_name(NameKind::Target, "x℀y").is_err());
        // A Japanese full stop and middle dot are not separators
        assert!(validate_name(NameKind::Target, "東京・大阪。").is_ok());
        // ASCII separators in usernames
        assert_eq!(
            validate_name(NameKind::User, "alice:x"),
            Err(NameError::Separator(':'))
        );
        assert_eq!(
            validate_name(NameKind::User, "alice#x"),
            Err(NameError::Separator('#'))
        );
    }

    #[test]
    fn refuses_reserved_lookalikes() {
        for bad in [
            "ａｇｅｎｔ－ci",
            "Agent-ci",
            "agent‐ci",
            "agent−ci",
            "ＡＧＥＮＴ-x",
        ] {
            assert_eq!(
                validate_name(NameKind::User, bad),
                Err(NameError::ReservedPrefix("agent-")),
                "{bad}"
            );
        }
        assert_eq!(
            validate_name(NameKind::User, "ｔｉｃｋｅｔ－abc"),
            Err(NameError::ReservedPrefix("ticket-"))
        );
        for kind in [NameKind::User, NameKind::Role] {
            assert_eq!(validate_name(kind, "admin").as_deref(), Ok("admin"));
            for bad in ["ａｄｍｉｎ", "Admin", "ADMIN", "ａdmin"] {
                assert_eq!(
                    validate_name(kind, bad),
                    Err(NameError::ReservedLookalike("admin")),
                    "{bad}"
                );
            }
        }
        assert_eq!(
            validate_name(NameKind::AdminRole, "Warpgate:Admin"),
            Err(NameError::ReservedLookalike("warpgate:admin"))
        );
        // Only reserved within its own kind
        assert!(validate_name(NameKind::Target, "Admin").is_ok());
        assert!(validate_name(NameKind::Target, "agent-runner").is_ok());
    }

    #[test]
    fn counts_characters_and_bytes() {
        let ascii = "a".repeat(MAX_NAME_CHARS);
        assert!(validate_name(NameKind::Target, &ascii).is_ok());
        assert!(validate_name(NameKind::Target, &format!("{ascii}a")).is_err());
        let kanji = "漢".repeat(MAX_NAME_BYTES / 3);
        assert!(validate_name(NameKind::Target, &kanji).is_ok());
        assert!(validate_name(NameKind::Target, &format!("{kanji}漢")).is_err());
        let email = format!("{}@example.com", "a".repeat(100));
        assert!(validate_name(NameKind::User, &email).is_ok());
        // Counted after NFC: NFD input does not count double
        let nfd = GA_NFD.repeat(MAX_NAME_BYTES / 3);
        assert!(validate_name(NameKind::Target, &nfd).is_ok());
    }

    #[test]
    fn descriptions() {
        for ok in [
            "",
            "東京オフィス",
            "line 1\nline 2\r\n\tindented",
            "a\u{200D}b 👨‍👩‍👧",
        ] {
            assert!(validate_description(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "a\u{1B}[2Jb",
            "a\u{0}b",
            "a\u{2028}b",
            "a\u{202E}b",
            "a\u{2067}b",
        ] {
            assert!(validate_description(bad).is_err(), "{bad:?}");
        }
        assert_eq!(validate_description(GA_NFD).as_deref(), Ok(GA_NFC));
        assert!(validate_description(&"あ".repeat(MAX_DESCRIPTION_CHARS)).is_ok());
        assert!(validate_description(&"あ".repeat(MAX_DESCRIPTION_CHARS + 1)).is_err());
    }

    #[test]
    fn folded_clash_excludes_self() {
        let rows = [(1, "ＴＡＲＯ"), (2, "hanako")];
        let rows = rows.iter().map(|(id, n)| (id, *n));
        assert_eq!(folded_clash("taro", rows.clone(), None), Some("ＴＡＲＯ"));
        assert_eq!(folded_clash("taro", rows.clone(), Some(&1)), None);
        assert_eq!(folded_clash("jiro", rows, None), None);
    }

    #[test]
    fn admit_keeps_unchanged_values_and_checks_changed_ones() {
        let others = ["ＴＡＲＯ", "hanako"];
        // Create
        assert_eq!(
            admit(NameKind::User, "taro", None, None, others),
            Err(Refusal::Taken)
        );
        assert_eq!(
            admit(
                NameKind::User,
                &format!("{GA_NFD}ku"),
                Some("説明"),
                None,
                others
            ),
            Ok(Admitted {
                name: format!("{GA_NFC}ku"),
                description: Some("説明".into())
            })
        );
        assert!(matches!(
            admit(NameKind::User, "a\u{200B}b", None, None, others),
            Err(Refusal::Invalid(m)) if m.contains("U+200B")
        ));
        // An existing row whose name breaks today's rule stays editable
        let legacy = ("bad\u{200B}name", "old\u{1B}text");
        assert_eq!(
            admit(
                NameKind::Target,
                legacy.0,
                Some(legacy.1),
                Some(legacy),
                others
            ),
            Ok(Admitted {
                name: legacy.0.into(),
                description: None
            })
        );
        // …but a new description is checked
        assert!(
            admit(
                NameKind::Target,
                legacy.0,
                Some("x\u{202E}"),
                Some(legacy),
                others
            )
            .is_err()
        );
        // Renaming to a different name runs the whole rule
        assert_eq!(
            admit(NameKind::User, "Hanako", None, Some(("jiro", "")), others),
            Err(Refusal::Taken)
        );
    }

    #[test]
    fn one_line_output() {
        assert_eq!(one_line("田中太郎"), "田中太郎");
        assert_eq!(one_line("a\nTarget: x\r\n"), "a Target: x  ");
        assert_eq!(one_line("a\u{202E}b\u{200B}c\u{2028}d"), "abc d");
        assert_eq!(one_line("a\u{1B}[2Jb"), "a [2Jb");
    }

    #[test]
    fn agent_names_stay_ascii() {
        // The agent rule is untouched: lowercase ASCII only
        assert!(crate::agent_policy::is_valid_agent_username("agent-ci"));
        assert!(!crate::agent_policy::is_valid_agent_username("agent-田中"));
        assert!(!crate::agent_policy::is_valid_agent_username("agent-ｃｉ"));
    }
}
