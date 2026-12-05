//! Built-in argument types. A command definition picks one of these; it
//! cannot supply its own pattern.
//!
//! Every type accepts only printable ASCII without spaces, never a value that
//! starts with `-` (so a value is never read as an option), and has a length
//! limit. A value that does not fit its type is refused, never adjusted.

use std::fmt;

use crate::decision::is_safe_byte;

/// Longest value of any type except paths
pub const MAX_VALUE_LEN: usize = 255;
/// Longest path value
pub const MAX_PATH_LEN: usize = 1024;
/// Largest integer bound a definition may declare
pub const MAX_INTEGER: u64 = 1_000_000_000;
/// Largest duration a definition may declare, in seconds (one year)
pub const MAX_DURATION_SECONDS: u64 = 366 * 24 * 3600;

const UNIT_SUFFIXES: [&str; 9] = [
    ".service", ".socket", ".timer", ".target", ".mount", ".path", ".slice", ".scope", ".device",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParamType {
    /// One of the listed words
    Enum(Vec<String>),
    /// A systemd unit name with a known suffix, such as `nginx.service`
    Unit,
    /// A systemd service unit, `NAME.service`, that is not a template
    /// instance (no `@`)
    Service,
    /// A decimal integer within an inclusive range
    Integer { min: u64, max: u64 },
    /// A normalized absolute path under one of the prefixes
    Path(Vec<String>),
    /// A count with a unit `s`, `m`, `h` or `d`, at most this many seconds
    Duration { max_seconds: u64 },
    /// A Debian package name
    Package,
    /// A container name
    Container,
}

impl fmt::Display for ParamType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Enum(values) => write!(f, "enum {}", values.join(",")),
            Self::Unit => write!(f, "unit"),
            Self::Service => write!(f, "service"),
            Self::Integer { min, max } => write!(f, "integer {min}-{max}"),
            Self::Path(prefixes) => write!(f, "path {}", prefixes.join(",")),
            Self::Duration { max_seconds } => write!(f, "duration {max_seconds}s"),
            Self::Package => write!(f, "package"),
            Self::Container => write!(f, "container"),
        }
    }
}

/// Parses a type as written in a definition, e.g. `integer 1-500`
pub fn parse_type(text: &str) -> Result<ParamType, String> {
    let (name, rest) = match text.split_once(' ') {
        Some((name, rest)) => (name, Some(rest.trim())),
        None => (text, None),
    };
    match (name, rest) {
        ("unit", None) => Ok(ParamType::Unit),
        ("service", None) => Ok(ParamType::Service),
        ("package", None) => Ok(ParamType::Package),
        ("container", None) => Ok(ParamType::Container),
        ("enum", Some(list)) => {
            let values: Vec<String> = list.split(',').map(str::to_owned).collect();
            for value in &values {
                if !is_word(value) {
                    return Err(format!("enum value {value:?} is not a lower-case word"));
                }
            }
            if values
                .iter()
                .enumerate()
                .any(|(i, v)| values.iter().take(i).any(|earlier| earlier == v))
            {
                return Err("enum values repeat".into());
            }
            Ok(ParamType::Enum(values))
        }
        ("integer", Some(range)) => {
            let (min, max) = range
                .split_once('-')
                .ok_or("integer needs a range such as 1-500")?;
            let (Some(min), Some(max)) = (parse_decimal(min), parse_decimal(max)) else {
                return Err("integer bounds must be non-negative decimal numbers".into());
            };
            if min > max || max > MAX_INTEGER {
                return Err(format!("integer range must be within 0-{MAX_INTEGER}"));
            }
            Ok(ParamType::Integer { min, max })
        }
        ("path", Some(list)) => {
            let prefixes: Vec<String> = list.split(',').map(str::to_owned).collect();
            for prefix in &prefixes {
                if prefix == "/" || !is_normalized_path(prefix) {
                    return Err(format!(
                        "path prefix {prefix:?} must be a normalized absolute path other than /"
                    ));
                }
            }
            Ok(ParamType::Path(prefixes))
        }
        ("duration", Some(max)) => {
            let max_seconds =
                parse_duration(max).ok_or("duration needs a maximum such as 7d or 12h")?;
            if max_seconds > MAX_DURATION_SECONDS {
                return Err("duration maximum must be at most 366d".into());
            }
            Ok(ParamType::Duration { max_seconds })
        }
        _ => Err(format!("unknown type {text:?}")),
    }
}

impl ParamType {
    /// Whether `value` is an acceptable value of this type
    pub fn accepts(&self, value: &str) -> bool {
        let limit = match self {
            Self::Path(_) => MAX_PATH_LEN,
            _ => MAX_VALUE_LEN,
        };
        if value.is_empty()
            || value.len() > limit
            || value.starts_with('-')
            || !value.bytes().all(|b| b.is_ascii_graphic())
            // Implied by every type below; kept so that no type can ever
            // pass a byte the command line would have to escape
            || !value.bytes().all(is_safe_byte)
        {
            return false;
        }
        match self {
            Self::Enum(values) => values.iter().any(|v| v == value),
            Self::Unit => is_unit(value),
            Self::Service => is_service(value),
            Self::Integer { min, max } => {
                parse_decimal(value).is_some_and(|n| *min <= n && n <= *max)
            }
            Self::Path(prefixes) => {
                is_normalized_path(value) && prefixes.iter().any(|p| is_under(value, p))
            }
            Self::Duration { max_seconds } => {
                parse_duration(value).is_some_and(|seconds| seconds >= 1 && seconds <= *max_seconds)
            }
            Self::Package => is_package(value),
            Self::Container => is_container(value),
        }
    }
}

/// A lower-case word: `[a-z0-9][a-z0-9._-]*`
fn is_word(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && value.len() <= 64
}

/// A decimal number without sign or leading zeros, at most `MAX_INTEGER`
fn parse_decimal(text: &str) -> Option<u64> {
    if text.is_empty() || text.len() > 10 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    let value: u64 = text.parse().ok()?;
    (value <= MAX_INTEGER).then_some(value)
}

/// `N` followed by `s`, `m`, `h` or `d`, in seconds
fn parse_duration(text: &str) -> Option<u64> {
    let unit = text.bytes().last()?;
    let multiplier = match unit {
        b's' => 1,
        b'm' => 60,
        b'h' => 3600,
        b'd' => 86_400,
        _ => return None,
    };
    let count = parse_decimal(text.get(..text.len() - 1)?)?;
    count.checked_mul(multiplier)
}

/// A systemd unit name: `[A-Za-z0-9:_.@-]+` with one of the known suffixes,
/// at most one `@`, not starting with `-` or `.`
fn is_unit(value: &str) -> bool {
    let Some(stem) = UNIT_SUFFIXES
        .iter()
        .find_map(|suffix| value.strip_suffix(suffix))
    else {
        return false;
    };
    !stem.is_empty()
        && !stem.starts_with('.')
        && stem.bytes().filter(|&b| b == b'@').count() <= 1
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":_.@-".contains(&b))
}

/// `NAME.service` with `NAME` of `[A-Za-z0-9:_.-]` (no `@`), not starting
/// with `.` or `-`
fn is_service(value: &str) -> bool {
    value.strip_suffix(".service").is_some_and(|stem| {
        !stem.is_empty()
            && !stem.starts_with('.')
            && stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":_.-".contains(&b))
    })
}

/// A Debian package name (policy 5.6.1, `[a-z0-9][a-z0-9+.-]+`, at most 128
/// characters) that also ends in a letter or digit. apt-get reads a trailing
/// `-` as "remove", `+` as "install" (apt-get(8), install), and a name
/// ending in `.` is no exact package name, so such names are refused; this
/// also refuses real names that end in `+`, such as `g++`
fn is_package(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() >= 2
        && value.len() <= 128
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && value
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b))
}

/// `[A-Za-z0-9][A-Za-z0-9_.-]*`, at most 128 characters
fn is_container(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 128
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Absolute, no empty, `.` or `..` components, no trailing `/`, components
/// of `[A-Za-z0-9._+@-]` only. The root `/` alone is normalized too.
pub fn is_normalized_path(value: &str) -> bool {
    if value == "/" {
        return true;
    }
    let Some(rest) = value.strip_prefix('/') else {
        return false;
    };
    rest.split('/').all(|component| {
        !component.is_empty()
            && component != "."
            && component != ".."
            && component
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+@-".contains(&b))
    })
}

/// Whether normalized `path` is `prefix` or below it, by whole components
fn is_under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types_parse() {
        assert_eq!(parse_type("unit"), Ok(ParamType::Unit));
        assert_eq!(
            parse_type("integer 1-500"),
            Ok(ParamType::Integer { min: 1, max: 500 })
        );
        assert_eq!(
            parse_type("duration 7d"),
            Ok(ParamType::Duration {
                max_seconds: 7 * 86_400
            })
        );
        assert!(parse_type("integer -5-5").is_err());
        assert!(parse_type("integer 5-1").is_err());
        assert!(parse_type("path /").is_err());
        assert!(parse_type("path /var/../etc").is_err());
        assert!(parse_type("enum a,A").is_err());
        assert!(parse_type("enum a,a").is_err());
        assert!(parse_type("regex .*").is_err());
        assert!(parse_type("Unit").is_err());
    }

    #[test]
    fn units() {
        let t = ParamType::Unit;
        for ok in [
            "nginx.service",
            "getty@tty1.service",
            "dev-sda1.device",
            "a.timer",
        ] {
            assert!(t.accepts(ok), "{ok}");
        }
        for bad in [
            "nginx",
            "-x.service",
            ".service",
            ".x.service",
            "a b.service",
            "a;b.service",
            "a@b@c.service",
            "a\\x2d.service",
            "NGINX.SERVICE",
            "a.service\n",
        ] {
            assert!(!t.accepts(bad), "{bad:?}");
        }
    }

    #[test]
    fn integers() {
        let t = ParamType::Integer { min: 1, max: 500 };
        assert!(t.accepts("1") && t.accepts("500") && t.accepts("42"));
        for bad in [
            "0",
            "501",
            "-1",
            "+5",
            "05",
            "1e3",
            " 5",
            "5 ",
            "",
            "99999999999",
        ] {
            assert!(!t.accepts(bad), "{bad:?}");
        }
    }

    #[test]
    fn paths() {
        let t = ParamType::Path(vec!["/var/log".into(), "/etc/nginx".into()]);
        for ok in [
            "/var/log",
            "/var/log/syslog",
            "/etc/nginx/sites-enabled/default",
        ] {
            assert!(t.accepts(ok), "{ok}");
        }
        for bad in [
            "/var/logx",
            "/var/log/",
            "/var/log/../shadow",
            "/var/log/./x",
            "/var//log/x",
            "var/log/x",
            "/etc/passwd",
            "/var/log/a b",
            "/var/log/$(id)",
            "/var/log/x;id",
            "/var/log/\u{0}x",
        ] {
            assert!(!t.accepts(bad), "{bad:?}");
        }
    }

    #[test]
    fn durations() {
        let t = ParamType::Duration {
            max_seconds: 86_400,
        };
        assert!(t.accepts("30m") && t.accepts("24h") && t.accepts("1d") && t.accepts("90s"));
        for bad in [
            "0s", "25h", "2d", "1", "h", "1H", "-1h", "1.5h", "01h", "1h30m",
        ] {
            assert!(!t.accepts(bad), "{bad:?}");
        }
    }

    #[test]
    fn services() {
        let t = ParamType::Service;
        for ok in ["nginx.service", "systemd-journald.service", "a.b.service"] {
            assert!(t.accepts(ok), "{ok}");
        }
        for bad in [
            "reboot.target",
            "poweroff.target",
            "rescue.target",
            "nginx.socket",
            "serial-getty@ttyS0.service",
            "getty@.service",
            ".service",
            "-x.service",
            "nginx",
        ] {
            assert!(!t.accepts(bad), "{bad:?}");
        }
        assert_eq!(parse_type("service"), Ok(ParamType::Service));
    }

    /// Every possible last byte: only a letter or digit may end a package
    /// name, so no trailing `-`, `+` or `.` can reach apt-get
    #[test]
    fn a_package_name_never_ends_in_a_modifier() {
        for last in 0..=255u8 {
            let mut value = b"openssh-server".to_vec();
            value.push(last);
            let accepted = std::str::from_utf8(&value).is_ok_and(|v| ParamType::Package.accepts(v));
            assert_eq!(
                accepted,
                last.is_ascii_lowercase() || last.is_ascii_digit(),
                "{last:#x}"
            );
        }
        for bad in [
            "openssh-server-",
            "sudo-",
            "sudo+",
            "g++",
            "name.",
            "name:amd64",
            "name=1.0",
            "name/stable",
            "na*me",
            "na?me",
            "?installed",
            "~nname",
        ] {
            assert!(!ParamType::Package.accepts(bad), "{bad:?}");
        }
    }

    #[test]
    fn packages_and_containers() {
        assert!(ParamType::Package.accepts("openssh-server"));
        assert!(ParamType::Package.accepts("libstdc++6"));
        for bad in ["a", "-x", "Openssh", "a_b", "a b", "x:amd64"] {
            assert!(!ParamType::Package.accepts(bad), "{bad:?}");
        }
        assert!(ParamType::Container.accepts("web_1"));
        for bad in ["-x", "_x", ".x", "a/b", "a b"] {
            assert!(!ParamType::Container.accepts(bad), "{bad:?}");
        }
    }

    #[test]
    fn enums() {
        let t = ParamType::Enum(vec!["tcp".into(), "udp".into()]);
        assert!(t.accepts("tcp"));
        assert!(!t.accepts("TCP") && !t.accepts("tcp ") && !t.accepts("icmp"));
    }
}
