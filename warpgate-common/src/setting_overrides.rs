//! Settings that come from the configuration file and can also be set by an
//! administrator in the admin interface. The file value is the default; a
//! value saved in the admin interface wins over it; removing the saved value
//! makes the file value apply again.
//!
//! The saved values are kept in the `parameters` row as a [`SettingOverrides`]
//! (JSON). A key that is absent there means "use the file". Every reader of
//! these settings takes the value in force through [`SettingOverrides::apply_ssh`],
//! [`SettingOverrides::apply_log`] and [`SettingOverrides::apply_agents`].
//!
//! Durations are written as a sequence of `<number><unit>` such as `30m`,
//! `12h`, `7d` or `1h 30m` (units: s, m, h, d, w and their long forms). The
//! admin interface checks the same syntax before sending.

use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{AgentsConfig, LogConfig, SshConfig, WarpgateConfigStore};

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// One of the settings an administrator can save over the file
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    AgentCredentialMaxLifetime,
    AgentReportRetention,
    AgentReportMaxPerAgent,
    LogRetention,
    LogAuditRetention,
    SshSessionOpenTimeout,
    SshSessionMaxAge,
    SshShellCommandDetection,
}

/// What kind of value a setting holds, and what it accepts
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Seconds within `min..=max`; with `unlimited`, also no limit (`null`)
    Duration {
        min: u64,
        max: u64,
        unlimited: bool,
    },
    /// A whole number within `min..=max`
    Count {
        min: u64,
        max: u64,
    },
    Switch,
}

impl Setting {
    pub const ALL: [Self; 8] = [
        Self::AgentCredentialMaxLifetime,
        Self::AgentReportRetention,
        Self::AgentReportMaxPerAgent,
        Self::LogRetention,
        Self::LogAuditRetention,
        Self::SshSessionOpenTimeout,
        Self::SshSessionMaxAge,
        Self::SshShellCommandDetection,
    ];

    /// The setting's name in the configuration file
    pub const fn key(self) -> &'static str {
        match self {
            Self::AgentCredentialMaxLifetime => "agents.credential_max_lifetime",
            Self::AgentReportRetention => "agents.reports.retention",
            Self::AgentReportMaxPerAgent => "agents.reports.max_per_agent",
            Self::LogRetention => "log.retention",
            Self::LogAuditRetention => "log.audit_retention",
            Self::SshSessionOpenTimeout => "ssh.session_open_timeout",
            Self::SshSessionMaxAge => "ssh.session_max_age",
            Self::SshShellCommandDetection => "ssh.shell_command_detection",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.key() == key)
    }

    /// What may be saved. The lower bounds also keep the cleanup interval
    /// (a tenth of the shorter log retention) from becoming a busy loop.
    pub const fn kind(self) -> Kind {
        match self {
            Self::AgentCredentialMaxLifetime => Kind::Duration {
                min: HOUR,
                max: 3650 * DAY,
                unlimited: true,
            },
            Self::AgentReportRetention | Self::LogRetention | Self::LogAuditRetention => {
                Kind::Duration {
                    min: DAY,
                    max: 3650 * DAY,
                    unlimited: false,
                }
            }
            Self::AgentReportMaxPerAgent => Kind::Count {
                min: 1,
                max: 1_000_000,
            },
            Self::SshSessionOpenTimeout => Kind::Duration {
                min: 10,
                max: DAY,
                unlimited: true,
            },
            Self::SshSessionMaxAge => Kind::Duration {
                min: MINUTE,
                max: 30 * DAY,
                unlimited: true,
            },
            Self::SshShellCommandDetection => Kind::Switch,
        }
    }

    /// The value the configuration file gives, in the form the admin API uses
    pub fn file_value(self, store: &WarpgateConfigStore) -> Value {
        let duration = |d: Option<Duration>| match d {
            Some(d) => Value::String(format_seconds(d.as_secs())),
            None => Value::Null,
        };
        match self {
            Self::AgentCredentialMaxLifetime => duration(store.agents.credential_max_lifetime),
            Self::AgentReportRetention => duration(Some(store.agents.reports.retention)),
            Self::AgentReportMaxPerAgent => Value::from(store.agents.reports.max_per_agent),
            Self::LogRetention => duration(Some(store.log.retention)),
            Self::LogAuditRetention => duration(Some(store.log.audit_retention)),
            Self::SshSessionOpenTimeout => duration(store.ssh.session_open_timeout),
            Self::SshSessionMaxAge => duration(store.ssh.session_max_age),
            Self::SshShellCommandDetection => Value::Bool(store.ssh.shell_command_detection),
        }
    }
}

/// `Some(None)` from an explicit `null`, rather than `None`
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// The values saved in the admin interface. `None`: the file applies. For
/// the limits that may be switched off, `Some(None)` is "no limit".
/// Durations are in seconds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::option_option)]
pub struct SettingOverrides {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub agent_credential_max_lifetime: Option<Option<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_report_retention: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_report_max_per_agent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_retention: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_audit_retention: Option<u64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub ssh_session_open_timeout: Option<Option<u64>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub ssh_session_max_age: Option<Option<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_shell_command_detection: Option<bool>,
}

const fn secs(s: Option<u64>) -> Option<Duration> {
    match s {
        Some(s) => Some(Duration::from_secs(s)),
        None => None,
    }
}

impl SettingOverrides {
    /// Parses the stored JSON. An empty string is "nothing saved".
    pub fn parse(stored: &str) -> Result<Self, serde_json::Error> {
        if stored.trim().is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_str(stored)
    }

    pub const fn apply_ssh(&self, ssh: &mut SshConfig) {
        if let Some(v) = self.ssh_session_open_timeout {
            ssh.session_open_timeout = secs(v);
        }
        if let Some(v) = self.ssh_session_max_age {
            ssh.session_max_age = secs(v);
        }
        if let Some(v) = self.ssh_shell_command_detection {
            ssh.shell_command_detection = v;
        }
    }

    pub const fn apply_log(&self, log: &mut LogConfig) {
        if let Some(v) = self.log_retention {
            log.retention = Duration::from_secs(v);
        }
        if let Some(v) = self.log_audit_retention {
            log.audit_retention = Duration::from_secs(v);
        }
    }

    pub const fn apply_agents(&self, agents: &mut AgentsConfig) {
        if let Some(v) = self.agent_credential_max_lifetime {
            agents.credential_max_lifetime = secs(v);
        }
        if let Some(v) = self.agent_report_retention {
            agents.reports.retention = Duration::from_secs(v);
        }
        if let Some(v) = self.agent_report_max_per_agent {
            agents.reports.max_per_agent = v;
        }
    }

    /// The saved value in the form the admin API uses, `None` when nothing
    /// is saved
    pub fn get(&self, setting: Setting) -> Option<Value> {
        let duration = |d: Option<u64>| d.map_or(Value::Null, |s| Value::String(format_seconds(s)));
        match setting {
            Setting::AgentCredentialMaxLifetime => self.agent_credential_max_lifetime.map(duration),
            Setting::AgentReportRetention => self.agent_report_retention.map(Some).map(duration),
            Setting::AgentReportMaxPerAgent => self.agent_report_max_per_agent.map(Value::from),
            Setting::LogRetention => self.log_retention.map(Some).map(duration),
            Setting::LogAuditRetention => self.log_audit_retention.map(Some).map(duration),
            Setting::SshSessionOpenTimeout => self.ssh_session_open_timeout.map(duration),
            Setting::SshSessionMaxAge => self.ssh_session_max_age.map(duration),
            Setting::SshShellCommandDetection => self.ssh_shell_command_detection.map(Value::Bool),
        }
    }

    /// Removes the saved value: the file applies again
    pub const fn reset(&mut self, setting: Setting) {
        match setting {
            Setting::AgentCredentialMaxLifetime => self.agent_credential_max_lifetime = None,
            Setting::AgentReportRetention => self.agent_report_retention = None,
            Setting::AgentReportMaxPerAgent => self.agent_report_max_per_agent = None,
            Setting::LogRetention => self.log_retention = None,
            Setting::LogAuditRetention => self.log_audit_retention = None,
            Setting::SshSessionOpenTimeout => self.ssh_session_open_timeout = None,
            Setting::SshSessionMaxAge => self.ssh_session_max_age = None,
            Setting::SshShellCommandDetection => self.ssh_shell_command_detection = None,
        }
    }

    /// Saves a value given in the admin API's form, after checking it
    /// against the setting's range. Durations are strings such as `7d`;
    /// `null` is "no limit" where the setting allows it.
    pub fn set(&mut self, setting: Setting, value: &Value) -> Result<(), Refusal> {
        let key = setting.key().to_string();
        match setting.kind() {
            Kind::Duration {
                min,
                max,
                unlimited,
            } => {
                let seconds = match value {
                    Value::Null if unlimited => None,
                    Value::Null => return Err(Refusal::CannotBeUnlimited { key }),
                    Value::String(text) => {
                        let Some(seconds) = parse_duration(text) else {
                            return Err(Refusal::NotADuration { key });
                        };
                        if !(min..=max).contains(&seconds) {
                            return Err(Refusal::OutOfRange {
                                key,
                                min: format_seconds(min),
                                max: format_seconds(max),
                            });
                        }
                        Some(seconds)
                    }
                    _ => return Err(Refusal::NotADuration { key }),
                };
                match setting {
                    Setting::AgentCredentialMaxLifetime => {
                        self.agent_credential_max_lifetime = Some(seconds);
                    }
                    Setting::SshSessionOpenTimeout => self.ssh_session_open_timeout = Some(seconds),
                    Setting::SshSessionMaxAge => self.ssh_session_max_age = Some(seconds),
                    Setting::AgentReportRetention => self.agent_report_retention = seconds,
                    Setting::LogRetention => self.log_retention = seconds,
                    Setting::LogAuditRetention => self.log_audit_retention = seconds,
                    Setting::AgentReportMaxPerAgent | Setting::SshShellCommandDetection => {}
                }
            }
            Kind::Count { min, max } => {
                let Some(count) = value.as_u64() else {
                    return Err(Refusal::NotAWholeNumber { key });
                };
                if !(min..=max).contains(&count) {
                    return Err(Refusal::OutOfRange {
                        key,
                        min: min.to_string(),
                        max: max.to_string(),
                    });
                }
                self.agent_report_max_per_agent = Some(count);
            }
            Kind::Switch => {
                let Some(on) = value.as_bool() else {
                    return Err(Refusal::NotTrueOrFalse { key });
                };
                self.ssh_shell_command_detection = Some(on);
            }
        }
        Ok(())
    }

    /// Checks the saved values against the file. With `ssh.ticket_max_ttl`
    /// set, the SSH listener refuses every connection unless the session
    /// open timeout and the maximum session age are limited, so neither may
    /// be saved as unlimited then.
    pub fn check_against(&self, file: &WarpgateConfigStore) -> Result<(), Refusal> {
        if file.ssh.ticket_max_ttl.is_some() {
            for (setting, saved) in [
                (
                    Setting::SshSessionOpenTimeout,
                    self.ssh_session_open_timeout,
                ),
                (Setting::SshSessionMaxAge, self.ssh_session_max_age),
            ] {
                if saved == Some(None) {
                    return Err(Refusal::UnlimitedWhileTicketMaxTtl {
                        key: setting.key().to_string(),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Why a value cannot be saved. The admin API returns the reason, the key
/// and the values so that the admin interface can write the sentence in
/// its language; [`std::fmt::Display`] gives the English sentence it
/// returns as well.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No such setting
    UnknownSetting {
        key: String,
    },
    /// The same key is both given a value and reset
    SavedAndReset {
        key: String,
    },
    /// `null` (no limit) for a setting that must be limited
    CannotBeUnlimited {
        key: String,
    },
    NotADuration {
        key: String,
    },
    /// `min` and `max` as the page writes them: durations such as `1d`,
    /// counts as numbers
    OutOfRange {
        key: String,
        min: String,
        max: String,
    },
    NotAWholeNumber {
        key: String,
    },
    NotTrueOrFalse {
        key: String,
    },
    /// With `ssh.ticket_max_ttl` set in the configuration file, the SSH
    /// session limits must be limited
    UnlimitedWhileTicketMaxTtl {
        key: String,
    },
    /// A shorter audit log retention would delete the audit log of a ticket
    /// request whose approval is in force; `min` is the shortest accepted
    AuditRetentionBelowApprovals {
        key: String,
        min: String,
    },
}

impl Refusal {
    /// The key the refusal is about
    pub fn key(&self) -> &str {
        match self {
            Self::UnknownSetting { key }
            | Self::SavedAndReset { key }
            | Self::CannotBeUnlimited { key }
            | Self::NotADuration { key }
            | Self::OutOfRange { key, .. }
            | Self::NotAWholeNumber { key }
            | Self::NotTrueOrFalse { key }
            | Self::UnlimitedWhileTicketMaxTtl { key }
            | Self::AuditRetentionBelowApprovals { key, .. } => key,
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownSetting { key } => write!(f, "unknown setting: {key}"),
            Self::SavedAndReset { key } => write!(f, "{key} is both saved and reset"),
            Self::CannotBeUnlimited { key } => write!(f, "{key} cannot be unlimited"),
            Self::NotADuration { key } => {
                write!(f, "{key}: not a duration (e.g. 30m, 12h, 7d)")
            }
            Self::OutOfRange { key, min, max } => {
                write!(f, "{key} must be between {min} and {max}")
            }
            Self::NotAWholeNumber { key } => write!(f, "{key}: not a whole number"),
            Self::NotTrueOrFalse { key } => write!(f, "{key}: not true or false"),
            Self::UnlimitedWhileTicketMaxTtl { key } => write!(
                f,
                "{key} cannot be unlimited while ssh.ticket_max_ttl is set in the configuration file"
            ),
            Self::AuditRetentionBelowApprovals { key, min } => write!(
                f,
                "{key} must be at least {min} while ticket request approvals are in force"
            ),
        }
    }
}

/// Parses `30m`, `12h`, `7d`, `1h 30m` and the like into seconds. `None`
/// when the text is not such a duration or does not fit.
pub fn parse_duration(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let mut rest = text;
    let mut total: u64 = 0;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digits == 0 {
            return None;
        }
        let number: u64 = rest[..digits].parse().ok()?;
        rest = rest[digits..].trim_start();
        let letters = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let unit = match &rest[..letters] {
            "s" | "sec" | "secs" | "second" | "seconds" => 1,
            "m" | "min" | "mins" | "minute" | "minutes" => MINUTE,
            "h" | "hr" | "hrs" | "hour" | "hours" => HOUR,
            "d" | "day" | "days" => DAY,
            "w" | "week" | "weeks" => 7 * DAY,
            _ => return None,
        };
        total = total.checked_add(number.checked_mul(unit)?)?;
        rest = rest[letters..].trim_start();
    }
    Some(total)
}

/// Seconds in the largest unit that divides them: `7d`, `12h`, `30m`, `90s`
pub fn format_seconds(seconds: u64) -> String {
    if seconds == 0 {
        return "0s".into();
    }
    for (unit, suffix) in [(DAY, "d"), (HOUR, "h"), (MINUTE, "m")] {
        if seconds.is_multiple_of(unit) {
            return format!("{}{suffix}", seconds / unit);
        }
    }
    format!("{seconds}s")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn durations_parse_and_format() {
        assert_eq!(parse_duration("30m"), Some(1800));
        assert_eq!(parse_duration(" 1h 30m "), Some(5400));
        assert_eq!(parse_duration("1h30m"), Some(5400));
        assert_eq!(parse_duration("7 days"), Some(7 * DAY));
        assert_eq!(parse_duration("2w"), Some(14 * DAY));
        assert_eq!(parse_duration(""), None);
        assert_eq!(parse_duration("30"), None);
        assert_eq!(parse_duration("m"), None);
        assert_eq!(parse_duration("1y"), None);
        assert_eq!(parse_duration("-1h"), None);
        assert_eq!(parse_duration("99999999999999999999d"), None);
        assert_eq!(format_seconds(7 * DAY), "7d");
        assert_eq!(format_seconds(5400), "90m");
        assert_eq!(format_seconds(90), "90s");
        assert_eq!(format_seconds(0), "0s");
    }

    #[test]
    fn nothing_saved_leaves_the_file_values() {
        let file = WarpgateConfigStore::default();
        let saved = SettingOverrides::parse("").unwrap();
        assert_eq!(saved, SettingOverrides::parse("{}").unwrap());
        let mut ssh = file.ssh.clone();
        let mut log = file.log.clone();
        let mut agents = file.agents.clone();
        saved.apply_ssh(&mut ssh);
        saved.apply_log(&mut log);
        saved.apply_agents(&mut agents);
        assert_eq!(ssh.session_open_timeout, file.ssh.session_open_timeout);
        assert_eq!(ssh.session_max_age, file.ssh.session_max_age);
        assert_eq!(
            ssh.shell_command_detection,
            file.ssh.shell_command_detection
        );
        assert_eq!(log.retention, file.log.retention);
        assert_eq!(log.audit_retention, file.log.audit_retention);
        assert_eq!(
            agents.credential_max_lifetime,
            file.agents.credential_max_lifetime
        );
        assert_eq!(agents.reports.retention, file.agents.reports.retention);
        assert_eq!(
            agents.reports.max_per_agent,
            file.agents.reports.max_per_agent
        );
        for setting in Setting::ALL {
            assert_eq!(saved.get(setting), None);
        }
    }

    #[test]
    fn a_saved_value_wins_and_reset_returns_to_the_file() {
        let mut file = WarpgateConfigStore::default();
        file.ssh.session_max_age = Some(Duration::from_secs(HOUR));
        file.agents.credential_max_lifetime = Some(Duration::from_secs(DAY));
        let mut saved = SettingOverrides::default();
        for (setting, value) in [
            (Setting::AgentCredentialMaxLifetime, json!(null)),
            (Setting::AgentReportRetention, json!("2d")),
            (Setting::AgentReportMaxPerAgent, json!(5)),
            (Setting::LogRetention, json!("3d")),
            (Setting::LogAuditRetention, json!("4d")),
            (Setting::SshSessionOpenTimeout, json!("30s")),
            (Setting::SshSessionMaxAge, json!(null)),
            (Setting::SshShellCommandDetection, json!(true)),
        ] {
            saved.set(setting, &value).unwrap();
            assert_eq!(saved.get(setting), Some(value));
        }
        // Survives the round trip through the stored JSON, nulls included
        let stored = serde_json::to_string(&saved).unwrap();
        let saved = SettingOverrides::parse(&stored).unwrap();

        let mut ssh = file.ssh.clone();
        let mut log = file.log.clone();
        let mut agents = file.agents.clone();
        saved.apply_ssh(&mut ssh);
        saved.apply_log(&mut log);
        saved.apply_agents(&mut agents);
        assert_eq!(ssh.session_open_timeout, Some(Duration::from_secs(30)));
        assert_eq!(ssh.session_max_age, None);
        assert!(ssh.shell_command_detection);
        assert_eq!(log.retention, Duration::from_secs(3 * DAY));
        assert_eq!(log.audit_retention, Duration::from_secs(4 * DAY));
        assert_eq!(agents.credential_max_lifetime, None);
        assert_eq!(agents.reports.retention, Duration::from_secs(2 * DAY));
        assert_eq!(agents.reports.max_per_agent, 5);

        let mut saved = saved;
        for setting in Setting::ALL {
            saved.reset(setting);
        }
        assert_eq!(saved, SettingOverrides::default());
        let mut ssh = file.ssh.clone();
        let mut agents = file.agents.clone();
        saved.apply_ssh(&mut ssh);
        saved.apply_agents(&mut agents);
        assert_eq!(ssh.session_max_age, Some(Duration::from_secs(HOUR)));
        assert_eq!(
            agents.credential_max_lifetime,
            Some(Duration::from_secs(DAY))
        );
    }

    #[test]
    fn values_outside_their_range_are_refused() {
        let mut saved = SettingOverrides::default();
        let refused = |saved: &mut SettingOverrides, s: Setting, v: Value| {
            saved.set(s, &v).unwrap_err().to_string()
        };
        assert!(
            refused(&mut saved, Setting::LogRetention, json!("1h"))
                .contains("between 1d and 3650d")
        );
        assert!(
            refused(&mut saved, Setting::LogAuditRetention, json!("3651d")).contains("between")
        );
        assert!(refused(&mut saved, Setting::LogRetention, json!(null)).contains("unlimited"));
        assert!(
            refused(&mut saved, Setting::LogRetention, json!("soon")).contains("not a duration")
        );
        assert!(
            refused(&mut saved, Setting::LogRetention, json!(86400)).contains("not a duration")
        );
        assert!(
            refused(&mut saved, Setting::AgentReportRetention, json!("23h")).contains("between")
        );
        assert!(
            refused(
                &mut saved,
                Setting::AgentCredentialMaxLifetime,
                json!("59m")
            )
            .contains("between 1h and 3650d")
        );
        assert!(
            refused(&mut saved, Setting::SshSessionOpenTimeout, json!("9s"))
                .contains("between 10s and 1d")
        );
        assert!(
            refused(&mut saved, Setting::SshSessionOpenTimeout, json!("25h")).contains("between")
        );
        assert!(
            refused(&mut saved, Setting::SshSessionMaxAge, json!("59s"))
                .contains("between 1m and 30d")
        );
        assert!(refused(&mut saved, Setting::SshSessionMaxAge, json!("31d")).contains("between"));
        assert!(
            refused(&mut saved, Setting::AgentReportMaxPerAgent, json!(0))
                .contains("between 1 and 1000000")
        );
        assert!(
            refused(
                &mut saved,
                Setting::AgentReportMaxPerAgent,
                json!(1_000_001)
            )
            .contains("between")
        );
        assert!(
            refused(&mut saved, Setting::AgentReportMaxPerAgent, json!("5"))
                .contains("not a whole number")
        );
        assert!(
            refused(&mut saved, Setting::SshShellCommandDetection, json!("yes"))
                .contains("not true or false")
        );
        // Nothing refused was saved
        assert_eq!(saved, SettingOverrides::default());
        // The bounds themselves are accepted
        saved.set(Setting::LogRetention, &json!("1d")).unwrap();
        saved.set(Setting::LogRetention, &json!("3650d")).unwrap();
        saved
            .set(Setting::SshSessionOpenTimeout, &json!("10s"))
            .unwrap();
        saved
            .set(Setting::AgentReportMaxPerAgent, &json!(1_000_000))
            .unwrap();
    }

    #[test]
    fn unlimited_ssh_limits_are_refused_while_ticket_max_ttl_is_set() {
        let mut file = WarpgateConfigStore::default();
        let mut saved = SettingOverrides::default();
        saved.set(Setting::SshSessionMaxAge, &json!(null)).unwrap();
        assert!(saved.check_against(&file).is_ok());
        file.ssh.ticket_max_ttl = Some(Duration::from_secs(300));
        let refused = saved.check_against(&file).unwrap_err().to_string();
        assert!(refused.contains("ssh.session_max_age"), "{refused}");
        assert!(refused.contains("ssh.ticket_max_ttl"), "{refused}");

        let mut saved = SettingOverrides::default();
        saved
            .set(Setting::SshSessionOpenTimeout, &json!(null))
            .unwrap();
        assert!(
            saved
                .check_against(&file)
                .unwrap_err()
                .to_string()
                .contains("ssh.session_open_timeout")
        );
        // Limited values are fine
        saved
            .set(Setting::SshSessionOpenTimeout, &json!("3m"))
            .unwrap();
        saved.set(Setting::SshSessionMaxAge, &json!("30m")).unwrap();
        assert!(saved.check_against(&file).is_ok());
    }

    #[test]
    fn every_setting_has_a_key_a_file_value_and_a_round_trip() {
        let file = WarpgateConfigStore::default();
        for setting in Setting::ALL {
            assert_eq!(Setting::from_key(setting.key()), Some(setting));
            // The file's default is itself an acceptable value
            let mut saved = SettingOverrides::default();
            let value = setting.file_value(&file);
            saved.set(setting, &value).unwrap();
            assert_eq!(saved.get(setting), Some(value));
        }
        assert_eq!(Setting::from_key("log.send_to"), None);
    }
}
