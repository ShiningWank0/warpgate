use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::{ListenEndpoint, Secret};

pub const fn _default_true() -> bool {
    true
}

pub const fn _default_false() -> bool {
    false
}

pub const fn _default_ssh_port() -> u16 {
    22
}

pub const fn _default_mysql_port() -> u16 {
    3306
}

pub const fn _default_postgres_port() -> u16 {
    5432
}

pub const fn _default_vnc_port() -> u16 {
    5900
}

pub const fn _default_rdp_port() -> u16 {
    3389
}

#[inline]
pub fn _default_username() -> String {
    "root".to_owned()
}

#[inline]
pub const fn _default_empty_string() -> String {
    String::new()
}

#[inline]
pub fn _default_recordings_path() -> String {
    "./data/recordings".to_owned()
}

#[inline]
pub fn _default_database_url() -> Secret<String> {
    Secret::new("sqlite:data/db".to_owned())
}

#[inline]
pub fn _default_http_listen() -> ListenEndpoint {
    ListenEndpoint::from(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 8888))
}

#[inline]
pub fn _default_mysql_listen() -> ListenEndpoint {
    ListenEndpoint::from(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 33306))
}

#[inline]
pub fn _default_mysql_advertised_version() -> String {
    // Has to be >= 8.0.3 to stop Connector/J from probing
    // query cache variables that no longer exist (#947)
    "8.0.3-Warpgate".into()
}

#[inline]
pub fn _default_postgres_listen() -> ListenEndpoint {
    ListenEndpoint::from(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 55432))
}

#[inline]
pub fn _default_kubernetes_listen() -> ListenEndpoint {
    ListenEndpoint::from(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 8443))
}

#[inline]
pub fn _default_vnc_listen() -> ListenEndpoint {
    ListenEndpoint::from(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 5900))
}

#[inline]
pub fn _default_rdp_listen() -> ListenEndpoint {
    ListenEndpoint::from(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 3389))
}

#[inline]
pub const fn _default_retention() -> Duration {
    Duration::from_hours(168)
}

#[inline]
pub const fn _default_audit_retention() -> Duration {
    Duration::from_hours(8760)
}

#[inline]
pub const fn _default_session_max_age() -> Duration {
    Duration::from_mins(30)
}

#[inline]
pub const fn _default_cookie_max_age() -> Duration {
    Duration::from_hours(24)
}

#[inline]
pub const fn _default_empty_vec<T>() -> Vec<T> {
    vec![]
}

pub fn _default_ssh_listen() -> ListenEndpoint {
    ListenEndpoint::from(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 2222))
}

pub const fn _default_ssh_inactivity_timeout() -> Duration {
    Duration::from_mins(5)
}

pub const fn _default_ssh_target_handshake_timeout() -> Duration {
    Duration::from_secs(30)
}

#[inline]
pub fn _default_ssh_ca_mount() -> String {
    "ssh".to_owned()
}

#[allow(clippy::unnecessary_wraps)]
pub fn _default_postgres_idle_timeout_str() -> Option<String> {
    Some("10m".to_string())
}

/// 365 days
#[inline]
pub const fn _default_agent_report_retention() -> Duration {
    Duration::from_secs(365 * 24 * 60 * 60)
}

pub const fn _default_agent_report_max_per_agent() -> u64 {
    10_000
}

pub const fn _default_chat_approval_max_duration() -> Duration {
    Duration::from_secs(60 * 60)
}

/// Audit events posted to Slack's alerts channel by default: the same as for
/// Discord
pub fn _default_slack_alert_events() -> Vec<String> {
    _default_discord_alert_events()
}

/// Audit events posted to Discord's alerts channel by default: refusals that
/// point at a misbehaving agent or a policy being probed. Refused chat button
/// presses are not among them; they are audited, and alert only when an
/// administrator lists them.
pub fn _default_discord_alert_events() -> Vec<String> {
    [
        "SshChannelDenied1",
        "AgentRequestRefused1",
        "AgentCredentialSourceRejected1",
        "AgentCredentialExpired1",
    ]
    .map(String::from)
    .to_vec()
}
