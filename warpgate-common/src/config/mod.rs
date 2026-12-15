mod defaults;
mod specific_target;
mod target;
mod warnings;

use std::ops::Deref;
use std::path::PathBuf;
use std::time::Duration;

use defaults::{
    _default_agent_report_max_per_agent, _default_agent_report_retention, _default_audit_retention,
    _default_chat_approval_max_duration, _default_cookie_max_age, _default_database_url,
    _default_discord_alert_events, _default_false, _default_http_listen,
    _default_kubernetes_listen, _default_mysql_advertised_version, _default_mysql_listen,
    _default_postgres_listen, _default_rdp_listen, _default_recordings_path, _default_retention,
    _default_session_max_age, _default_slack_alert_events, _default_ssh_inactivity_timeout,
    _default_ssh_listen, _default_ssh_target_handshake_timeout, _default_vnc_listen,
};
use poem::http::uri::Authority;
use poem_openapi::{Enum, Object, Union};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
pub use specific_target::*;
pub use target::*;
use uuid::Uuid;
pub use warnings::{clear_config_warnings, emit_config_warning, emit_runtime_warning, warnings};
use warpgate_sso::SsoProviderConfig;
use warpgate_tls::IntoTlsCertificateRelativePaths;

use crate::auth::{CredentialKind, DisabledEntryPoints, EntryPoint};
use crate::helpers::hash::hash_password;
use crate::helpers::ipnet::WarpgateIpNet;
use crate::helpers::otp::OtpSecretKey;
use crate::{GlobalParams, ListenEndpoint, ProviderId, RoleId, Secret, UserId};

#[derive(Debug, Clone, PartialEq, Eq, Union)]
#[oai(discriminator_name = "kind", one_of)]
pub enum UserAuthCredential {
    Password(UserPasswordCredential),
    PublicKey(UserPublicKeyCredential),
    Certificate(UserCertificateCredential),
    Totp(UserTotpCredential),
    Sso(UserSsoCredential),
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserPasswordCredential {
    pub hash: Secret<String>,
}

impl UserPasswordCredential {
    pub fn from_password(password: &Secret<String>) -> Self {
        Self {
            hash: Secret::new(hash_password(password.expose_secret())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserPublicKeyCredential {
    pub key: Secret<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserCertificateCredential {
    pub certificate_pem: Secret<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserTotpCredential {
    pub key: OtpSecretKey,
}
#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserSsoCredential {
    pub provider: Option<String>,
    pub email: Option<String>,
    /// The IdP's `sub` claim, matched when the provider has `match_by: subject`
    pub subject: Option<String>,
}

impl UserAuthCredential {
    pub const fn kind(&self) -> CredentialKind {
        match self {
            Self::Password(_) => CredentialKind::Password,
            Self::PublicKey(_) => CredentialKind::PublicKey,
            Self::Certificate(_) => CredentialKind::Certificate,
            Self::Totp(_) => CredentialKind::Totp,
            Self::Sso(_) => CredentialKind::Sso,
        }
    }
}

/// Coerce [] to None
#[allow(clippy::ref_option)] // serde's skip_serializing_if signature
fn credential_entry_is_unset(entry: &Option<Vec<CredentialKind>>) -> bool {
    entry.as_ref().is_none_or(Vec::is_empty)
}

#[derive(Debug, Deserialize, Serialize, Clone, Object, Default)]
pub struct UserRequireCredentialsPolicy {
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub http: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub kubernetes: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub ssh: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub mysql: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub postgres: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub vnc: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub rdp: Option<Vec<CredentialKind>>,
    /// Entry points this user may not use at all: no credential, ticket or
    /// API token lets them in there. Empty unless an administrator chose it
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[oai(default)]
    pub disabled: Vec<PolicyEntryPoint>,
}

/// An entry point named in a user's credential policy, spelled as the policy's
/// per-protocol fields are
#[derive(
    Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Enum,
)]
#[serde(rename_all = "lowercase")]
#[oai(rename_all = "lowercase")]
pub enum PolicyEntryPoint {
    Http,
    Kubernetes,
    Ssh,
    Mysql,
    Postgres,
    Vnc,
    Rdp,
}

impl PolicyEntryPoint {
    pub const fn entry_point(self) -> EntryPoint {
        match self {
            Self::Http => EntryPoint::Http,
            Self::Kubernetes => EntryPoint::Kubernetes,
            Self::Ssh => EntryPoint::Ssh,
            Self::Mysql => EntryPoint::MySql,
            Self::Postgres => EntryPoint::Postgres,
            Self::Vnc => EntryPoint::Vnc,
            Self::Rdp => EntryPoint::Rdp,
        }
    }
}

impl UserRequireCredentialsPolicy {
    #[must_use]
    pub fn disabled_entry_points(&self) -> DisabledEntryPoints {
        self.disabled
            .iter()
            .fold(DisabledEntryPoints::NONE, |set, entry| {
                set.with(entry.entry_point())
            })
    }

    /// Whether this policy disables `protocol` for its user.
    #[must_use]
    pub fn disables(&self, protocol: crate::Protocol) -> bool {
        self.disabled_entry_points()
            .contains(crate::auth::entry_point(protocol))
    }

    #[must_use]
    pub fn upgrade_to_otp(&self, with_existing_credentials: &[UserAuthCredential]) -> Self {
        let mut copy = self.clone();

        if let Some(policy) = &mut copy.http
            && !policy.is_empty()
        {
            if !policy.contains(&CredentialKind::Totp) {
                policy.push(CredentialKind::Totp);
            }
        } else {
            // Upgrade to OTP only if there is a password credential
            let mut kinds = vec![];
            if with_existing_credentials
                .iter()
                .any(|c| c.kind() == CredentialKind::Password)
            {
                kinds.push(CredentialKind::Password);
            }
            if !kinds.is_empty() {
                kinds.push(CredentialKind::Totp);
                copy.http = Some(kinds);
            }
        }

        if let Some(policy) = &mut copy.ssh
            && !policy.is_empty()
        {
            if !policy.contains(&CredentialKind::Totp) {
                policy.push(CredentialKind::Totp);
            }
        } else {
            // Upgrade to OTP only if there is a password or public key credential
            let has_password = with_existing_credentials
                .iter()
                .any(|c| c.kind() == CredentialKind::Password);
            let has_pubkey = with_existing_credentials
                .iter()
                .any(|c| c.kind() == CredentialKind::PublicKey);
            let mut kinds = vec![];
            if has_password {
                kinds.push(CredentialKind::Password);
            } else if has_pubkey {
                kinds.push(CredentialKind::PublicKey);
            }
            if !kinds.is_empty() {
                kinds.push(CredentialKind::Totp);
                copy.ssh = Some(kinds);
            }
        }
        copy
    }
}

#[derive(Debug, Clone, Object)]
pub struct User {
    pub id: UserId,
    pub username: String,
    pub description: String,
    pub credential_policy: Option<UserRequireCredentialsPolicy>,
    pub rate_limit_bytes_per_second: Option<i64>,
    pub ldap_server_id: Option<Uuid>,
    pub allowed_ip_ranges: Option<Vec<WarpgateIpNet>>,
    /// A non-human identity: authenticates only with an agent credential to the
    /// agent API and with activated tickets to targets.
    pub is_agent: bool,
    /// An administrator disabled the whole account: it is refused at every
    /// entry point, by every method. Nothing else about it changes.
    pub disabled: bool,
}

#[derive(Debug, Clone, Object)]
pub struct UserDetails {
    pub inner: User,
    pub credentials: Vec<UserAuthCredential>,
    pub roles: Vec<String>,
}

impl Deref for UserDetails {
    type Target = User;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Object)]
pub struct Role {
    pub id: RoleId,
    pub name: String,
    pub description: String,
    pub is_default: bool,
    pub provider: Option<ProviderId>,
    /// Any command may run on the role's targets; otherwise only the
    /// registered commands assigned to the role
    pub any_command: bool,
    /// Secrets in the output of the role's sessions are not masked
    pub secrets_unmasked: bool,
    /// Requests for the role are marked heavy in chat posts
    pub heavy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct AdminRole {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub builtin: bool,

    pub targets_create: bool,
    pub targets_edit: bool,
    pub targets_delete: bool,

    pub users_create: bool,
    pub users_edit: bool,
    pub users_delete: bool,

    pub access_roles_create: bool,
    pub access_roles_edit: bool,
    pub access_roles_delete: bool,
    pub access_roles_assign: bool,

    pub sessions_view: bool,
    pub sessions_terminate: bool,
    pub approve_sessions: bool,

    pub recordings_view: bool,

    /// No effect: tickets for a target are no longer issued. Kept so that
    /// stored roles and clients keep their shape
    pub tickets_create: bool,
    pub tickets_delete: bool,

    pub config_edit: bool,

    pub admin_roles_manage: bool,

    pub ticket_requests_manage: bool,

    pub gitops_manage: bool,

    pub ssh_keys_create: bool,
    pub ssh_keys_edit: bool,
    pub ssh_keys_delete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema, strum::EnumIter)]
#[serde(rename_all = "snake_case")]
pub enum AdminPermission {
    TargetsCreate,
    TargetsEdit,
    TargetsDelete,
    UsersCreate,
    UsersEdit,
    UsersDelete,
    AccessRolesCreate,
    AccessRolesEdit,
    AccessRolesDelete,
    AccessRolesAssign,
    SessionsView,
    SessionsTerminate,
    ApproveSessions,
    RecordingsView,
    /// No effect: tickets for a target are no longer issued
    TicketsCreate,
    TicketsDelete,
    ConfigEdit,
    AdminRolesManage,
    TicketRequestsManage,
    GitopsManage,
    SshKeysCreate,
    SshKeysEdit,
    SshKeysDelete,
}

impl AdminRole {
    pub const fn has_permission(&self, perm: AdminPermission) -> bool {
        match perm {
            AdminPermission::TargetsCreate => self.targets_create,
            AdminPermission::TargetsEdit => self.targets_edit,
            AdminPermission::TargetsDelete => self.targets_delete,
            AdminPermission::UsersCreate => self.users_create,
            AdminPermission::UsersEdit => self.users_edit,
            AdminPermission::UsersDelete => self.users_delete,
            AdminPermission::AccessRolesCreate => self.access_roles_create,
            AdminPermission::AccessRolesEdit => self.access_roles_edit,
            AdminPermission::AccessRolesDelete => self.access_roles_delete,
            AdminPermission::AccessRolesAssign => self.access_roles_assign,
            AdminPermission::SessionsView => self.sessions_view,
            AdminPermission::SessionsTerminate => self.sessions_terminate,
            AdminPermission::ApproveSessions => self.approve_sessions,
            AdminPermission::RecordingsView => self.recordings_view,
            AdminPermission::TicketsCreate => self.tickets_create,
            AdminPermission::TicketsDelete => self.tickets_delete,
            AdminPermission::ConfigEdit => self.config_edit,
            AdminPermission::AdminRolesManage => self.admin_roles_manage,
            AdminPermission::TicketRequestsManage => self.ticket_requests_manage,
            AdminPermission::GitopsManage => self.gitops_manage,
            AdminPermission::SshKeysCreate => self.ssh_keys_create,
            AdminPermission::SshKeysEdit => self.ssh_keys_edit,
            AdminPermission::SshKeysDelete => self.ssh_keys_delete,
        }
    }
}

use strum::IntoEnumIterator;

impl AdminPermission {
    /// The bit this permission occupies in an [`AdminPermissionSet`].
    const fn bit(self) -> u32 {
        1 << self as u32
    }
}

/// The set of admin permissions a principal holds, folded from their assigned roles once so
/// every consumer — the endpoint gate, the "is this an admin?" checks, and the UI
/// serialization — reads one value instead of re-deriving the model three different ways.
///
/// An administrator is a principal holding at least one permission: a role that grants nothing
/// confers no admin standing (there is no such thing as a permissionless admin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminPermissionSet(u32);

impl AdminPermissionSet {
    /// No permissions — the principal is not an administrator.
    #[must_use]
    pub const fn none() -> Self {
        Self(0)
    }

    /// Every permission, e.g. for an admin token.
    #[must_use]
    pub fn all() -> Self {
        Self(AdminPermission::iter().fold(0, |bits, perm| bits | perm.bit()))
    }

    /// The union of the permissions granted by `roles`.
    #[must_use]
    pub fn from_roles(roles: impl IntoIterator<Item = AdminRole>) -> Self {
        let mut bits = 0;
        for role in roles {
            for perm in AdminPermission::iter() {
                if role.has_permission(perm) {
                    bits |= perm.bit();
                }
            }
        }
        Self(bits)
    }

    #[must_use]
    pub const fn contains(self, perm: AdminPermission) -> bool {
        self.0 & perm.bit() != 0
    }

    /// Every permission in `other` is also in `self`.
    #[must_use]
    pub const fn is_superset_of(self, other: Self) -> bool {
        other.0 & !self.0 == 0
    }

    /// Holding any permission at all makes the principal an administrator.
    #[must_use]
    pub const fn is_admin(self) -> bool {
        self.0 != 0
    }
}

#[cfg(test)]
mod admin_permission_set_tests {
    use uuid::Uuid;

    use super::{AdminPermission, AdminPermissionSet, AdminRole};

    fn empty_role() -> AdminRole {
        AdminRole {
            id: Uuid::nil(),
            name: String::new(),
            description: String::new(),
            builtin: false,
            targets_create: false,
            targets_edit: false,
            targets_delete: false,
            users_create: false,
            users_edit: false,
            users_delete: false,
            access_roles_create: false,
            access_roles_edit: false,
            access_roles_delete: false,
            access_roles_assign: false,
            sessions_view: false,
            sessions_terminate: false,
            approve_sessions: false,
            recordings_view: false,
            tickets_create: false,
            tickets_delete: false,
            config_edit: false,
            admin_roles_manage: false,
            ticket_requests_manage: false,
            gitops_manage: false,
            ssh_keys_create: false,
            ssh_keys_edit: false,
            ssh_keys_delete: false,
        }
    }

    #[test]
    fn empty_is_not_admin() {
        let set = AdminPermissionSet::from_roles([]);
        assert_eq!(set, AdminPermissionSet::none());
        assert!(!set.is_admin());
        assert!(!set.contains(AdminPermission::ConfigEdit));
    }

    #[test]
    fn unions_roles_and_reports_admin() {
        let mut a = empty_role();
        a.targets_create = true;
        let mut b = empty_role();
        b.config_edit = true;
        let set = AdminPermissionSet::from_roles([a, b]);
        assert!(set.is_admin());
        assert!(set.contains(AdminPermission::TargetsCreate));
        assert!(set.contains(AdminPermission::ConfigEdit));
        assert!(!set.contains(AdminPermission::UsersDelete));
    }

    #[test]
    fn superset_requires_every_permission() {
        let mut narrow = empty_role();
        narrow.users_edit = true;
        let mut broad = narrow.clone();
        broad.config_edit = true;
        let narrow = AdminPermissionSet::from_roles([narrow]);
        let broad = AdminPermissionSet::from_roles([broad]);
        assert!(broad.is_superset_of(narrow));
        assert!(!narrow.is_superset_of(broad));
        assert!(narrow.is_superset_of(narrow));
        assert!(narrow.is_superset_of(AdminPermissionSet::none()));
    }

    #[test]
    fn role_granting_nothing_is_not_admin() {
        let set = AdminPermissionSet::from_roles([empty_role()]);
        assert!(!set.is_admin());
        assert_eq!(set, AdminPermissionSet::none());
    }
}

#[derive(
    Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq, Copy, JsonSchema, clap::ValueEnum,
)]
pub enum SshHostKeyVerificationMode {
    #[serde(rename = "prompt")]
    #[default]
    Prompt,
    #[serde(rename = "auto_accept")]
    AutoAccept,
    #[serde(rename = "auto_reject")]
    AutoReject,
    #[serde(rename = "ignore")]
    Ignore,
}

#[derive(
    Debug, Deserialize, Serialize, Clone, Copy, Default, PartialEq, Eq, JsonSchema, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct SshConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_ssh_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    /// Legacy directory for the SSH host keys (`host-ed25519`, `host-rsa`).
    /// If set, key files are re-imported into the database, after which the option can be removed from the config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<String>,

    /// Only seeds the `ssh_host_key_verification` parameter when the database
    /// row is first created; the admin UI owns the setting afterwards.
    #[serde(default)]
    pub host_key_verification: SshHostKeyVerificationMode,

    #[serde(default = "_default_ssh_inactivity_timeout", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub inactivity_timeout: Duration,

    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub keepalive_interval: Option<Duration>,

    /// Maximum time from accepting an SSH client until target authentication completes.
    /// Can be saved over in the admin interface (Config → SSH).
    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub session_open_timeout: Option<Duration>,

    /// Maximum lifetime after target authentication, including while the connection is active.
    /// Can be saved over in the admin interface (Config → SSH).
    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub session_max_age: Option<Duration>,

    /// Accept only native SSH tickets with one remaining use and at most this issuance lifetime.
    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub ticket_max_ttl: Option<Duration>,

    /// Deadline for a target to accept the connection and complete key exchange.
    /// Covers the TCP connect (or the direct-tcpip hop through a jump host) and the
    /// SSH handshake, but not authentication. Set to `0s` to wait forever.
    #[serde(
        default = "_default_ssh_target_handshake_timeout",
        with = "humantime_serde"
    )]
    #[schemars(with = "String")]
    pub target_handshake_timeout: Duration,

    /// Infer shell commands from the terminal stream of PTY channels and log
    /// them as `SshShellCommandObserved1`. Off by default. When off, no
    /// terminal emulator is created for command detection. Applies to SSH and
    /// web SSH sessions. Can be saved over in the admin interface
    /// (Config → SSH).
    #[serde(default)]
    pub shell_command_detection: bool,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_ssh_listen(),
            proxy_protocol: false,
            keys: None,
            host_key_verification: <_>::default(),
            external_port: None,
            external_host: None,
            inactivity_timeout: _default_ssh_inactivity_timeout(),
            keepalive_interval: None,
            session_open_timeout: None,
            session_max_age: None,
            ticket_max_ttl: None,
            target_handshake_timeout: _default_ssh_target_handshake_timeout(),
            shell_command_detection: false,
        }
    }
}

impl SshConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }

    pub fn keys_path(&self, params: &GlobalParams) -> PathBuf {
        params
            .paths_relative_to()
            .join(self.keys.as_deref().unwrap_or("./data/keys"))
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct SniCertificateConfig {
    pub certificate: String,
    pub key: String,
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct HttpConfig {
    #[serde(default = "_default_http_listen")]
    pub listen: ListenEndpoint,

    /// A separate listener for HTTP targets not bound to a host name, e.g.
    /// `0.0.0.0:8889`. Another port is another origin, so target pages can't
    /// script Warpgate's own pages. It uses the certificates of `listen` and
    /// serves no Warpgate pages: sign-in happens on `listen`, which then
    /// forwards such targets here. Browsers reach it on the same host name
    /// and this port. Unset: these targets are served on `listen`. Adding it
    /// takes a restart.
    #[serde(default)]
    pub target_listen: Option<ListenEndpoint>,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    /// Other cluster nodes connect directly and are exempt
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    #[serde(default)]
    pub trust_x_forwarded_headers: bool,

    #[serde(default = "_default_session_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub session_max_age: Duration,

    #[serde(default = "_default_cookie_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub cookie_max_age: Duration,

    #[serde(default)]
    pub sni_certificates: Vec<SniCertificateConfig>,

    /// API endpoints allowed when using token auth. Each item is a "<METHOD> <path>".
    /// `<METHOD>` may be `*`. In `<path>`, `*` matches one segment and `**` any number.
    #[serde(default)]
    pub user_api_token_allowed_endpoints: Option<Vec<String>>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            listen: _default_http_listen(),
            target_listen: None,
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            trust_x_forwarded_headers: false,
            session_max_age: _default_session_max_age(),
            cookie_max_age: _default_cookie_max_age(),
            sni_certificates: vec![],
            user_api_token_allowed_endpoints: None,
        }
    }
}

impl HttpConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

impl IntoTlsCertificateRelativePaths for HttpConfig {
    fn certificate_path(&self) -> PathBuf {
        self.certificate.as_str().into()
    }

    fn key_path(&self) -> PathBuf {
        self.key.as_str().into()
    }
}

impl IntoTlsCertificateRelativePaths for SniCertificateConfig {
    fn certificate_path(&self) -> PathBuf {
        self.certificate.as_str().into()
    }

    fn key_path(&self) -> PathBuf {
        self.key.as_str().into()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct MySqlConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_mysql_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    /// The server version advertised to clients during the handshake.
    /// We can't auto-match the target's version since the target is only known
    /// after the handshake, but clients use it to pick a protocol dialect.
    #[serde(default = "_default_mysql_advertised_version")]
    pub advertised_version: String,
}

impl Default for MySqlConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_mysql_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            advertised_version: _default_mysql_advertised_version(),
        }
    }
}

impl MySqlConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct KubernetesConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_kubernetes_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    #[serde(default = "_default_session_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub session_max_age: Duration,
}

impl Default for KubernetesConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_kubernetes_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            session_max_age: _default_session_max_age(),
        }
    }
}

impl KubernetesConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct PostgresConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_postgres_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,
}

impl Default for PostgresConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_postgres_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
        }
    }
}

impl PostgresConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct VncConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_vnc_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    /// Enable Apple-DH (ARD / type 30) auth. It does not support TLS unlike VeNCrypt
    #[serde(default = "_default_false")]
    pub enable_ard_auth: bool,
}

impl Default for VncConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_vnc_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            enable_ard_auth: false,
        }
    }
}

impl VncConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct RdpConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_rdp_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,
}

impl Default for RdpConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_rdp_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
        }
    }
}

impl RdpConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct RecordingsConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_recordings_path")]
    pub path: String,
}

impl Default for RecordingsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            path: _default_recordings_path(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct LogConfig {
    /// How long logs other than the audit log, ended sessions and their
    /// recordings are kept. Can be saved over in the admin interface
    /// (Config → Recordings).
    #[serde(default = "_default_retention", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub retention: Duration,

    /// How long the audit log is kept. Can be saved over in the admin
    /// interface (Config → Recordings).
    #[serde(default = "_default_audit_retention", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub audit_retention: Duration,

    #[serde(default)]
    pub send_to: Option<String>,

    #[serde(default)]
    pub format: LogFormat,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            retention: _default_retention(),
            audit_retention: _default_audit_retention(),
            send_to: None,
            format: LogFormat::default(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct WarpgateConfigStore {
    #[serde(default)]
    pub sso_providers: Vec<SsoProviderConfig>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recordings: Option<RecordingsConfig>,

    #[serde(default)]
    pub external_host: Option<String>,

    /// For SQLite, `sqlite:<directory>`: the database is
    /// `<directory>/db.sqlite3`, relative to the config file's directory.
    /// As in any URL, write `%`, `?` and `#` in the path as `%25`, `%3F` and
    /// `%23`.
    #[serde(default = "_default_database_url")]
    #[schemars(with = "String")]
    pub database_url: Secret<String>,

    #[serde(default)]
    pub ssh: SshConfig,

    #[serde(default)]
    pub http: HttpConfig,

    #[serde(default)]
    pub kubernetes: KubernetesConfig,

    #[serde(default)]
    pub mysql: MySqlConfig,

    #[serde(default)]
    pub postgres: PostgresConfig,

    #[serde(default)]
    pub vnc: VncConfig,

    #[serde(default)]
    pub rdp: RdpConfig,

    #[serde(default)]
    pub log: LogConfig,

    #[serde(default)]
    pub agents: AgentsConfig,

    #[serde(default)]
    pub discord: DiscordConfig,

    #[serde(default)]
    pub slack: SlackConfig,
}

/// Limits for agent accounts (non-human identities).
/// `credential_max_lifetime` and `reports.*` here are defaults: an
/// administrator with the instance settings permission can save other
/// values in the admin interface (Config → Agents), which then win over
/// the file.
#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema, Default)]
pub struct AgentsConfig {
    /// Longest lifetime an administrator may give an agent credential. Unset
    /// (the default): no cap, and a credential may be issued without an
    /// expiry; revoke it to end it. Set: every credential needs an expiry
    /// within this.
    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub credential_max_lifetime: Option<Duration>,

    #[serde(default)]
    pub reports: AgentReportsConfig,
}

/// The Discord integration: a bot inside Warpgate that connects out to
/// Discord's Gateway to post notifications and receive button presses.
/// With `posts.login_approvals` it also posts logins waiting for their
/// browser approval, which linked administrators approve or reject with
/// buttons. Warpgate opens no inbound endpoint for Discord. Off by default.
///
/// The bot token never goes in this file: it comes from the
/// `WARPGATE_DISCORD_BOT_TOKEN` environment variable, or from a
/// `secret://` reference to a configured secret backend in `bot_token`.
#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiscordConfig {
    #[serde(default)]
    pub enabled: bool,

    /// A `secret://backend/mount/path#field` reference to the bot token.
    /// Without it the token is read from `WARPGATE_DISCORD_BOT_TOKEN`.
    #[serde(default)]
    pub bot_token: Option<String>,

    /// Base URL of the Warpgate admin interface used in links, such as
    /// `https://gateway.example.net/@warpgate/admin`. Defaults to one built
    /// from `external_host`.
    #[serde(default)]
    pub admin_url: Option<String>,

    /// An HTTP proxy, such as `http://127.0.0.1:3128`, through which every
    /// connection to Discord (REST API and Gateway) is opened with CONNECT.
    /// When set there is no direct connection, also not when the proxy fails.
    /// When unset Warpgate connects directly; proxy environment variables are
    /// never used.
    #[serde(default)]
    pub proxy: Option<String>,

    /// Channel IDs (numeric) per kind of post. `approvals` is required
    /// while the integration is enabled.
    #[serde(default)]
    pub channels: DiscordChannels,

    /// Which kinds besides approvals are posted (see [`ChatPosts`]).
    #[serde(default)]
    pub posts: ChatPosts,

    #[serde(default)]
    pub chat_approval: ChatApprovalConfig,

    /// Audit event types posted to the alerts channel.
    #[serde(default = "_default_discord_alert_events")]
    pub alert_events: Vec<String>,

    /// Open a thread under each request and report message and keep what
    /// people write there in Warpgate. Needs the privileged Message Content
    /// intent enabled for the bot in the Discord developer portal.
    #[serde(default)]
    pub record_thread_comments: bool,

    /// Language of what the bot shows in Discord: messages, button labels
    /// and replies to button presses. Records and logs stay in English.
    #[serde(default)]
    pub language: ChatLanguage,
}

impl Default for DiscordConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token: None,
            admin_url: None,
            proxy: None,
            channels: <_>::default(),
            posts: <_>::default(),
            chat_approval: <_>::default(),
            alert_events: _default_discord_alert_events(),
            record_thread_comments: false,
            language: ChatLanguage::default(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiscordChannels {
    /// Ticket requests and their decisions. Required while the integration
    /// is enabled.
    #[serde(default)]
    pub approvals: Option<String>,
    /// Security alerts: attempts Warpgate refused (see `alert_events`).
    #[serde(default)]
    pub alerts: Option<String>,
    /// Agent reports of kind `periodic_check`.
    #[serde(default)]
    pub periodic_checks: Option<String>,
    /// Agent reports of kind `vulnerability`.
    #[serde(default)]
    pub vulnerabilities: Option<String>,
    /// Agent reports of kind `work_log`.
    #[serde(default)]
    pub work_logs: Option<String>,
    /// Logins waiting for their browser approval (see
    /// `ChatPosts::login_approvals`). May be the approvals channel.
    #[serde(default)]
    pub login_approvals: Option<String>,
}

/// Which kinds of post a chat integration sends besides ticket requests
/// (which are always posted while the integration is enabled). Each switch
/// left unset is on exactly when the kind's channel is set, so a
/// configuration written before these switches existed keeps behaving the
/// same. A switch set to `true` needs the kind's channel. A kind switched on
/// posts what happens from then on, never what happened while it was off.
#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChatPosts {
    /// Security alerts: the audit events listed in `alert_events`. Each
    /// reports an attempt Warpgate refused, never access it allowed.
    #[serde(default)]
    pub alerts: Option<bool>,
    /// Agent reports of kind `periodic_check` (title and link, never the body).
    #[serde(default)]
    pub periodic_checks: Option<bool>,
    /// Agent reports of kind `vulnerability` (title and link, never the body).
    #[serde(default)]
    pub vulnerabilities: Option<bool>,
    /// Agent reports of kind `work_log` (title and link, never the body).
    #[serde(default)]
    pub work_logs: Option<bool>,
    /// Logins waiting for their browser approval (SSH and other protocols),
    /// posted with the security key and Approve/Reject buttons once nothing
    /// else is left to give. Unlike the other kinds, it is on only when set
    /// to `true` (a channel alone does not switch it on), and it then needs
    /// `channels.login_approvals`.
    #[serde(default)]
    pub login_approvals: Option<bool>,
}

impl ChatPosts {
    /// Whether a kind is posted: its switch, or when the switch is unset,
    /// whether the kind has a channel.
    pub fn on(switch: Option<bool>, channel: Option<&String>) -> bool {
        switch.unwrap_or(channel.is_some())
    }
}

/// No longer used: every pending ticket request can be approved or denied
/// with the chat buttons, by a linked person who may decide requests.
/// Kept so that existing configuration files still load; both settings are
/// ignored.
#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChatApprovalConfig {
    /// Ignored.
    #[serde(default)]
    pub targets: Vec<String>,

    #[serde(
        default = "_default_chat_approval_max_duration",
        with = "humantime_serde"
    )]
    #[schemars(with = "String")]
    pub max_duration: Duration,
}

impl Default for ChatApprovalConfig {
    fn default() -> Self {
        Self {
            targets: vec![],
            max_duration: _default_chat_approval_max_duration(),
        }
    }
}

/// The Slack integration: a Slack app inside Warpgate that connects out to
/// Slack over Socket Mode to post ticket requests to one channel and receive
/// Approve/Deny button presses there. It can also post security alerts and
/// agent report notices to channels of their own; those posts are output
/// only. With `posts.login_approvals` it also posts logins waiting for their
/// browser approval, which linked administrators approve or reject with
/// buttons. Warpgate opens no inbound endpoint for Slack. Off by default.
///
/// The tokens never go in this file: they come from the
/// `WARPGATE_SLACK_BOT_TOKEN` (`xoxb-`) and `WARPGATE_SLACK_APP_TOKEN`
/// (`xapp-`) environment variables, or from `secret://` references to a
/// configured secret backend in `bot_token` and `app_token`.
#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SlackConfig {
    #[serde(default)]
    pub enabled: bool,

    /// A `secret://backend/mount/path#field` reference to the bot token
    /// (`xoxb-`). Without it the token is read from `WARPGATE_SLACK_BOT_TOKEN`.
    #[serde(default)]
    pub bot_token: Option<String>,

    /// A `secret://backend/mount/path#field` reference to the app-level token
    /// (`xapp-`). Without it the token is read from `WARPGATE_SLACK_APP_TOKEN`.
    #[serde(default)]
    pub app_token: Option<String>,

    /// The Slack workspace (team) ID, such as `T0123ABCD`. Button presses
    /// from any other workspace are refused.
    #[serde(default)]
    pub team_id: Option<String>,

    /// Base URL of the Warpgate admin interface used in links, such as
    /// `https://gateway.example.net/@warpgate/admin`. Defaults to one built
    /// from `external_host`.
    #[serde(default)]
    pub admin_url: Option<String>,

    /// An HTTP proxy, such as `http://127.0.0.1:3128`, through which every
    /// connection to Slack (Web API and Socket Mode) is opened with CONNECT.
    /// When set there is no direct connection, also not when the proxy fails.
    /// When unset Warpgate connects directly; proxy environment variables are
    /// never used. Read at start only.
    #[serde(default)]
    pub proxy: Option<String>,

    #[serde(default)]
    pub channels: SlackChannels,

    /// Which kinds besides approvals are posted (see [`SlackPosts`]).
    #[serde(default)]
    pub posts: SlackPosts,

    #[serde(default)]
    pub chat_approval: ChatApprovalConfig,

    /// Audit event types posted to the alerts channel.
    #[serde(default = "_default_slack_alert_events")]
    pub alert_events: Vec<String>,

    /// Language of what the app shows in Slack: messages, button labels
    /// and replies to button presses. Records and logs stay in English.
    #[serde(default)]
    pub language: ChatLanguage,
}

/// The language of a chat integration's messages.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, Default, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ChatLanguage {
    /// English (the default)
    #[default]
    En,
    /// Japanese
    Ja,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SlackChannels {
    /// The one channel (ID, such as `C0123ABCD`) where ticket requests are
    /// posted and decided. Button presses from any other channel are refused.
    /// Required while the integration is enabled.
    #[serde(default)]
    pub approvals: Option<String>,
    /// Security alerts: attempts Warpgate refused (see `alert_events`).
    #[serde(default)]
    pub alerts: Option<String>,
    /// Agent reports of kind `periodic_check`.
    #[serde(default)]
    pub periodic_checks: Option<String>,
    /// Agent reports of kind `vulnerability`.
    #[serde(default)]
    pub vulnerabilities: Option<String>,
    /// Agent reports of kind `work_log`.
    #[serde(default)]
    pub work_logs: Option<String>,
    /// Logins waiting for their browser approval (see
    /// `SlackPosts::login_approvals`). May be the approvals channel.
    #[serde(default)]
    pub login_approvals: Option<String>,
}

/// Which kinds of Slack post are sent besides ticket requests: the kinds of
/// [`ChatPosts`], with the same rules, and login approvals.
#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SlackPosts {
    /// Security alerts: the audit events listed in `alert_events`. Each
    /// reports an attempt Warpgate refused, never access it allowed.
    #[serde(default)]
    pub alerts: Option<bool>,
    /// Agent reports of kind `periodic_check` (title and link, never the body).
    #[serde(default)]
    pub periodic_checks: Option<bool>,
    /// Agent reports of kind `vulnerability` (title and link, never the body).
    #[serde(default)]
    pub vulnerabilities: Option<bool>,
    /// Agent reports of kind `work_log` (title and link, never the body).
    #[serde(default)]
    pub work_logs: Option<bool>,
    /// Logins waiting for their browser approval (SSH and other protocols),
    /// posted with the security key and Approve/Reject buttons once nothing
    /// else is left to give. Unlike the other kinds, it is on only when set
    /// to `true` (a channel alone does not switch it on), and it then needs
    /// `channels.login_approvals`.
    #[serde(default)]
    pub login_approvals: Option<bool>,
}

impl Default for SlackConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token: None,
            app_token: None,
            team_id: None,
            admin_url: None,
            proxy: None,
            channels: <_>::default(),
            posts: <_>::default(),
            chat_approval: <_>::default(),
            alert_events: _default_slack_alert_events(),
            language: ChatLanguage::default(),
        }
    }
}

/// Storage limits for the reports agents file. Both can be saved over in
/// the admin interface (Config → Agents).
#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct AgentReportsConfig {
    /// Reports older than this are deleted.
    #[serde(default = "_default_agent_report_retention", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub retention: Duration,

    /// Most reports one agent may have stored. When an agent reaches it, new
    /// reports are refused (nothing is deleted to make room) until older ones
    /// age out under `retention`.
    #[serde(default = "_default_agent_report_max_per_agent")]
    pub max_per_agent: u64,
}

impl Default for AgentReportsConfig {
    fn default() -> Self {
        Self {
            retention: _default_agent_report_retention(),
            max_per_agent: _default_agent_report_max_per_agent(),
        }
    }
}

impl Default for WarpgateConfigStore {
    fn default() -> Self {
        Self {
            sso_providers: vec![],
            recordings: <_>::default(),
            external_host: None,
            database_url: _default_database_url(),
            ssh: <_>::default(),
            http: <_>::default(),
            kubernetes: <_>::default(),
            mysql: <_>::default(),
            postgres: <_>::default(),
            vnc: <_>::default(),
            rdp: <_>::default(),
            log: <_>::default(),
            agents: <_>::default(),
            discord: <_>::default(),
            slack: <_>::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WarpgateConfig {
    pub store: WarpgateConfigStore,
}

/// Ignores anything that does not look like a bare hostname or at least a
/// legacy host:port.
fn bare_host_name(value: &str) -> Option<String> {
    Some(value.parse::<Authority>().ok()?.host().to_owned())
}

impl WarpgateConfig {
    pub fn external_host_name(&self) -> Option<String> {
        bare_host_name(self.store.external_host.as_deref()?)
    }

    /// The host where /@warpgate API access is allowed, here either the HTTP external host or the global external host
    pub fn control_plane_host(&self) -> Option<String> {
        let external_host = self.external_host_name()?;
        Some(
            self.store
                .http
                .external_host
                .as_deref()
                .and_then(bare_host_name)
                .unwrap_or(external_host),
        )
    }

    pub fn validate(&self) {
        let Some(ext) = self.store.external_host.as_deref() else {
            return;
        };
        let tip = "`external_host` takes a bare hostname - set the external port via the `http.external_port` instead.";
        match self.external_host_name() {
            None => emit_config_warning(format!(
                "Your `external_host` config option is set to `{ext}`, which is not a hostname and will be ignored. {tip}"
            )),
            Some(host) if host != ext => emit_config_warning(format!(
                "Your `external_host` config option is set to `{ext}` - only `{host}` will be used. {tip}"
            )),
            Some(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CredentialKind, Secret, SshConfig, UserAuthCredential, UserPasswordCredential,
        UserPublicKeyCredential, UserRequireCredentialsPolicy, WarpgateConfig, WarpgateConfigStore,
    };

    #[test]
    fn shell_command_detection_is_off_unless_configured_on() {
        assert!(!SshConfig::default().shell_command_detection);
        let unset: SshConfig = serde_json::from_str("{}").unwrap();
        assert!(!unset.shell_command_detection);
        let on: SshConfig = serde_json::from_str(r#"{"shell_command_detection": true}"#).unwrap();
        assert!(on.shell_command_detection);
        let off: SshConfig = serde_json::from_str(r#"{"shell_command_detection": false}"#).unwrap();
        assert!(!off.shell_command_detection);
    }

    #[test]
    fn default_config_store_omits_recordings() {
        let config = serde_json::to_value(WarpgateConfigStore::default()).unwrap();
        let config = config.as_object().unwrap();

        assert!(!config.contains_key("recordings"));
    }

    #[test]
    fn external_host_name_keeps_only_a_hostname() {
        let name = |ext: &str| {
            WarpgateConfig {
                store: WarpgateConfigStore {
                    external_host: Some(ext.to_owned()),
                    ..Default::default()
                },
            }
            .external_host_name()
        };

        assert_eq!(
            name("warp.example.com").as_deref(),
            Some("warp.example.com")
        );
        assert_eq!(
            name("warp.example.com:8888").as_deref(),
            Some("warp.example.com")
        );
        assert_eq!(name("https://warp.example.com:8888"), None);
        assert_eq!(name("warp.example.com/gateway"), None);
    }

    #[test]
    fn control_plane_host_needs_external_host() {
        let host = |ext: Option<&str>, http_ext: Option<&str>| {
            WarpgateConfig {
                store: WarpgateConfigStore {
                    external_host: ext.map(ToOwned::to_owned),
                    http: super::HttpConfig {
                        external_host: http_ext.map(ToOwned::to_owned),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            }
            .control_plane_host()
        };

        assert_eq!(host(None, None), None);
        assert_eq!(host(None, Some("portal.example.com")), None);
        assert_eq!(
            host(Some("example.com"), None).as_deref(),
            Some("example.com")
        );
        assert_eq!(
            host(Some("example.com"), Some("portal.example.com:8443")).as_deref(),
            Some("portal.example.com")
        );
    }

    #[test]
    fn upgrade_to_otp_preserves_ssh_pubkey_and_avoids_duplicate_totp() {
        let pubkey_cred = UserAuthCredential::PublicKey(UserPublicKeyCredential {
            key: Secret::new("ssh-ed25519 AAAA".into()),
        });
        let pubkey_only = [pubkey_cred.clone()];
        let upgraded = UserRequireCredentialsPolicy::default().upgrade_to_otp(&pubkey_only);
        assert_eq!(upgraded.http, None);
        assert_eq!(
            upgraded.ssh,
            Some(vec![CredentialKind::PublicKey, CredentialKind::Totp])
        );

        let password_and_pubkey = [
            UserAuthCredential::Password(UserPasswordCredential {
                hash: Secret::new("hash".into()),
            }),
            pubkey_cred,
        ];
        let upgraded_both =
            UserRequireCredentialsPolicy::default().upgrade_to_otp(&password_and_pubkey);
        assert_eq!(
            upgraded_both.http,
            Some(vec![CredentialKind::Password, CredentialKind::Totp])
        );
        assert_eq!(
            upgraded_both.ssh,
            Some(vec![CredentialKind::Password, CredentialKind::Totp])
        );

        let already_upgraded = upgraded_both.upgrade_to_otp(&password_and_pubkey);
        assert_eq!(
            already_upgraded.http,
            Some(vec![CredentialKind::Password, CredentialKind::Totp])
        );
        assert_eq!(
            already_upgraded.ssh,
            Some(vec![CredentialKind::Password, CredentialKind::Totp])
        );

        let empty_vecs = UserRequireCredentialsPolicy {
            http: Some(vec![]),
            ssh: Some(vec![]),
            ..Default::default()
        }
        .upgrade_to_otp(&pubkey_only);
        assert_eq!(empty_vecs.http, Some(vec![]));
        assert_eq!(
            empty_vecs.ssh,
            Some(vec![CredentialKind::PublicKey, CredentialKind::Totp])
        );
    }

    #[test]
    fn disabled_entry_points_are_read_by_their_field_names() {
        use crate::Protocol;

        // A policy saved before the field existed disables nothing
        let old: UserRequireCredentialsPolicy =
            serde_json::from_value(serde_json::json!({"ssh": ["publickey"]})).unwrap();
        assert!(old.disabled.is_empty());
        assert!(Protocol::all().all(|protocol| !old.disables(protocol)));
        assert!(
            !serde_json::to_string(&old).unwrap().contains("disabled"),
            "nothing is written unless something is disabled"
        );

        for (name, protocol) in [
            ("http", Protocol::Http),
            ("kubernetes", Protocol::Kubernetes),
            ("ssh", Protocol::Ssh),
            ("mysql", Protocol::MySql),
            ("postgres", Protocol::Postgres),
            ("vnc", Protocol::Vnc),
            ("rdp", Protocol::Rdp),
        ] {
            let policy: UserRequireCredentialsPolicy = serde_json::from_value(
                serde_json::json!({ "disabled": [name], name: ["password"] }),
            )
            .unwrap();
            for other in Protocol::all() {
                assert_eq!(
                    policy.disables(other),
                    other == protocol,
                    "{name} {other:?}"
                );
            }
            assert_eq!(
                serde_json::to_value(&policy).unwrap()["disabled"],
                serde_json::json!([name])
            );
        }
    }
}
