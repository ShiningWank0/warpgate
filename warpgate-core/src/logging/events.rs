use std::fmt::Display;
use std::net::IpAddr;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tracing::{error, info, warn};
use uuid::Uuid;
use warpgate_common::auth::ApprovalKind;
use warpgate_common::helpers::logging::format_related_ids;
use warpgate_common::request_weight::RequestWeight;
use warpgate_common::{Protocol, RoleId, RowId, TargetId, UserId, UserSessionId};
use warpgate_db_entities::TicketRequest::TicketRequestDeniedVia;
use warpgate_resources::ResourceKind;

use crate::resources::audit::{ChangedBy, ResourceChange, RowKind, Subject};

/// Longest user or target name from a refused request that is logged
const MAX_REQUESTED_NAME_CHARS: usize = 200;

/// A user or target name as a caller wrote it in a request, made fit for the
/// audit log: at most [`MAX_REQUESTED_NAME_CHARS`] characters, on one line
fn requested_name(name: Option<&str>) -> String {
    name.map_or_else(String::new, |name| {
        warpgate_common::fork_names::one_line(
            &name
                .chars()
                .take(MAX_REQUESTED_NAME_CHARS)
                .collect::<String>(),
        )
    })
}

/// Longest reason a failed account deletion logs
pub const MAX_DELETION_FAILURE_REASON_CHARS: usize = 500;

/// Why an account deletion failed, made fit for the audit log: the error's
/// text, at most [`MAX_DELETION_FAILURE_REASON_CHARS`] characters, on one
/// line
fn deletion_failure_reason(reason: &str) -> String {
    warpgate_common::fork_names::one_line(
        &reason
            .chars()
            .take(MAX_DELETION_FAILURE_REASON_CHARS)
            .collect::<String>(),
    )
}

/// What happened to a session's request for an administrator's approval
#[derive(Clone, Copy)]
pub enum SessionApprovalStep {
    Requested,
    TimedOut,
    /// Skipped, because an earlier approval is still within its grace period
    Bypassed,
}

#[derive(Clone, Copy)]
pub enum CredentialChange {
    Created,
    Updated,
    Deleted,
}

#[derive(Clone)]
pub enum CredentialChangedVia {
    Admin,
    SelfService,
}

impl Display for CredentialChangedVia {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Admin => write!(f, "admin"),
            Self::SelfService => write!(f, "self-service"),
        }
    }
}

/// Who acted, and on which target. Every Kubernetes audit event carries exactly
/// this identity, built once per request.
#[derive(Clone)]
pub struct KubernetesAuditSubject {
    pub session_id: Uuid,
    pub user_id: UserId,
    pub username: String,
    pub target_id: TargetId,
    pub target_name: String,
    /// The `Impersonate-*` headers sent to the cluster, as a JSON object.
    /// `None` when none were sent.
    pub impersonation: Option<String>,
}

#[derive(Clone)]
pub enum AuditEvent {
    CredentialChanged {
        change: CredentialChange,
        credential_type: String,
        credential_name: Option<String>,
        via: CredentialChangedVia,
        user_id: UserId,
        username: String,
        actor_user_id: UserId,
    },
    UserCreated {
        user_id: UserId,
        username: String,
        actor_user_id: UserId,
    },
    /// An administrator's deletion of a user passed the checks that refuse
    /// it; [`Self::UserDeleted`] or [`Self::UserDeletionFailed`] follows
    UserDeletionStarted {
        user_id: UserId,
        username: String,
        actor_user_id: UserId,
    },
    /// The deletion was committed
    UserDeleted {
        user_id: UserId,
        username: String,
        actor_user_id: UserId,
    },
    /// The deletion failed after it started and was rolled back: the user
    /// is still there
    UserDeletionFailed {
        user_id: UserId,
        username: String,
        actor_user_id: UserId,
        /// The error's text
        reason: String,
    },
    /// An administrator disabled a whole account (a person or an agent)
    AccountDisabled {
        user_id: UserId,
        username: String,
        is_agent: bool,
        actor_user_id: UserId,
    },
    /// An administrator enabled a disabled account again
    AccountEnabled {
        user_id: UserId,
        username: String,
        is_agent: bool,
        actor_user_id: UserId,
    },
    UserLdapLinkChanged {
        user_id: UserId,
        username: String,
        /// `None` once unlinked
        ldap_server_id: Option<Uuid>,
        actor_user_id: UserId,
    },
    TargetSessionStarted {
        session_id: Uuid,
        target_name: String,
        target_id: TargetId,
        user_id: UserId,
        username: String,
    },
    TargetSessionEnded {
        session_id: Uuid,
        target_name: String,
        target_id: TargetId,
        user_id: UserId,
        username: String,
    },
    AccessRoleGranted {
        grantee_id: UserId,
        grantee_username: String,
        role_id: RoleId,
        role_name: String,
        /// `None` for a permanent grant
        expires_at: Option<OffsetDateTime>,
        actor_user_id: UserId,
        related_access_roles: String,
    },
    AccessRoleRevoked {
        grantee_id: UserId,
        grantee_username: String,
        role_id: RoleId,
        role_name: String,
        actor_user_id: UserId,
        related_access_roles: String,
    },
    AdminRoleGranted {
        grantee_id: UserId,
        grantee_username: String,
        admin_role_id: Uuid,
        admin_role_name: String,
        actor_user_id: UserId,
        related_admin_roles: String,
    },
    AdminRoleRevoked {
        grantee_id: UserId,
        grantee_username: String,
        admin_role_id: Uuid,
        admin_role_name: String,
        actor_user_id: UserId,
        related_admin_roles: String,
    },
    /// A renewal also clears a revocation
    AccessRoleExpiryChanged {
        grantee_id: UserId,
        grantee_username: String,
        role_id: RoleId,
        role_name: String,
        expires_at: Option<OffsetDateTime>,
        revocation_cleared: bool,
        actor_user_id: UserId,
    },
    /// An admin or a provider sync assigned a role to a target or removed it
    TargetRoleChanged {
        added: bool,
        target_id: TargetId,
        target_name: String,
        role_id: RoleId,
        role_name: String,
        by: ChangedBy,
    },
    // currently used for RDP logon PDU
    TargetLogon {
        session_id: Uuid,
        target_name: String,
        target_id: TargetId,
        user_id: UserId,
        username: String,
        /// for RPD, DOMAIN\user
        target_account: Option<String>,
        target_session_id: Option<u32>,
    },
    TicketCreated {
        ticket_id: Uuid,
        user_id: UserId,
        username: String,
        target: String,
        actor_user_id: UserId,
    },
    /// Tickets for a target are no longer issued: a request to create one
    /// was refused. The user and the target are as the request names them
    TicketCreationRefused {
        actor_user_id: UserId,
        user_id: Option<UserId>,
        username: Option<String>,
        target_id: Option<TargetId>,
        target_name: Option<String>,
    },
    TicketDeleted {
        ticket_id: Uuid,
        user_id: UserId,
        username: String,
        target: String,
        actor_user_id: UserId,
    },
    SecretResolved {
        backend: String,
        reference: String,
        success: bool,
    },
    SshCertificateIssued {
        backend: String,
        role: String,
        principal: String,
        key_id: String,
        success: bool,
    },
    /// A command run inside an existing container: `kubectl exec`, or a kubelet
    /// `/run` through the node proxy.
    KubernetesExecStarted {
        subject: KubernetesAuditSubject,
        namespace: String,
        pod: String,
        /// The container the client named. `None` when it named none: kubectl
        /// omits it for single-container pods and lets the API server choose,
        /// and guessing here would put an unverified name in the audit log.
        container: Option<String>,
        /// argv as a JSON array.
        command: String,
        tty: bool,
        stdin: bool,
    },
    /// `kubectl attach` — a client attached to a container's existing streams.
    KubernetesAttachStarted {
        subject: KubernetesAuditSubject,
        namespace: String,
        pod: String,
        container: Option<String>,
        tty: bool,
    },
    /// `kubectl port-forward` — a tunnel to a pod's port was opened.
    KubernetesPortForwardStarted {
        subject: KubernetesAuditSubject,
        namespace: String,
        pod: String,
        /// Requested ports as a JSON array, when the client named them in the
        /// query. The websocket port-forward protocol negotiates ports per
        /// stream instead and sends no query at all, so this is often absent —
        /// and an empty list would read as "no ports", which is not the same.
        ports: Option<String>,
    },
    /// The cluster refused a streaming request or a kubelet `/run` — typically
    /// RBAC. Recorded separately because a denied attempt is exactly as
    /// interesting as a successful one, and the `...Started` event alone cannot
    /// say which it was.
    KubernetesStreamRejected {
        subject: KubernetesAuditSubject,
        namespace: String,
        pod: String,
        /// `exec`, `attach` or `portforward`.
        subresource: String,
        status: u16,
    },
    /// `kubectl debug` against a running pod: an ephemeral container was added
    /// to it. One event per container in the request.
    KubernetesDebugContainerCreated {
        subject: KubernetesAuditSubject,
        namespace: String,
        pod: String,
        debug_container: String,
        image: String,
        /// The container whose namespaces the debug container joins.
        target_container: Option<String>,
        /// argv as a JSON array.
        command: String,
        tty: bool,
        /// `None` if the cluster sent no response. The container may still
        /// have been added.
        response_status: Option<u16>,
    },
    /// Logged as `KubernetesPodCreated1` or `KubernetesPodUpdated1`.
    KubernetesPodWritten {
        created: bool,
        subject: KubernetesAuditSubject,
        namespace: String,
        pod: String,
        /// Container images as a JSON array.
        images: String,
        node_name: Option<String>,
        host_pid: bool,
        host_network: bool,
        privileged: bool,
        response_status: Option<u16>,
    },
    KubernetesUnknownRequest {
        subject: KubernetesAuditSubject,
        method: String,
        path: String,
        namespace: String,
        /// `None` for a request against the pod collection.
        pod: Option<String>,
        content_type: Option<String>,
        body_length: usize,
        /// Fixed strings only. A parser's error message would quote the body,
        /// which can hold secrets.
        reason: &'static str,
        /// `None` if the cluster sent no response. The write may still have
        /// been applied.
        response_status: Option<u16>,
    },
    /// A provider synced from its source. A sync that applies nothing and
    /// repeats the previous outcome is not logged.
    ProviderSynced {
        sync_id: Uuid,
        provider: String,
        trigger: String,
        status: String,
        source: String,
        revision: Option<String>,
        /// The admin who requested the sync
        actor_user_id: Option<UserId>,
    },
    /// An admin or a provider sync created, changed or deleted a resource.
    /// Admin edits of rows that no provider manages use it too
    ResourceChanged {
        change: ResourceChange,
        by: ChangedBy,
    },
    SessionApproval {
        step: SessionApprovalStep,
        session_id: UserSessionId,
        client_ip: String,
        user_id: UserId,
        username: String,
        protocol: String,
        target_name: String,
    },
    SessionApprovalResolved {
        session_id: UserSessionId,
        client_ip: String,
        user_id: UserId,
        username: String,
        protocol: String,
        target_name: String,
        kind: ApprovalKind,
        resolved_by: String,
        resolved_by_user_id: UserId,
        approved: bool,
    },
    /// A login that failed before its user was known
    UserAuthenticationFailed {
        session_id: UserSessionId,
        client_ip: Option<IpAddr>,
        username: String,
        credentials: String,
        reason: String,
    },
    /// An admin made a provider's resource editable by hand again
    ProviderResourceReleased {
        provider: String,
        kind: String,
        id: Uuid,
        actor_user_id: UserId,
    },
    UnmanagedResourcesExported {
        actor_user_id: UserId,
    },
    AgentCreated {
        user_id: UserId,
        username: String,
        actor_user_id: UserId,
    },
    /// As [`Self::UserDeletionStarted`], for an agent
    AgentDeletionStarted {
        user_id: UserId,
        username: String,
        actor_user_id: UserId,
    },
    AgentDeleted {
        user_id: UserId,
        username: String,
        actor_user_id: UserId,
    },
    /// As [`Self::UserDeletionFailed`], for an agent
    AgentDeletionFailed {
        user_id: UserId,
        username: String,
        actor_user_id: UserId,
        reason: String,
    },
    AgentCredentialCreated {
        credential_id: Uuid,
        label: String,
        user_id: UserId,
        username: String,
        /// `None`: the credential does not expire.
        expires_at: Option<OffsetDateTime>,
        source_restricted: bool,
        actor_user_id: UserId,
    },
    AgentCredentialRevoked {
        credential_id: Uuid,
        label: String,
        user_id: UserId,
        username: String,
        actor_user_id: UserId,
    },
    /// An expired agent credential was presented
    AgentCredentialExpired {
        credential_id: Uuid,
        user_id: UserId,
        username: String,
        client_ip: Option<IpAddr>,
    },
    /// A valid agent credential was presented from outside its allowed ranges
    AgentCredentialSourceRejected {
        credential_id: Uuid,
        user_id: UserId,
        username: String,
        client_ip: Option<IpAddr>,
    },
    /// A valid agent credential called an endpoint outside the agent allow-list
    /// An approved request was not activated because its requester could no
    /// longer request the target (a role removed after approval, ...).
    /// An approved ticket request granted its role for a limited time
    TicketRoleGranted {
        request_id: Uuid,
        user_id: UserId,
        username: String,
        role_id: RoleId,
        role_name: String,
        /// When the grant ends
        expires_at: OffsetDateTime,
        /// False when the requester already held the role for at least as
        /// long, which the approval left as it was
        assignment_changed: bool,
        /// `None` for the admin token
        actor_user_id: Option<UserId>,
    },
    /// A ticket request for a role was filed and waits for a human
    TicketRequestFiled {
        request_id: Uuid,
        user_id: UserId,
        username: String,
        is_agent: bool,
        role_id: RoleId,
        role_name: String,
        duration_seconds: i64,
        /// The requester's reason, made one line and bounded
        description: String,
        /// The role's weight when the request was filed
        weight: RequestWeight,
    },
    /// A ticket request was refused when it was filed. The requester is
    /// told less (an unknown role and one they may not request read the
    /// same); `reason` here tells them apart.
    TicketRequestRefused {
        user_id: UserId,
        username: String,
        is_agent: bool,
        /// As asked, made one line and bounded
        role_name: String,
        duration_seconds: Option<i64>,
        /// The requester's reason, made one line and bounded
        description: String,
        reason: String,
    },
    /// A ticket request was approved or denied. For an approval the grant's
    /// end is in the `TicketRoleGranted1` with the same `request_id`.
    TicketRequestDecided {
        request_id: Uuid,
        user_id: UserId,
        /// `None` when the user is gone
        username: Option<String>,
        role_id: Option<RoleId>,
        role_name: Option<String>,
        /// Requests filed for a target before requests asked for a role
        target_id: Option<TargetId>,
        /// `None` for the admin token
        actor_user_id: Option<UserId>,
        actor_username: Option<String>,
        approved: bool,
        via: TicketRequestDeniedVia,
        /// Made one line and bounded
        deny_reason: Option<String>,
        /// The weight the approver was shown; `None` for a denial
        shown: Option<RequestWeight>,
        /// For an approval from a chat post: the targets it showed
        shown_targets: Option<Vec<String>>,
        /// For an approval from a chat post: the digest of what it showed
        shown_digest: Option<String>,
        duration_seconds: Option<i64>,
    },
    /// The approval of a ticket request for a role was cancelled: what it
    /// granted was taken back
    TicketApprovalCancelled {
        request_id: Uuid,
        user_id: UserId,
        /// `None` when the user is gone
        username: Option<String>,
        role_id: Option<RoleId>,
        role_name: Option<String>,
        /// `None` for the admin token
        actor_user_id: Option<UserId>,
        actor_username: Option<String>,
        via: TicketRequestDeniedVia,
        /// The role ended now; false when it stayed in force another way
        role_ended: bool,
        /// When the role stayed in force another way: until when (`None`
        /// with `role_ended` false: with no end)
        kept_until: Option<OffsetDateTime>,
    },
    /// The browser approval of a login was cancelled
    LoginApprovalCancelled {
        session_id: UserSessionId,
        /// The user who logged in
        user_id: UserId,
        username: String,
        target: String,
        scope: Option<warpgate_common::auth::ApprovalScope>,
        /// `None` for the admin token
        actor_user_id: Option<UserId>,
        actor_username: Option<String>,
        via: TicketRequestDeniedVia,
        /// Its connection was open and was closed
        connection_closed: bool,
        /// It could still be reused for new connections, and is not any more
        reuse_ended: bool,
    },
    /// A way in through an entry point the user's credential policy disables,
    /// or by an account an administrator disabled
    EntryPointRefused {
        user_id: UserId,
        username: String,
        protocol: Protocol,
        /// "login", "ticket", "API token", "Kubernetes credential" or
        /// "agent credential"
        via: &'static str,
        /// The whole account is disabled, rather than this entry point only
        account_disabled: bool,
        client_ip: Option<IpAddr>,
    },
    AgentRequestRefused {
        credential_id: Uuid,
        user_id: UserId,
        username: String,
        method: String,
        path: String,
        client_ip: Option<IpAddr>,
    },
    /// The title is agent-written and is left out: the record is the report.
    AgentReportSubmitted {
        report_id: Uuid,
        kind: String,
        severity: String,
        user_id: UserId,
        username: String,
        credential_id: Uuid,
        target_name: Option<String>,
        body_bytes: usize,
    },
    AgentReportsPurged {
        count: u64,
        older_than: OffsetDateTime,
    },
    /// A ticket request was approved or denied with a Discord button. The
    /// regular `TicketApprovalDecided1` names the same Warpgate user.
    ChatTicketDecision {
        request_id: Uuid,
        approved: bool,
        discord_user_id: String,
        user_id: UserId,
    },
    /// A Discord button press was refused; `reason` says why. The Discord
    /// user id is empty when the press named no valid one
    /// (`unknown_presser`).
    ChatTicketDecisionRefused {
        request_id: Uuid,
        discord_user_id: Option<String>,
        user_id: Option<UserId>,
        reason: String,
    },
    /// A login's browser approval was approved or rejected with a Discord
    /// button. The regular `SessionApprovalResolved1` names the same
    /// Warpgate user as the one who decided.
    ChatLoginDecision {
        session_id: UserSessionId,
        /// The user logging in
        login_user_id: UserId,
        approved: bool,
        discord_guild_id: String,
        discord_user_id: String,
        user_id: UserId,
    },
    /// A press of a Discord login approval button was refused; `reason` says
    /// why. Fields that did not arrive in a valid form, or were not looked up
    /// before the refusal, are empty.
    ChatLoginDecisionRefused {
        /// The message's id, as its button names it
        post_id: Option<Uuid>,
        session_id: Option<UserSessionId>,
        discord_guild_id: Option<String>,
        discord_user_id: Option<String>,
        user_id: Option<UserId>,
        reason: String,
    },
    /// An approval was cancelled with a Discord button, confirmed with the
    /// second press. The regular `TicketApprovalCancelled1` or
    /// `LoginApprovalCancelled1` names the same Warpgate user.
    ChatApprovalCancel {
        /// "ticket" or "login"
        kind: &'static str,
        /// The request, or the login message's id
        ref_id: Uuid,
        discord_guild_id: String,
        discord_user_id: String,
        user_id: UserId,
    },
    /// A press of a Discord Cancel button (or of its confirm button) was
    /// refused; `reason` says why. Fields that did not arrive in a valid
    /// form, or were not looked up before the refusal, are empty.
    ChatApprovalCancelRefused {
        kind: &'static str,
        ref_id: Option<Uuid>,
        discord_guild_id: Option<String>,
        discord_user_id: Option<String>,
        user_id: Option<UserId>,
        reason: String,
    },
    DiscordUserLinked {
        discord_user_id: String,
        user_id: UserId,
        username: String,
        actor_user_id: Option<UserId>,
    },
    DiscordUserUnlinked {
        discord_user_id: String,
        user_id: UserId,
        username: String,
        actor_user_id: Option<UserId>,
    },
    /// A ticket request was approved or denied with a Slack button. The
    /// regular `TicketApprovalDecided1` names the same Warpgate user.
    SlackTicketDecision {
        request_id: Uuid,
        approved: bool,
        slack_team_id: String,
        slack_user_id: String,
        user_id: UserId,
    },
    /// A Slack button press was refused; `reason` says why. Fields that did
    /// not arrive in a valid form are empty.
    SlackTicketDecisionRefused {
        request_id: Option<Uuid>,
        slack_team_id: Option<String>,
        slack_user_id: Option<String>,
        user_id: Option<UserId>,
        reason: String,
    },
    /// A login's browser approval was approved or rejected with a Slack
    /// button. The regular `SessionApprovalResolved1` names the same Warpgate
    /// user as the one who decided.
    SlackLoginDecision {
        session_id: UserSessionId,
        /// The user logging in
        login_user_id: UserId,
        approved: bool,
        slack_team_id: String,
        slack_user_id: String,
        user_id: UserId,
    },
    /// A press of a Slack login approval button was refused; `reason` says
    /// why. Fields that did not arrive in a valid form, or were not looked up
    /// before the refusal, are empty.
    SlackLoginDecisionRefused {
        /// The message's id, as its button names it
        post_id: Option<Uuid>,
        session_id: Option<UserSessionId>,
        slack_team_id: Option<String>,
        slack_user_id: Option<String>,
        user_id: Option<UserId>,
        reason: String,
    },
    /// An approval was cancelled with a Slack button. The regular
    /// `TicketApprovalCancelled1` or `LoginApprovalCancelled1` names the
    /// same Warpgate user.
    SlackApprovalCancel {
        /// "ticket" or "login"
        kind: &'static str,
        /// The request, or the login message's id
        ref_id: Uuid,
        slack_team_id: String,
        slack_user_id: String,
        user_id: UserId,
    },
    /// A press of a Slack Cancel button was refused; `reason` says why.
    /// Fields that did not arrive in a valid form are empty.
    SlackApprovalCancelRefused {
        kind: &'static str,
        ref_id: Option<Uuid>,
        slack_team_id: Option<String>,
        slack_user_id: Option<String>,
        user_id: Option<UserId>,
        reason: String,
    },
    SlackUserLinked {
        slack_team_id: String,
        slack_user_id: String,
        user_id: UserId,
        username: String,
        actor_user_id: Option<UserId>,
    },
    SlackUserUnlinked {
        slack_team_id: String,
        slack_user_id: String,
        user_id: UserId,
        username: String,
        actor_user_id: Option<UserId>,
    },
    /// Settings of a chat integration changed in the admin interface. Names
    /// the keys only: never a value (tokens are among the keys).
    ChatSettingsChanged {
        /// `discord` or `slack`
        integration: String,
        /// Keys saved (a token key means a new token was saved)
        saved: Vec<String>,
        /// Keys whose saved value was removed (back to the file or environment)
        reset: Vec<String>,
        actor_user_id: UserId,
    },
    /// A watched background task stopped (see `crate::background_tasks`).
    /// Written at ERROR level. The message has the integration's tokens
    /// replaced; registered secret values are masked as in every entry.
    BackgroundTaskStopped {
        /// `slack`, `discord` or `cleanup`
        task: &'static str,
        /// Which of the task's loops stopped
        part: &'static str,
        /// `file:line` of the panic
        location: Option<String>,
        message: String,
        /// Function names of the call path (with file and line where the
        /// build has line tables)
        backtrace: String,
    },
    /// Log entries could not be stored in the database: the queue to it was
    /// full, or their insert failed. Written once the queue has been worked
    /// off. The other log outputs got them.
    LogEntriesNotStored {
        count: u64,
        first: OffsetDateTime,
        last: OffsetDateTime,
    },
    /// An administrator started a stopped background task again
    BackgroundTaskStarted {
        task: &'static str,
        actor_user_id: UserId,
    },
    /// A registered command was created, changed or deleted
    RegisteredCommandChanged {
        /// `created`, `updated` or `deleted`
        action: &'static str,
        command_id: Uuid,
        name: String,
        /// The definition after the change (before it, for `deleted`)
        program: String,
        args: String,
        params: String,
        /// Runs on every target of its roles; otherwise only on `targets`
        all_targets: bool,
        /// The targets it is limited to, by id and name (empty with
        /// `all_targets`)
        targets: Vec<(TargetId, String)>,
        actor_user_id: UserId,
    },
    /// What a role allows on its targets was changed
    RoleCommandsChanged {
        role_id: RoleId,
        role_name: String,
        any_command: bool,
        secrets_unmasked: bool,
        /// Names of the registered commands assigned, after the change
        commands: Vec<String>,
        actor_user_id: UserId,
    },
    /// A role was marked heavy, or the mark was taken off
    RoleHeavyChanged {
        role_id: RoleId,
        role_name: String,
        /// The administrator's own mark after the change (a role that
        /// allows any command or shows secrets unmasked is heavy anyway)
        heavy: bool,
        actor_user_id: UserId,
    },
    /// Whether and how a role can be requested was changed
    RequestableRoleChanged {
        role_id: RoleId,
        role_name: String,
        requestable: bool,
        max_duration_seconds: Option<i64>,
        requestable_by_role_id: Option<RoleId>,
        actor_user_id: UserId,
    },
}

fn ip_or_unknown(ip: Option<&IpAddr>) -> String {
    ip.map_or_else(|| "<unknown>".to_string(), ToString::to_string)
}

const fn via_name(via: TicketRequestDeniedVia) -> &'static str {
    match via {
        TicketRequestDeniedVia::Admin => "admin",
        TicketRequestDeniedVia::Slack => "slack",
        TicketRequestDeniedVia::Discord => "discord",
        TicketRequestDeniedVia::Expiry => "expiry",
    }
}

fn rfc3339(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap_or_else(|_| time.to_string())
}

impl AuditEvent {
    pub fn emit(&self) {
        match self {
            Self::CredentialChanged {
                change,
                credential_type,
                credential_name,
                via,
                user_id,
                username,
                actor_user_id,
            } => {
                let (event, message) = match change {
                    CredentialChange::Created => ("CredentialCreated1", "Created credential"),
                    CredentialChange::Updated => ("CredentialUpdated1", "Updated credential"),
                    CredentialChange::Deleted => ("CredentialDeleted1", "Deleted credential"),
                };
                info!(
                    target: "audit",
                    _type = event,
                    credential_type = %credential_type,
                    credential_name = credential_name.as_deref(),
                    via = %via,
                    user_id = %user_id,
                    username = %username,
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "{message}"
                );
            }
            Self::UserCreated {
                user_id,
                username,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "UserCreated1",
                    user_id = %user_id,
                    username = %username,
                        related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Created user"
                );
            }
            Self::UserDeletionStarted {
                user_id,
                username,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "UserDeletionStarted1",
                    user_id = %user_id,
                    username = %username,
                    actor_user_id = %actor_user_id,
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Started deleting user"
                );
            }
            Self::UserDeletionFailed {
                user_id,
                username,
                actor_user_id,
                reason,
            } => {
                info!(
                    target: "audit",
                    _type = "UserDeletionFailed1",
                    user_id = %user_id,
                    username = %username,
                    actor_user_id = %actor_user_id,
                    reason = %deletion_failure_reason(reason),
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Deleting user failed; nothing was deleted"
                );
            }
            Self::UserDeleted {
                user_id,
                username,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "UserDeleted1",
                    user_id = %user_id,
                    username = %username,
                        related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Deleted user"
                );
            }
            Self::AccountDisabled {
                user_id,
                username,
                is_agent,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "AccountDisabled1",
                    user_id = %user_id,
                    username = %username,
                    is_agent = *is_agent,
                    actor_user_id = %actor_user_id,
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Disabled account"
                );
            }
            Self::AccountEnabled {
                user_id,
                username,
                is_agent,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "AccountEnabled1",
                    user_id = %user_id,
                    username = %username,
                    is_agent = *is_agent,
                    actor_user_id = %actor_user_id,
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Enabled account"
                );
            }
            Self::UserLdapLinkChanged {
                user_id,
                username,
                ldap_server_id,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "UserLdapLinkChanged1",
                    user_id = %user_id,
                    username = %username,
                    ldap_server_id = ldap_server_id.map(|id| id.to_string()),
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Changed user LDAP link"
                );
            }
            Self::AccessRoleGranted {
                grantee_id,
                grantee_username,
                role_id,
                role_name,
                expires_at,
                actor_user_id,
                related_access_roles,
            } => {
                info!(
                    target: "audit",
                    _type = "AccessRoleGranted1",
                    grantee_id = %grantee_id,
                    grantee_username = %grantee_username,
                    role_id = %role_id,
                    role_name = %role_name,
                    expires_at = expires_at.map(rfc3339),
                        related_users = %format_related_ids(&[*grantee_id, *actor_user_id]),
                    ?related_access_roles,
                    "Granted access role"
                );
            }
            Self::AccessRoleRevoked {
                grantee_id,
                grantee_username,
                role_id,
                role_name,
                actor_user_id,
                related_access_roles,
            } => {
                info!(
                    target: "audit",
                    _type = "AccessRoleRevoked1",
                    grantee_id = %grantee_id,
                    grantee_username = %grantee_username,
                    role_id = %role_id,
                    role_name = %role_name,
                        related_users = %format_related_ids(&[*grantee_id, *actor_user_id]),
                    ?related_access_roles,
                    "Revoked access role"
                );
            }
            Self::AdminRoleGranted {
                grantee_id,
                grantee_username,
                admin_role_id,
                admin_role_name,
                actor_user_id,
                related_admin_roles,
            } => {
                info!(
                    target: "audit",
                    _type = "AdminRoleGranted1",
                    grantee_id = %grantee_id,
                    grantee_username = %grantee_username,
                    admin_role_id = %admin_role_id,
                    admin_role_name = %admin_role_name,
                        related_users = %format_related_ids(&[*grantee_id, *actor_user_id]),
                    ?related_admin_roles,
                    "Granted admin role"
                );
            }
            Self::AdminRoleRevoked {
                grantee_id,
                grantee_username,
                admin_role_id,
                admin_role_name,
                actor_user_id,
                related_admin_roles,
            } => {
                info!(
                    target: "audit",
                    _type = "AdminRoleRevoked1",
                    grantee_id = %grantee_id,
                    grantee_username = %grantee_username,
                    admin_role_id = %admin_role_id,
                    admin_role_name = %admin_role_name,
                    related_users = %format_related_ids(&[*grantee_id, *actor_user_id]),
                    ?related_admin_roles,
                    "Revoked admin role"
                );
            }
            Self::AccessRoleExpiryChanged {
                grantee_id,
                grantee_username,
                role_id,
                role_name,
                expires_at,
                revocation_cleared,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "AccessRoleExpiryChanged1",
                    grantee_id = %grantee_id,
                    grantee_username = %grantee_username,
                    role_id = %role_id,
                    role_name = %role_name,
                    expires_at = expires_at.map(rfc3339),
                    revocation_cleared,
                    related_users = %format_related_ids(&[*grantee_id, *actor_user_id]),
                    related_access_roles = %format_related_ids(&[*role_id]),
                    "Changed access role expiry"
                );
            }
            Self::TargetRoleChanged {
                added,
                target_id,
                target_name,
                role_id,
                role_name,
                by,
            } => {
                let (sync, actor_user_id) = by.origin();
                let (event, message) = if *added {
                    ("TargetRoleAdded1", "Added access role to target")
                } else {
                    ("TargetRoleRemoved1", "Removed access role from target")
                };
                let related_users = actor_user_id.map(|id| format_related_ids(&[id]));
                info!(
                    target: "audit",
                    _type = event,
                    target_id = %target_id,
                    target_name = %target_name,
                    role_id = %role_id,
                    role_name = %role_name,
                    sync_id = sync.as_ref().map(|(id, _)| id.to_string()),
                    provider = sync.as_ref().map(|(_, provider)| provider.as_str()),
                    related_users = related_users.as_deref(),
                    related_access_roles = %format_related_ids(&[*role_id]),
                    "{message}"
                );
            }
            Self::TargetSessionStarted {
                session_id,
                target_id,
                target_name,
                user_id,
                username,
            } => {
                info!(
                    target: "audit",
                    _type = "TargetSessionStarted1",
                    session_id = %session_id,
                    target_id = %target_id,
                    target_name = %target_name,
                    user_id = %user_id,
                    username = %username,
                    related_users = %format_related_ids(&[*user_id]),
                    "Target session started"
                );
            }
            Self::TargetSessionEnded {
                session_id,
                target_id,
                target_name,
                user_id,
                username,
            } => {
                info!(
                    target: "audit",
                    _type = "TargetSessionEnded1",
                    session_id = %session_id,
                    target_id = %target_id,
                    target_name = %target_name,
                    user_id = %user_id,
                    username = %username,
                    related_users = %format_related_ids(&[*user_id]),
                    "Target session ended"
                );
            }
            Self::TargetLogon {
                session_id,
                target_name,
                target_id,
                user_id,
                username,
                target_account,
                target_session_id,
            } => {
                info!(
                    target: "audit",
                    _type = "TargetLogon1",
                    session_id = %session_id,
                    target_id = %target_id,
                    target_name = %target_name,
                    user_id = %user_id,
                    username = %username,
                    target_account = target_account.as_deref(),
                    target_session_id = *target_session_id,
                    related_users = %format_related_ids(&[*user_id]),
                    "Logged on to target"
                );
            }
            Self::TicketCreated {
                ticket_id,
                user_id,
                username,
                target,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "TicketCreated1",
                    ticket_id = %ticket_id,
                    username = %username,
                    target = %target,
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Created ticket"
                );
            }
            Self::TicketCreationRefused {
                actor_user_id,
                user_id,
                username,
                target_id,
                target_name,
            } => {
                let related: Vec<UserId> =
                    std::iter::once(*actor_user_id).chain(*user_id).collect();
                info!(
                    target: "audit",
                    _type = "TicketCreationRefused1",
                    actor_user_id = %actor_user_id,
                    user_id = %user_id.map_or_else(String::new, |id| id.to_string()),
                    username = %requested_name(username.as_deref()),
                    target_id = %target_id.map_or_else(String::new, |id| id.to_string()),
                    target_name = %requested_name(target_name.as_deref()),
                    related_users = %format_related_ids(&related),
                    "Refused: tickets for a target are no longer issued"
                );
            }
            Self::TicketDeleted {
                ticket_id,
                user_id,
                username,
                target,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "TicketDeleted1",
                    ticket_id = %ticket_id,
                    username = %username,
                    target = %target,
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Deleted ticket"
                );
            }
            Self::SecretResolved {
                backend,
                reference,
                success,
            } => {
                info!(
                    target: "audit",
                    _type = "SecretResolved1",
                    backend = %backend,
                    reference = %reference,
                    success = %success,
                    "Resolved secret from backend"
                );
            }
            Self::SshCertificateIssued {
                backend,
                role,
                principal,
                key_id,
                success,
            } => {
                info!(
                    target: "audit",
                    _type = "SshCertificateIssued1",
                    backend = %backend,
                    role = %role,
                    principal = %principal,
                    key_id = %key_id,
                    success = %success,
                    "Requested an SSH certificate from backend"
                );
            }
            Self::KubernetesExecStarted {
                subject,
                namespace,
                pod,
                container,
                command,
                tty,
                stdin,
            } => {
                // An absent optional field is left out of the row entirely
                // rather than rendered as a placeholder that would read like a
                // real name; tracing records nothing for a `None`.
                info!(
                    target: "audit",
                    _type = "KubernetesExecStarted1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    impersonation = subject.impersonation.as_deref(),
                    related_users = %format_related_ids(&[subject.user_id]),
                    namespace = %namespace,
                    pod = %pod,
                    container = container.as_deref(),
                    command = %command,
                    tty = %tty,
                    stdin = %stdin,
                    "Kubernetes exec"
                );
            }
            Self::KubernetesAttachStarted {
                subject,
                namespace,
                pod,
                container,
                tty,
            } => {
                info!(
                    target: "audit",
                    _type = "KubernetesAttachStarted1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    impersonation = subject.impersonation.as_deref(),
                    related_users = %format_related_ids(&[subject.user_id]),
                    namespace = %namespace,
                    pod = %pod,
                    container = container.as_deref(),
                    tty = %tty,
                    "Kubernetes attach"
                );
            }
            Self::KubernetesPortForwardStarted {
                subject,
                namespace,
                pod,
                ports,
            } => {
                info!(
                    target: "audit",
                    _type = "KubernetesPortForwardStarted1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    impersonation = subject.impersonation.as_deref(),
                    related_users = %format_related_ids(&[subject.user_id]),
                    namespace = %namespace,
                    pod = %pod,
                    ports = ports.as_deref(),
                    "Kubernetes port forwarding"
                );
            }
            Self::KubernetesStreamRejected {
                subject,
                namespace,
                pod,
                subresource,
                status,
            } => {
                info!(
                    target: "audit",
                    _type = "KubernetesStreamRejected1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    impersonation = subject.impersonation.as_deref(),
                    related_users = %format_related_ids(&[subject.user_id]),
                    namespace = %namespace,
                    pod = %pod,
                    subresource = %subresource,
                    status = %status,
                    "Kubernetes stream rejected by the cluster"
                );
            }
            Self::KubernetesDebugContainerCreated {
                subject,
                namespace,
                pod,
                debug_container,
                image,
                target_container,
                command,
                tty,
                response_status,
            } => {
                info!(
                    target: "audit",
                    _type = "KubernetesDebugContainerCreated1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    impersonation = subject.impersonation.as_deref(),
                    related_users = %format_related_ids(&[subject.user_id]),
                    namespace = %namespace,
                    pod = %pod,
                    debug_container = %debug_container,
                    image = %image,
                    target_container = target_container.as_deref(),
                    command = %command,
                    tty = %tty,
                    response_status = response_status.map(tracing::field::display),
                    "Kubernetes debug container"
                );
            }
            Self::KubernetesPodWritten {
                subject,
                created,
                namespace,
                pod,
                images,
                node_name,
                host_pid,
                host_network,
                privileged,
                response_status,
            } => {
                let (event_type, message) = if *created {
                    ("KubernetesPodCreated1", "Kubernetes pod created")
                } else {
                    ("KubernetesPodUpdated1", "Kubernetes pod updated")
                };
                info!(
                    target: "audit",
                    _type = event_type,
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    impersonation = subject.impersonation.as_deref(),
                    related_users = %format_related_ids(&[subject.user_id]),
                    namespace = %namespace,
                    pod = %pod,
                    images = %images,
                    node_name = node_name.as_deref(),
                    host_pid = %host_pid,
                    host_network = %host_network,
                    privileged = %privileged,
                    response_status = response_status.map(tracing::field::display),
                    "{message}"
                );
            }
            Self::KubernetesUnknownRequest {
                subject,
                method,
                path,
                namespace,
                pod,
                content_type,
                body_length,
                reason,
                response_status,
            } => {
                info!(
                    target: "audit",
                    _type = "KubernetesUnknownRequest1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    impersonation = subject.impersonation.as_deref(),
                    related_users = %format_related_ids(&[subject.user_id]),
                    method = %method,
                    path = %path,
                    namespace = %namespace,
                    pod = pod.as_deref(),
                    content_type = content_type.as_deref(),
                    body_length = %body_length,
                    reason = %reason,
                    response_status = response_status.map(tracing::field::display),
                    "Kubernetes request with an unparseable body"
                );
            }
            Self::ProviderSynced {
                sync_id,
                provider,
                trigger,
                status,
                source,
                revision,
                actor_user_id,
            } => {
                let related_users = actor_user_id.map(|id| format_related_ids(&[id]));
                info!(
                    target: "audit",
                    _type = "ProviderSynced1",
                    sync_id = %sync_id,
                    provider = %provider,
                    trigger = %trigger,
                    status = %status,
                    source = %source,
                    revision = revision.as_deref(),
                    related_users = related_users.as_deref(),
                    "Provider synced"
                );
            }
            Self::ResourceChanged { change, by } => {
                let (sync, actor) = by.origin();
                let (Subject::Resource(_, id) | Subject::Row(_, id)) = change.subject;
                let user = matches!(change.subject, Subject::Row(RowKind::User, _))
                    .then(|| UserId::from_uuid(id));
                let users: Vec<UserId> = user.into_iter().chain(actor).collect();
                let related_users = (!users.is_empty()).then(|| format_related_ids(&users));
                let related_access_roles =
                    matches!(change.subject, Subject::Resource(ResourceKind::Role, _))
                        .then(|| format_related_ids(&[id]));
                let related_admin_roles =
                    matches!(change.subject, Subject::Row(RowKind::AdminRole, _))
                        .then(|| format_related_ids(&[id]));
                let fields = change
                    .fields
                    .as_ref()
                    .filter(|fields| !fields.is_empty())
                    .and_then(|fields| serde_json::to_string(fields).ok());
                info!(
                    target: "audit",
                    _type = "ResourceChanged1",
                    action = change.action.name(),
                    kind = change.subject.kind(),
                    id = %id,
                    name = %change.name,
                    fields = fields.as_deref(),
                    sync_id = sync.as_ref().map(|(id, _)| id.to_string()),
                    provider = sync.as_ref().map(|(_, provider)| provider.as_str()),
                    related_users = related_users.as_deref(),
                    related_access_roles = related_access_roles.as_deref(),
                    related_admin_roles = related_admin_roles.as_deref(),
                    "Resource changed"
                );
            }
            Self::SessionApproval {
                step,
                session_id,
                client_ip,
                user_id,
                username,
                protocol,
                target_name,
            } => {
                let (event, message) = match step {
                    SessionApprovalStep::Requested => (
                        "SessionApprovalRequested1",
                        "Session is awaiting administrator approval",
                    ),
                    SessionApprovalStep::TimedOut => {
                        ("SessionApprovalTimedOut1", "Session approval timed out")
                    }
                    SessionApprovalStep::Bypassed => (
                        "AdminApprovalBypassed1",
                        "Administrator approval bypassed within grace period",
                    ),
                };
                info!(
                    target: "audit",
                    _type = event,
                    session = %session_id,
                    client_ip = %client_ip,
                    user_id = %user_id,
                    username = %username,
                    protocol = %protocol,
                    target = %target_name,
                    related_users = %format_related_ids(&[*user_id]),
                    "{message}",
                );
            }
            Self::SessionApprovalResolved {
                session_id,
                client_ip,
                user_id,
                username,
                protocol,
                target_name,
                kind,
                resolved_by,
                resolved_by_user_id,
                approved,
            } => {
                // A user who approves their own session is listed once
                let mut related = vec![*user_id];
                if resolved_by_user_id != user_id {
                    related.push(*resolved_by_user_id);
                }
                info!(
                    target: "audit",
                    _type = "SessionApprovalResolved1",
                    session = %session_id,
                    client_ip = %client_ip,
                    user_id = %user_id,
                    username = %username,
                    protocol = %protocol,
                    target = %target_name,
                    kind = ?kind,
                    resolved_by = %resolved_by,
                    approved = approved,
                    related_users = %format_related_ids(&related),
                    "Session approval resolved",
                );
            }
            Self::UserAuthenticationFailed {
                session_id,
                client_ip,
                username,
                credentials,
                reason,
            } => {
                let client_ip =
                    client_ip.map_or_else(|| "<unknown>".to_string(), |ip| ip.to_string());
                info!(
                    target: "audit",
                    _type = "UserAuthenticationFailed1",
                    session = %session_id,
                    client_ip = %client_ip,
                    username = %username,
                    credentials = %credentials,
                    reason = %reason,
                    "Authentication failed",
                );
            }
            Self::ProviderResourceReleased {
                provider,
                kind,
                id,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "ProviderResourceReleased1",
                    provider = %provider,
                    kind = %kind,
                    id = %id,
                    related_users = %format_related_ids(&[*actor_user_id]),
                    "Managed resource manually released from its provider"
                );
            }
            Self::UnmanagedResourcesExported { actor_user_id } => {
                info!(
                    target: "audit",
                    _type = "UnmanagedResourcesExported1",
                    related_users = %format_related_ids(&[*actor_user_id]),
                    "Unmanaged resources exported with their credentials"
                );
            }
            Self::AgentCreated {
                user_id,
                username,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "AgentCreated1",
                    principal_kind = "agent",
                    user_id = %user_id,
                    username = %username,
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Created agent account"
                );
            }
            Self::AgentDeletionStarted {
                user_id,
                username,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "AgentDeletionStarted1",
                    principal_kind = "agent",
                    user_id = %user_id,
                    username = %username,
                    actor_user_id = %actor_user_id,
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Started deleting agent account"
                );
            }
            Self::AgentDeletionFailed {
                user_id,
                username,
                actor_user_id,
                reason,
            } => {
                info!(
                    target: "audit",
                    _type = "AgentDeletionFailed1",
                    principal_kind = "agent",
                    user_id = %user_id,
                    username = %username,
                    actor_user_id = %actor_user_id,
                    reason = %deletion_failure_reason(reason),
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Deleting agent account failed; nothing was deleted"
                );
            }
            Self::AgentDeleted {
                user_id,
                username,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "AgentDeleted1",
                    principal_kind = "agent",
                    user_id = %user_id,
                    username = %username,
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Deleted agent account"
                );
            }
            Self::AgentCredentialCreated {
                credential_id,
                label,
                user_id,
                username,
                expires_at,
                source_restricted,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "AgentCredentialCreated1",
                    principal_kind = "agent",
                    credential_id = %credential_id,
                    credential_name = %label,
                    user_id = %user_id,
                    username = %username,
                    expires_at = expires_at.map(rfc3339),
                    source_restricted = *source_restricted,
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Created agent credential"
                );
            }
            Self::AgentCredentialRevoked {
                credential_id,
                label,
                user_id,
                username,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "AgentCredentialRevoked1",
                    principal_kind = "agent",
                    credential_id = %credential_id,
                    credential_name = %label,
                    user_id = %user_id,
                    username = %username,
                    related_users = %format_related_ids(&[*user_id, *actor_user_id]),
                    "Revoked agent credential"
                );
            }
            Self::AgentCredentialExpired {
                credential_id,
                user_id,
                username,
                client_ip,
            } => {
                info!(
                    target: "audit",
                    _type = "AgentCredentialExpired1",
                    principal_kind = "agent",
                    credential_id = %credential_id,
                    user_id = %user_id,
                    username = %username,
                    client_ip = %ip_or_unknown(client_ip.as_ref()),
                    related_users = %format_related_ids(&[*user_id]),
                    "Expired agent credential presented"
                );
            }
            Self::AgentCredentialSourceRejected {
                credential_id,
                user_id,
                username,
                client_ip,
            } => {
                info!(
                    target: "audit",
                    _type = "AgentCredentialSourceRejected1",
                    principal_kind = "agent",
                    credential_id = %credential_id,
                    user_id = %user_id,
                    username = %username,
                    client_ip = %ip_or_unknown(client_ip.as_ref()),
                    related_users = %format_related_ids(&[*user_id]),
                    "Agent credential presented from a disallowed address"
                );
            }
            Self::TicketRoleGranted {
                request_id,
                user_id,
                username,
                role_id,
                role_name,
                expires_at,
                assignment_changed,
                actor_user_id,
            } => {
                let mut related = vec![*user_id];
                related.extend(*actor_user_id);
                info!(
                    target: "audit",
                    _type = "TicketRoleGranted1",
                    request_id = %request_id,
                    user_id = %user_id,
                    username = %username,
                    role_id = %role_id,
                    role_name = %role_name,
                    expires_at = %rfc3339(*expires_at),
                    assignment_changed,
                    actor_user_id = actor_user_id.map(|id| id.to_string()),
                    related_users = %format_related_ids(&related),
                    related_access_roles = %format_related_ids(&[*role_id]),
                    "Granted a role through an approved ticket request"
                );
            }
            Self::TicketRequestFiled {
                request_id,
                user_id,
                username,
                is_agent,
                role_id,
                role_name,
                duration_seconds,
                description,
                weight,
            } => {
                info!(
                    target: "audit",
                    _type = "TicketApprovalRequested1",
                    request_id = %request_id,
                    user_id = %user_id,
                    username = %username,
                    is_agent = *is_agent,
                    role_id = %role_id,
                    role_name = %role_name,
                    duration_seconds = *duration_seconds,
                    description = %description,
                    any_command = weight.any_command,
                    secrets_unmasked = weight.secrets_unmasked,
                    heavy = weight.heavy,
                    related_users = %format_related_ids(&[*user_id]),
                    related_access_roles = %format_related_ids(&[*role_id]),
                    "Ticket request for a role requires approval"
                );
            }
            Self::TicketRequestRefused {
                user_id,
                username,
                is_agent,
                role_name,
                duration_seconds,
                description,
                reason,
            } => {
                info!(
                    target: "audit",
                    _type = "TicketRequestRefused1",
                    user_id = %user_id,
                    username = %username,
                    is_agent = *is_agent,
                    role_name = %role_name,
                    duration_seconds = *duration_seconds,
                    description = %description,
                    reason = %reason,
                    related_users = %format_related_ids(&[*user_id]),
                    "Ticket request refused when it was filed"
                );
            }
            Self::TicketRequestDecided {
                request_id,
                user_id,
                username,
                role_id,
                role_name,
                target_id,
                actor_user_id,
                actor_username,
                approved,
                via,
                deny_reason,
                shown,
                shown_targets,
                shown_digest,
                duration_seconds,
            } => {
                let mut related = vec![*user_id];
                related.extend(*actor_user_id);
                let roles: Vec<RoleId> = role_id.iter().copied().collect();
                info!(
                    target: "audit",
                    _type = "TicketApprovalDecided1",
                    request_id = %request_id,
                    user_id = %user_id,
                    username = username.as_deref(),
                    role_id = role_id.map(|id| id.to_string()),
                    role_name = role_name.as_deref(),
                    target_id = target_id.map(|id| id.to_string()),
                    actor_user_id = actor_user_id.map(|id| id.to_string()),
                    actor_username = actor_username.as_deref(),
                    approved = *approved,
                    via = match via {
                        TicketRequestDeniedVia::Admin => "admin",
                        TicketRequestDeniedVia::Slack => "slack",
                        TicketRequestDeniedVia::Discord => "discord",
                        TicketRequestDeniedVia::Expiry => "expiry",
                    },
                    deny_reason = deny_reason.as_deref(),
                    shown_any_command = shown.map(|w| w.any_command),
                    shown_secrets_unmasked = shown.map(|w| w.secrets_unmasked),
                    shown_heavy = shown.map(|w| w.heavy),
                    // A JSON list: names may hold any character
                    shown_targets = shown_targets
                        .as_ref()
                        .and_then(|t| serde_json::to_string(t).ok()),
                    shown_digest = shown_digest.as_deref(),
                    duration_seconds = *duration_seconds,
                    related_users = %format_related_ids(&related),
                    related_access_roles = %format_related_ids(&roles),
                    "Ticket request decided"
                );
            }
            Self::EntryPointRefused {
                user_id,
                username,
                protocol,
                via,
                account_disabled,
                client_ip,
            } => {
                let message = if *account_disabled {
                    "Refused: the account is disabled"
                } else {
                    "Refused: this entry point is disabled for the user"
                };
                info!(
                    target: "audit",
                    _type = "EntryPointRefused1",
                    user_id = %user_id,
                    username = %username,
                    protocol = %protocol,
                    via = %via,
                    account_disabled = *account_disabled,
                    client_ip = %ip_or_unknown(client_ip.as_ref()),
                    related_users = %format_related_ids(&[*user_id]),
                    "{message}"
                );
            }
            Self::AgentRequestRefused {
                credential_id,
                user_id,
                username,
                method,
                path,
                client_ip,
            } => {
                info!(
                    target: "audit",
                    _type = "AgentRequestRefused1",
                    principal_kind = "agent",
                    credential_id = %credential_id,
                    user_id = %user_id,
                    username = %username,
                    method = %method,
                    path = %path,
                    client_ip = %ip_or_unknown(client_ip.as_ref()),
                    related_users = %format_related_ids(&[*user_id]),
                    "Agent credential refused outside the agent API"
                );
            }
            Self::AgentReportSubmitted {
                report_id,
                kind,
                severity,
                user_id,
                username,
                credential_id,
                target_name,
                body_bytes,
            } => {
                info!(
                    target: "audit",
                    _type = "AgentReportSubmitted1",
                    principal_kind = "agent",
                    report_id = %report_id,
                    report_kind = %kind,
                    severity = %severity,
                    user_id = %user_id,
                    username = %username,
                    credential_id = %credential_id,
                    target_name = target_name.as_deref().unwrap_or(""),
                    body_bytes = *body_bytes,
                    related_users = %format_related_ids(&[*user_id]),
                    "Agent filed a report"
                );
            }
            Self::AgentReportsPurged { count, older_than } => {
                info!(
                    target: "audit",
                    _type = "AgentReportsPurged1",
                    count = *count,
                    older_than = rfc3339(*older_than),
                    "Deleted agent reports past their retention"
                );
            }
            Self::ChatTicketDecision {
                request_id,
                approved,
                discord_user_id,
                user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "ChatTicketDecision1",
                    request_id = %request_id,
                    approved = *approved,
                    via = "discord",
                    discord_user_id = %discord_user_id,
                    actor_user_id = %user_id,
                    related_users = %format_related_ids(&[*user_id]),
                    "Ticket request decided from Discord"
                );
            }
            Self::ChatTicketDecisionRefused {
                request_id,
                discord_user_id,
                user_id,
                reason,
            } => {
                let related: Vec<UserId> = user_id.iter().copied().collect();
                info!(
                    target: "audit",
                    _type = "ChatTicketDecisionRefused1",
                    request_id = %request_id,
                    via = "discord",
                    discord_user_id = discord_user_id.as_deref(),
                    actor_user_id = user_id.map(|id| id.to_string()),
                    reason = %reason,
                    related_users = %format_related_ids(&related),
                    "Discord button press refused"
                );
            }
            Self::ChatLoginDecision {
                session_id,
                login_user_id,
                approved,
                discord_guild_id,
                discord_user_id,
                user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "ChatLoginDecision1",
                    session = %session_id,
                    login_user_id = %login_user_id,
                    approved = *approved,
                    via = "discord",
                    discord_guild_id = %discord_guild_id,
                    discord_user_id = %discord_user_id,
                    actor_user_id = %user_id,
                    related_users = %format_related_ids(&[*login_user_id, *user_id]),
                    "Login approval decided from Discord"
                );
            }
            Self::ChatLoginDecisionRefused {
                post_id,
                session_id,
                discord_guild_id,
                discord_user_id,
                user_id,
                reason,
            } => {
                let related: Vec<UserId> = user_id.iter().copied().collect();
                info!(
                    target: "audit",
                    _type = "ChatLoginDecisionRefused1",
                    post_id = post_id.map(|id| id.to_string()),
                    session = session_id.map(|id| id.to_string()),
                    via = "discord",
                    discord_guild_id = discord_guild_id.as_deref(),
                    discord_user_id = discord_user_id.as_deref(),
                    actor_user_id = user_id.map(|id| id.to_string()),
                    reason = %reason,
                    related_users = %format_related_ids(&related),
                    "Discord login approval button press refused"
                );
            }
            Self::ChatApprovalCancel {
                kind,
                ref_id,
                discord_guild_id,
                discord_user_id,
                user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "ChatApprovalCancel1",
                    kind = *kind,
                    ref_id = %ref_id,
                    via = "discord",
                    discord_guild_id = %discord_guild_id,
                    discord_user_id = %discord_user_id,
                    actor_user_id = %user_id,
                    related_users = %format_related_ids(&[*user_id]),
                    "Approval cancelled from Discord"
                );
            }
            Self::ChatApprovalCancelRefused {
                kind,
                ref_id,
                discord_guild_id,
                discord_user_id,
                user_id,
                reason,
            } => {
                let related: Vec<UserId> = user_id.iter().copied().collect();
                info!(
                    target: "audit",
                    _type = "ChatApprovalCancelRefused1",
                    kind = *kind,
                    ref_id = ref_id.map(|id| id.to_string()),
                    via = "discord",
                    discord_guild_id = discord_guild_id.as_deref(),
                    discord_user_id = discord_user_id.as_deref(),
                    actor_user_id = user_id.map(|id| id.to_string()),
                    reason = %reason,
                    related_users = %format_related_ids(&related),
                    "Discord cancel button press refused"
                );
            }
            Self::DiscordUserLinked {
                discord_user_id,
                user_id,
                username,
                actor_user_id,
            } => {
                let related: Vec<UserId> =
                    std::iter::once(*user_id).chain(*actor_user_id).collect();
                info!(
                    target: "audit",
                    _type = "DiscordUserLinked1",
                    discord_user_id = %discord_user_id,
                    user_id = %user_id,
                    username = %username,
                    actor_user_id = actor_user_id.map(|id| id.to_string()),
                    related_users = %format_related_ids(&related),
                    "Linked a Discord account to a user"
                );
            }
            Self::DiscordUserUnlinked {
                discord_user_id,
                user_id,
                username,
                actor_user_id,
            } => {
                let related: Vec<UserId> =
                    std::iter::once(*user_id).chain(*actor_user_id).collect();
                info!(
                    target: "audit",
                    _type = "DiscordUserUnlinked1",
                    discord_user_id = %discord_user_id,
                    user_id = %user_id,
                    username = %username,
                    actor_user_id = actor_user_id.map(|id| id.to_string()),
                    related_users = %format_related_ids(&related),
                    "Unlinked a Discord account from a user"
                );
            }
            Self::TicketApprovalCancelled {
                request_id,
                user_id,
                username,
                role_id,
                role_name,
                actor_user_id,
                actor_username,
                via,
                role_ended,
                kept_until,
            } => {
                let mut related = vec![*user_id];
                related.extend(*actor_user_id);
                let roles: Vec<RoleId> = role_id.iter().copied().collect();
                info!(
                    target: "audit",
                    _type = "TicketApprovalCancelled1",
                    request_id = %request_id,
                    user_id = %user_id,
                    username = username.as_deref(),
                    role_id = role_id.map(|id| id.to_string()),
                    role_name = role_name.as_deref(),
                    actor_user_id = actor_user_id.map(|id| id.to_string()),
                    actor_username = actor_username.as_deref(),
                    via = via_name(*via),
                    role_ended = *role_ended,
                    kept_until = kept_until.map(rfc3339),
                    related_users = %format_related_ids(&related),
                    related_access_roles = %format_related_ids(&roles),
                    "Approval of a ticket request cancelled"
                );
            }
            Self::LoginApprovalCancelled {
                session_id,
                user_id,
                username,
                target,
                scope,
                actor_user_id,
                actor_username,
                via,
                connection_closed,
                reuse_ended,
            } => {
                let mut related = vec![*user_id];
                related.extend(*actor_user_id);
                info!(
                    target: "audit",
                    _type = "LoginApprovalCancelled1",
                    session = %session_id,
                    user_id = %user_id,
                    username = %username,
                    target_name = %target,
                    scope = scope.map(|s| format!("{s:?}")),
                    actor_user_id = actor_user_id.map(|id| id.to_string()),
                    actor_username = actor_username.as_deref(),
                    via = via_name(*via),
                    connection_closed = *connection_closed,
                    reuse_ended = *reuse_ended,
                    related_users = %format_related_ids(&related),
                    "Approval of a login cancelled"
                );
            }
            Self::SlackApprovalCancel {
                kind,
                ref_id,
                slack_team_id,
                slack_user_id,
                user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "SlackApprovalCancel1",
                    kind = *kind,
                    ref_id = %ref_id,
                    via = "slack",
                    slack_team_id = %slack_team_id,
                    slack_user_id = %slack_user_id,
                    actor_user_id = %user_id,
                    related_users = %format_related_ids(&[*user_id]),
                    "Approval cancelled from Slack"
                );
            }
            Self::SlackApprovalCancelRefused {
                kind,
                ref_id,
                slack_team_id,
                slack_user_id,
                user_id,
                reason,
            } => {
                let related: Vec<UserId> = user_id.iter().copied().collect();
                info!(
                    target: "audit",
                    _type = "SlackApprovalCancelRefused1",
                    kind = *kind,
                    ref_id = ref_id.map(|id| id.to_string()),
                    via = "slack",
                    slack_team_id = slack_team_id.as_deref(),
                    slack_user_id = slack_user_id.as_deref(),
                    actor_user_id = user_id.map(|id| id.to_string()),
                    reason = %reason,
                    related_users = %format_related_ids(&related),
                    "Slack cancel button press refused"
                );
            }
            Self::SlackTicketDecision {
                request_id,
                approved,
                slack_team_id,
                slack_user_id,
                user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "SlackTicketDecision1",
                    request_id = %request_id,
                    approved = *approved,
                    via = "slack",
                    slack_team_id = %slack_team_id,
                    slack_user_id = %slack_user_id,
                    actor_user_id = %user_id,
                    related_users = %format_related_ids(&[*user_id]),
                    "Ticket request decided from Slack"
                );
            }
            Self::SlackTicketDecisionRefused {
                request_id,
                slack_team_id,
                slack_user_id,
                user_id,
                reason,
            } => {
                let related: Vec<UserId> = user_id.iter().copied().collect();
                info!(
                    target: "audit",
                    _type = "SlackTicketDecisionRefused1",
                    request_id = request_id.map(|id| id.to_string()),
                    via = "slack",
                    slack_team_id = slack_team_id.as_deref(),
                    slack_user_id = slack_user_id.as_deref(),
                    actor_user_id = user_id.map(|id| id.to_string()),
                    reason = %reason,
                    related_users = %format_related_ids(&related),
                    "Slack button press refused"
                );
            }
            Self::SlackLoginDecision {
                session_id,
                login_user_id,
                approved,
                slack_team_id,
                slack_user_id,
                user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "SlackLoginDecision1",
                    session = %session_id,
                    login_user_id = %login_user_id,
                    approved = *approved,
                    via = "slack",
                    slack_team_id = %slack_team_id,
                    slack_user_id = %slack_user_id,
                    actor_user_id = %user_id,
                    related_users = %format_related_ids(&[*login_user_id, *user_id]),
                    "Login approval decided from Slack"
                );
            }
            Self::SlackLoginDecisionRefused {
                post_id,
                session_id,
                slack_team_id,
                slack_user_id,
                user_id,
                reason,
            } => {
                let related: Vec<UserId> = user_id.iter().copied().collect();
                info!(
                    target: "audit",
                    _type = "SlackLoginDecisionRefused1",
                    post_id = post_id.map(|id| id.to_string()),
                    session = session_id.map(|id| id.to_string()),
                    via = "slack",
                    slack_team_id = slack_team_id.as_deref(),
                    slack_user_id = slack_user_id.as_deref(),
                    actor_user_id = user_id.map(|id| id.to_string()),
                    reason = %reason,
                    related_users = %format_related_ids(&related),
                    "Slack login approval button press refused"
                );
            }
            Self::SlackUserLinked {
                slack_team_id,
                slack_user_id,
                user_id,
                username,
                actor_user_id,
            } => {
                let related: Vec<UserId> =
                    std::iter::once(*user_id).chain(*actor_user_id).collect();
                info!(
                    target: "audit",
                    _type = "SlackUserLinked1",
                    slack_team_id = %slack_team_id,
                    slack_user_id = %slack_user_id,
                    user_id = %user_id,
                    username = %username,
                    actor_user_id = actor_user_id.map(|id| id.to_string()),
                    related_users = %format_related_ids(&related),
                    "Linked a Slack account to a user"
                );
            }
            Self::SlackUserUnlinked {
                slack_team_id,
                slack_user_id,
                user_id,
                username,
                actor_user_id,
            } => {
                let related: Vec<UserId> =
                    std::iter::once(*user_id).chain(*actor_user_id).collect();
                info!(
                    target: "audit",
                    _type = "SlackUserUnlinked1",
                    slack_team_id = %slack_team_id,
                    slack_user_id = %slack_user_id,
                    user_id = %user_id,
                    username = %username,
                    actor_user_id = actor_user_id.map(|id| id.to_string()),
                    related_users = %format_related_ids(&related),
                    "Unlinked a Slack account from a user"
                );
            }
            Self::ChatSettingsChanged {
                integration,
                saved,
                reset,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "ChatSettingsChanged1",
                    integration = %integration,
                    saved = %saved.join(","),
                    reset = %reset.join(","),
                    actor_user_id = %actor_user_id,
                    related_users = %format_related_ids(&[*actor_user_id]),
                    "Changed chat integration settings"
                );
            }
            Self::BackgroundTaskStopped {
                task,
                part,
                location,
                message,
                backtrace,
            } => {
                error!(
                    target: "audit",
                    _type = "BackgroundTaskStopped1",
                    task = %task,
                    part = %part,
                    location = %location.as_deref().unwrap_or("-"),
                    error = %message,
                    backtrace = %backtrace,
                    "A background task stopped; it is not started again until an administrator does"
                );
            }
            Self::LogEntriesNotStored { count, first, last } => {
                warn!(
                    target: "audit",
                    _type = "LogEntriesNotStored1",
                    count = *count,
                    first = %rfc3339(*first),
                    last = %rfc3339(*last),
                    "Log entries could not be stored in the database"
                );
            }
            Self::BackgroundTaskStarted {
                task,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "BackgroundTaskStarted1",
                    task = %task,
                    actor_user_id = %actor_user_id,
                    related_users = %format_related_ids(&[*actor_user_id]),
                    "Started a stopped background task again"
                );
            }
            Self::RegisteredCommandChanged {
                action,
                command_id,
                name,
                program,
                args,
                params,
                all_targets,
                targets,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "RegisteredCommandChanged1",
                    action,
                    command_id = %command_id,
                    name = %name,
                    program = %program,
                    args = %args,
                    params = %params.replace('\n', "; "),
                    all_targets,
                    target_ids = %targets
                        .iter()
                        .map(|(id, _)| id.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    target_names = %targets
                        .iter()
                        .map(|(_, name)| name.as_str())
                        .collect::<Vec<_>>()
                        .join(","),
                    actor_user_id = %actor_user_id,
                    related_users = %format_related_ids(&[*actor_user_id]),
                    "Registered command changed"
                );
            }
            Self::RoleCommandsChanged {
                role_id,
                role_name,
                any_command,
                secrets_unmasked,
                commands,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "RoleCommandsChanged1",
                    role_id = %role_id,
                    role_name = %role_name,
                    any_command,
                    secrets_unmasked,
                    commands = %commands.join(","),
                    actor_user_id = %actor_user_id,
                    related_users = %format_related_ids(&[*actor_user_id]),
                    related_access_roles = %format_related_ids(&[*role_id]),
                    "Role command permissions changed"
                );
            }
            Self::RoleHeavyChanged {
                role_id,
                role_name,
                heavy,
                actor_user_id,
            } => {
                info!(
                    target: "audit",
                    _type = "RoleHeavyChanged1",
                    role_id = %role_id,
                    role_name = %role_name,
                    heavy,
                    actor_user_id = %actor_user_id,
                    related_users = %format_related_ids(&[*actor_user_id]),
                    related_access_roles = %format_related_ids(&[*role_id]),
                    "Role heavy mark changed"
                );
            }
            Self::RequestableRoleChanged {
                role_id,
                role_name,
                requestable,
                max_duration_seconds,
                requestable_by_role_id,
                actor_user_id,
            } => {
                let related_roles: Vec<RoleId> = std::iter::once(*role_id)
                    .chain(*requestable_by_role_id)
                    .collect();
                info!(
                    target: "audit",
                    _type = "RequestableRoleChanged1",
                    role_id = %role_id,
                    role_name = %role_name,
                    requestable,
                    max_duration_seconds = ?max_duration_seconds,
                    requestable_by_role_id = ?requestable_by_role_id,
                    actor_user_id = %actor_user_id,
                    related_users = %format_related_ids(&[*actor_user_id]),
                    related_access_roles = %format_related_ids(&related_roles),
                    "Requestable role changed"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deletion_failure_reason_is_logged_on_one_line_and_bounded() {
        assert_eq!(
            deletion_failure_reason("database error: FOREIGN KEY constraint failed"),
            "database error: FOREIGN KEY constraint failed"
        );
        assert_eq!(
            deletion_failure_reason("a\nUserDeleted1 forged"),
            "a UserDeleted1 forged"
        );
        let long = "x".repeat(MAX_DELETION_FAILURE_REASON_CHARS + 50);
        assert_eq!(
            deletion_failure_reason(&long).chars().count(),
            MAX_DELETION_FAILURE_REASON_CHARS
        );
    }

    #[test]
    fn a_requested_name_is_logged_on_one_line_and_bounded() {
        assert_eq!(requested_name(None), "");
        assert_eq!(requested_name(Some("本番サーバー")), "本番サーバー");
        assert_eq!(
            requested_name(Some("db\nTicketCreated1 forged\r\u{2028}x")),
            "db TicketCreated1 forged  x"
        );
        let long = "あ".repeat(MAX_REQUESTED_NAME_CHARS + 50);
        assert_eq!(
            requested_name(Some(&long)).chars().count(),
            MAX_REQUESTED_NAME_CHARS
        );
        // Invisible and text-direction characters are dropped
        assert_eq!(requested_name(Some("a\u{202e}b\u{200b}c")), "abc");
    }
}
