//! Which SSH channels and channel requests a target lets a user open.
//!
//! Dependency-free so the Kani harness in `security/kani` can load this file
//! as is. The configuration type with its serde and API derives lives in
//! `config/target.rs` and converts into [`SshChannelGrants`].

/// Everything a client can ask the gateway to open or start on a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SshChannelKind {
    /// `shell` request on a session channel
    Shell,
    /// `exec` request on a session channel
    Exec,
    /// `subsystem` request named exactly `sftp`
    Sftp,
    /// `subsystem` request with any other name
    OtherSubsystem,
    /// `pty-req` on a session channel
    Pty,
    /// `direct-tcpip` channel opened by the client (`ssh -L`, `ssh -W`)
    LocalPortForward,
    /// `tcpip-forward` / `cancel-tcpip-forward` global requests (`ssh -R`)
    /// and the `forwarded-tcpip` channels the target opens for them
    RemotePortForward,
    /// `direct-streamlocal@openssh.com` channel opened by the client
    LocalSocketForward,
    /// `streamlocal-forward@openssh.com` and its cancel request, and the
    /// `forwarded-streamlocal@openssh.com` channels the target opens for them
    RemoteSocketForward,
    /// `x11-req` and the `x11` channels the target opens for it
    X11Forward,
    /// `auth-agent-req@openssh.com` and the agent channels the target opens
    AgentForward,
    /// Anything the gateway cannot place in one of the kinds above. Only an
    /// unrestricted policy permits it
    Unclassified,
}

impl SshChannelKind {
    pub const ALL: [Self; 12] = [
        Self::Shell,
        Self::Exec,
        Self::Sftp,
        Self::OtherSubsystem,
        Self::Pty,
        Self::LocalPortForward,
        Self::RemotePortForward,
        Self::LocalSocketForward,
        Self::RemoteSocketForward,
        Self::X11Forward,
        Self::AgentForward,
        Self::Unclassified,
    ];

    /// Stable name for audit events
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shell => "shell",
            Self::Exec => "exec",
            Self::Sftp => "sftp",
            Self::OtherSubsystem => "other_subsystem",
            Self::Pty => "pty",
            Self::LocalPortForward => "local_port_forward",
            Self::RemotePortForward => "remote_port_forward",
            Self::LocalSocketForward => "local_socket_forward",
            Self::RemoteSocketForward => "remote_socket_forward",
            Self::X11Forward => "x11_forward",
            Self::AgentForward => "agent_forward",
            Self::Unclassified => "unclassified",
        }
    }
}

/// The permissions of one target. All `true` is the unrestricted policy,
/// which is also how targets behaved before the policy existed.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SshChannelGrants {
    pub shell: bool,
    pub exec: bool,
    pub sftp: bool,
    pub other_subsystems: bool,
    pub pty: bool,
    pub local_port_forwarding: bool,
    pub remote_port_forwarding: bool,
    pub local_socket_forwarding: bool,
    pub remote_socket_forwarding: bool,
    pub x11_forwarding: bool,
    pub agent_forwarding: bool,
}

impl SshChannelGrants {
    pub const UNRESTRICTED: Self = Self {
        shell: true,
        exec: true,
        sftp: true,
        other_subsystems: true,
        pty: true,
        local_port_forwarding: true,
        remote_port_forwarding: true,
        local_socket_forwarding: true,
        remote_socket_forwarding: true,
        x11_forwarding: true,
        agent_forwarding: true,
    };

    /// Command execution without a terminal and without any forwarding
    pub const EXEC_ONLY: Self = Self {
        shell: false,
        exec: true,
        sftp: false,
        other_subsystems: false,
        pty: false,
        local_port_forwarding: false,
        remote_port_forwarding: false,
        local_socket_forwarding: false,
        remote_socket_forwarding: false,
        x11_forwarding: false,
        agent_forwarding: false,
    };

    /// `true` when every kind is permitted
    pub const fn is_unrestricted(&self) -> bool {
        self.shell
            && self.exec
            && self.sftp
            && self.other_subsystems
            && self.pty
            && self.local_port_forwarding
            && self.remote_port_forwarding
            && self.local_socket_forwarding
            && self.remote_socket_forwarding
            && self.x11_forwarding
            && self.agent_forwarding
    }

    /// Command execution and nothing else: what a target with named
    /// operations requires
    pub const fn is_exec_only(&self) -> bool {
        self.exec
            && !self.shell
            && !self.sftp
            && !self.other_subsystems
            && !self.pty
            && !self.local_port_forwarding
            && !self.remote_port_forwarding
            && !self.local_socket_forwarding
            && !self.remote_socket_forwarding
            && !self.x11_forwarding
            && !self.agent_forwarding
    }

    /// The only decision the gateway makes about a channel or request kind
    pub const fn permits(&self, kind: SshChannelKind) -> bool {
        match kind {
            SshChannelKind::Shell => self.shell,
            SshChannelKind::Exec => self.exec,
            SshChannelKind::Sftp => self.sftp,
            SshChannelKind::OtherSubsystem => self.other_subsystems,
            SshChannelKind::Pty => self.pty,
            SshChannelKind::LocalPortForward => self.local_port_forwarding,
            SshChannelKind::RemotePortForward => self.remote_port_forwarding,
            SshChannelKind::LocalSocketForward => self.local_socket_forwarding,
            SshChannelKind::RemoteSocketForward => self.remote_socket_forwarding,
            SshChannelKind::X11Forward => self.x11_forwarding,
            SshChannelKind::AgentForward => self.agent_forwarding,
            SshChannelKind::Unclassified => self.is_unrestricted(),
        }
    }
}

/// Subsystem names are case-sensitive in SSH, but a target might not treat
/// them so. A name that is `sftp` only after ignoring ASCII case, surrounding
/// whitespace or NUL bytes is [`SshChannelKind::Unclassified`], so neither an
/// SFTP grant nor an other-subsystems grant lets it through on its own.
pub fn classify_subsystem(name: &str) -> SshChannelKind {
    if name == "sftp" {
        return SshChannelKind::Sftp;
    }
    let trimmed = name.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\0');
    if trimmed.eq_ignore_ascii_case("sftp") {
        SshChannelKind::Unclassified
    } else {
        SshChannelKind::OtherSubsystem
    }
}

/// The first kind in `granted` that `grants` does not permit. Used when the
/// policy becomes known only after requests were already accepted, as with
/// the SSH target selection menu.
pub fn first_refused(
    grants: &SshChannelGrants,
    granted: impl IntoIterator<Item = SshChannelKind>,
) -> Option<SshChannelKind> {
    granted.into_iter().find(|kind| !grants.permits(*kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrestricted_permits_every_kind() {
        for kind in SshChannelKind::ALL {
            assert!(SshChannelGrants::UNRESTRICTED.permits(kind), "{kind:?}");
        }
    }

    #[test]
    fn exec_only_permits_exec_alone() {
        for kind in SshChannelKind::ALL {
            assert_eq!(
                SshChannelGrants::EXEC_ONLY.permits(kind),
                kind == SshChannelKind::Exec,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn exec_only_is_recognised() {
        assert!(SshChannelGrants::EXEC_ONLY.is_exec_only());
        assert!(!SshChannelGrants::UNRESTRICTED.is_exec_only());
        let mut grants = SshChannelGrants::EXEC_ONLY;
        grants.sftp = true;
        assert!(!grants.is_exec_only());
    }

    #[test]
    fn unclassified_requires_an_unrestricted_policy() {
        let mut grants = SshChannelGrants::UNRESTRICTED;
        grants.x11_forwarding = false;
        assert!(!grants.permits(SshChannelKind::Unclassified));
        assert!(grants.permits(SshChannelKind::Shell));
    }

    #[test]
    fn subsystem_names() {
        assert_eq!(classify_subsystem("sftp"), SshChannelKind::Sftp);
        for variant in ["SFTP", "Sftp", " sftp", "sftp\0", "sftp\n"] {
            assert_eq!(
                classify_subsystem(variant),
                SshChannelKind::Unclassified,
                "{variant:?}"
            );
        }
        assert_eq!(
            classify_subsystem("netconf"),
            SshChannelKind::OtherSubsystem
        );
        assert_eq!(classify_subsystem(""), SshChannelKind::OtherSubsystem);
        assert_eq!(classify_subsystem("sftp2"), SshChannelKind::OtherSubsystem);
    }

    #[test]
    fn sftp_variant_is_refused_even_with_other_subsystems_allowed() {
        let mut grants = SshChannelGrants::EXEC_ONLY;
        grants.other_subsystems = true;
        assert!(!grants.permits(classify_subsystem("SFTP")));
        grants.sftp = true;
        assert!(!grants.permits(classify_subsystem("SFTP")));
        assert!(grants.permits(classify_subsystem("sftp")));
    }

    #[test]
    fn first_refused_reports_a_request_made_before_the_policy_was_known() {
        let granted = [SshChannelKind::Pty, SshChannelKind::Shell];
        assert_eq!(
            first_refused(&SshChannelGrants::EXEC_ONLY, granted),
            Some(SshChannelKind::Pty)
        );
        assert_eq!(
            first_refused(&SshChannelGrants::UNRESTRICTED, granted),
            None
        );
        assert_eq!(first_refused(&SshChannelGrants::EXEC_ONLY, []), None);
    }
}
