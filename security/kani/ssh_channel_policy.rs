#[path = "../../warpgate-common/src/ssh_channel_policy.rs"]
mod ssh_channel_policy;

use ssh_channel_policy::{SshChannelGrants, SshChannelKind, first_refused};

fn any_grants() -> SshChannelGrants {
    SshChannelGrants {
        shell: kani::any(),
        exec: kani::any(),
        sftp: kani::any(),
        other_subsystems: kani::any(),
        pty: kani::any(),
        local_port_forwarding: kani::any(),
        remote_port_forwarding: kani::any(),
        local_socket_forwarding: kani::any(),
        remote_socket_forwarding: kani::any(),
        x11_forwarding: kani::any(),
        agent_forwarding: kani::any(),
    }
}

fn any_kind() -> SshChannelKind {
    let index: usize = kani::any();
    kani::assume(index < SshChannelKind::ALL.len());
    SshChannelKind::ALL[index]
}

/// The switch the policy has for a kind. `None` for the kind with no switch
/// of its own.
fn switch(grants: &SshChannelGrants, kind: SshChannelKind) -> Option<bool> {
    match kind {
        SshChannelKind::Shell => Some(grants.shell),
        SshChannelKind::Exec => Some(grants.exec),
        SshChannelKind::Sftp => Some(grants.sftp),
        SshChannelKind::OtherSubsystem => Some(grants.other_subsystems),
        SshChannelKind::Pty => Some(grants.pty),
        SshChannelKind::LocalPortForward => Some(grants.local_port_forwarding),
        SshChannelKind::RemotePortForward => Some(grants.remote_port_forwarding),
        SshChannelKind::LocalSocketForward => Some(grants.local_socket_forwarding),
        SshChannelKind::RemoteSocketForward => Some(grants.remote_socket_forwarding),
        SshChannelKind::X11Forward => Some(grants.x11_forwarding),
        SshChannelKind::AgentForward => Some(grants.agent_forwarding),
        SshChannelKind::Unclassified => None,
    }
}

#[kani::proof]
fn a_kind_the_policy_does_not_allow_is_never_permitted() {
    let grants = any_grants();
    let kind = any_kind();
    kani::cover!(!grants.permits(kind), "some request is refused");
    kani::cover!(
        grants.permits(SshChannelKind::Unclassified),
        "an unrestricted policy permits unclassified requests"
    );
    if grants.permits(kind) {
        match switch(&grants, kind) {
            Some(allowed) => assert!(allowed),
            // A kind without its own switch needs every switch on
            None => assert_eq!(grants, SshChannelGrants::UNRESTRICTED),
        }
    }
}

#[kani::proof]
fn a_kind_the_policy_allows_is_permitted() {
    let grants = any_grants();
    let kind = any_kind();
    if switch(&grants, kind) == Some(true) || grants == SshChannelGrants::UNRESTRICTED {
        assert!(grants.permits(kind));
    }
}

#[kani::proof]
fn a_restrictive_policy_refuses_unclassified_requests() {
    let grants = any_grants();
    assert_eq!(
        grants.permits(SshChannelKind::Unclassified),
        grants == SshChannelGrants::UNRESTRICTED
    );
}

#[kani::proof]
fn exec_only_permits_nothing_but_exec() {
    let kind = any_kind();
    assert_eq!(
        SshChannelGrants::EXEC_ONLY.permits(kind),
        kind == SshChannelKind::Exec
    );
}

#[kani::proof]
fn requests_accepted_before_the_policy_was_known_are_rechecked() {
    let grants = any_grants();
    let first = any_kind();
    let second = any_kind();
    kani::cover!(
        grants.permits(first) && !grants.permits(second),
        "the second of two queued requests is the refused one"
    );
    match first_refused(&grants, [first, second]) {
        Some(refused) => {
            assert!(refused == first || refused == second);
            assert!(!grants.permits(refused));
        }
        None => {
            assert!(grants.permits(first));
            assert!(grants.permits(second));
        }
    }
}

/// docs/named-operations.md「カタログを設定したターゲットでは、チャネルポリシーが
/// exec だけを許すときに限って操作を実行します。」
#[kani::proof]
fn exec_only_means_exec_and_nothing_else() {
    let grants = any_grants();
    assert_eq!(grants.is_exec_only(), grants == SshChannelGrants::EXEC_ONLY);
    if grants.is_exec_only() {
        let kind = any_kind();
        assert_eq!(grants.permits(kind), kind == SshChannelKind::Exec);
    }
    kani::cover!(grants.is_exec_only(), "an exec-only policy");
    kani::cover!(
        grants.exec && grants.sftp && !grants.is_exec_only(),
        "exec with SFTP is not exec-only"
    );
}
