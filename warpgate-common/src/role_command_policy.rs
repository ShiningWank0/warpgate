//! What a user may run on a target, from the roles they hold that include
//! the target. One rule for every account: people and agents alike.
//!
//! Dependency-free so the Kani harness in `security/kani` can load this file
//! as is. The database lookup lives in `warpgate_core::command_access`.

/// What one role allows on its targets
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoleCommands {
    /// Any command; otherwise only the registered commands assigned to it
    pub any_command: bool,
    pub secrets_unmasked: bool,
}

/// The union of every role a user holds that includes the target
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CombinedAccess {
    /// Some role allows any command
    pub any_command: bool,
    /// No role turns masking off
    pub secrets_masked: bool,
}

/// `None` when no role includes the target: nothing is allowed
pub fn combine(roles: &[RoleCommands]) -> Option<CombinedAccess> {
    if roles.is_empty() {
        return None;
    }
    let mut any_command = false;
    let mut unmasked = false;
    for role in roles {
        any_command = any_command || role.any_command;
        unmasked = unmasked || role.secrets_unmasked;
    }
    Some(CombinedAccess {
        any_command,
        secrets_masked: !unmasked,
    })
}

/// Whether a request of this kind may go on to the target. Without "any
/// command" only `exec` is possible, and only of a registered command
/// (see [`command_permitted`]): no shell, terminal, subsystem or forwarding.
/// With it, the target's own channel policy still applies
pub const fn admits_request(any_command: bool, is_exec: bool) -> bool {
    any_command || is_exec
}

/// Whether an exec request may run. `registered_for_user`: the request names
/// a registered command that one of the user's roles for the target assigns,
/// and its arguments were accepted. With "any command" the request is
/// passed on as the client wrote it
pub const fn command_permitted(any_command: bool, registered_for_user: bool) -> bool {
    any_command || registered_for_user
}

/// Whether a registered command that a role assigns may run on the target.
/// `all_targets`: the command is not limited to some targets.
/// `target_listed`: the target is one the command is limited to. Without
/// `all_targets`, a command limited to no target runs nowhere. This only
/// narrows what the roles allow; a role with "any command" does not use
/// registered commands and is not affected
pub const fn runs_on_target(all_targets: bool, target_listed: bool) -> bool {
    all_targets || target_listed
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESTRICTED: RoleCommands = RoleCommands {
        any_command: false,
        secrets_unmasked: false,
    };

    #[test]
    fn no_role_allows_nothing() {
        assert_eq!(combine(&[]), None);
    }

    #[test]
    fn roles_add_up() {
        assert_eq!(
            combine(&[RESTRICTED]),
            Some(CombinedAccess {
                any_command: false,
                secrets_masked: true
            })
        );
        let any = RoleCommands {
            any_command: true,
            ..RESTRICTED
        };
        let unmasked = RoleCommands {
            secrets_unmasked: true,
            ..RESTRICTED
        };
        assert_eq!(
            combine(&[RESTRICTED, any, unmasked]),
            Some(CombinedAccess {
                any_command: true,
                secrets_masked: false
            })
        );
    }

    #[test]
    fn restricted_access_is_exec_of_registered_commands() {
        assert!(!admits_request(false, false));
        assert!(admits_request(false, true));
        assert!(admits_request(true, false));
        assert!(!command_permitted(false, false));
        assert!(command_permitted(false, true));
        assert!(command_permitted(true, false));
    }

    #[test]
    fn a_command_limited_to_targets_runs_only_on_them() {
        assert!(runs_on_target(true, false));
        assert!(runs_on_target(true, true));
        assert!(runs_on_target(false, true));
        // Limited to other targets, or to none
        assert!(!runs_on_target(false, false));
    }
}
