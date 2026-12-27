//! The browser terminal is a shell on a terminal, so the user's roles for
//! the target must give "any command" (docs/registered-commands.md). It is
//! checked when the session is created and again before every terminal the
//! session opens, so a role that is revoked or loses "any command" stops new
//! terminals in a session that is already open. The terminals already open
//! end with the session, which is closed once "any command" is lost.

use sea_orm::DatabaseConnection;
use tracing::{error, warn};
use warpgate_common::role_command_policy::admits_request;
use warpgate_common::ssh_channel_policy::SshChannelKind;
use warpgate_common::{TargetId, UserId, UserSessionId, WarpgateError};
use warpgate_core::command_access::{
    AnyCommandUse, CommandPermission, EffectiveAccess, effective_access,
};

/// Why a terminal is refused, as the SSH server's command check records it,
/// or `None` if it may open. A failed lookup refuses
pub fn terminal_refusal(
    access: &Result<Option<EffectiveAccess>, WarpgateError>,
) -> Option<&'static str> {
    match access {
        Err(_) => Some("lookup_failed"),
        Ok(None) => Some("no_access"),
        Ok(Some(access)) => {
            let any_command = access.commands == CommandPermission::Any;
            // A terminal is not an exec request
            (!admits_request(any_command, false)).then_some("registered_commands_only")
        }
    }
}

/// Whose roles a Web SSH session is checked against
pub struct TerminalAccess {
    pub db: DatabaseConnection,
    pub user_id: UserId,
    pub username: String,
    pub target_id: TargetId,
    pub target_name: String,
}

impl TerminalAccess {
    /// What a terminal that passed [`Self::check`] uses. Web SSH takes no
    /// tickets
    pub const fn any_command_use(&self) -> AnyCommandUse {
        AnyCommandUse {
            user_id: self.user_id,
            target_id: self.target_id,
            ticket: false,
        }
    }

    /// Reads the user's access now. A refusal is audited and its reason
    /// returned. `session` is `None` before the session exists
    pub async fn check(&self, session: Option<UserSessionId>) -> Result<(), &'static str> {
        let access = effective_access(&self.db, self.user_id, self.target_id).await;
        if let Err(error) = &access {
            error!(%error, "Could not look up the user's access to the target");
        }
        let Some(reason) = terminal_refusal(&access) else {
            return Ok(());
        };
        warn!(
            target: "audit",
            _type = "SshCommandDenied1",
            session = %session.map_or_else(String::new, |id| id.to_string()),
            target_name = %self.target_name,
            user = %self.username,
            kind = SshChannelKind::Shell.as_str(),
            reason,
            requested_by = "web-ssh",
            "Web SSH refused by the user's command permissions"
        );
        Err(reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access(commands: CommandPermission) -> Result<Option<EffectiveAccess>, WarpgateError> {
        Ok(Some(EffectiveAccess {
            commands,
            secrets_masked: true,
            roles: vec![],
        }))
    }

    #[test]
    fn a_terminal_needs_any_command() {
        assert_eq!(terminal_refusal(&access(CommandPermission::Any)), None);
        assert_eq!(
            terminal_refusal(&access(CommandPermission::Only(vec![]))),
            Some("registered_commands_only")
        );
        assert_eq!(terminal_refusal(&Ok(None)), Some("no_access"));
        assert_eq!(
            terminal_refusal(&Err(WarpgateError::InconsistentState(String::new()))),
            Some("lookup_failed")
        );
    }
}
