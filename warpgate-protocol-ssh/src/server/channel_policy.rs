//! Applies a target's SSH channel policy to one client session.

use warpgate_common::ssh_channel_policy::{SshChannelGrants, SshChannelKind, first_refused};

/// What the gateway knows about the channel policy that applies to requests
#[derive(Debug)]
pub enum ChannelPolicyState {
    /// No target, or not an SSH target: every request is refused
    Unknown,
    /// The target selection menu is open. Its shell, and anything else
    /// requested meanwhile, is queued for whichever target gets selected, so
    /// the kinds are kept and checked against that target's policy
    Provisional(Vec<SshChannelKind>),
    Known {
        target: String,
        grants: SshChannelGrants,
    },
}

/// Why a request was refused
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub kind: SshChannelKind,
    /// `None` when no target policy is known
    pub target: Option<String>,
}

impl ChannelPolicyState {
    /// A request from the client
    pub fn admit(&mut self, kind: SshChannelKind) -> Result<(), Refused> {
        match self {
            Self::Known { grants, .. } if grants.permits(kind) => Ok(()),
            Self::Known { target, .. } => Err(Refused {
                kind,
                target: Some(target.clone()),
            }),
            Self::Provisional(granted) => {
                if !granted.contains(&kind) {
                    granted.push(kind);
                }
                Ok(())
            }
            Self::Unknown => Err(Refused { kind, target: None }),
        }
    }

    /// A channel the target opens towards the client. Only a known policy
    /// can allow one: the target is connected only once one is known
    pub fn admit_from_target(&self, kind: SshChannelKind) -> Result<(), Refused> {
        match self {
            Self::Known { grants, .. } if grants.permits(kind) => Ok(()),
            Self::Known { target, .. } => Err(Refused {
                kind,
                target: Some(target.clone()),
            }),
            Self::Provisional(_) | Self::Unknown => Err(Refused { kind, target: None }),
        }
    }

    /// The target is selected (from the menu). Everything accepted while the
    /// policy was provisional must be allowed by the selected target, or the
    /// selection is refused. The policy is known from here on either way
    pub fn select(&mut self, target: String, grants: SshChannelGrants) -> Result<(), Refused> {
        let previous = std::mem::replace(
            self,
            Self::Known {
                target: target.clone(),
                grants,
            },
        );
        let granted = match previous {
            Self::Provisional(granted) => granted,
            Self::Known { .. } | Self::Unknown => vec![],
        };
        match first_refused(&grants, granted) {
            Some(kind) => Err(Refused {
                kind,
                target: Some(target),
            }),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(grants: SshChannelGrants) -> ChannelPolicyState {
        ChannelPolicyState::Known {
            target: "t".into(),
            grants,
        }
    }

    #[test]
    fn known_policy_decides() {
        let mut state = known(SshChannelGrants::EXEC_ONLY);
        assert_eq!(state.admit(SshChannelKind::Exec), Ok(()));
        for kind in SshChannelKind::ALL {
            if kind != SshChannelKind::Exec {
                assert_eq!(
                    state.admit(kind),
                    Err(Refused {
                        kind,
                        target: Some("t".into())
                    })
                );
                assert!(state.admit_from_target(kind).is_err());
            }
        }
        let mut state = known(SshChannelGrants::UNRESTRICTED);
        for kind in SshChannelKind::ALL {
            assert_eq!(state.admit(kind), Ok(()));
            assert_eq!(state.admit_from_target(kind), Ok(()));
        }
    }

    #[test]
    fn unknown_policy_refuses_everything() {
        let mut state = ChannelPolicyState::Unknown;
        for kind in SshChannelKind::ALL {
            assert_eq!(state.admit(kind), Err(Refused { kind, target: None }));
            assert!(state.admit_from_target(kind).is_err());
        }
    }

    #[test]
    fn menu_requests_are_rechecked_on_selection() {
        let mut state = ChannelPolicyState::Provisional(vec![]);
        assert_eq!(state.admit(SshChannelKind::Pty), Ok(()));
        assert_eq!(state.admit(SshChannelKind::Shell), Ok(()));
        assert_eq!(state.admit(SshChannelKind::Shell), Ok(()));
        // The target can't open channels before it is selected
        assert!(
            state
                .admit_from_target(SshChannelKind::AgentForward)
                .is_err()
        );
        assert_eq!(
            state.select("t".into(), SshChannelGrants::EXEC_ONLY),
            Err(Refused {
                kind: SshChannelKind::Pty,
                target: Some("t".into())
            })
        );
        // Refused or not, later requests follow the selected target's policy
        assert!(state.admit(SshChannelKind::Shell).is_err());
        assert_eq!(state.admit(SshChannelKind::Exec), Ok(()));
    }

    #[test]
    fn a_forward_queued_in_the_menu_is_rechecked_on_selection() {
        let mut state = ChannelPolicyState::Provisional(vec![]);
        assert_eq!(state.admit(SshChannelKind::LocalPortForward), Ok(()));
        let mut grants = SshChannelGrants::UNRESTRICTED;
        grants.local_port_forwarding = false;
        assert_eq!(
            state.select("t".into(), grants),
            Err(Refused {
                kind: SshChannelKind::LocalPortForward,
                target: Some("t".into())
            })
        );
    }

    #[test]
    fn menu_selection_of_an_unrestricted_target_succeeds() {
        let mut state = ChannelPolicyState::Provisional(vec![]);
        for kind in SshChannelKind::ALL {
            assert_eq!(state.admit(kind), Ok(()));
        }
        assert_eq!(
            state.select("t".into(), SshChannelGrants::UNRESTRICTED),
            Ok(())
        );
    }
}
