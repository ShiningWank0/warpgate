//! Whether a ticket request, or a login waiting for its browser approval,
//! may be decided (approved or denied) from chat (the Slack and Discord
//! buttons; logins in Slack only) rather than in Warpgate. Kept free of I/O
//! and of dependencies outside `std`, with booleans and small integers only,
//! so that the Kani harnesses in `security/kani/chat_approval.rs` and
//! `security/kani/chat_login_approval.rs` can load it as-is and check every
//! input.
//!
//! Every pending request for a limited time can be decided from chat once
//! the integration is set up, by a linked person who holds the permission to
//! decide requests: the same people who can decide it in the admin
//! interface.
//!
//! A login can be approved or rejected from chat once login approvals are
//! switched on, while its browser approval is pending and is the only thing
//! its credential policy still asks for, by a linked person who holds the
//! permission to approve sessions.

/// The request side: what is being asked for and whether chat decisions are
/// set up. Buttons are offered only when this passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChatRequest {
    /// The integration is enabled with valid settings and an approvals
    /// channel.
    pub chat_approval_enabled: bool,
    pub permanent: bool,
    /// The requested duration, if any. A request without one is never
    /// decided from chat.
    pub duration_seconds: Option<u32>,
    /// Still waiting for a decision.
    pub pending: bool,
}

/// The person who pressed the button.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChatDecider {
    /// An administrator linked this chat account to a Warpgate user.
    pub linked: bool,
    /// That Warpgate user holds the permission to decide ticket requests.
    pub may_manage_requests: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatRefusal {
    Disabled,
    Permanent,
    NoDuration,
    NotPending,
    UnlinkedDecider,
    NoPermission,
}

/// Whether the request may be decided from chat by someone. The first reason
/// it may not is returned.
pub const fn check_chat_request(r: ChatRequest) -> Result<(), ChatRefusal> {
    if !r.chat_approval_enabled {
        return Err(ChatRefusal::Disabled);
    }
    if r.permanent {
        return Err(ChatRefusal::Permanent);
    }
    let Some(duration) = r.duration_seconds else {
        return Err(ChatRefusal::NoDuration);
    };
    if duration == 0 {
        return Err(ChatRefusal::NoDuration);
    }
    if !r.pending {
        return Err(ChatRefusal::NotPending);
    }
    Ok(())
}

/// Whether this person may decide this request from chat.
pub const fn check_chat_decision(r: ChatRequest, d: ChatDecider) -> Result<(), ChatRefusal> {
    if let Err(refusal) = check_chat_request(r) {
        return Err(refusal);
    }
    if !d.linked {
        return Err(ChatRefusal::UnlinkedDecider);
    }
    if !d.may_manage_requests {
        return Err(ChatRefusal::NoPermission);
    }
    Ok(())
}

/// A stored duration in seconds as the policy sees it. Zero, negative and
/// values that do not fit in `u32` (over 136 years) become `None`, which the
/// policy refuses, rather than wrapping or saturating into an allowed value.
pub const fn duration_for_policy(seconds: i64) -> Option<u32> {
    if seconds <= 0 || seconds > u32::MAX as i64 {
        None
    } else {
        Some(seconds as u32)
    }
}

/// The login side: a login waiting for its browser approval (the
/// `WebUserApproval` credential). Buttons are offered only when this passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChatLogin {
    /// Login approvals are switched on, with valid settings and a channel.
    pub login_approval_enabled: bool,
    /// The approval is still waiting for a decision.
    pub pending: bool,
    /// The approval is the only thing the user's credential policy still
    /// asks for, and the login has proven at least one other credential.
    pub only_approval_left: bool,
    /// The login is an agent account's.
    pub agent: bool,
}

/// The person who pressed a login button.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChatLoginDecider {
    /// An administrator linked this chat account to a Warpgate user.
    pub linked: bool,
    /// That Warpgate user holds the permission to approve sessions.
    pub may_approve_sessions: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginRefusal {
    Disabled,
    NotPending,
    /// Other credentials are still needed.
    NotReady,
    Agent,
    UnlinkedDecider,
    NoPermission,
}

/// Whether the login may be approved or rejected from chat by someone. The
/// first reason it may not is returned.
pub const fn check_login_request(login: ChatLogin) -> Result<(), LoginRefusal> {
    if !login.login_approval_enabled {
        return Err(LoginRefusal::Disabled);
    }
    if !login.pending {
        return Err(LoginRefusal::NotPending);
    }
    if !login.only_approval_left {
        return Err(LoginRefusal::NotReady);
    }
    if login.agent {
        return Err(LoginRefusal::Agent);
    }
    Ok(())
}

/// Whether this person may approve or reject this login from chat.
pub const fn check_login_decision(
    login: ChatLogin,
    approver: ChatLoginDecider,
) -> Result<(), LoginRefusal> {
    if let Err(refusal) = check_login_request(login) {
        return Err(refusal);
    }
    if !approver.linked {
        return Err(LoginRefusal::UnlinkedDecider);
    }
    if !approver.may_approve_sessions {
        return Err(LoginRefusal::NoPermission);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK_REQUEST: ChatRequest = ChatRequest {
        chat_approval_enabled: true,
        permanent: false,
        duration_seconds: Some(600),
        pending: true,
    };
    const OK_DECIDER: ChatDecider = ChatDecider {
        linked: true,
        may_manage_requests: true,
    };

    #[test]
    fn a_pending_limited_request_is_allowed_whatever_its_length() {
        assert_eq!(check_chat_decision(OK_REQUEST, OK_DECIDER), Ok(()));
        let long = ChatRequest {
            duration_seconds: Some(u32::MAX),
            ..OK_REQUEST
        };
        assert_eq!(check_chat_decision(long, OK_DECIDER), Ok(()));
    }

    #[test]
    fn everything_else_is_refused() {
        let cases = [
            (
                ChatRequest {
                    chat_approval_enabled: false,
                    ..OK_REQUEST
                },
                ChatRefusal::Disabled,
            ),
            (
                ChatRequest {
                    permanent: true,
                    ..OK_REQUEST
                },
                ChatRefusal::Permanent,
            ),
            (
                ChatRequest {
                    duration_seconds: None,
                    ..OK_REQUEST
                },
                ChatRefusal::NoDuration,
            ),
            (
                ChatRequest {
                    duration_seconds: Some(0),
                    ..OK_REQUEST
                },
                ChatRefusal::NoDuration,
            ),
            (
                ChatRequest {
                    pending: false,
                    ..OK_REQUEST
                },
                ChatRefusal::NotPending,
            ),
        ];
        for (request, refusal) in cases {
            assert_eq!(check_chat_request(request), Err(refusal), "{request:?}");
            assert_eq!(
                check_chat_decision(request, OK_DECIDER),
                Err(refusal),
                "{request:?}"
            );
        }
        for (decider, refusal) in [
            (
                ChatDecider {
                    linked: false,
                    ..OK_DECIDER
                },
                ChatRefusal::UnlinkedDecider,
            ),
            (
                ChatDecider {
                    may_manage_requests: false,
                    ..OK_DECIDER
                },
                ChatRefusal::NoPermission,
            ),
        ] {
            assert_eq!(check_chat_decision(OK_REQUEST, decider), Err(refusal));
        }
    }

    #[test]
    fn unrepresentable_durations_are_refused() {
        assert_eq!(duration_for_policy(-1), None);
        assert_eq!(duration_for_policy(0), None);
        assert_eq!(duration_for_policy(1), Some(1));
        assert_eq!(duration_for_policy(i64::from(u32::MAX)), Some(u32::MAX));
        assert_eq!(duration_for_policy(i64::from(u32::MAX) + 1), None);
        assert_eq!(duration_for_policy(i64::MAX), None);
    }

    const OK_LOGIN: ChatLogin = ChatLogin {
        login_approval_enabled: true,
        pending: true,
        only_approval_left: true,
        agent: false,
    };
    const OK_APPROVER: ChatLoginDecider = ChatLoginDecider {
        linked: true,
        may_approve_sessions: true,
    };

    #[test]
    fn a_login_waiting_only_for_its_approval_may_be_decided() {
        assert_eq!(check_login_request(OK_LOGIN), Ok(()));
        assert_eq!(check_login_decision(OK_LOGIN, OK_APPROVER), Ok(()));
    }

    #[test]
    fn every_other_login_or_person_is_refused() {
        for (login, refusal) in [
            (
                ChatLogin {
                    login_approval_enabled: false,
                    ..OK_LOGIN
                },
                LoginRefusal::Disabled,
            ),
            (
                ChatLogin {
                    pending: false,
                    ..OK_LOGIN
                },
                LoginRefusal::NotPending,
            ),
            (
                ChatLogin {
                    only_approval_left: false,
                    ..OK_LOGIN
                },
                LoginRefusal::NotReady,
            ),
            (
                ChatLogin {
                    agent: true,
                    ..OK_LOGIN
                },
                LoginRefusal::Agent,
            ),
        ] {
            assert_eq!(check_login_request(login), Err(refusal), "{login:?}");
            assert_eq!(
                check_login_decision(login, OK_APPROVER),
                Err(refusal),
                "{login:?}"
            );
        }
        for (approver, refusal) in [
            (
                ChatLoginDecider {
                    linked: false,
                    ..OK_APPROVER
                },
                LoginRefusal::UnlinkedDecider,
            ),
            (
                ChatLoginDecider {
                    may_approve_sessions: false,
                    ..OK_APPROVER
                },
                LoginRefusal::NoPermission,
            ),
        ] {
            assert_eq!(check_login_decision(OK_LOGIN, approver), Err(refusal));
        }
    }
}
