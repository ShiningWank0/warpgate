//! Whether a ticket request may be decided (approved or denied) from chat
//! (Discord buttons) rather than in the Warpgate admin interface. Kept free of
//! I/O and of dependencies outside `std`, with booleans and small integers
//! only, so that the Kani harness in `security/kani/chat_approval.rs` can load
//! it as-is and check every input.
//!
//! Everything defaults to "no": chat decisions are off unless the operator
//! lists the target in the configuration file, and even then only for short,
//! temporary requests, decided by a linked person who holds the permission to
//! decide requests and is not the requester.

/// The request side: what is being asked for and how the operator set up chat
/// approval. Buttons are offered only when this passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChatRequest {
    /// Chat approval is configured at all (`discord.chat_approval`).
    pub chat_approval_enabled: bool,
    /// The target is listed in `discord.chat_approval.targets`.
    pub target_listed: bool,
    pub permanent: bool,
    /// The target accepts requests only from holders of one of its roles.
    pub role_holders_only: bool,
    /// The requested ticket lifetime, if any. A request without one is never
    /// decided from chat.
    pub duration_seconds: Option<u32>,
    /// `discord.chat_approval.max_duration` in seconds.
    pub max_duration_seconds: u32,
    /// Still waiting for a decision.
    pub pending: bool,
    /// The request asks for named operations beyond the target's own set.
    pub elevated: bool,
    /// Such requests may be decided from this chat (`chat_approval.elevated`).
    pub elevated_allowed: bool,
}

/// The person who pressed the button.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChatDecider {
    /// An administrator linked this Discord account to a Warpgate user.
    pub linked: bool,
    /// That Warpgate user holds the permission to decide ticket requests.
    pub may_manage_requests: bool,
    /// That Warpgate user is the one who filed the request.
    pub is_requester: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatRefusal {
    Disabled,
    TargetNotListed,
    Permanent,
    RoleHoldersOnly,
    Elevated,
    NoDuration,
    TooLong,
    NotPending,
    UnlinkedDecider,
    NoPermission,
    OwnRequest,
}

/// Whether the request may be decided from chat by someone. The first reason
/// it may not is returned.
pub const fn check_chat_request(r: ChatRequest) -> Result<(), ChatRefusal> {
    if !r.chat_approval_enabled {
        return Err(ChatRefusal::Disabled);
    }
    if !r.target_listed {
        return Err(ChatRefusal::TargetNotListed);
    }
    if r.permanent {
        return Err(ChatRefusal::Permanent);
    }
    if r.role_holders_only {
        return Err(ChatRefusal::RoleHoldersOnly);
    }
    if r.elevated && !r.elevated_allowed {
        return Err(ChatRefusal::Elevated);
    }
    let Some(duration) = r.duration_seconds else {
        return Err(ChatRefusal::NoDuration);
    };
    if duration == 0 {
        return Err(ChatRefusal::NoDuration);
    }
    if duration > r.max_duration_seconds {
        return Err(ChatRefusal::TooLong);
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
    if d.is_requester {
        return Err(ChatRefusal::OwnRequest);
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

#[cfg(test)]
mod tests {
    use super::*;

    const OK_REQUEST: ChatRequest = ChatRequest {
        chat_approval_enabled: true,
        target_listed: true,
        permanent: false,
        role_holders_only: false,
        duration_seconds: Some(600),
        max_duration_seconds: 3600,
        pending: true,
        elevated: false,
        elevated_allowed: false,
    };
    const OK_DECIDER: ChatDecider = ChatDecider {
        linked: true,
        may_manage_requests: true,
        is_requester: false,
    };

    #[test]
    fn the_narrow_case_is_allowed() {
        assert_eq!(check_chat_decision(OK_REQUEST, OK_DECIDER), Ok(()));
        let at_max = ChatRequest {
            duration_seconds: Some(3600),
            ..OK_REQUEST
        };
        assert_eq!(check_chat_decision(at_max, OK_DECIDER), Ok(()));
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
                    target_listed: false,
                    ..OK_REQUEST
                },
                ChatRefusal::TargetNotListed,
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
                    role_holders_only: true,
                    ..OK_REQUEST
                },
                ChatRefusal::RoleHoldersOnly,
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
                    duration_seconds: Some(3601),
                    ..OK_REQUEST
                },
                ChatRefusal::TooLong,
            ),
            (
                ChatRequest {
                    max_duration_seconds: 0,
                    ..OK_REQUEST
                },
                ChatRefusal::TooLong,
            ),
            (
                ChatRequest {
                    pending: false,
                    ..OK_REQUEST
                },
                ChatRefusal::NotPending,
            ),
            (
                ChatRequest {
                    elevated: true,
                    ..OK_REQUEST
                },
                ChatRefusal::Elevated,
            ),
        ];
        let elevated = ChatRequest {
            elevated: true,
            elevated_allowed: true,
            ..OK_REQUEST
        };
        assert_eq!(check_chat_decision(elevated, OK_DECIDER), Ok(()));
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
            (
                ChatDecider {
                    is_requester: true,
                    ..OK_DECIDER
                },
                ChatRefusal::OwnRequest,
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
}
