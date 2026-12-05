//! Whether a ticket request may be decided (approved or denied) from chat
//! (the Slack and Discord buttons) rather than in the Warpgate admin
//! interface. Kept free of I/O and of dependencies outside `std`, with
//! booleans and small integers only, so that the Kani harness in
//! `security/kani/chat_approval.rs` can load it as-is and check every input.
//!
//! Every pending request for a limited time can be decided from chat once
//! the integration is set up, by a linked person who holds the permission to
//! decide requests and is not the requester: the same people who can decide
//! it in the admin interface.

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
    /// That Warpgate user is the one who filed the request.
    pub is_requester: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatRefusal {
    Disabled,
    Permanent,
    NoDuration,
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
        permanent: false,
        duration_seconds: Some(600),
        pending: true,
    };
    const OK_DECIDER: ChatDecider = ChatDecider {
        linked: true,
        may_manage_requests: true,
        is_requester: false,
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
