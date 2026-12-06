//! The reason the gateway gives a client when it refuses a request on a
//! session channel (exec, shell, subsystem).
//!
//! The notice is one line on the channel's stderr, after which the channel
//! ends with exit status 255, so that an SSH client prints it like any
//! remote error output and exits with 255 (see `RequestAnswer::answer` for
//! why the request is not failed instead):
//!
//! ```text
//! warpgate: refused: operation_not_available: No such operation is available to you on this target.
//! ```
//!
//! Every notice is a fixed string. Nothing from the client's request, the
//! target or the configuration goes into it, and the codes do not tell apart
//! what the client is not entitled to know (an operation that does not exist
//! and one that is not granted give the same code). The audit events keep
//! their own, finer reasons.

use warpgate_named_ops::Refusal;

/// What every notice line starts with. `warpgate-agent` looks for it
pub const PREFIX: &str = "warpgate: refused: ";

#[derive(Debug, PartialEq, Eq)]
pub struct RefusalNotice {
    /// Stable, `[a-z_]+`
    pub code: &'static str,
    /// One plain sentence, printable ASCII
    pub sentence: &'static str,
}

impl RefusalNotice {
    /// The line sent on the channel's stderr
    pub fn line(&self) -> String {
        format!("{PREFIX}{}: {}\n", self.code, self.sentence)
    }
}

/// The target's channel policy does not allow this kind of request
pub const CHANNEL_NOT_ALLOWED: RefusalNotice = RefusalNotice {
    code: "channel_not_allowed",
    sentence: "This target's channel policy does not allow this kind of request.",
};

/// Named operations cannot run on this target at all: its channel policy
/// allows more than exec, its catalog does not load, or the gateway could not
/// tie the request to a channel. The cases are not told apart: they are the
/// target's settings, and the agent can do nothing about any of them
pub const OPERATIONS_UNAVAILABLE: RefusalNotice = RefusalNotice {
    code: "operations_unavailable",
    sentence: "Named operations cannot run on this target as it is set up; an administrator must fix it.",
};

pub const MALFORMED_REQUEST: RefusalNotice = RefusalNotice {
    code: "malformed_request",
    sentence: "The request must be an operation name and key=value arguments, separated by single spaces.",
};

pub const REQUEST_TOO_LONG: RefusalNotice = RefusalNotice {
    code: "request_too_long",
    sentence: "The request is longer than the gateway accepts.",
};

/// The operation is not in the target's catalog, or it is a change operation
/// that is not allowed. Also used for any argument error of an operation
/// that is not allowed, so that the answer never shows that it exists
pub const OPERATION_NOT_AVAILABLE: RefusalNotice = RefusalNotice {
    code: "operation_not_available",
    sentence: "No such operation is available to you on this target.",
};

pub const UNKNOWN_ARGUMENT: RefusalNotice = RefusalNotice {
    code: "unknown_argument",
    sentence: "The request has an argument the operation does not take.",
};

pub const DUPLICATE_ARGUMENT: RefusalNotice = RefusalNotice {
    code: "duplicate_argument",
    sentence: "The request gives the same argument more than once.",
};

pub const MISSING_ARGUMENT: RefusalNotice = RefusalNotice {
    code: "missing_argument",
    sentence: "The request leaves out an argument the operation needs.",
};

pub const INVALID_VALUE: RefusalNotice = RefusalNotice {
    code: "invalid_value",
    sentence: "An argument's value does not fit the argument's type.",
};

/// The notice for a refusal by the named-operations check. `available` says
/// whether the requested operation exists and may run; when it may not,
/// every refusal after the format check is reported as
/// [`OPERATION_NOT_AVAILABLE`]: the check looks at the arguments before the
/// permission, so their errors would otherwise show that it exists
pub const fn for_named_refusal(refusal: &Refusal, available: bool) -> &'static RefusalNotice {
    match refusal {
        Refusal::Format(warpgate_named_ops::FormatError::TooLong) => &REQUEST_TOO_LONG,
        Refusal::Format(_) => &MALFORMED_REQUEST,
        Refusal::UnknownOperation | Refusal::NotPermitted => &OPERATION_NOT_AVAILABLE,
        _ if !available => &OPERATION_NOT_AVAILABLE,
        Refusal::Arguments(warpgate_named_ops::ArgumentError::Unknown(_)) => &UNKNOWN_ARGUMENT,
        Refusal::Arguments(warpgate_named_ops::ArgumentError::Duplicate(_)) => &DUPLICATE_ARGUMENT,
        Refusal::Arguments(warpgate_named_ops::ArgumentError::Missing(_)) => &MISSING_ARGUMENT,
        Refusal::InvalidValue(_) => &INVALID_VALUE,
    }
}

#[cfg(test)]
pub const ALL: [&RefusalNotice; 9] = [
    &CHANNEL_NOT_ALLOWED,
    &OPERATIONS_UNAVAILABLE,
    &MALFORMED_REQUEST,
    &REQUEST_TOO_LONG,
    &OPERATION_NOT_AVAILABLE,
    &UNKNOWN_ARGUMENT,
    &DUPLICATE_ARGUMENT,
    &MISSING_ARGUMENT,
    &INVALID_VALUE,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notices_are_one_line_of_printable_ascii_with_distinct_codes() {
        let mut codes = std::collections::HashSet::new();
        for notice in ALL {
            assert!(codes.insert(notice.code), "{}", notice.code);
            assert!(
                !notice.code.is_empty()
                    && notice
                        .code
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{}",
                notice.code
            );
            let line = notice.line();
            assert!(line.starts_with(PREFIX));
            assert!(line.ends_with(".\n"), "{line}");
            assert!(line.len() <= 200, "{line}");
            assert!(
                line.trim_end_matches('\n')
                    .bytes()
                    .all(|b| (0x20..0x7f).contains(&b)),
                "{line}"
            );
        }
    }
}
