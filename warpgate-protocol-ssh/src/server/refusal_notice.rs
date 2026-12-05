//! The reason the gateway gives a client when it refuses a request on a
//! session channel (exec, shell, subsystem).
//!
//! The notice is one line on the channel's stderr, after which the channel
//! ends with exit status 255, so that an SSH client prints it like any
//! remote error output and exits with 255 (see `RequestAnswer::answer` for
//! why the request is not failed instead):
//!
//! ```text
//! warpgate: refused: command_not_available: No such command is available to you on this target.
//! ```
//!
//! Every notice is a fixed string. Nothing from the client's request, the
//! target or the configuration goes into it, and the codes do not tell apart
//! what the client is not entitled to know (a command that does not exist
//! and one the user's roles do not assign give the same code). The audit events keep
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

/// The user's roles for the target allow only registered commands, and this
/// is a shell, terminal, subsystem or forwarding request
pub const COMMANDS_ONLY: RefusalNotice = RefusalNotice {
    code: "registered_commands_only",
    sentence: "Only registered commands can run on this target for you.",
};

/// The user no longer holds a role that includes the target (it was revoked
/// or it expired after the session started)
pub const NO_ACCESS: RefusalNotice = RefusalNotice {
    code: "no_access",
    sentence: "You no longer have access to this target.",
};

/// The gateway could not look up the user's access (a database error), or
/// could not tie the request to a channel
pub const CHECK_FAILED: RefusalNotice = RefusalNotice {
    code: "check_failed",
    sentence: "The gateway could not check this request; try again later.",
};

pub const MALFORMED_REQUEST: RefusalNotice = RefusalNotice {
    code: "malformed_request",
    sentence: "The request must be a command name and key=value arguments, separated by single spaces.",
};

pub const REQUEST_TOO_LONG: RefusalNotice = RefusalNotice {
    code: "request_too_long",
    sentence: "The request is longer than the gateway accepts.",
};

/// No registered command has this name, or none of the user's roles for the
/// target assigns it. The two are not told apart
pub const COMMAND_NOT_AVAILABLE: RefusalNotice = RefusalNotice {
    code: "command_not_available",
    sentence: "No such command is available to you on this target.",
};

pub const UNKNOWN_ARGUMENT: RefusalNotice = RefusalNotice {
    code: "unknown_argument",
    sentence: "The request has an argument the command does not take.",
};

pub const DUPLICATE_ARGUMENT: RefusalNotice = RefusalNotice {
    code: "duplicate_argument",
    sentence: "The request gives the same argument more than once.",
};

pub const MISSING_ARGUMENT: RefusalNotice = RefusalNotice {
    code: "missing_argument",
    sentence: "The request leaves out an argument the command needs.",
};

pub const INVALID_VALUE: RefusalNotice = RefusalNotice {
    code: "invalid_value",
    sentence: "An argument's value does not fit the argument's type.",
};

/// The notice for a refusal by the registered-commands check. `decide`
/// checks the permission before the arguments, so an argument error only
/// ever concerns a command the user may run
pub const fn for_command_refusal(refusal: &Refusal) -> &'static RefusalNotice {
    match refusal {
        Refusal::Format(warpgate_named_ops::FormatError::TooLong) => &REQUEST_TOO_LONG,
        Refusal::Format(_) => &MALFORMED_REQUEST,
        Refusal::UnknownCommand | Refusal::NotPermitted => &COMMAND_NOT_AVAILABLE,
        Refusal::Arguments(warpgate_named_ops::ArgumentError::Unknown(_)) => &UNKNOWN_ARGUMENT,
        Refusal::Arguments(warpgate_named_ops::ArgumentError::Duplicate(_)) => &DUPLICATE_ARGUMENT,
        Refusal::Arguments(warpgate_named_ops::ArgumentError::Missing(_)) => &MISSING_ARGUMENT,
        Refusal::InvalidValue(_) => &INVALID_VALUE,
        Refusal::Unbuildable => &CHECK_FAILED,
    }
}

#[cfg(test)]
pub const ALL: [&RefusalNotice; 11] = [
    &CHANNEL_NOT_ALLOWED,
    &COMMANDS_ONLY,
    &NO_ACCESS,
    &CHECK_FAILED,
    &MALFORMED_REQUEST,
    &REQUEST_TOO_LONG,
    &COMMAND_NOT_AVAILABLE,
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
