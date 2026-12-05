//! Error kinds and their exit codes. The codes are part of the CLI's stable
//! interface; see docs/agent-accounts.md.

use std::fmt;

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// Missing or unsafe configuration.
    Config,
    /// The gateway rejected the agent credential.
    Auth,
    /// The agent may not do this (unknown or ungranted target, not its request,
    /// self-service disabled, outside the agent API).
    NotAllowed,
    /// A human denied the request.
    Denied,
    /// The request was already activated, or its target is gone.
    Expired,
    /// No decision before the wait timeout.
    Timeout,
    /// The gateway could not be reached (DNS, TCP, TLS).
    Network,
    /// The gateway answered with something unexpected.
    Server,
    /// The gateway refused the request's parameters (duration, reason, …).
    Rejected,
    /// `ssh` could not connect or authenticate to the gateway.
    Ssh,
}

impl ErrorKind {
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Config => 3,
            Self::Auth => 4,
            Self::NotAllowed => 5,
            Self::Denied => 6,
            Self::Expired => 7,
            Self::Timeout => 8,
            Self::Network => 9,
            Self::Server => 10,
            Self::Rejected => 11,
            Self::Ssh => 12,
        }
    }

    #[cfg(test)]
    pub const ALL: [Self; 10] = [
        Self::Config,
        Self::Auth,
        Self::NotAllowed,
        Self::Denied,
        Self::Expired,
        Self::Timeout,
        Self::Network,
        Self::Server,
        Self::Rejected,
        Self::Ssh,
    ];
}

#[derive(Debug, Serialize)]
pub struct AgentError {
    pub kind: ErrorKind,
    /// A stable, finer code within the kind, when there is one: the reason
    /// the gateway gave for refusing an SSH command, or where a human denied
    /// the request. See docs/agent-accounts.md.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub message: String,
    /// What the agent can do next.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub exit_code: u8,
}

impl AgentError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            reason: None,
            message: message.into(),
            hint: None,
            request_id: None,
            exit_code: kind.exit_code(),
        }
    }

    #[must_use]
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    #[must_use]
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    #[must_use]
    pub fn request(mut self, id: &str) -> Self {
        self.request_id = Some(id.to_string());
        self
    }

    pub fn config(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Config, message)
    }
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)?;
        if let Some(hint) = &self.hint {
            write!(f, "\nnext: {hint}")?;
        }
        Ok(())
    }
}

impl std::error::Error for AgentError {}

pub type Result<T> = std::result::Result<T, AgentError>;

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn exit_codes_are_distinct_and_stay_clear_of_success_and_usage() {
        let codes: HashSet<u8> = ErrorKind::ALL.iter().map(|k| k.exit_code()).collect();
        assert_eq!(codes.len(), ErrorKind::ALL.len());
        // 0 = success, 1 = unexpected, 2 = usage (clap)
        assert!(codes.iter().all(|c| *c >= 3));
    }

    #[test]
    fn json_shape() {
        let e = AgentError::new(ErrorKind::Denied, "denied")
            .hint("file a new request")
            .request("r1");
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["kind"], "denied");
        assert_eq!(v["exit_code"], 6);
        assert_eq!(v["hint"], "file a new request");
        assert_eq!(v["request_id"], "r1");
        let v = serde_json::to_value(AgentError::config("x")).unwrap();
        assert!(v.get("hint").is_none());
        assert!(v.get("reason").is_none());
        let v = serde_json::to_value(
            AgentError::new(ErrorKind::NotAllowed, "refused").reason("channel_not_allowed"),
        )
        .unwrap();
        assert_eq!(v["reason"], "channel_not_allowed");
        assert_eq!(v["exit_code"], 5);
    }
}
