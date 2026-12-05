//! Registered commands: what a role without "any command" lets a user run
//! on a target, by name, with arguments of built-in types.
//!
//! Warpgate alone checks a request `name key=value …` and builds the exact
//! command line that goes to the target as an ordinary SSH exec request.
//! Nothing runs on the target to check it again.

pub mod command;
pub mod decision;
pub mod request;
pub mod types;

pub use command::{ArgTemplate, Command, DefinitionError, Param};
pub use decision::ArgumentError;
use decision::{Part, assemble, command_line, match_arguments};
pub use request::FormatError;

/// An accepted request, ready to forward
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation<'c> {
    pub command: &'c Command,
    /// `(parameter, value)` in the definition's order
    pub arguments: Vec<(&'c str, String)>,
    /// The program and its arguments
    pub argv: Vec<String>,
}

impl Invocation<'_> {
    /// The request rebuilt from what was accepted, arguments in definition
    /// order. This is what the audit trail records
    pub fn canonical(&self) -> String {
        let mut text = self.command.name.clone();
        for (name, value) in &self.arguments {
            text.push(' ');
            text.push_str(name);
            text.push('=');
            text.push_str(value);
        }
        text
    }

    /// The command line sent to the target: every element in single quotes
    pub fn command_line(&self) -> String {
        let argv: Vec<&[u8]> = self.argv.iter().map(String::as_bytes).collect();
        // Every element was checked by `decide`; only safe ASCII remains
        command_line(&argv)
            .and_then(|line| String::from_utf8(line).ok())
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    Format(FormatError),
    /// No registered command has this name
    UnknownCommand,
    /// The command exists, but none of the user's roles for the target
    /// assigns it. The client is told the same as for an unknown name
    NotPermitted,
    Arguments(ArgumentError),
    /// The value of this parameter does not fit its type
    InvalidValue(String),
    /// The definition cannot be turned into a safe command line (it should
    /// not happen: definitions are checked when saved)
    Unbuildable,
}

impl Refusal {
    /// A stable reason for audit events
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Format(FormatError::TooLong) => "too_long",
            Self::Format(_) => "malformed",
            Self::UnknownCommand => "unknown_command",
            Self::NotPermitted => "not_permitted",
            Self::Arguments(ArgumentError::Unknown(_)) => "unknown_argument",
            Self::Arguments(ArgumentError::Duplicate(_)) => "duplicate_argument",
            Self::Arguments(ArgumentError::Missing(_)) => "missing_argument",
            Self::InvalidValue(_) => "invalid_value",
            Self::Unbuildable => "unbuildable",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidValue(param) => write!(f, "refused: invalid_value ({param})"),
            _ => write!(f, "refused: {}", self.reason()),
        }
    }
}

/// Checks `request` against the registered commands. `allowed` names the
/// ones the user's roles assign for the target. The permission is checked
/// before the arguments, so an argument error never shows that a command
/// the user may not run exists
pub fn decide<'c>(
    registered: &'c [Command],
    allowed: &[&str],
    request: &[u8],
) -> Result<Invocation<'c>, Refusal> {
    let request = request::parse(request).map_err(Refusal::Format)?;
    let command = registered
        .iter()
        .find(|c| c.name == request.command)
        .ok_or(Refusal::UnknownCommand)?;
    if !allowed.contains(&command.name.as_str()) {
        return Err(Refusal::NotPermitted);
    }

    let declared: Vec<&str> = command.params.iter().map(|p| p.name.as_str()).collect();
    let provided: Vec<&str> = request.arguments.iter().map(|(key, _)| *key).collect();
    let mut slots = vec![0; declared.len()];
    match_arguments(&declared, &provided, &mut slots).map_err(Refusal::Arguments)?;

    let mut values: Vec<&str> = Vec::with_capacity(slots.len());
    for (param, slot) in command.params.iter().zip(&slots) {
        let value = request
            .arguments
            .get(*slot)
            .map(|(_, value)| *value)
            .ok_or(Refusal::Arguments(ArgumentError::Missing(*slot)))?;
        if !param.kind.accepts(value) {
            return Err(Refusal::InvalidValue(param.name.clone()));
        }
        values.push(value);
    }

    let parts: Vec<Part<'_>> = command
        .args
        .iter()
        .map(|arg| match arg {
            ArgTemplate::Literal(text) => Part::Literal(text.as_bytes()),
            ArgTemplate::Value { prefix, param } => Part::Value {
                prefix: prefix.as_bytes(),
                param: *param,
            },
        })
        .collect();
    let value_bytes: Vec<&[u8]> = values.iter().map(|v| v.as_bytes()).collect();
    let args = assemble(&parts, &value_bytes).ok_or(Refusal::Unbuildable)?;
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(command.program.clone());
    for element in args {
        argv.push(String::from_utf8(element).map_err(|_| Refusal::Unbuildable)?);
    }
    let elements: Vec<&[u8]> = argv.iter().map(String::as_bytes).collect();
    if command_line(&elements).is_none() {
        return Err(Refusal::Unbuildable);
    }

    Ok(Invocation {
        command,
        arguments: command
            .params
            .iter()
            .zip(values)
            .map(|(param, value)| (param.name.as_str(), value.to_owned()))
            .collect(),
        argv,
    })
}

#[cfg(test)]
mod tests;
