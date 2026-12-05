//! Named operations: what an agent may run on a target is limited to
//! operations listed in a catalog, with arguments of built-in types.
//!
//! The same code decides on both sides: the gateway checks an exec request
//! before it reaches the target, and the dispatcher on the target checks it
//! again before starting the program directly, without a shell.

pub mod bundle;
pub mod catalog;
pub mod decision;
pub mod request;
pub mod types;

pub use bundle::{Bundle, BundleError, Bundles, Grant, GrantEntry};
pub use catalog::{ArgTemplate, Catalog, CatalogError, Operation};
pub use decision::{ArgumentError, Class};
use decision::{Part, assemble, match_arguments, permits, ticket_grants, values_within};
pub use request::FormatError;

/// Which operations may run. Read operations run when `read` is set; any
/// operation runs when it is named in `granted`, or when the session's own
/// ticket grants it. A change operation therefore runs only when granted by
/// name.
#[derive(Clone, Copy, Debug)]
pub struct Allowed<'a> {
    pub read: bool,
    pub granted: &'a [String],
    /// What the session's ticket grants, if anything
    pub ticket: Option<TicketGrant<'a>>,
}

/// The grant of the ticket a session was opened with
#[derive(Clone, Copy, Debug)]
pub struct TicketGrant<'a> {
    pub grant: &'a Grant,
    /// The ticket has not expired. An expired ticket's grant permits nothing
    pub live: bool,
}

impl Allowed<'_> {
    /// Read operations only
    pub const READ_ONLY: Allowed<'static> = Allowed {
        read: true,
        granted: &[],
        ticket: None,
    };
}

/// What let an accepted operation run
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// The target's own allowed set
    Standing,
    /// The session's ticket, and nothing else would have
    Ticket,
}

impl Via {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standing => "standing",
            Self::Ticket => "ticket",
        }
    }
}

/// An accepted request, ready to start
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation<'c> {
    pub operation: &'c Operation,
    /// `(parameter, value)` in the catalog's order
    pub arguments: Vec<(&'c str, String)>,
    /// The program's arguments, without the program itself
    pub argv: Vec<String>,
    pub via: Via,
}

impl Invocation<'_> {
    /// The request rebuilt from what was accepted, arguments in catalog order.
    /// This is what the gateway forwards and records.
    pub fn canonical(&self) -> String {
        let mut text = self.operation.name.clone();
        for (name, value) in &self.arguments {
            text.push(' ');
            text.push_str(name);
            text.push('=');
            text.push_str(value);
        }
        text
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    Format(FormatError),
    UnknownOperation,
    Arguments(ArgumentError),
    /// The value of this parameter does not fit its type
    InvalidValue(String),
    NotPermitted,
}

impl Refusal {
    /// A stable reason for audit events
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Format(FormatError::TooLong) => "too_long",
            Self::Format(_) => "malformed",
            Self::UnknownOperation => "unknown_operation",
            Self::Arguments(ArgumentError::Unknown(_)) => "unknown_argument",
            Self::Arguments(ArgumentError::Duplicate(_)) => "duplicate_argument",
            Self::Arguments(ArgumentError::Missing(_)) => "missing_argument",
            Self::InvalidValue(_) => "invalid_value",
            Self::NotPermitted => "not_permitted",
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

/// Checks `request` against the catalog and the allowed set
pub fn decide<'c>(
    catalog: &'c Catalog,
    request: &[u8],
    allowed: &Allowed<'_>,
) -> Result<Invocation<'c>, Refusal> {
    let request = request::parse(request).map_err(Refusal::Format)?;
    let operation = catalog
        .operation(request.operation)
        .ok_or(Refusal::UnknownOperation)?;

    let declared: Vec<&str> = operation.params.iter().map(|p| p.name.as_str()).collect();
    let provided: Vec<&str> = request.arguments.iter().map(|(key, _)| *key).collect();
    let mut slots = vec![0; declared.len()];
    match_arguments(&declared, &provided, &mut slots).map_err(Refusal::Arguments)?;

    let mut values: Vec<&str> = Vec::with_capacity(slots.len());
    for (param, slot) in operation.params.iter().zip(&slots) {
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

    let standing = allowed.granted.contains(&operation.name);
    let ticket = match allowed.ticket {
        None => false,
        Some(ticket) => {
            let entry = ticket.grant.entry(&operation.name);
            let within = entry.is_some_and(|entry| {
                let restricted: Vec<(&str, &[String])> = entry
                    .values
                    .iter()
                    .map(|(param, list)| (param.as_str(), list.as_slice()))
                    .collect();
                let provided: Vec<(&str, String)> = operation
                    .params
                    .iter()
                    .zip(&values)
                    .map(|(param, value)| (param.name.as_str(), (*value).to_owned()))
                    .collect();
                values_within(&restricted, &provided)
            });
            ticket_grants(true, ticket.live, entry.is_some(), within)
        }
    };
    if !permits(operation.class, allowed.read, standing, ticket) {
        return Err(Refusal::NotPermitted);
    }
    let via = if permits(operation.class, allowed.read, standing, false) {
        Via::Standing
    } else {
        Via::Ticket
    };

    let parts: Vec<Part<'_>> = operation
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
    let argv = assemble(&parts, &value_bytes)
        .ok_or(Refusal::Arguments(ArgumentError::Missing(0)))?
        .into_iter()
        // Catalog literals and accepted values are ASCII
        .map(|element| String::from_utf8(element).map_err(|_| Refusal::NotPermitted))
        .collect::<Result<_, _>>()?;

    Ok(Invocation {
        operation,
        arguments: operation
            .params
            .iter()
            .zip(values)
            .map(|(param, value)| (param.name.as_str(), value.to_owned()))
            .collect(),
        argv,
        via,
    })
}

#[cfg(test)]
mod tests;
