//! The catalog: a reviewed text file listing every operation that may run.
//!
//! ```text
//! # A comment
//! [operation unit-status]
//! description = Show the state of a systemd unit
//! class = read
//! run-as = warpgate-observe
//! timeout = 10
//! max-output = 65536
//! program = /usr/bin/systemctl
//! args = status --no-pager --lines=0 -- {unit}
//! param unit = unit
//! ```
//!
//! `args` is split on spaces into elements. An element is a literal, or a
//! placeholder `{name}` after an optional literal prefix (`--unit={unit}`).
//! A value always stays inside the element of its placeholder.

use crate::decision::Class;
use crate::types::{ParamType, is_normalized_path, parse_type};

/// Largest catalog file accepted
pub const MAX_CATALOG_LEN: usize = 1024 * 1024;
/// Largest output limit an operation may declare
pub const MAX_OUTPUT_LIMIT: u64 = 16 * 1024 * 1024;
/// Longest time limit an operation may declare, in seconds
pub const MAX_TIMEOUT_SECONDS: u64 = 3600;
/// Most parameters per operation
pub const MAX_PARAMS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    pub kind: ParamType,
}

/// One element of the argument list, by name
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArgTemplate {
    Literal(String),
    Value { prefix: String, param: usize },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    pub name: String,
    pub description: String,
    pub class: Class,
    pub run_as: String,
    pub timeout_seconds: u64,
    pub max_output_bytes: u64,
    pub program: String,
    pub args: Vec<ArgTemplate>,
    pub params: Vec<Param>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Catalog {
    pub operations: Vec<Operation>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CatalogError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for CatalogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "catalog line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for CatalogError {}

impl Catalog {
    pub fn operation(&self, name: &str) -> Option<&Operation> {
        self.operations.iter().find(|op| op.name == name)
    }

    pub fn parse(text: &str) -> Result<Self, CatalogError> {
        if text.len() > MAX_CATALOG_LEN {
            return Err(CatalogError {
                line: 0,
                message: "the catalog is too large".into(),
            });
        }
        let mut operations: Vec<Operation> = vec![];
        let mut current: Option<(usize, Draft)> = None;
        for (index, raw) in text.lines().enumerate() {
            let line_number = index + 1;
            let fail = |message: String| CatalogError {
                line: line_number,
                message,
            };
            if raw.chars().any(|c| c.is_control() && c != '\t') {
                return Err(fail("control characters are not allowed".into()));
            }
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(header) = line.strip_prefix('[') {
                let name = header
                    .strip_suffix(']')
                    .and_then(|h| h.strip_prefix("operation "))
                    .map(str::trim)
                    .ok_or_else(|| fail("expected [operation NAME]".into()))?;
                if !is_operation_name(name) {
                    return Err(fail(format!("invalid operation name {name:?}")));
                }
                if let Some((start, draft)) = current.take() {
                    operations.push(draft.finish(start)?);
                }
                if operations.iter().any(|op| op.name == name) {
                    return Err(fail(format!("operation {name} is defined twice")));
                }
                current = Some((line_number, Draft::new(name)));
                continue;
            }
            let Some((_, draft)) = current.as_mut() else {
                return Err(fail(
                    "settings must follow an [operation NAME] header".into(),
                ));
            };
            let (key, value) = line
                .split_once('=')
                .map(|(k, v)| (k.trim(), v.trim()))
                .ok_or_else(|| fail("expected KEY = VALUE".into()))?;
            draft.set(key, value).map_err(fail)?;
        }
        if let Some((start, draft)) = current.take() {
            operations.push(draft.finish(start)?);
        }
        Ok(Self { operations })
    }
}

/// `[a-z0-9][a-z0-9-]*`, at most 64 characters
pub fn is_operation_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `[a-z][a-z0-9_]*`, at most 32 characters
pub fn is_param_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 32
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A local account name: `[a-z_][a-z0-9_-]*`, at most 32 characters
fn is_user_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 32
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
}

struct Draft {
    name: String,
    description: Option<String>,
    class: Option<Class>,
    run_as: Option<String>,
    timeout_seconds: Option<u64>,
    max_output_bytes: Option<u64>,
    program: Option<String>,
    args: Option<String>,
    params: Vec<Param>,
}

impl Draft {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            description: None,
            class: None,
            run_as: None,
            timeout_seconds: None,
            max_output_bytes: None,
            program: None,
            args: None,
            params: vec![],
        }
    }

    fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        if let Some(param) = key.strip_prefix("param ") {
            let param = param.trim();
            if !is_param_name(param) {
                return Err(format!("invalid parameter name {param:?}"));
            }
            if self.params.iter().any(|p| p.name == param) {
                return Err(format!("parameter {param} is declared twice"));
            }
            if self.params.len() >= MAX_PARAMS {
                return Err(format!("at most {MAX_PARAMS} parameters"));
            }
            self.params.push(Param {
                name: param.to_owned(),
                kind: parse_type(value)?,
            });
            return Ok(());
        }
        let slot_filled = match key {
            "description" => self.description.replace(value.to_owned()).is_some(),
            "class" => self
                .class
                .replace(match value {
                    "read" => Class::Read,
                    "change" => Class::Change,
                    _ => return Err("class must be read or change".into()),
                })
                .is_some(),
            "run-as" => {
                if !is_user_name(value) {
                    return Err(format!("invalid account name {value:?}"));
                }
                self.run_as.replace(value.to_owned()).is_some()
            }
            "timeout" => self
                .timeout_seconds
                .replace(bounded(value, MAX_TIMEOUT_SECONDS, "timeout")?)
                .is_some(),
            "max-output" => self
                .max_output_bytes
                .replace(bounded(value, MAX_OUTPUT_LIMIT, "max-output")?)
                .is_some(),
            "program" => {
                if value == "/" || !is_normalized_path(value) {
                    return Err("program must be a normalized absolute path".into());
                }
                self.program.replace(value.to_owned()).is_some()
            }
            "args" => self.args.replace(value.to_owned()).is_some(),
            _ => return Err(format!("unknown setting {key:?}")),
        };
        if slot_filled {
            return Err(format!("{key} is set twice"));
        }
        Ok(())
    }

    fn finish(self, line: usize) -> Result<Operation, CatalogError> {
        let fail = |message: String| CatalogError { line, message };
        let missing = |key: &str| fail(format!("operation {} has no {key}", self.name));
        let args = parse_args(self.args.as_deref().unwrap_or(""), &self.params)
            .map_err(|message| fail(format!("operation {}: {message}", self.name)))?;
        for (index, param) in self.params.iter().enumerate() {
            let used = args
                .iter()
                .any(|a| matches!(a, ArgTemplate::Value { param, .. } if *param == index));
            if !used {
                return Err(fail(format!(
                    "operation {}: parameter {} is never used",
                    self.name, param.name
                )));
            }
        }
        Ok(Operation {
            description: self.description.ok_or_else(|| missing("description"))?,
            class: self.class.ok_or_else(|| missing("class"))?,
            run_as: self.run_as.ok_or_else(|| missing("run-as"))?,
            timeout_seconds: self.timeout_seconds.ok_or_else(|| missing("timeout"))?,
            max_output_bytes: self.max_output_bytes.ok_or_else(|| missing("max-output"))?,
            program: self.program.ok_or_else(|| missing("program"))?,
            args,
            params: self.params,
            name: self.name,
        })
    }
}

fn bounded(value: &str, max: u64, what: &str) -> Result<u64, String> {
    match value.parse::<u64>() {
        Ok(n) if (1..=max).contains(&n) && !value.starts_with('+') => Ok(n),
        _ => Err(format!("{what} must be a whole number from 1 to {max}")),
    }
}

fn parse_args(text: &str, params: &[Param]) -> Result<Vec<ArgTemplate>, String> {
    text.split(' ')
        .filter(|token| !token.is_empty())
        .map(|token| {
            if !token.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(format!("argument {token:?} must be printable ASCII"));
            }
            match token.find('{') {
                None if token.contains('}') => Err(format!("stray }} in {token:?}")),
                None => Ok(ArgTemplate::Literal(token.to_owned())),
                Some(open) => {
                    let (prefix, rest) = token.split_at(open);
                    let name = rest
                        .strip_prefix('{')
                        .and_then(|r| r.strip_suffix('}'))
                        .filter(|name| !name.contains(['{', '}']))
                        .ok_or_else(|| {
                            format!("{token:?} must be a literal or PREFIX{{name}} at its end")
                        })?;
                    let param = params
                        .iter()
                        .position(|p| p.name == name)
                        .ok_or_else(|| format!("{{{name}}} is not a declared parameter"))?;
                    Ok(ArgTemplate::Value {
                        prefix: prefix.to_owned(),
                        param,
                    })
                }
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "\
# comment
[operation unit-status]
description = Show the state of a systemd unit
class = read
run-as = warpgate-observe
timeout = 10
max-output = 65536
program = /usr/bin/systemctl
args = status --no-pager --lines=0 -- {unit}
param unit = unit

[operation unit-logs]
description = Recent log lines of a unit
class = read
run-as = warpgate-observe
timeout = 20
max-output = 262144
program = /usr/bin/journalctl
args = --no-pager --lines={lines} --unit={unit}
param unit = unit
param lines = integer 1-500
";

    #[test]
    fn parses() {
        let catalog = Catalog::parse(GOOD).unwrap();
        assert_eq!(catalog.operations.len(), 2);
        let logs = catalog.operation("unit-logs").unwrap();
        assert_eq!(
            logs.args,
            vec![
                ArgTemplate::Literal("--no-pager".into()),
                ArgTemplate::Value {
                    prefix: "--lines=".into(),
                    param: 1
                },
                ArgTemplate::Value {
                    prefix: "--unit=".into(),
                    param: 0
                },
            ]
        );
        assert!(catalog.operation("Unit-logs").is_none());
    }

    fn with(line: &str, replacement: &str) -> String {
        GOOD.replacen(line, replacement, 1)
    }

    #[test]
    fn rejects_mistakes() {
        for (from, to) in [
            ("class = read", "class = Read"),
            ("class = read", ""),
            ("timeout = 10", "timeout = 0"),
            ("timeout = 10", "timeout = 99999"),
            ("program = /usr/bin/systemctl", "program = systemctl"),
            (
                "program = /usr/bin/systemctl",
                "program = /usr/bin/../bin/sh",
            ),
            (
                "args = status --no-pager --lines=0 -- {unit}",
                "args = status {unit",
            ),
            (
                "args = status --no-pager --lines=0 -- {unit}",
                "args = {unit}x",
            ),
            (
                "args = status --no-pager --lines=0 -- {unit}",
                "args = {nope}",
            ),
            (
                "args = status --no-pager --lines=0 -- {unit}",
                "args = status",
            ),
            (
                "args = status --no-pager --lines=0 -- {unit}",
                "args = {{unit}}",
            ),
            ("param unit = unit", "param unit = regex .*"),
            ("param unit = unit", "param Unit = unit"),
            ("run-as = warpgate-observe", "run-as = Root"),
            ("[operation unit-status]", "[operation Unit-Status]"),
            ("[operation unit-logs]", "[operation unit-status]"),
            ("description = Recent log lines of a unit", "colour = blue"),
            ("timeout = 20", "timeout = 20\ntimeout = 30"),
            (
                "param lines = integer 1-500",
                "param lines = integer 1-500\nparam lines = unit",
            ),
        ] {
            assert!(Catalog::parse(&with(from, to)).is_err(), "{from} -> {to}");
        }
        assert!(Catalog::parse("description = x").is_err());
        assert!(Catalog::parse("[operation x]\ndescription = a\u{7}b").is_err());
    }
}
