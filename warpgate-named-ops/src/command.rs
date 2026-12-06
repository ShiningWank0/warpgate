//! A registered command's definition, as an administrator writes it in
//! Warpgate:
//!
//! ```text
//! name     unit-status
//! program  /usr/bin/systemctl
//! args     status --no-pager --lines=0 -- {unit}
//! params   unit = unit
//! ```
//!
//! `args` is split on spaces into elements. An element is a literal, or a
//! placeholder `{name}` after an optional literal prefix (`--unit={unit}`).
//! A value always stays inside the element of its placeholder. `params` has
//! one `name = type` per line (see [`crate::types`]).
//!
//! The program, every literal and every accepted value consist only of
//! [`is_safe_byte`] bytes, so the command line built from them means the
//! same to any login shell.

use crate::decision::is_safe_byte;
use crate::types::{ParamType, is_normalized_path, parse_type};

/// Most parameters per command
pub const MAX_PARAMS: usize = 16;
/// Most elements in `args`
pub const MAX_ARGS: usize = 64;
/// Longest program path, literal or prefix
pub const MAX_LITERAL_LEN: usize = 1024;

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
pub struct Command {
    pub name: String,
    pub program: String,
    pub args: Vec<ArgTemplate>,
    pub params: Vec<Param>,
}

/// Why a definition is refused, for the administrator
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefinitionError {
    /// `name`, `program`, `args` or `params`
    pub field: &'static str,
    pub message: String,
}

impl std::fmt::Display for DefinitionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for DefinitionError {}

fn error(field: &'static str, message: impl Into<String>) -> DefinitionError {
    DefinitionError {
        field,
        message: message.into(),
    }
}

impl Command {
    pub fn parse(
        name: &str,
        program: &str,
        args: &str,
        params: &str,
    ) -> Result<Self, DefinitionError> {
        if !is_command_name(name) {
            return Err(error(
                "name",
                "must be lower-case letters, digits and -, starting with a letter or digit, at most 64 characters",
            ));
        }
        if program == "/"
            || program.len() > MAX_LITERAL_LEN
            || !is_normalized_path(program)
            || !program.bytes().all(is_safe_byte)
        {
            return Err(error(
                "program",
                "must be an absolute path of letters, digits and _ . - + @",
            ));
        }
        let params = parse_params(params)?;
        let args = parse_args(args, &params)?;
        for (index, param) in params.iter().enumerate() {
            if !args
                .iter()
                .any(|arg| matches!(arg, ArgTemplate::Value { param, .. } if *param == index))
            {
                return Err(error(
                    "params",
                    format!("{} is not used in args", param.name),
                ));
            }
        }
        Ok(Self {
            name: name.to_owned(),
            program: program.to_owned(),
            args,
            params,
        })
    }
}

/// `[a-z0-9][a-z0-9-]*`, at most 64 characters
pub fn is_command_name(name: &str) -> bool {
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

fn parse_params(text: &str) -> Result<Vec<Param>, DefinitionError> {
    let mut params: Vec<Param> = vec![];
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let (name, kind) = line
            .split_once('=')
            .map(|(name, kind)| (name.trim(), kind.trim()))
            .ok_or_else(|| error("params", format!("{line:?} must be name = type")))?;
        if !is_param_name(name) {
            return Err(error(
                "params",
                format!(
                    "{name:?} must be lower-case letters, digits and _, starting with a letter"
                ),
            ));
        }
        if params.iter().any(|p| p.name == name) {
            return Err(error("params", format!("{name} is declared twice")));
        }
        if params.len() >= MAX_PARAMS {
            return Err(error("params", format!("at most {MAX_PARAMS} parameters")));
        }
        let kind = parse_type(kind).map_err(|message| error("params", message))?;
        params.push(Param {
            name: name.to_owned(),
            kind,
        });
    }
    Ok(params)
}

fn parse_args(text: &str, params: &[Param]) -> Result<Vec<ArgTemplate>, DefinitionError> {
    let tokens: Vec<&str> = text.split(' ').filter(|token| !token.is_empty()).collect();
    if tokens.len() > MAX_ARGS {
        return Err(error("args", format!("at most {MAX_ARGS} elements")));
    }
    let literal = |text: &str, token: &str| {
        if text.len() > MAX_LITERAL_LEN || !text.bytes().all(is_safe_byte) {
            Err(error(
                "args",
                format!("{token:?} may only use letters, digits and _ . - / : @ % + = ,"),
            ))
        } else {
            Ok(text.to_owned())
        }
    };
    tokens
        .into_iter()
        .map(|token| match token.find('{') {
            None => Ok(ArgTemplate::Literal(literal(token, token)?)),
            Some(open) => {
                let (prefix, rest) = token.split_at(open);
                let name = rest
                    .strip_prefix('{')
                    .and_then(|r| r.strip_suffix('}'))
                    .filter(|name| !name.contains(['{', '}']))
                    .ok_or_else(|| {
                        error(
                            "args",
                            format!("{token:?} must be a literal or PREFIX{{name}} at its end"),
                        )
                    })?;
                let param = params.iter().position(|p| p.name == name).ok_or_else(|| {
                    error("args", format!("{{{name}}} is not a declared parameter"))
                })?;
                let prefix = if prefix.is_empty() {
                    String::new()
                } else {
                    literal(prefix, token)?
                };
                Ok(ArgTemplate::Value { prefix, param })
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status() -> Command {
        Command::parse(
            "unit-status",
            "/usr/bin/systemctl",
            "status --no-pager --lines=0 -- {unit}",
            "unit = unit",
        )
        .unwrap()
    }

    #[test]
    fn parses() {
        let command = status();
        assert_eq!(command.params.len(), 1);
        assert_eq!(
            command.args.last(),
            Some(&ArgTemplate::Value {
                prefix: String::new(),
                param: 0
            })
        );
        let logs = Command::parse(
            "unit-logs",
            "/usr/bin/journalctl",
            "--no-pager --lines={lines} --unit={unit}",
            "unit = unit\nlines = integer 1-500\n",
        )
        .unwrap();
        assert_eq!(logs.params.len(), 2);
        assert!(Command::parse("uptime", "/usr/bin/uptime", "", "").is_ok());
    }

    #[test]
    fn rejects_mistakes() {
        let cases: [(&str, &str, &str, &str, &str); 12] = [
            ("Bad", "/bin/x", "", "", "name"),
            ("x", "bin/x", "", "", "program"),
            ("x", "/", "", "", "program"),
            ("x", "/bin/../x", "", "", "program"),
            ("x", "/bin/x", "a;b", "", "args"),
            ("x", "/bin/x", "'a'", "", "args"),
            ("x", "/bin/x", "$HOME", "", "args"),
            ("x", "/bin/x", "{p}", "", "args"),
            ("x", "/bin/x", "a{p}b", "p = unit", "args"),
            ("x", "/bin/x", "", "p = unit", "params"),
            ("x", "/bin/x", "{p}", "p = regex .*", "params"),
            ("x", "/bin/x", "{p} {p}", "p = unit\np = unit", "params"),
        ];
        for (name, program, args, params, field) in cases {
            let err = Command::parse(name, program, args, params).unwrap_err();
            assert_eq!(err.field, field, "{name} {program} {args} {params}: {err}");
        }
    }
}
