//! The rules file: a TOML document read through our own TOML reader into a
//! tree and then checked field by field. Unknown fields are errors.

use std::path::{Component, Path, PathBuf};

use crate::core::path::Pat;
use crate::core::tree::{Node, Rule};
use crate::core::types::{ScalarKind, ValueType, is_valid_literal, is_valid_type};
use crate::emit::OutputFormat;
use crate::parse::{self, Format, Limits};

/// Size and time limits for a run.
#[derive(Clone, Copy, Debug)]
pub struct RunLimits {
    /// Largest source file, in bytes.
    pub max_input_bytes: usize,
    /// Largest published file, in bytes.
    pub max_output_bytes: usize,
    /// Parser limits.
    pub parse: Limits,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 1 << 20,
            max_output_bytes: 4 << 20,
            parse: Limits {
                max_depth: 32,
                max_nodes: 100_000,
                max_scalar_bytes: 64 << 10,
            },
        }
    }
}

/// Where a source comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Input {
    /// A regular file at a fixed absolute path.
    File(PathBuf),
    /// A command run without a shell.
    Command {
        /// The program (absolute path) and its arguments.
        argv: Vec<String>,
        /// Seconds before the command is killed.
        timeout_secs: u64,
        /// Largest accepted standard output, in bytes.
        max_output_bytes: usize,
    },
}

/// One source.
#[derive(Clone, Debug)]
pub struct Source {
    /// The published file name.
    pub name: String,
    /// Where the source comes from.
    pub input: Input,
    /// The input format.
    pub format: Format,
    /// Whether to publish it (otherwise it only feeds the dictionary).
    pub publish: bool,
    /// Paths whose values are secrets.
    pub secrets: Vec<Vec<Pat>>,
    /// Allow rules.
    pub allow: Vec<Rule>,
}

impl Source {
    /// The format the source is published in.
    pub const fn output_format(&self) -> OutputFormat {
        match self.format {
            Format::Yaml => OutputFormat::Yaml,
            Format::Json | Format::JsonLines => OutputFormat::Json,
            Format::Toml => OutputFormat::Toml,
            Format::Env => OutputFormat::Env,
        }
    }
}

/// A loaded rules file.
#[derive(Clone, Debug)]
pub struct Config {
    /// The output directory.
    pub output_dir: PathBuf,
    /// The group of published files (mode 0640), or none (mode 0644).
    pub output_group: Option<u32>,
    /// The account the agent reads with; used by the self-check.
    pub reader: String,
    /// The root-only token key.
    pub key_file: PathBuf,
    /// The optional root-only list of extra secret values.
    pub secret_values_file: Option<PathBuf>,
    /// Limits.
    pub limits: RunLimits,
    /// Sources in file order.
    pub sources: Vec<Source>,
}

/// A rules file error. Messages name fields and rule positions only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<T>(message: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(message.into()))
}

/// A view on a TOML table that tracks which fields were read.
struct Table<'a> {
    what: String,
    entries: &'a [(Vec<u8>, Node)],
    used: Vec<&'a [u8]>,
}

impl<'a> Table<'a> {
    fn new(what: impl Into<String>, node: &'a Node) -> Result<Self, ConfigError> {
        let what = what.into();
        match node {
            Node::Map(entries) => Ok(Self {
                what,
                entries,
                used: Vec::new(),
            }),
            _ => err(format!("{what} must be a table")),
        }
    }

    fn get(&mut self, field: &'a str) -> Option<&'a Node> {
        self.used.push(field.as_bytes());
        self.entries
            .iter()
            .find(|(key, _)| key.as_slice() == field.as_bytes())
            .map(|(_, value)| value)
    }

    fn string(&mut self, field: &'a str) -> Result<Option<String>, ConfigError> {
        match self.get(field) {
            None => Ok(None),
            Some(Node::Scalar(ScalarKind::Str, text)) => String::from_utf8(text.clone())
                .map(Some)
                .or_else(|_| err(format!("{}.{field} must be UTF-8", self.what))),
            Some(_) => err(format!("{}.{field} must be a string", self.what)),
        }
    }

    fn required_string(&mut self, field: &'a str) -> Result<String, ConfigError> {
        let what = self.what.clone();
        self.string(field)?
            .map_or_else(|| err(format!("{what}.{field} is required")), Ok)
    }

    fn integer(&mut self, field: &'a str) -> Result<Option<i64>, ConfigError> {
        match self.get(field) {
            None => Ok(None),
            Some(Node::Scalar(ScalarKind::Int, text)) => std::str::from_utf8(text)
                .ok()
                .and_then(|text| text.parse().ok())
                .map(Some)
                .map_or_else(
                    || err(format!("{}.{field} is not an integer", self.what)),
                    Ok,
                ),
            Some(_) => err(format!("{}.{field} must be an integer", self.what)),
        }
    }

    fn bounded(
        &mut self,
        field: &'a str,
        default: usize,
        max: usize,
    ) -> Result<usize, ConfigError> {
        match self.integer(field)? {
            None => Ok(default),
            Some(value) => match usize::try_from(value) {
                Ok(value) if (1..=max).contains(&value) => Ok(value),
                _ => err(format!("{}.{field} must be between 1 and {max}", self.what)),
            },
        }
    }

    fn boolean(&mut self, field: &'a str) -> Result<Option<bool>, ConfigError> {
        match self.get(field) {
            None => Ok(None),
            Some(Node::Scalar(ScalarKind::Bool, text)) => Ok(Some(text == b"true")),
            Some(_) => err(format!("{}.{field} must be a boolean", self.what)),
        }
    }

    fn strings(&mut self, field: &'a str) -> Result<Option<Vec<String>>, ConfigError> {
        let what = self.what.clone();
        match self.get(field) {
            None => Ok(None),
            Some(Node::Seq(items)) => items
                .iter()
                .map(|item| match item {
                    Node::Scalar(ScalarKind::Str, text) => String::from_utf8(text.clone())
                        .or_else(|_| err(format!("{what}.{field} must be UTF-8"))),
                    _ => err(format!("{what}.{field} must be a list of strings")),
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Some),
            Some(_) => err(format!("{what}.{field} must be a list of strings")),
        }
    }

    fn finish(self) -> Result<(), ConfigError> {
        for (key, _) in self.entries {
            if !self.used.contains(&key.as_slice()) {
                return err(format!(
                    "{}: unknown field {}",
                    self.what,
                    String::from_utf8_lossy(key)
                ));
            }
        }
        Ok(())
    }
}

fn absolute_path(what: &str, text: &str) -> Result<PathBuf, ConfigError> {
    let path = Path::new(text);
    let clean = path.is_absolute()
        && !text.ends_with('/')
        && !text.contains("//")
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)));
    if !clean || path.parent().is_none() {
        return err(format!(
            "{what} must be an absolute path without '.', '..', '//' or a trailing '/'"
        ));
    }
    Ok(path.to_path_buf())
}

/// Reads a type specification from a table with a `type` field.
fn value_type(table: &mut Table<'_>) -> Result<Option<ValueType>, ConfigError> {
    let Some(name) = table.string("type")? else {
        return Ok(None);
    };
    let what = table.what.clone();
    let value_type = match name.as_str() {
        "bool" => ValueType::Bool,
        "port" => ValueType::Port,
        "port_mapping" => ValueType::PortMapping,
        "version" => ValueType::Version,
        "duration" => ValueType::Duration,
        "null" => ValueType::Null,
        "int" => {
            let min = table.integer("min")?;
            let max = table.integer("max")?;
            match (min, max) {
                (Some(min), Some(max)) => ValueType::Int { min, max },
                _ => return err(format!("{what}: type int needs min and max")),
            }
        }
        "identifier" => {
            let max_len = table.bounded("max_len", 64, crate::core::types::MAX_IDENTIFIER_LEN)?;
            ValueType::Identifier { max_len }
        }
        "image" => {
            let registries = table
                .strings("registries")?
                .map_or_else(|| err(format!("{what}: type image needs registries")), Ok)?;
            ValueType::Image {
                registries: registries.into_iter().map(String::into_bytes).collect(),
            }
        }
        "enum" => {
            let values = table
                .strings("values")?
                .map_or_else(|| err(format!("{what}: type enum needs values")), Ok)?;
            ValueType::Enum {
                values: values.into_iter().map(String::into_bytes).collect(),
            }
        }
        _ => return err(format!("{what}: unknown type")),
    };
    if !is_valid_type(&value_type) {
        return err(format!(
            "{what}: invalid type parameters (registries, enum values and lengths must be in the allowed alphabet and range)"
        ));
    }
    Ok(Some(value_type))
}

fn pattern(what: &str, node: Option<&Node>) -> Result<Vec<Pat>, ConfigError> {
    let Some(Node::Seq(items)) = node else {
        return err(format!("{what}.path must be a list"));
    };
    if items.is_empty() {
        return err(format!("{what}.path must not be empty"));
    }
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let step = format!("{what}.path[{index}]");
        match item {
            Node::Scalar(ScalarKind::Str, text) if text == b"*" => out.push(Pat::AnyKey),
            Node::Scalar(ScalarKind::Str, text) if text == b"[]" => out.push(Pat::AnyIndex),
            Node::Scalar(ScalarKind::Str, text) => {
                if !is_valid_literal(text) {
                    return err(format!(
                        "{step}: literal keys must be 1 to 128 ASCII letters, digits or . _ : / @ + -"
                    ));
                }
                out.push(Pat::Literal(text.clone()));
            }
            Node::Map(_) => {
                let mut table = Table::new(step.clone(), item)?;
                let key_type = value_type(&mut table)?;
                table.finish()?;
                match key_type {
                    Some(key_type) => out.push(Pat::TypedKey(key_type)),
                    None => return err(format!("{step}: a typed key needs a type")),
                }
            }
            _ => return err(format!("{step} must be a string or a table")),
        }
    }
    Ok(out)
}

fn rule_list<'a>(
    what: &str,
    node: Option<&'a Node>,
) -> Result<Vec<(String, &'a Node)>, ConfigError> {
    match node {
        None => Ok(Vec::new()),
        Some(Node::Seq(items)) => Ok(items
            .iter()
            .enumerate()
            .map(|(index, item)| (format!("{what}[{index}]"), item))
            .collect()),
        Some(_) => err(format!("{what} must be a list of tables")),
    }
}

fn is_valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.len() <= 100
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && !name.ends_with(crate::publish::UNAVAILABLE_SUFFIX)
}

fn source(index: usize, node: &Node) -> Result<Source, ConfigError> {
    let what = format!("source[{index}]");
    let mut table = Table::new(what.clone(), node)?;
    let name = table.required_string("name")?;
    if !is_valid_name(&name) {
        return err(format!(
            "{what}.name must be 1 to 100 ASCII letters, digits, '.', '_' or '-', start with a letter or digit, and not end with {}",
            crate::publish::UNAVAILABLE_SUFFIX
        ));
    }
    let format_name = table.required_string("format")?;
    let format = Format::from_name(&format_name)
        .map_or_else(|| err(format!("{what}.format: unknown format")), Ok)?;
    let file = table.string("file")?;
    let command = table.strings("command")?;
    let timeout = table.integer("timeout_secs")?;
    let max_output = table.integer("max_output_bytes")?;
    let input = match (file, command) {
        (Some(file), None) => {
            if timeout.is_some() || max_output.is_some() {
                return err(format!(
                    "{what}: timeout_secs and max_output_bytes are for commands"
                ));
            }
            Input::File(absolute_path(&format!("{what}.file"), &file)?)
        }
        (None, Some(argv)) => {
            let Some(program) = argv.first() else {
                return err(format!("{what}.command must not be empty"));
            };
            absolute_path(&format!("{what}.command[0]"), program)?;
            if argv.iter().any(|arg| arg.contains('\0')) {
                return err(format!("{what}.command must not contain NUL"));
            }
            let timeout_secs = match timeout {
                None => 10,
                Some(value @ 1..=300) => value.unsigned_abs(),
                Some(_) => return err(format!("{what}.timeout_secs must be between 1 and 300")),
            };
            let max_output_bytes = match max_output {
                None => 1 << 20,
                Some(value) => match usize::try_from(value) {
                    Ok(value) if (1..=16 << 20).contains(&value) => value,
                    _ => {
                        return err(format!(
                            "{what}.max_output_bytes must be between 1 and 16 MiB"
                        ));
                    }
                },
            };
            if !matches!(format, Format::Json | Format::JsonLines) {
                return err(format!(
                    "{what}: commands must use format json or json_lines"
                ));
            }
            Input::Command {
                argv,
                timeout_secs,
                max_output_bytes,
            }
        }
        _ => {
            return err(format!(
                "{what}: exactly one of file or command is required"
            ));
        }
    };
    let publish = table.boolean("publish")?.unwrap_or(true);

    let mut secrets = Vec::new();
    for (rule_what, rule) in rule_list(&format!("{what}.secret"), table.get("secret"))? {
        let mut rule_table = Table::new(rule_what.clone(), rule)?;
        secrets.push(pattern(&rule_what, rule_table.get("path"))?);
        rule_table.finish()?;
    }
    let mut allow = Vec::new();
    for (rule_what, rule) in rule_list(&format!("{what}.allow"), table.get("allow"))? {
        let mut rule_table = Table::new(rule_what.clone(), rule)?;
        let rule_pattern = pattern(&rule_what, rule_table.get("path"))?;
        let rule_type = value_type(&mut rule_table)?;
        rule_table.finish()?;
        allow.push(Rule {
            pattern: rule_pattern,
            value_type: rule_type,
        });
    }
    table.finish()?;
    Ok(Source {
        name,
        input,
        format,
        publish,
        secrets,
        allow,
    })
}

/// Parses and checks the rules file contents.
pub fn parse_config(text: &[u8]) -> Result<Config, ConfigError> {
    let root = parse::parse(Format::Toml, text, &RunLimits::default().parse)
        .or_else(|error| err(format!("rules file: {error}")))?;
    let mut table = Table::new("rules", &root)?;
    match table.integer("version")? {
        Some(1) => {}
        _ => return err("rules.version must be 1"),
    }
    let reader = table.required_string("reader")?;
    if reader.is_empty()
        || reader.len() > 32
        || !reader.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
        || reader == "root"
    {
        return err("rules.reader must be a non-root account name ([a-z0-9_-], at most 32 bytes)");
    }
    let key_file = absolute_path("rules.key_file", &table.required_string("key_file")?)?;
    let secret_values_file = table
        .string("secret_values_file")?
        .map(|path| absolute_path("rules.secret_values_file", &path))
        .transpose()?;

    let output_node = table
        .get("output")
        .map_or_else(|| err("rules.output is required"), Ok)?;
    let mut output = Table::new("output", output_node)?;
    let output_dir = absolute_path("output.dir", &output.required_string("dir")?)?;
    let output_group = match output.integer("group")? {
        None => None,
        Some(group) => match u32::try_from(group) {
            Ok(group) => Some(group),
            Err(_) => return err("output.group must be a numeric group id"),
        },
    };
    output.finish()?;

    let mut limits = RunLimits::default();
    if let Some(node) = table.get("limits") {
        let mut section = Table::new("limits", node)?;
        limits.max_input_bytes =
            section.bounded("max_input_bytes", limits.max_input_bytes, 16 << 20)?;
        limits.max_output_bytes =
            section.bounded("max_output_bytes", limits.max_output_bytes, 64 << 20)?;
        limits.parse.max_depth = section.bounded("max_depth", limits.parse.max_depth, 128)?;
        limits.parse.max_nodes = section.bounded("max_nodes", limits.parse.max_nodes, 1_000_000)?;
        limits.parse.max_scalar_bytes =
            section.bounded("max_scalar_bytes", limits.parse.max_scalar_bytes, 1 << 20)?;
        section.finish()?;
    }

    let mut sources = Vec::new();
    for (index, (_, item)) in rule_list("rules.source", table.get("source"))?
        .into_iter()
        .enumerate()
    {
        sources.push(source(index, item)?);
    }
    table.finish()?;
    if sources.is_empty() {
        return err("rules: at least one source is required");
    }
    for (index, source) in sources.iter().enumerate() {
        if sources
            .iter()
            .take(index)
            .any(|other| other.name.eq_ignore_ascii_case(&source.name))
        {
            return err(format!("source[{index}].name is used twice"));
        }
    }
    for (index, source) in sources.iter().enumerate() {
        if let Input::File(path) = &source.input
            && (path.starts_with(&output_dir) || output_dir.starts_with(path))
        {
            return err(format!(
                "source[{index}].file must not be inside the output directory"
            ));
        }
    }
    for path in std::iter::once(&key_file).chain(secret_values_file.iter()) {
        if path.starts_with(&output_dir) {
            return err("the key and secret list must not be inside the output directory");
        }
    }
    Ok(Config {
        output_dir,
        output_group,
        reader,
        key_file,
        secret_values_file,
        limits,
        sources,
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
version = 1
reader = "agent-view"
key_file = "/etc/warpgate-redact/token.key"

[output]
dir = "/srv/redact-view/files"

[[source]]
name = "app.env"
file = "/opt/app/.env"
format = "env"
secret = [{ path = ["DOMAIN"] }]
allow = [
  { path = ["TZ"], type = "enum", values = ["UTC"] },
  { path = [{ type = "identifier", max_len = 8 }], type = "bool" },
]
"#;

    #[test]
    fn minimal_rules_load() {
        let config = parse_config(MINIMAL.as_bytes()).unwrap();
        assert_eq!(config.sources.len(), 1);
        let source = &config.sources[0];
        assert_eq!(source.secrets, vec![vec![Pat::Literal(b"DOMAIN".to_vec())]]);
        assert_eq!(source.allow.len(), 2);
        assert!(matches!(
            source.allow[1].pattern[0],
            Pat::TypedKey(ValueType::Identifier { max_len: 8 })
        ));
    }

    #[test]
    fn unknown_fields_and_bad_values_are_refused() {
        for (from, to) in [
            ("format = \"env\"", "format = \"env\"\nextra = 1"),
            ("values = [\"UTC\"]", "values = [\"U TC\"]"),
            ("\"/opt/app/.env\"", "\"/opt/app/../.env\""),
            ("\"/opt/app/.env\"", "\"opt/app/.env\""),
            ("name = \"app.env\"", "name = \"app.env.unavailable\""),
            ("name = \"app.env\"", "name = \"../x\""),
            ("[\"DOMAIN\"]", "[]"),
            ("reader = \"agent-view\"", "reader = \"root\""),
            ("max_len = 8", "max_len = 65"),
            ("dir = \"/srv/redact-view/files\"", "dir = \"/opt/app\""),
        ] {
            let text = MINIMAL.replacen(from, to, 1);
            assert_ne!(text, MINIMAL);
            assert!(parse_config(text.as_bytes()).is_err(), "accepted: {to}");
        }
    }
}
