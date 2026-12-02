//! Parsers from the supported formats into [`Node`] trees.
//!
//! The parsers are outside the proofs. They are written to refuse anything
//! they cannot represent exactly: duplicate keys, non-string keys that are
//! not scalars, YAML tags, multi-document streams, and so on. Errors never
//! carry source text, only a position.

mod env;
mod json;
mod toml;
mod yaml;

use crate::core::tree::Node;

/// The supported source formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// YAML 1.2 (Docker Compose files and similar).
    Yaml,
    /// A single JSON value.
    Json,
    /// One JSON value per non-empty line, read as a sequence.
    JsonLines,
    /// TOML 1.0.
    Toml,
    /// `KEY=VALUE` lines (a strict subset of the dotenv format).
    Env,
}

impl Format {
    /// Parses a format name from the rules file.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "yaml" => Some(Self::Yaml),
            "json" => Some(Self::Json),
            "json_lines" => Some(Self::JsonLines),
            "toml" => Some(Self::Toml),
            "env" => Some(Self::Env),
            _ => None,
        }
    }
}

/// Limits applied while parsing.
#[allow(clippy::struct_field_names)]
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum nesting depth of sequences and mappings.
    pub max_depth: usize,
    /// Maximum number of nodes, counting expanded YAML aliases.
    pub max_nodes: usize,
    /// Maximum length of a single scalar or key, in bytes.
    pub max_scalar_bytes: usize,
}

/// Why a document could not be parsed. Never contains source text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The input is not valid UTF-8.
    NotUtf8,
    /// The input is not valid in its format (line number when known).
    Syntax(Option<usize>),
    /// The same key appears twice in one mapping.
    DuplicateKey(Option<usize>),
    /// A mapping key is not a scalar.
    ComplexKey(Option<usize>),
    /// A YAML tag was used.
    Tag(Option<usize>),
    /// A YAML stream has more than one document.
    MultipleDocuments,
    /// A YAML alias refers to an unknown anchor.
    UnknownAnchor(Option<usize>),
    /// A YAML merge key has a value that is not a mapping or list of them.
    BadMerge(Option<usize>),
    /// The nesting depth limit was exceeded.
    TooDeep,
    /// The node count limit was exceeded.
    TooManyNodes,
    /// A scalar or key is longer than the limit.
    ScalarTooLong,
    /// The env format line is outside the supported subset.
    UnsupportedEnvLine(usize),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let at =
            |line: &Option<usize>| line.map_or_else(String::new, |line| format!(" at line {line}"));
        match self {
            Self::NotUtf8 => write!(f, "input is not UTF-8"),
            Self::Syntax(line) => write!(f, "syntax error{}", at(line)),
            Self::DuplicateKey(line) => write!(f, "duplicate key{}", at(line)),
            Self::ComplexKey(line) => write!(f, "non-scalar mapping key{}", at(line)),
            Self::Tag(line) => write!(f, "YAML tags are not supported{}", at(line)),
            Self::MultipleDocuments => write!(f, "more than one YAML document"),
            Self::UnknownAnchor(line) => write!(f, "alias to an unknown anchor{}", at(line)),
            Self::BadMerge(line) => write!(f, "unsupported merge key value{}", at(line)),
            Self::TooDeep => write!(f, "nesting depth limit exceeded"),
            Self::TooManyNodes => write!(f, "node count limit exceeded"),
            Self::ScalarTooLong => write!(f, "scalar length limit exceeded"),
            Self::UnsupportedEnvLine(line) => {
                write!(f, "env line {line} is outside the supported subset")
            }
        }
    }
}

/// Parses `input` in `format`.
pub fn parse(format: Format, input: &[u8], limits: &Limits) -> Result<Node, ParseError> {
    let text = std::str::from_utf8(input).map_err(|_| ParseError::NotUtf8)?;
    let mut budget = Budget::new(limits);
    let node = match format {
        Format::Yaml => yaml::parse(text, &mut budget)?,
        Format::Json => json::parse(text, &mut budget)?,
        Format::JsonLines => json::parse_lines(text, &mut budget)?,
        Format::Toml => toml::parse(text, &mut budget)?,
        Format::Env => env::parse(text, &mut budget)?,
    };
    check_depth(&node, 0, limits.max_depth)?;
    Ok(node)
}

/// Re-checks the depth of a finished tree, independently of the parsers.
fn check_depth(node: &Node, depth: usize, max_depth: usize) -> Result<(), ParseError> {
    match node {
        Node::Scalar(..) => Ok(()),
        Node::Seq(items) => {
            if depth >= max_depth {
                return Err(ParseError::TooDeep);
            }
            items
                .iter()
                .try_for_each(|item| check_depth(item, depth + 1, max_depth))
        }
        Node::Map(entries) => {
            if depth >= max_depth {
                return Err(ParseError::TooDeep);
            }
            entries
                .iter()
                .try_for_each(|(_, value)| check_depth(value, depth + 1, max_depth))
        }
    }
}

/// Counts nodes and checks scalar sizes while parsing.
pub(crate) struct Budget {
    nodes: usize,
    limits: Limits,
}

impl Budget {
    const fn new(limits: &Limits) -> Self {
        Self {
            nodes: 0,
            limits: *limits,
        }
    }

    /// Accounts for `count` more nodes.
    pub(crate) const fn take(&mut self, count: usize) -> Result<(), ParseError> {
        self.nodes = self.nodes.saturating_add(count);
        if self.nodes > self.limits.max_nodes {
            Err(ParseError::TooManyNodes)
        } else {
            Ok(())
        }
    }

    /// Checks the length of one scalar or key.
    pub(crate) const fn scalar(&self, text: &str) -> Result<(), ParseError> {
        if text.len() > self.limits.max_scalar_bytes {
            Err(ParseError::ScalarTooLong)
        } else {
            Ok(())
        }
    }

    /// Checks a nesting depth reached while parsing.
    pub(crate) const fn depth(&self, depth: usize) -> Result<(), ParseError> {
        if depth > self.limits.max_depth {
            Err(ParseError::TooDeep)
        } else {
            Ok(())
        }
    }
}

/// The number of nodes in a tree.
pub(crate) fn node_count(node: &Node) -> usize {
    match node {
        Node::Scalar(..) => 1,
        Node::Seq(items) => items.iter().map(node_count).fold(1, usize::saturating_add),
        Node::Map(entries) => entries
            .iter()
            .map(|(_, value)| node_count(value).saturating_add(1))
            .fold(1, usize::saturating_add),
    }
}
