//! Our own serialisers for redacted trees. Nothing from the source text
//! passes through except clear scalars and keys (which only have clear
//! bytes) and tokens. Strings are always double-quoted and never need
//! escaping; anything that would need escaping is an error.

use std::fmt::Write as _;

use crate::core::tree::{OutKey, OutNode};
use crate::core::types::ScalarKind;

/// The output formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    /// Block-style YAML.
    Yaml,
    /// Pretty-printed JSON.
    Json,
    /// TOML with dotted keys and inline arrays.
    Toml,
    /// `KEY=VALUE` lines.
    Env,
}

/// Why a tree could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmitError {
    /// A string would need escaping.
    Unquotable,
    /// The format cannot hold this shape (for example a nested env value).
    Shape,
}

impl std::fmt::Display for EmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unquotable => write!(f, "a string would need escaping"),
            Self::Shape => write!(f, "the output format cannot hold this structure"),
        }
    }
}

/// Writes `node` in `format`.
pub fn emit(format: OutputFormat, node: &OutNode) -> Result<Vec<u8>, EmitError> {
    let mut out = String::new();
    match format {
        OutputFormat::Yaml => yaml_root(&mut out, node)?,
        OutputFormat::Json => {
            json_value(&mut out, node, 0)?;
            out.push('\n');
        }
        OutputFormat::Toml => toml_root(&mut out, node)?,
        OutputFormat::Env => env_root(&mut out, node)?,
    }
    Ok(out.into_bytes())
}

/// Bytes allowed inside a double-quoted string without escaping.
const fn is_quotable(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7e) && byte != b'"' && byte != b'\\'
}

fn quoted(text: &[u8]) -> Result<String, EmitError> {
    if !text.iter().all(|byte| is_quotable(*byte)) {
        return Err(EmitError::Unquotable);
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    out.extend(text.iter().map(|byte| char::from(*byte)));
    out.push('"');
    Ok(out)
}

fn ascii(text: &[u8]) -> String {
    text.iter().map(|byte| char::from(*byte)).collect()
}

fn is_int_text(text: &[u8]) -> bool {
    let digits = text.strip_prefix(b"-").unwrap_or(text);
    !digits.is_empty()
        && digits.iter().all(u8::is_ascii_digit)
        && (digits.len() == 1 || digits.first() != Some(&b'0'))
}

/// `-?D+.D+([eE][-+]?D+)?` or `-?D+[eE][-+]?D+`: valid in YAML, JSON and TOML.
fn is_float_text(text: &[u8]) -> bool {
    let body = text.strip_prefix(b"-").unwrap_or(text);
    let (mantissa, exponent) = match body.iter().position(|byte| matches!(byte, b'e' | b'E')) {
        Some(at) => (body.get(..at).unwrap_or(&[]), body.get(at + 1..)),
        None => (body, None),
    };
    let digits = |part: &[u8]| !part.is_empty() && part.iter().all(u8::is_ascii_digit);
    let mantissa_ok = match mantissa.iter().position(|byte| *byte == b'.') {
        Some(at) => {
            let whole = mantissa.get(..at).unwrap_or(&[]);
            digits(whole)
                && (whole.len() == 1 || whole.first() != Some(&b'0'))
                && mantissa.get(at + 1..).is_some_and(digits)
        }
        None => is_int_text(mantissa) && exponent.is_some(),
    };
    let exponent_ok = exponent.is_none_or(|exponent| {
        digits(
            exponent
                .strip_prefix(b"-")
                .or_else(|| exponent.strip_prefix(b"+"))
                .unwrap_or(exponent),
        )
    });
    mantissa_ok && exponent_ok
}

/// The text of a scalar in YAML, JSON or TOML: typed scalars are written
/// bare when their text is unambiguous, everything else as a string.
fn typed_scalar(kind: ScalarKind, text: &[u8], null: Option<&str>) -> Result<String, EmitError> {
    match kind {
        ScalarKind::Null => null.map(str::to_owned).ok_or(EmitError::Shape),
        ScalarKind::Bool if text == b"true" || text == b"false" => Ok(ascii(text)),
        ScalarKind::Int if is_int_text(text) => Ok(ascii(text)),
        ScalarKind::Float if is_float_text(text) => Ok(ascii(text)),
        _ => quoted(text),
    }
}

fn scalar_text(node: &OutNode, null: Option<&str>) -> Result<Option<String>, EmitError> {
    match node {
        OutNode::Clear(kind, text) => typed_scalar(*kind, text, null).map(Some),
        OutNode::Token(_, text) => quoted(text).map(Some),
        OutNode::Seq(_) | OutNode::Map(_) => Ok(None),
    }
}

// ---------------------------------------------------------------- YAML

fn yaml_key(key: &OutKey) -> Result<String, EmitError> {
    const SPECIAL: &[&str] = &["y", "n", "yes", "no", "on", "off", "true", "false", "null"];
    match key {
        OutKey::Clear(text)
            if text
                .first()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
                && text.iter().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
                })
                && !SPECIAL
                    .iter()
                    .any(|special| special.as_bytes().eq_ignore_ascii_case(text)) =>
        {
            Ok(ascii(text))
        }
        OutKey::Clear(text) | OutKey::Token(_, text) => quoted(text),
    }
}

fn indent(out: &mut String, width: usize) {
    out.extend(std::iter::repeat_n(' ', width));
}

/// Writes what follows `key:` or `-`, starting right after it.
fn yaml_after(out: &mut String, node: &OutNode, width: usize) -> Result<(), EmitError> {
    if let Some(text) = scalar_text(node, Some("null"))? {
        let _ = writeln!(out, " {text}");
        return Ok(());
    }
    match node {
        OutNode::Map(entries) if entries.is_empty() => out.push_str(" {}\n"),
        OutNode::Seq(items) if items.is_empty() => out.push_str(" []\n"),
        OutNode::Map(entries) => {
            out.push('\n');
            yaml_map(out, entries, width + 2)?;
        }
        OutNode::Seq(items) => {
            out.push('\n');
            yaml_seq(out, items, width + 2)?;
        }
        OutNode::Clear(..) | OutNode::Token(..) => return Err(EmitError::Shape),
    }
    Ok(())
}

fn yaml_map(
    out: &mut String,
    entries: &[(OutKey, OutNode)],
    width: usize,
) -> Result<(), EmitError> {
    for (key, value) in entries {
        indent(out, width);
        out.push_str(&yaml_key(key)?);
        out.push(':');
        yaml_after(out, value, width)?;
    }
    Ok(())
}

fn yaml_seq(out: &mut String, items: &[OutNode], width: usize) -> Result<(), EmitError> {
    for item in items {
        indent(out, width);
        out.push('-');
        yaml_after(out, item, width)?;
    }
    Ok(())
}

fn yaml_root(out: &mut String, node: &OutNode) -> Result<(), EmitError> {
    match node {
        OutNode::Map(entries) if !entries.is_empty() => yaml_map(out, entries, 0),
        OutNode::Seq(items) if !items.is_empty() => yaml_seq(out, items, 0),
        OutNode::Map(_) => {
            out.push_str("{}\n");
            Ok(())
        }
        OutNode::Seq(_) => {
            out.push_str("[]\n");
            Ok(())
        }
        OutNode::Clear(..) | OutNode::Token(..) => {
            let text = scalar_text(node, Some("null"))?.ok_or(EmitError::Shape)?;
            out.push_str(&text);
            out.push('\n');
            Ok(())
        }
    }
}

// ---------------------------------------------------------------- JSON

fn json_value(out: &mut String, node: &OutNode, width: usize) -> Result<(), EmitError> {
    if let Some(text) = scalar_text(node, Some("null"))? {
        out.push_str(&text);
        return Ok(());
    }
    match node {
        OutNode::Seq(items) if items.is_empty() => out.push_str("[]"),
        OutNode::Map(entries) if entries.is_empty() => out.push_str("{}"),
        OutNode::Seq(items) => {
            out.push_str("[\n");
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push_str(",\n");
                }
                indent(out, width + 2);
                json_value(out, item, width + 2)?;
            }
            out.push('\n');
            indent(out, width);
            out.push(']');
        }
        OutNode::Map(entries) => {
            out.push_str("{\n");
            for (index, (key, value)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push_str(",\n");
                }
                indent(out, width + 2);
                out.push_str(&quoted(key.text())?);
                out.push_str(": ");
                json_value(out, value, width + 2)?;
            }
            out.push('\n');
            indent(out, width);
            out.push('}');
        }
        OutNode::Clear(..) | OutNode::Token(..) => return Err(EmitError::Shape),
    }
    Ok(())
}

// ---------------------------------------------------------------- TOML

fn toml_inline(out: &mut String, node: &OutNode) -> Result<(), EmitError> {
    if let Some(text) = scalar_text(node, None)? {
        out.push_str(&text);
        return Ok(());
    }
    match node {
        OutNode::Seq(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                toml_inline(out, item)?;
            }
            out.push(']');
        }
        OutNode::Map(entries) => {
            out.push('{');
            for (index, (key, value)) in entries.iter().enumerate() {
                out.push_str(if index > 0 { ", " } else { " " });
                out.push_str(&quoted(key.text())?);
                out.push_str(" = ");
                toml_inline(out, value)?;
            }
            out.push_str(if entries.is_empty() { "}" } else { " }" });
        }
        OutNode::Clear(..) | OutNode::Token(..) => return Err(EmitError::Shape),
    }
    Ok(())
}

fn toml_entries(
    out: &mut String,
    prefix: &mut Vec<String>,
    entries: &[(OutKey, OutNode)],
) -> Result<(), EmitError> {
    for (key, value) in entries {
        prefix.push(quoted(key.text())?);
        match value {
            OutNode::Map(children) if !children.is_empty() => toml_entries(out, prefix, children)?,
            _ => {
                out.push_str(&prefix.join("."));
                out.push_str(" = ");
                toml_inline(out, value)?;
                out.push('\n');
            }
        }
        prefix.pop();
    }
    Ok(())
}

fn toml_root(out: &mut String, node: &OutNode) -> Result<(), EmitError> {
    let OutNode::Map(entries) = node else {
        return Err(EmitError::Shape);
    };
    toml_entries(out, &mut Vec::new(), entries)
}

// ---------------------------------------------------------------- env

fn env_root(out: &mut String, node: &OutNode) -> Result<(), EmitError> {
    let OutNode::Map(entries) = node else {
        return Err(EmitError::Shape);
    };
    for (key, value) in entries {
        let text = match value {
            OutNode::Clear(_, text) | OutNode::Token(_, text) => text,
            OutNode::Seq(_) | OutNode::Map(_) => return Err(EmitError::Shape),
        };
        if !key
            .text()
            .iter()
            .all(|byte| is_quotable(*byte) && *byte != b'=' && *byte != b' ')
            || !text.iter().all(|byte| is_quotable(*byte))
        {
            return Err(EmitError::Unquotable);
        }
        out.push_str(&ascii(key.text()));
        out.push('=');
        out.push_str(&ascii(text));
        out.push('\n');
    }
    Ok(())
}
