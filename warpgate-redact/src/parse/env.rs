//! A strict subset of the dotenv format. Every line is one of:
//!
//! - empty, or only spaces and tabs;
//! - a comment: optional spaces or tabs, then `#`, then anything;
//! - `NAME=VALUE`, where `NAME` matches `[A-Za-z_][A-Za-z0-9_]*` and `VALUE`
//!   is one of
//!   - empty;
//!   - unquoted: no leading or trailing space or tab, and none of
//!     `" ' # $ \` and backquote;
//!   - single-quoted `'...'`: no `'` inside, nothing after the closing quote;
//!   - double-quoted `"..."`: none of `" $ \` and backquote inside, nothing
//!     after the closing quote.
//!
//! Anything else (`export`, interpolation, escapes, inline comments,
//! multi-line values, a repeated name) makes the whole file unparseable, so
//! the value we read is always the value Docker Compose and shells read.

use super::{Budget, ParseError};
use crate::core::tree::Node;
use crate::core::types::ScalarKind;

fn is_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn parse_value(raw: &str) -> Option<&str> {
    const SPECIAL: &[char] = &['"', '\'', '#', '$', '\\', '`'];
    if let Some(inner) = raw.strip_prefix('\'') {
        let inner = inner.strip_suffix('\'')?;
        return (!inner.contains('\'')).then_some(inner);
    }
    if let Some(inner) = raw.strip_prefix('"') {
        let inner = inner.strip_suffix('"')?;
        return (!inner.contains(['"', '$', '\\', '`'])).then_some(inner);
    }
    let trimmed = raw.trim_matches([' ', '\t']);
    (trimmed.len() == raw.len() && !raw.contains(SPECIAL) && !raw.contains(['\r'])).then_some(raw)
}

pub(super) fn parse(text: &str, budget: &mut Budget) -> Result<Node, ParseError> {
    budget.take(1)?;
    let mut entries: Vec<(Vec<u8>, Node)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (index, line) in text.split('\n').enumerate() {
        let number = index + 1;
        let content = line.trim_start_matches([' ', '\t']);
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        let (name, raw) = line
            .split_once('=')
            .ok_or(ParseError::UnsupportedEnvLine(number))?;
        if !is_name(name) {
            return Err(ParseError::UnsupportedEnvLine(number));
        }
        let value = parse_value(raw).ok_or(ParseError::UnsupportedEnvLine(number))?;
        budget.take(2)?;
        budget.scalar(name)?;
        budget.scalar(value)?;
        if !seen.insert(name.to_owned()) {
            return Err(ParseError::DuplicateKey(Some(number)));
        }
        entries.push((
            name.as_bytes().to_vec(),
            Node::Scalar(ScalarKind::Str, value.as_bytes().to_vec()),
        ));
    }
    Ok(Node::Map(entries))
}
