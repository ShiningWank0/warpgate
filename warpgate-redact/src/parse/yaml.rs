//! YAML, read through `saphyr-parser` events.
//!
//! Decisions:
//! - exactly zero or one document; an empty stream is a null;
//! - tags (including `!!str` and Compose's `!reset`/`!override`) are refused;
//! - anchors and aliases are expanded, counting the expanded nodes against
//!   the node limit (so alias bombs fail); an alias to an anchor that is not
//!   finished yet is refused;
//! - the merge key `<<` (plain, untagged) is applied as in YAML 1.1: explicit
//!   keys win, and among merged mappings the earlier one wins; its value must
//!   be a mapping or a sequence of mappings;
//! - duplicate keys (compared by their text) are refused, and so are keys
//!   that are not scalars;
//! - plain scalars are typed with the YAML 1.2 core schema; quoted and block
//!   scalars are strings. Only the kind is recorded; the text is kept.

use std::collections::{HashMap, HashSet};

use saphyr_parser::{Event, Parser, ScalarStyle, Span};

use super::{Budget, ParseError, node_count};
use crate::core::tree::Node;
use crate::core::types::ScalarKind;

const MERGE_KEY: &[u8] = b"<<";

enum Frame {
    Seq {
        anchor: usize,
        items: Vec<Node>,
    },
    Map {
        anchor: usize,
        line: usize,
        entries: Vec<(Vec<u8>, Node)>,
        seen: HashSet<Vec<u8>>,
        merges: Vec<Node>,
        pending_key: Option<PendingKey>,
    },
}

enum PendingKey {
    Merge,
    Key(Vec<u8>, usize),
}

struct Builder<'b> {
    budget: &'b mut Budget,
    stack: Vec<Frame>,
    anchors: HashMap<usize, Node>,
    root: Option<Node>,
}

fn line_of(span: &Span) -> usize {
    span.start.line()
}

fn resolve_plain(text: &str) -> ScalarKind {
    let bytes = text.as_bytes();
    if matches!(text, "" | "~" | "null" | "Null" | "NULL") {
        return ScalarKind::Null;
    }
    if matches!(text, "true" | "True" | "TRUE" | "false" | "False" | "FALSE") {
        return ScalarKind::Bool;
    }
    let unsigned = bytes
        .strip_prefix(b"-")
        .or_else(|| bytes.strip_prefix(b"+"))
        .unwrap_or(bytes);
    let all_digits = |part: &[u8]| !part.is_empty() && part.iter().all(u8::is_ascii_digit);
    if all_digits(unsigned) {
        return ScalarKind::Int;
    }
    if let Some(octal) = bytes.strip_prefix(b"0o")
        && !octal.is_empty()
        && octal.iter().all(|byte| (b'0'..=b'7').contains(byte))
    {
        return ScalarKind::Int;
    }
    if let Some(hex) = bytes.strip_prefix(b"0x")
        && !hex.is_empty()
        && hex.iter().all(u8::is_ascii_hexdigit)
    {
        return ScalarKind::Int;
    }
    if matches!(unsigned, b".inf" | b".Inf" | b".INF")
        || matches!(bytes, b".nan" | b".NaN" | b".NAN")
    {
        return ScalarKind::Float;
    }
    if is_core_float(unsigned) {
        return ScalarKind::Float;
    }
    ScalarKind::Str
}

/// `(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?` without the sign.
fn is_core_float(bytes: &[u8]) -> bool {
    let (mantissa, exponent) = match bytes.iter().position(|byte| matches!(byte, b'e' | b'E')) {
        Some(at) => (bytes.get(..at).unwrap_or(&[]), bytes.get(at + 1..)),
        None => (bytes, None),
    };
    let digits = |part: &[u8]| part.iter().all(u8::is_ascii_digit);
    let mantissa_ok = match mantissa.iter().position(|byte| *byte == b'.') {
        Some(at) => {
            let whole = mantissa.get(..at).unwrap_or(&[]);
            let fraction = mantissa.get(at + 1..).unwrap_or(&[]);
            digits(whole) && digits(fraction) && (!whole.is_empty() || !fraction.is_empty())
        }
        None => false,
    };
    let exponent_ok = exponent.is_none_or(|exponent| {
        let exponent = exponent
            .strip_prefix(b"-")
            .or_else(|| exponent.strip_prefix(b"+"))
            .unwrap_or(exponent);
        !exponent.is_empty() && digits(exponent)
    });
    mantissa_ok && exponent_ok
}

impl Builder<'_> {
    fn complete(&mut self, node: Node, anchor: usize, line: usize) -> Result<(), ParseError> {
        if anchor != 0 {
            self.anchors.insert(anchor, node.clone());
        }
        match self.stack.last_mut() {
            None => {
                if self.root.is_some() {
                    return Err(ParseError::MultipleDocuments);
                }
                self.root = Some(node);
            }
            Some(Frame::Seq { items, .. }) => items.push(node),
            Some(Frame::Map {
                entries,
                seen,
                merges,
                pending_key,
                ..
            }) => match pending_key.take() {
                None => {
                    let Node::Scalar(_, key) = node else {
                        return Err(ParseError::ComplexKey(Some(line)));
                    };
                    *pending_key = Some(PendingKey::Key(key, line));
                }
                Some(PendingKey::Merge) => {
                    if !seen.insert(MERGE_KEY.to_vec()) {
                        return Err(ParseError::DuplicateKey(Some(line)));
                    }
                    merges.push(node);
                }
                Some(PendingKey::Key(key, key_line)) => {
                    if !seen.insert(key.clone()) {
                        return Err(ParseError::DuplicateKey(Some(key_line)));
                    }
                    entries.push((key, node));
                }
            },
        }
        Ok(())
    }

    /// Applies merge keys when a mapping ends.
    fn finish_map(
        &mut self,
        mut entries: Vec<(Vec<u8>, Node)>,
        mut seen: HashSet<Vec<u8>>,
        merges: Vec<Node>,
        line: usize,
    ) -> Result<Node, ParseError> {
        let mut sources = Vec::new();
        for merge in merges {
            match merge {
                Node::Map(merged) => sources.push(merged),
                Node::Seq(items) => {
                    for item in items {
                        let Node::Map(merged) = item else {
                            return Err(ParseError::BadMerge(Some(line)));
                        };
                        sources.push(merged);
                    }
                }
                Node::Scalar(..) => return Err(ParseError::BadMerge(Some(line))),
            }
        }
        for merged in sources {
            for (key, value) in merged {
                if seen.insert(key.clone()) {
                    self.budget.take(node_count(&value).saturating_add(1))?;
                    entries.push((key, value));
                }
            }
        }
        Ok(Node::Map(entries))
    }

    fn event(&mut self, event: Event<'_>, span: &Span) -> Result<(), ParseError> {
        let line = line_of(span);
        match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => Ok(()),
            Event::DocumentStart(_) => {
                if self.root.is_some() {
                    Err(ParseError::MultipleDocuments)
                } else {
                    Ok(())
                }
            }
            Event::Alias(anchor) => {
                let node = self
                    .anchors
                    .get(&anchor)
                    .ok_or(ParseError::UnknownAnchor(Some(line)))?;
                self.budget.take(node_count(node))?;
                let node = node.clone();
                self.complete(node, 0, line)
            }
            Event::Scalar(text, style, anchor, tag) => {
                if tag.is_some() {
                    return Err(ParseError::Tag(Some(line)));
                }
                self.budget.take(1)?;
                self.budget.scalar(&text)?;
                // Only a plain, untagged, unanchored `<<` in key position is
                // a merge key; a quoted "<<" is an ordinary key.
                if style == ScalarStyle::Plain
                    && anchor == 0
                    && text.as_bytes() == MERGE_KEY
                    && let Some(Frame::Map {
                        pending_key: pending @ None,
                        ..
                    }) = self.stack.last_mut()
                {
                    *pending = Some(PendingKey::Merge);
                    return Ok(());
                }
                let kind = match style {
                    ScalarStyle::Plain => resolve_plain(&text),
                    _ => ScalarKind::Str,
                };
                self.complete(Node::Scalar(kind, text.as_bytes().to_vec()), anchor, line)
            }
            Event::SequenceStart(anchor, tag) => {
                if tag.is_some() {
                    return Err(ParseError::Tag(Some(line)));
                }
                self.budget.take(1)?;
                self.stack.push(Frame::Seq {
                    anchor,
                    items: Vec::new(),
                });
                self.budget.depth(self.stack.len())
            }
            Event::MappingStart(anchor, tag) => {
                if tag.is_some() {
                    return Err(ParseError::Tag(Some(line)));
                }
                self.budget.take(1)?;
                self.stack.push(Frame::Map {
                    anchor,
                    line,
                    entries: Vec::new(),
                    seen: HashSet::new(),
                    merges: Vec::new(),
                    pending_key: None,
                });
                self.budget.depth(self.stack.len())
            }
            Event::SequenceEnd => match self.stack.pop() {
                Some(Frame::Seq { anchor, items }) => self.complete(Node::Seq(items), anchor, line),
                _ => Err(ParseError::Syntax(Some(line))),
            },
            Event::MappingEnd => match self.stack.pop() {
                Some(Frame::Map {
                    anchor,
                    line: start,
                    entries,
                    seen,
                    merges,
                    pending_key: None,
                }) => {
                    let node = self.finish_map(entries, seen, merges, start)?;
                    self.complete(node, anchor, line)
                }
                _ => Err(ParseError::Syntax(Some(line))),
            },
        }
    }
}

pub(super) fn parse(text: &str, budget: &mut Budget) -> Result<Node, ParseError> {
    let mut builder = Builder {
        budget,
        stack: Vec::new(),
        anchors: HashMap::new(),
        root: None,
    };
    for item in Parser::new_from_str(text) {
        let (event, span) =
            item.map_err(|error| ParseError::Syntax(Some(error.marker().line())))?;
        builder.event(event, &span)?;
    }
    if !builder.stack.is_empty() {
        return Err(ParseError::Syntax(None));
    }
    Ok(builder
        .root
        .unwrap_or_else(|| Node::Scalar(ScalarKind::Null, Vec::new())))
}
