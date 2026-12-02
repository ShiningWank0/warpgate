//! JSON, read with `serde_json` into our own tree so that duplicate keys are
//! refused instead of silently keeping the last one.

use std::cell::RefCell;
use std::collections::HashSet;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};

use super::{Budget, ParseError};
use crate::core::tree::Node;
use crate::core::types::ScalarKind;

/// Errors raised inside the visitor, carried through `serde_json::Error`.
const DUPLICATE: &str = "duplicate";
const TOO_DEEP: &str = "too-deep";
const TOO_MANY: &str = "too-many";
const TOO_LONG: &str = "too-long";

#[derive(Clone, Copy)]
struct NodeSeed<'b> {
    budget: &'b RefCell<Budget>,
    depth: usize,
}

impl NodeSeed<'_> {
    fn take<E: serde::de::Error>(&self) -> Result<(), E> {
        self.budget
            .borrow_mut()
            .take(1)
            .map_err(|_| E::custom(TOO_MANY))
    }

    fn scalar<E: serde::de::Error>(&self, kind: ScalarKind, text: String) -> Result<Node, E> {
        self.take()?;
        self.budget
            .borrow()
            .scalar(&text)
            .map_err(|_| E::custom(TOO_LONG))?;
        Ok(Node::Scalar(kind, text.into_bytes()))
    }

    fn nested<E: serde::de::Error>(&self) -> Result<Self, E> {
        self.take()?;
        let depth = self.depth + 1;
        self.budget
            .borrow()
            .depth(depth)
            .map_err(|_| E::custom(TOO_DEEP))?;
        Ok(Self {
            budget: self.budget,
            depth,
        })
    }
}

impl<'de> DeserializeSeed<'de> for NodeSeed<'_> {
    type Value = Node;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for NodeSeed<'_> {
    type Value = Node;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Node, E> {
        self.scalar(ScalarKind::Bool, value.to_string())
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Node, E> {
        self.scalar(ScalarKind::Int, value.to_string())
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Node, E> {
        self.scalar(ScalarKind::Int, value.to_string())
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Node, E> {
        if !value.is_finite() {
            return Err(E::custom("non-finite"));
        }
        self.scalar(ScalarKind::Float, value.to_string())
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Node, E> {
        self.scalar(ScalarKind::Str, value.to_owned())
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Node, E> {
        self.scalar(ScalarKind::Str, value)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Node, E> {
        self.scalar(ScalarKind::Null, String::new())
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Node, E> {
        self.visit_unit()
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Node, A::Error> {
        let inner = self.nested()?;
        let mut items = Vec::new();
        while let Some(item) = access.next_element_seed(inner)? {
            items.push(item);
        }
        Ok(Node::Seq(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Node, A::Error> {
        let inner = self.nested()?;
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        while let Some(key) = access.next_key::<String>()? {
            inner
                .budget
                .borrow()
                .scalar(&key)
                .map_err(|_| A::Error::custom(TOO_LONG))?;
            inner.take::<A::Error>()?;
            let key = key.into_bytes();
            if !seen.insert(key.clone()) {
                return Err(A::Error::custom(DUPLICATE));
            }
            let value = access.next_value_seed(inner)?;
            entries.push((key, value));
        }
        Ok(Node::Map(entries))
    }
}

/// Maps a `serde_json` error to ours without keeping its message, which may
/// quote the input.
fn convert(error: &serde_json::Error, line_offset: usize) -> ParseError {
    let line = Some(error.line().saturating_add(line_offset));
    if error.is_data() {
        // Our own visitor errors are "data" errors; recognise them by their
        // fixed marker strings without echoing the message anywhere.
        let message = error.to_string();
        if message.starts_with(DUPLICATE) {
            return ParseError::DuplicateKey(line);
        }
        if message.starts_with(TOO_DEEP) {
            return ParseError::TooDeep;
        }
        if message.starts_with(TOO_MANY) {
            return ParseError::TooManyNodes;
        }
        if message.starts_with(TOO_LONG) {
            return ParseError::ScalarTooLong;
        }
    }
    ParseError::Syntax(line)
}

fn parse_value(
    text: &str,
    budget: &RefCell<Budget>,
    line_offset: usize,
) -> Result<Node, ParseError> {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let seed = NodeSeed { budget, depth: 0 };
    let node = seed
        .deserialize(&mut deserializer)
        .map_err(|error| convert(&error, line_offset))?;
    deserializer
        .end()
        .map_err(|error| convert(&error, line_offset))?;
    Ok(node)
}

pub(super) fn parse(text: &str, budget: &mut Budget) -> Result<Node, ParseError> {
    let cell = RefCell::new(std::mem::replace(budget, Budget::new(&budget.limits)));
    let result = parse_value(text, &cell, 0);
    *budget = cell.into_inner();
    result
}

pub(super) fn parse_lines(text: &str, budget: &mut Budget) -> Result<Node, ParseError> {
    let cell = RefCell::new(std::mem::replace(budget, Budget::new(&budget.limits)));
    let mut items = Vec::new();
    let mut result = Ok(());
    for (index, line) in text.split('\n').enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match parse_value(line, &cell, index) {
            Ok(node) => items.push(node),
            Err(error) => {
                result = Err(error);
                break;
            }
        }
    }
    *budget = cell.into_inner();
    result?;
    budget.take(1)?;
    Ok(Node::Seq(items))
}
