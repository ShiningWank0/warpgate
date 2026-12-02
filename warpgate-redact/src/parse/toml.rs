//! TOML, read with `toml_edit` (which refuses duplicate keys and tables as
//! the TOML specification requires). Comments and formatting are dropped.

use toml_edit::{Array, ArrayOfTables, Document, InlineTable, Item, Table, Value};

use super::{Budget, ParseError};
use crate::core::tree::Node;
use crate::core::types::ScalarKind;

fn scalar(budget: &mut Budget, kind: ScalarKind, text: String) -> Result<Node, ParseError> {
    budget.take(1)?;
    budget.scalar(&text)?;
    Ok(Node::Scalar(kind, text.into_bytes()))
}

fn key(budget: &mut Budget, key: &str) -> Result<Vec<u8>, ParseError> {
    budget.take(1)?;
    budget.scalar(key)?;
    Ok(key.as_bytes().to_vec())
}

fn value(budget: &mut Budget, value: &Value, depth: usize) -> Result<Node, ParseError> {
    match value {
        Value::String(text) => scalar(budget, ScalarKind::Str, text.value().clone()),
        Value::Integer(number) => scalar(budget, ScalarKind::Int, number.value().to_string()),
        Value::Float(number) => {
            let number = *number.value();
            if !number.is_finite() {
                return scalar(budget, ScalarKind::Str, number.to_string());
            }
            scalar(budget, ScalarKind::Float, number.to_string())
        }
        Value::Boolean(flag) => scalar(budget, ScalarKind::Bool, flag.value().to_string()),
        Value::Datetime(datetime) => {
            scalar(budget, ScalarKind::Datetime, datetime.value().to_string())
        }
        Value::Array(array) => self::array(budget, array, depth),
        Value::InlineTable(table) => inline_table(budget, table, depth),
    }
}

fn array(budget: &mut Budget, array: &Array, depth: usize) -> Result<Node, ParseError> {
    budget.take(1)?;
    budget.depth(depth + 1)?;
    let mut items = Vec::with_capacity(array.len());
    for item in array {
        items.push(value(budget, item, depth + 1)?);
    }
    Ok(Node::Seq(items))
}

fn inline_table(
    budget: &mut Budget,
    table: &InlineTable,
    depth: usize,
) -> Result<Node, ParseError> {
    budget.take(1)?;
    budget.depth(depth + 1)?;
    let mut entries = Vec::with_capacity(table.len());
    for (name, item) in table {
        entries.push((key(budget, name)?, value(budget, item, depth + 1)?));
    }
    Ok(Node::Map(entries))
}

fn table(budget: &mut Budget, table: &Table, depth: usize) -> Result<Node, ParseError> {
    budget.take(1)?;
    budget.depth(depth + 1)?;
    let mut entries = Vec::with_capacity(table.len());
    for (name, child) in table {
        entries.push((key(budget, name)?, item(budget, child, depth + 1)?));
    }
    Ok(Node::Map(entries))
}

fn array_of_tables(
    budget: &mut Budget,
    tables: &ArrayOfTables,
    depth: usize,
) -> Result<Node, ParseError> {
    budget.take(1)?;
    budget.depth(depth + 1)?;
    let mut items = Vec::with_capacity(tables.len());
    for child in tables {
        items.push(table(budget, child, depth + 1)?);
    }
    Ok(Node::Seq(items))
}

fn item(budget: &mut Budget, item: &Item, depth: usize) -> Result<Node, ParseError> {
    match item {
        Item::None => Err(ParseError::Syntax(None)),
        Item::Value(inner) => value(budget, inner, depth),
        Item::Table(inner) => table(budget, inner, depth),
        Item::ArrayOfTables(inner) => array_of_tables(budget, inner, depth),
    }
}

/// Converts a byte offset into a 1-based line number.
fn line_at(text: &str, offset: usize) -> usize {
    text.as_bytes()
        .iter()
        .take(offset)
        .filter(|byte| **byte == b'\n')
        .count()
        + 1
}

pub(super) fn parse(text: &str, budget: &mut Budget) -> Result<Node, ParseError> {
    let document = Document::parse(text)
        .map_err(|error| ParseError::Syntax(error.span().map(|span| line_at(text, span.start))))?;
    table(budget, document.as_table(), 0)
}
