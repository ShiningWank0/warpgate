//! The MySQL schema the migrations build, worked out without a server: every
//! migration runs against sea-orm's mock connection for MySQL, and the table
//! statements it sends are applied to a model of the schema (tables, their
//! columns in order, and each column's definition as last stated).
//!
//! The mock answers every query with no rows, so a migration that branches on
//! data takes its "nothing there" path. Only the table statements matter here.

// Test code: a statement the model cannot read fails the test
#![allow(clippy::panic, clippy::indexing_slicing, clippy::match_same_arms)]

use std::collections::BTreeMap;

use sea_orm::{DbBackend, MockDatabase, MockExecResult, Value};
use sea_orm_migration::{MigrationTrait, MigratorTrait, SchemaManager};
use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

use crate::Migrator;

/// Migrations that stop early on the mock, after all their table statements,
/// because they read back a row they inserted
const STOP_EARLY_ON_MOCK: [&str; 2] = ["m00027_ca", "m00032_admin_roles"];

/// More results than any migration asks for
const MOCK_RESULTS: usize = 2000;

/// The statements one migration sends to MySQL, as text
pub async fn statements_of(migration: &dyn MigrationTrait) -> Vec<String> {
    let mut mock = MockDatabase::new(DbBackend::MySql);
    for _ in 0..MOCK_RESULTS {
        mock = mock
            .append_exec_results([MockExecResult {
                last_insert_id: 0,
                rows_affected: 0,
            }])
            .append_query_results([Vec::<BTreeMap<&str, Value>>::new()]);
    }
    let db = mock.into_connection();
    let result = migration.up(&SchemaManager::new(&db)).await;
    if let Err(error) = result {
        assert!(
            STOP_EARLY_ON_MOCK.contains(&migration.name()),
            "{} failed on the mock MySQL connection: {error}",
            migration.name()
        );
    }
    db.into_transaction_log()
        .iter()
        .flat_map(|transaction| transaction.statements().iter().map(ToString::to_string))
        .collect()
}

/// One column: its name and its definition after the name
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub definition: String,
}

impl Column {
    fn lowercase(&self) -> String {
        self.definition.to_lowercase()
    }

    /// `timestamp` or `datetime`
    pub fn is_time(&self) -> bool {
        let definition = self.lowercase();
        definition.starts_with("timestamp") || definition.starts_with("datetime")
    }

    /// Declared without `NOT NULL`
    pub fn is_nullable(&self) -> bool {
        !self.lowercase().contains("not null")
    }

    /// Declared with the `NULL` attribute or a `DEFAULT`, and without
    /// `ON UPDATE`: such a definition means the same on every server
    pub fn is_explicit(&self) -> bool {
        let definition = self.lowercase();
        let null_attribute = definition.replace("not null", "").contains(" null");
        (null_attribute || definition.contains(" default ")) && !definition.contains("on update")
    }
}

/// Tables by name, each with its columns in order
pub type Schema = BTreeMap<String, Vec<Column>>;

/// Splits `text` at the commas that are outside parentheses and quotes
fn split_top_level(text: &str) -> Vec<String> {
    let mut parts = vec![];
    let mut current = String::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    for c in text.chars() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"' | '`') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => depth = depth.saturating_sub(1),
            (None, ',') if depth == 0 => {
                parts.push(current.trim().to_owned());
                current.clear();
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    if !current.trim().is_empty() {
        parts.push(current.trim().to_owned());
    }
    parts
}

/// The leading backquoted name of `text`, and what follows it
fn name_and_rest(text: &str) -> Option<(String, &str)> {
    let text = text.trim_start().strip_prefix('`')?;
    let end = text.find('`')?;
    Some((text[..end].to_owned(), text[end + 1..].trim()))
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| text[prefix.len()..].trim_start())
}

fn column(text: &str) -> Option<Column> {
    let (name, definition) = name_and_rest(text)?;
    Some(Column {
        name,
        definition: definition.to_owned(),
    })
}

/// Applies one statement to `schema`. Statements that do not define tables
/// or columns change nothing.
pub fn apply(schema: &mut Schema, statement: &str) {
    let statement = statement.trim();
    let unreadable = || panic!("A table statement the schema model cannot read: {statement}");

    if let Some(rest) = strip_prefix_ci(statement, "CREATE TABLE") {
        let rest = strip_prefix_ci(rest, "IF NOT EXISTS").unwrap_or(rest);
        let Some((table, body)) = name_and_rest(rest) else {
            unreadable()
        };
        let (Some(open), Some(close)) = (body.find('('), body.rfind(')')) else {
            unreadable()
        };
        let columns = split_top_level(&body[open + 1..close])
            .iter()
            .filter_map(|part| column(part))
            .collect();
        schema.insert(table, columns);
    } else if let Some(rest) = strip_prefix_ci(statement, "ALTER TABLE") {
        let Some((table, clauses)) = name_and_rest(rest) else {
            unreadable()
        };
        let Some(columns) = schema.get_mut(&table) else {
            panic!("{statement}: no table `{table}` in the schema model")
        };
        for clause in split_top_level(clauses) {
            if let Some(rest) = strip_prefix_ci(&clause, "ADD COLUMN") {
                columns.push(column(rest).unwrap_or_else(|| unreadable()));
            } else if let Some(rest) = strip_prefix_ci(&clause, "MODIFY COLUMN") {
                let new = column(rest).unwrap_or_else(|| unreadable());
                match columns.iter_mut().find(|c| c.name == new.name) {
                    Some(existing) => *existing = new,
                    None => panic!("{statement}: no column `{}`", new.name),
                }
            } else if let Some(rest) = strip_prefix_ci(&clause, "DROP COLUMN") {
                let (name, _) = name_and_rest(rest).unwrap_or_else(|| unreadable());
                columns.retain(|c| c.name != name);
            } else if let Some(rest) = strip_prefix_ci(&clause, "RENAME COLUMN") {
                let (from, rest) = name_and_rest(rest).unwrap_or_else(|| unreadable());
                let rest = strip_prefix_ci(rest, "TO").unwrap_or_else(|| unreadable());
                let (to, _) = name_and_rest(rest).unwrap_or_else(|| unreadable());
                for c in columns.iter_mut().filter(|c| c.name == from) {
                    c.name.clone_from(&to);
                }
            } else if strip_prefix_ci(&clause, "ADD").is_some()
                || strip_prefix_ci(&clause, "DROP").is_some()
            {
                // constraints and indexes
            } else {
                unreadable();
            }
        }
    } else if let Some(rest) = strip_prefix_ci(statement, "RENAME TABLE") {
        let Some((from, rest)) = name_and_rest(rest) else {
            unreadable()
        };
        let Some((to, _)) = strip_prefix_ci(rest, "TO").and_then(name_and_rest) else {
            unreadable()
        };
        if let Some(columns) = schema.remove(&from) {
            schema.insert(to, columns);
        }
    } else if let Some(rest) = strip_prefix_ci(statement, "DROP TABLE") {
        let rest = strip_prefix_ci(rest, "IF EXISTS").unwrap_or(rest);
        let Some((table, _)) = name_and_rest(rest) else {
            unreadable()
        };
        schema.remove(&table);
    }
}

/// The MySQL schema after the migrations before `stop` (all of them if
/// `stop` is `None`)
pub async fn schema_before(stop: Option<&str>) -> Schema {
    set_config_migration_values(ConfigMigrationValues::default());
    let mut schema = Schema::new();
    for migration in Migrator::migrations() {
        if Some(migration.name()) == stop {
            return schema;
        }
        for statement in statements_of(migration.as_ref()).await {
            apply(&mut schema, &statement);
        }
    }
    assert!(stop.is_none(), "No migration named {stop:?}");
    schema
}

/// Every time column of `schema`: table, column
pub fn time_columns(schema: &Schema) -> Vec<(&str, &Column)> {
    schema
        .iter()
        .flat_map(|(table, columns)| {
            columns
                .iter()
                .filter(|c| c.is_time())
                .map(move |c| (table.as_str(), c))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Column, Schema, apply, schema_before, time_columns};

    fn definition(schema: &Schema, table: &str, column: &str) -> String {
        schema[table]
            .iter()
            .find(|c| c.name == column)
            .map(|c| c.definition.clone())
            .unwrap()
    }

    #[test]
    fn the_model_follows_table_statements() {
        let mut schema = Schema::new();
        for statement in [
            "CREATE TABLE `a` ( `id` binary(16) NOT NULL PRIMARY KEY, `t` timestamp, `n` decimal(10, 2), CONSTRAINT `fk` FOREIGN KEY (`id`) REFERENCES `b` (`id`) )",
            "ALTER TABLE `a` ADD COLUMN `u` timestamp NULL, MODIFY COLUMN `t` TIMESTAMP NULL DEFAULT NULL",
            "ALTER TABLE `a` RENAME COLUMN `n` TO `m`",
            "ALTER TABLE `a` ADD CONSTRAINT  FOREIGN KEY (`id`) REFERENCES `c` (`id`)",
            "RENAME TABLE `a` TO `z`",
            "CREATE TABLE `gone` ( `id` int )",
            "DROP TABLE IF EXISTS `gone`",
        ] {
            apply(&mut schema, statement);
        }
        assert_eq!(schema.keys().collect::<Vec<_>>(), ["z"]);
        let names: Vec<&str> = schema["z"].iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["id", "t", "m", "u"]);
        assert_eq!(definition(&schema, "z", "t"), "TIMESTAMP NULL DEFAULT NULL");
        assert_eq!(definition(&schema, "z", "m"), "decimal(10, 2)");
    }

    #[test]
    fn explicit_definitions() {
        let column = |definition: &str| Column {
            name: "c".into(),
            definition: definition.into(),
        };
        for explicit in [
            "TIMESTAMP NULL DEFAULT NULL",
            "timestamp NULL",
            "TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP",
        ] {
            assert!(column(explicit).is_explicit(), "{explicit}");
        }
        for implicit in [
            "timestamp",
            "timestamp NOT NULL",
            "TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP",
        ] {
            assert!(!column(implicit).is_explicit(), "{implicit}");
        }
        assert!(column("timestamp NULL").is_nullable());
        assert!(column("timestamp").is_nullable());
        assert!(!column("timestamp NOT NULL").is_nullable());
    }

    /// Every time column the migrations leave on MySQL has a definition that
    /// does not depend on the server's `explicit_defaults_for_timestamp`
    #[tokio::test]
    async fn time_columns_are_declared_the_same_way_on_every_server() {
        let schema = schema_before(None).await;
        let undeclared: Vec<String> = time_columns(&schema)
            .into_iter()
            .filter(|(_, c)| !c.is_explicit())
            .map(|(table, c)| format!("`{table}`.`{}` {}", c.name, c.definition))
            .collect();
        assert!(
            undeclared.is_empty(),
            "These time columns are declared on MySQL without an explicit NULL or \
             DEFAULT (or with ON UPDATE), so their definition depends on the \
             server's explicit_defaults_for_timestamp setting:\n  {}\n\
             Declare each one explicitly where it is created: `.null()` for an \
             optional value, or `.not_null().default(Expr::current_timestamp())` \
             for a required one. For a column that already exists, restate it in a \
             new MySQL-only migration the way mfork00039_mysql_time_columns does.",
            undeclared.join("\n  ")
        );
    }
}
