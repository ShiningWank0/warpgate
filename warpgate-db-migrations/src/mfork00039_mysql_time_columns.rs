//! On MySQL and MariaDB the definition of a time column depended on the
//! server's `explicit_defaults_for_timestamp` setting. This migration declares
//! nullability and defaults explicitly so that the schema is the same on every
//! server. SQLite and PostgreSQL are unchanged.
//!
//! Every time column is restated, including the ones that were already
//! explicit, so that one rule covers all of them:
//!
//! - an optional value (an `Option` field of the entity):
//!   `TIMESTAMP NULL DEFAULT NULL`
//! - a required value: `TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP`, with
//!   no `ON UPDATE`
//!
//! The type stays `TIMESTAMP` with whole seconds, as the columns were
//! created, and each column keeps its place in its table and its indexes.
//! Stored values are kept.
//!
//! MySQL does not run table statements in a transaction. Each table is
//! redefined by one statement. A statement that fails stops the migration
//! with an error that names it; the tables before it are already redefined,
//! and running the migration again redefines them to the same thing.
//!
//! See `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm::{ConnectionTrait, DbBackend};
use sea_orm_migration::prelude::*;

/// Every time column on MySQL: table, then each column and whether it is
/// optional
pub const TABLES: &[(&str, &[(&str, bool)])] = &[
    (
        "agent_credentials",
        &[("created", false), ("expiry", true), ("last_used_at", true)],
    ),
    ("agent_reports", &[("created", false)]),
    ("api_tokens", &[("created", false), ("expiry", false)]),
    ("certificate_revocations", &[("date_added", false)]),
    ("chat_integration_settings", &[("updated", false)]),
    (
        "credentials_certificate",
        &[("date_added", true), ("last_used", true)],
    ),
    (
        "credentials_public_key",
        &[("date_added", true), ("last_used", true)],
    ),
    ("discord_approval_replies", &[("created", false)]),
    ("discord_cancel_confirms", &[("expires_at", false)]),
    ("discord_comments", &[("created", false)]),
    ("discord_cursors", &[("position", false)]),
    (
        "discord_login_posts",
        &[
            ("started", false),
            ("created", false),
            ("next_attempt_at", false),
            ("finished_at", true),
            ("gave_up_at", true),
        ],
    ),
    (
        "discord_outbox",
        &[
            ("created", false),
            ("next_attempt_at", false),
            ("delivered_at", true),
            ("gave_up_at", true),
            ("event_at", true),
        ],
    ),
    ("discord_posts", &[("created", false)]),
    ("discord_user_links", &[("created", false)]),
    ("failed_login_attempts", &[("timestamp", false)]),
    ("http_sessions", &[("expires", true), ("updated", false)]),
    (
        "ip_blocks",
        &[
            ("blocked_at", false),
            ("expires_at", false),
            ("last_attempt_at", false),
        ],
    ),
    ("kubernetes_sessions", &[("created", false)]),
    ("log", &[("timestamp", false), ("stored_at", false)]),
    ("masked_secret_values", &[("created", false)]),
    ("masked_secrets", &[("created", false), ("updated", false)]),
    ("nodes", &[("last_seen", false)]),
    ("parameters", &[("instance_created_at", false)]),
    (
        "provider_syncs",
        &[("started_at", false), ("checked_at", false)],
    ),
    ("recording_keys", &[("created", false)]),
    ("recordings", &[("started", false), ("ended", true)]),
    (
        "role_request_grants",
        &[
            ("granted_at", false),
            ("ends_at", false),
            ("assigned_until", true),
            ("cancelled_at", true),
        ],
    ),
    (
        "session_approval_requests",
        &[
            ("started", false),
            ("resolved_at", true),
            ("consumed_at", true),
            ("cancelled_at", true),
        ],
    ),
    ("slack_approval_replies", &[("created", false)]),
    ("slack_cursors", &[("position", false)]),
    (
        "slack_login_posts",
        &[
            ("started", false),
            ("created", false),
            ("next_attempt_at", false),
            ("finished_at", true),
            ("gave_up_at", true),
        ],
    ),
    (
        "slack_outbox",
        &[
            ("created", false),
            ("next_attempt_at", false),
            ("delivered_at", true),
            ("gave_up_at", true),
            ("event_at", true),
        ],
    ),
    (
        "slack_posts",
        &[
            ("created", false),
            ("next_attempt_at", false),
            ("finished_at", true),
            ("gave_up_at", true),
        ],
    ),
    ("slack_replies", &[("created", false)]),
    ("slack_user_links", &[("created", false)]),
    ("target_sessions", &[("started", false), ("ended", true)]),
    (
        "ticket_requests",
        &[("created", false), ("resolved_at", true)],
    ),
    ("tickets", &[("expiry", true), ("created", false)]),
    (
        "user_lockouts",
        &[("locked_at", false), ("expires_at", true)],
    ),
    (
        "user_roles",
        &[
            ("granted_at", true),
            ("expires_at", true),
            ("revoked_at", true),
        ],
    ),
    ("user_sessions", &[("started", false), ("ended", true)]),
];

/// A column's new definition
pub const fn definition(optional: bool) -> &'static str {
    if optional {
        "TIMESTAMP NULL DEFAULT NULL"
    } else {
        "TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP"
    }
}

/// The statement that redefines one table's time columns
pub fn statement(table: &str, columns: &[(&str, bool)]) -> String {
    let clauses: Vec<String> = columns
        .iter()
        .map(|(column, optional)| format!("MODIFY COLUMN `{column}` {}", definition(*optional)))
        .collect();
    format!("ALTER TABLE `{table}` {}", clauses.join(", "))
}

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() != DbBackend::MySql {
            return Ok(());
        }
        let connection = manager.get_connection();
        for (table, columns) in TABLES {
            let statement = statement(table, columns);
            connection
                .execute_unprepared(&statement)
                .await
                .map_err(|error| {
                    DbErr::Migration(format!(
                        "{statement}: {error}. The tables listed before `{table}` in \
                         mfork00039_mysql_time_columns are already redefined; running \
                         the migration again is safe."
                    ))
                })?;
        }
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // Nothing to undo: the definitions before this migration depended on
        // the server's setting, so there is no single one to restore, and the
        // explicit ones describe the same columns.
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use sea_orm::{DbBackend, MockDatabase};
    use sea_orm_migration::{MigrationTrait, SchemaManager};

    use super::{Migration, TABLES, statement};
    use crate::mysql_schema::{schema_before, statements_of, time_columns};

    const NAME: &str = "mfork00039_mysql_time_columns";

    /// The list holds exactly the time columns that exist on MySQL when this
    /// migration runs, each as optional as its definition so far says, and
    /// in the tables' column order
    #[tokio::test]
    async fn every_time_column_is_listed() {
        let schema = schema_before(Some(NAME)).await;
        let mut found: Vec<(String, String, bool)> = time_columns(&schema)
            .into_iter()
            .map(|(table, c)| (table.to_owned(), c.name.clone(), c.is_nullable()))
            .collect();
        // Added with a bare `timestamp` (m00058), but the entity's field is
        // required and every row holds a value
        for entry in &mut found {
            if entry.0 == "parameters" && entry.1 == "instance_created_at" {
                entry.2 = false;
            }
        }
        let listed: Vec<(String, String, bool)> = TABLES
            .iter()
            .flat_map(|(table, columns)| {
                columns.iter().map(|(column, optional)| {
                    ((*table).to_owned(), (*column).to_owned(), *optional)
                })
            })
            .collect();
        assert_eq!(listed, found);
    }

    /// Each column is optional exactly when today's entity field is an
    /// `Option`
    #[test]
    fn optional_as_the_entities() {
        use sea_orm::{EntityTrait, Schema};
        use sea_orm_migration::prelude::MysqlQueryBuilder;
        use warpgate_db_entities as e;

        use crate::mysql_schema::{Schema as Model, apply};

        fn add<E: EntityTrait>(model: &mut Model, entity: E) {
            let statement = Schema::new(DbBackend::MySql)
                .create_table_from_entity(entity)
                .to_string(MysqlQueryBuilder);
            apply(model, &statement);
        }

        let mut model = Model::new();
        add(&mut model, e::AgentCredential::Entity);
        add(&mut model, e::AgentReport::Entity);
        add(&mut model, e::ApiToken::Entity);
        add(&mut model, e::CertificateRevocation::Entity);
        add(&mut model, e::ChatIntegrationSettings::Entity);
        add(&mut model, e::CertificateCredential::Entity);
        add(&mut model, e::PublicKeyCredential::Entity);
        add(&mut model, e::DiscordApprovalReply::Entity);
        add(&mut model, e::DiscordCancelConfirm::Entity);
        add(&mut model, e::DiscordComment::Entity);
        add(&mut model, e::DiscordCursor::Entity);
        add(&mut model, e::DiscordLoginPost::Entity);
        add(&mut model, e::DiscordOutbox::Entity);
        add(&mut model, e::DiscordPost::Entity);
        add(&mut model, e::DiscordUserLink::Entity);
        add(&mut model, e::FailedLoginAttempt::Entity);
        add(&mut model, e::HttpSession::Entity);
        add(&mut model, e::IpBlock::Entity);
        add(&mut model, e::KubernetesSession::Entity);
        add(&mut model, e::LogEntry::Entity);
        add(&mut model, e::MaskedSecretValue::Entity);
        add(&mut model, e::MaskedSecret::Entity);
        add(&mut model, e::Node::Entity);
        add(&mut model, e::Parameters::Entity);
        add(&mut model, e::ProviderSync::Entity);
        add(&mut model, e::RecordingKey::Entity);
        add(&mut model, e::Recording::Entity);
        add(&mut model, e::RoleRequestGrant::Entity);
        add(&mut model, e::SessionApprovalRequest::Entity);
        add(&mut model, e::SlackApprovalReply::Entity);
        add(&mut model, e::SlackCursor::Entity);
        add(&mut model, e::SlackLoginPost::Entity);
        add(&mut model, e::SlackOutbox::Entity);
        add(&mut model, e::SlackPost::Entity);
        add(&mut model, e::SlackReply::Entity);
        add(&mut model, e::SlackUserLink::Entity);
        add(&mut model, e::TargetSession::Entity);
        add(&mut model, e::TicketRequest::Entity);
        add(&mut model, e::Ticket::Entity);
        add(&mut model, e::UserLockout::Entity);
        add(&mut model, e::UserRoleAssignment::Entity);
        add(&mut model, e::UserSession::Entity);

        for (table, columns) in TABLES {
            let Some(entity) = model.get(*table) else {
                panic!("No entity added for `{table}`")
            };
            for (column, optional) in *columns {
                let Some(field) = entity.iter().find(|c| c.name == *column) else {
                    panic!("No field `{column}` in the entity of `{table}`")
                };
                assert!(
                    field.is_time(),
                    "`{table}`.`{column}`: {}",
                    field.definition
                );
                assert_eq!(
                    field.is_nullable(),
                    *optional,
                    "`{table}`.`{column}`: {}",
                    field.definition
                );
            }
        }
    }

    #[test]
    fn statements() {
        assert_eq!(
            statement("log", &[("timestamp", false), ("stored_at", false)]),
            "ALTER TABLE `log` MODIFY COLUMN `timestamp` TIMESTAMP NOT NULL DEFAULT \
             CURRENT_TIMESTAMP, MODIFY COLUMN `stored_at` TIMESTAMP NOT NULL DEFAULT \
             CURRENT_TIMESTAMP"
        );
        assert_eq!(
            statement("tickets", &[("expiry", true), ("created", false)]),
            "ALTER TABLE `tickets` MODIFY COLUMN `expiry` TIMESTAMP NULL DEFAULT NULL, \
             MODIFY COLUMN `created` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP"
        );
        assert_eq!(
            statement(
                "user_lockouts",
                &[("locked_at", false), ("expires_at", true)]
            ),
            "ALTER TABLE `user_lockouts` MODIFY COLUMN `locked_at` TIMESTAMP NOT NULL \
             DEFAULT CURRENT_TIMESTAMP, MODIFY COLUMN `expires_at` TIMESTAMP NULL DEFAULT \
             NULL"
        );
    }

    /// One statement per table on MySQL, in list order
    #[tokio::test]
    async fn mysql_runs_one_statement_per_table() {
        let sent = statements_of(&Migration).await;
        let expected: Vec<String> = TABLES
            .iter()
            .map(|(table, columns)| statement(table, columns))
            .collect();
        assert_eq!(sent, expected);
    }

    /// Nothing at all on SQLite and PostgreSQL
    #[tokio::test]
    async fn other_backends_run_nothing() {
        for backend in [DbBackend::Sqlite, DbBackend::Postgres] {
            let db = MockDatabase::new(backend).into_connection();
            Migration.up(&SchemaManager::new(&db)).await.unwrap();
            assert!(db.into_transaction_log().is_empty(), "{backend:?}");
        }
    }
}
