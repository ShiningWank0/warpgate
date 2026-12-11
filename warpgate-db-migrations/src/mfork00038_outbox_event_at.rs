//! `slack_outbox.event_at` and `discord_outbox.event_at`: when an alert's
//! event happened (its log entry's `timestamp`), so that due alerts are
//! posted in that order. NULL for the other kinds. Declared NULL with no
//! default and no ON UPDATE, so no server fills or changes it on its own.
//!
//! Alerts already queued take the time they were queued (`created`), the
//! closest time the table holds. The fill names `created` so that it keeps
//! its value on servers that update a table's first timestamp column
//! automatically.
//!
//! The index `(kind, delivered_at, gave_up_at, event_at, id)` serves the
//! query that picks the due alerts in event order. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveIden, Clone, Copy)]
enum SlackOutbox {
    Table,
}

#[derive(DeriveIden, Clone, Copy)]
enum DiscordOutbox {
    Table,
}

#[derive(DeriveIden, Clone, Copy)]
enum Outbox {
    Id,
    Kind,
    Created,
    DeliveredAt,
    GaveUpAt,
    EventAt,
}

/// The outbox kind of an alert in both integrations
const KIND_ALERT: &str = "alert";

fn tables() -> [(DynIden, &'static str); 2] {
    [
        (
            SlackOutbox::Table.into_iden(),
            "idx_slack_outbox_alert_order",
        ),
        (
            DiscordOutbox::Table.into_iden(),
            "idx_discord_outbox_alert_order",
        ),
    ]
}

fn add_column(table: DynIden) -> TableAlterStatement {
    Table::alter()
        .table(table)
        .add_column(
            ColumnDef::new(Outbox::EventAt)
                .timestamp_with_time_zone()
                .null(),
        )
        .to_owned()
}

fn fill(table: DynIden) -> UpdateStatement {
    Query::update()
        .table(table)
        .value(Outbox::Created, Expr::col(Outbox::Created))
        .value(Outbox::EventAt, Expr::col(Outbox::Created))
        .and_where(Expr::col(Outbox::Kind).eq(KIND_ALERT))
        .to_owned()
}

fn index(table: DynIden, name: &str) -> IndexCreateStatement {
    Index::create()
        .name(name)
        .table(table)
        .col(Outbox::Kind)
        .col(Outbox::DeliveredAt)
        .col(Outbox::GaveUpAt)
        .col(Outbox::EventAt)
        .col(Outbox::Id)
        .to_owned()
}

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for (table, name) in tables() {
            manager.alter_table(add_column(table.clone())).await?;
            manager.exec_stmt(fill(table.clone())).await?;
            manager.create_index(index(table, name)).await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for (table, name) in tables() {
            manager
                .drop_index(Index::drop().table(table.clone()).name(name).to_owned())
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(table)
                        .drop_column(Outbox::EventAt)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, SqlxSqliteConnector, Statement};
    use sea_orm_migration::MigratorTrait;
    use sea_orm_migration::prelude::{MysqlQueryBuilder, PostgresQueryBuilder, SqliteQueryBuilder};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use super::{SlackOutbox, add_column, fill, index};
    use crate::{Migrator, migrate_database, migrate_database_down, migrate_database_up};

    /// The SQL each backend runs, for one of the two tables (the other
    /// differs only in its name)
    #[test]
    fn the_statements_per_backend() {
        let table = || sea_orm_migration::prelude::IntoIden::into_iden(SlackOutbox::Table);
        assert_eq!(
            add_column(table()).to_string(PostgresQueryBuilder),
            r#"ALTER TABLE "slack_outbox" ADD COLUMN "event_at" timestamp with time zone NULL"#
        );
        assert_eq!(
            add_column(table()).to_string(MysqlQueryBuilder),
            "ALTER TABLE `slack_outbox` ADD COLUMN `event_at` timestamp NULL"
        );
        assert_eq!(
            add_column(table()).to_string(SqliteQueryBuilder),
            r#"ALTER TABLE "slack_outbox" ADD COLUMN "event_at" timestamp_with_timezone_text NULL"#
        );
        assert_eq!(
            fill(table()).to_string(PostgresQueryBuilder),
            r#"UPDATE "slack_outbox" SET "created" = "created", "event_at" = "created" WHERE "kind" = 'alert'"#
        );
        assert_eq!(
            fill(table()).to_string(MysqlQueryBuilder),
            "UPDATE `slack_outbox` SET `created` = `created`, `event_at` = `created` WHERE `kind` = 'alert'"
        );
        assert_eq!(
            fill(table()).to_string(SqliteQueryBuilder),
            r#"UPDATE "slack_outbox" SET "created" = "created", "event_at" = "created" WHERE "kind" = 'alert'"#
        );
        assert_eq!(
            index(table(), "idx_slack_outbox_alert_order").to_string(PostgresQueryBuilder),
            r#"CREATE INDEX "idx_slack_outbox_alert_order" ON "slack_outbox" ("kind", "delivered_at", "gave_up_at", "event_at", "id")"#
        );
    }

    async fn text(db: &DatabaseConnection, sql: &str) -> Option<String> {
        db.query_one_raw(Statement::from_string(DbBackend::Sqlite, sql))
            .await
            .unwrap()
            .and_then(|row| row.try_get_by_index::<Option<String>>(0).unwrap())
    }

    /// A queued alert takes the time it was queued, which stays as it was;
    /// another kind stays NULL. Down drops the columns and indexes; up adds
    /// them again.
    #[tokio::test]
    async fn queued_alerts_take_their_queue_time() {
        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("event_at.sqlite3"))
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);
        migrate_database(&db).await.unwrap();

        // This migration and every one added after it
        let steps = Migrator::migrations()
            .iter()
            .rev()
            .position(|m| m.name() == "mfork00038_outbox_event_at")
            .unwrap()
            + 1;
        let steps = u32::try_from(steps).unwrap();
        migrate_database_down(&db, steps).await.unwrap();

        let queued = "2026-12-01 09:30:00.123456 +00:00";
        for (table, id, kind) in [
            ("slack_outbox", 1, "alert"),
            ("slack_outbox", 2, "agent_report"),
            ("discord_outbox", 3, "alert"),
            ("discord_outbox", 4, "agent_report"),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO {table} (id, kind, ref_id, created, next_attempt_at, attempts) \
                 VALUES ('00000000-0000-0000-0000-00000000000{id}', '{kind}', 'r{id}', \
                 '{queued}', '{queued}', 0)"
            ))
            .await
            .unwrap();
        }

        migrate_database_up(&db, steps).await.unwrap();
        for table in ["slack_outbox", "discord_outbox"] {
            let read = |column: &str, kind: &str| {
                format!("SELECT {column} FROM {table} WHERE kind = '{kind}'")
            };
            assert_eq!(
                text(&db, &read("event_at", "alert")).await.as_deref(),
                Some(queued)
            );
            assert_eq!(
                text(&db, &read("created", "alert")).await.as_deref(),
                Some(queued)
            );
            assert_eq!(text(&db, &read("event_at", "agent_report")).await, None);
            let indexes = format!("SELECT group_concat(name) FROM pragma_index_list('{table}')");
            assert!(
                text(&db, &indexes)
                    .await
                    .unwrap()
                    .contains(&format!("idx_{table}_alert_order"))
            );
        }
        db.close().await.unwrap();
    }
}
