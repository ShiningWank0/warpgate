//! `log.stored_at`: when a log entry was stored in the database, which can be
//! well after it was logged (`timestamp`) when entries waited in the queue to
//! the database. The Slack and Discord alert scans read it. Existing rows
//! take their `timestamp`, so nothing stored before the upgrade is seen as
//! stored now. Indexed with `target` as `log_target_timestamp` is. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.
//!
//! SQLite cannot add a NOT NULL column without a default, nor drop the
//! default afterwards without rebuilding the table, so there the column
//! keeps a fixed default. Every insert sets the column, so the default is
//! never used. Postgres and MySQL add the column nullable, fill it, then
//! make it NOT NULL, with no default.

use sea_orm::DbBackend;
use sea_orm_migration::prelude::*;

#[derive(DeriveIden)]
enum Log {
    Table,
    Target,
    Timestamp,
    StoredAt,
}

const INDEX: &str = "log_target_stored_at";

/// Only the SQLite column carries it; see the module documentation
const SQLITE_DEFAULT: &str = "1970-01-01 00:00:00+00:00";

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let sqlite = manager.get_database_backend() == DbBackend::Sqlite;
        let mut column = ColumnDef::new(Log::StoredAt);
        column.timestamp_with_time_zone();
        if sqlite {
            column.not_null().default(SQLITE_DEFAULT);
        } else {
            column.null();
        }
        manager
            .alter_table(
                Table::alter()
                    .table(Log::Table)
                    .add_column(column)
                    .to_owned(),
            )
            .await?;
        manager
            .exec_stmt(
                Query::update()
                    .table(Log::Table)
                    .value(Log::StoredAt, Expr::col(Log::Timestamp))
                    .to_owned(),
            )
            .await?;
        if !sqlite {
            manager
                .alter_table(
                    Table::alter()
                        .table(Log::Table)
                        .modify_column(
                            ColumnDef::new(Log::StoredAt)
                                .timestamp_with_time_zone()
                                .not_null(),
                        )
                        .to_owned(),
                )
                .await?;
        }
        manager
            .create_index(
                Index::create()
                    .table(Log::Table)
                    .name(INDEX)
                    .col(Log::Target)
                    .col(Log::StoredAt)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_index(Index::drop().table(Log::Table).name(INDEX).to_owned())
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Log::Table)
                    .drop_column(Log::StoredAt)
                    .to_owned(),
            )
            .await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, SqlxSqliteConnector, Statement};
    use sea_orm_migration::MigratorTrait;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use crate::{Migrator, migrate_database, migrate_database_down, migrate_database_up};

    async fn text(db: &DatabaseConnection, sql: &str) -> Option<String> {
        db.query_one_raw(Statement::from_string(DbBackend::Sqlite, sql))
            .await
            .unwrap()
            .map(|row| row.try_get_by_index::<String>(0).unwrap())
    }

    /// A row stored before the upgrade takes its `timestamp`; down drops the
    /// column and its index; up adds them again.
    #[tokio::test]
    async fn existing_rows_take_their_timestamp() {
        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("stored_at.sqlite3"))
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
            .position(|m| m.name() == "mfork00037_log_stored_at")
            .unwrap()
            + 1;
        let steps = u32::try_from(steps).unwrap();
        migrate_database_down(&db, steps).await.unwrap();
        let columns = "SELECT group_concat(name) FROM pragma_table_info('log')";
        assert!(!text(&db, columns).await.unwrap().contains("stored_at"));

        let logged = "2026-12-01 09:30:00.123456 +00:00";
        db.execute_unprepared(&format!(
            "INSERT INTO log (id, text, target, \"values\", timestamp) \
             VALUES ('00000000-0000-0000-0000-000000000001', 'old', 'audit', '{{}}', '{logged}')"
        ))
        .await
        .unwrap();

        migrate_database_up(&db, steps).await.unwrap();
        assert_eq!(
            text(&db, "SELECT stored_at FROM log").await.as_deref(),
            Some(logged)
        );
        let index = "SELECT group_concat(name) FROM pragma_index_list('log')";
        assert!(
            text(&db, index)
                .await
                .unwrap()
                .contains("log_target_stored_at")
        );
        let notnull = "SELECT CAST(\"notnull\" AS TEXT) FROM pragma_table_info('log') \
                       WHERE name = 'stored_at'";
        assert_eq!(text(&db, notnull).await.as_deref(), Some("1"));
        db.close().await.unwrap();
    }
}
