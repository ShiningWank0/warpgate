//! `log.stored_at`: when a log entry was stored in the database, which can be
//! well after it was logged (`timestamp`) when entries waited in the queue to
//! the database. The Slack and Discord alert scans read it. Existing rows
//! take their `timestamp`, so nothing stored before the upgrade is seen as
//! stored now. Indexed with `target` as `log_target_timestamp` is. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.
//!
//! This version sets the column on every insert (the `LogEntry` entity's
//! `before_save`). An insert that does not name it, such as one from a node
//! still running the previous version during a rolling upgrade, gets the
//! column's default:
//!
//! - PostgreSQL and MySQL: `CURRENT_TIMESTAMP`, the time of the insert, which
//!   is what the column means. The column has the same type as `timestamp`
//!   (`timestamp with time zone`; MySQL `timestamp`, whole seconds, as is
//!   `CURRENT_TIMESTAMP`). Existing rows first get the default when the
//!   column is added, then their `timestamp`. The fill names `timestamp` so
//!   that it keeps its value on servers that update a table's first
//!   timestamp column automatically.
//! - SQLite: a fixed time in 1970, because SQLite cannot add a column whose
//!   default is not a constant (nor change a default without rebuilding the
//!   table). An entry stored with it is never posted as an alert. Only one
//!   node writes to an SQLite database, so no previous version writes to it
//!   after the upgrade.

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

/// The SQLite column's default; see the module documentation
const SQLITE_DEFAULT: &str = "1970-01-01 00:00:00+00:00";

/// The statement that adds the column on `backend`
fn add_column(backend: DbBackend) -> TableAlterStatement {
    let mut column = ColumnDef::new(Log::StoredAt);
    column.timestamp_with_time_zone().not_null();
    if backend == DbBackend::Sqlite {
        column.default(SQLITE_DEFAULT);
    } else {
        column.default(Expr::current_timestamp());
    }
    Table::alter()
        .table(Log::Table)
        .add_column(column)
        .to_owned()
}

/// Existing rows: stored when they were logged, as far as is known.
/// `timestamp` is set to itself so that it keeps its value (see the module
/// documentation).
fn fill() -> UpdateStatement {
    Query::update()
        .table(Log::Table)
        .value(Log::Timestamp, Expr::col(Log::Timestamp))
        .value(Log::StoredAt, Expr::col(Log::Timestamp))
        .to_owned()
}

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(add_column(manager.get_database_backend()))
            .await?;
        manager.exec_stmt(fill()).await?;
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

    /// The SQL each backend runs: the column has the type of `timestamp`
    /// (as `m00005` created it) and a default of the insert time, except on
    /// SQLite
    #[test]
    fn the_statements_per_backend() {
        use sea_orm::Schema;
        use sea_orm_migration::prelude::{
            MysqlQueryBuilder, PostgresQueryBuilder, SqliteQueryBuilder,
        };

        use super::{add_column, fill};
        use crate::m00005_create_log_entry::log_entry;

        let created = |backend| {
            let schema = Schema::new(backend);
            let table = schema.create_table_from_entity(log_entry::Entity);
            match backend {
                DbBackend::Postgres => table.to_string(PostgresQueryBuilder),
                DbBackend::MySql => table.to_string(MysqlQueryBuilder),
                _ => table.to_string(SqliteQueryBuilder),
            }
        };
        assert!(
            created(DbBackend::Postgres)
                .contains(r#""timestamp" timestamp with time zone NOT NULL"#),
            "{}",
            created(DbBackend::Postgres)
        );
        assert!(
            created(DbBackend::MySql).contains("`timestamp` timestamp NOT NULL"),
            "{}",
            created(DbBackend::MySql)
        );

        assert_eq!(
            add_column(DbBackend::Postgres).to_string(PostgresQueryBuilder),
            r#"ALTER TABLE "log" ADD COLUMN "stored_at" timestamp with time zone NOT NULL DEFAULT CURRENT_TIMESTAMP"#
        );
        assert_eq!(
            add_column(DbBackend::MySql).to_string(MysqlQueryBuilder),
            "ALTER TABLE `log` ADD COLUMN `stored_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP"
        );
        assert_eq!(
            add_column(DbBackend::Sqlite).to_string(SqliteQueryBuilder),
            r#"ALTER TABLE "log" ADD COLUMN "stored_at" timestamp_with_timezone_text NOT NULL DEFAULT '1970-01-01 00:00:00+00:00'"#
        );
        assert_eq!(
            fill().to_string(PostgresQueryBuilder),
            r#"UPDATE "log" SET "timestamp" = "timestamp", "stored_at" = "timestamp""#
        );
        assert_eq!(
            fill().to_string(MysqlQueryBuilder),
            "UPDATE `log` SET `timestamp` = `timestamp`, `stored_at` = `timestamp`"
        );
        assert_eq!(
            fill().to_string(SqliteQueryBuilder),
            r#"UPDATE "log" SET "timestamp" = "timestamp", "stored_at" = "timestamp""#
        );
    }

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
        assert_eq!(
            text(&db, "SELECT timestamp FROM log").await.as_deref(),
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
