//! Drops `ticket_request_notifications`, the queue of the text notices that
//! were posted to webhook URLs taken from environment variables. That
//! notifier was removed; the Slack and Discord integrations have their own
//! tables. `m00101_ticket_notification_outbox` created the table and stays
//! as it was. `down` creates it again as that migration did, empty. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveIden)]
enum TicketRequestNotifications {
    Table,
    RequestId,
    Destination,
    NextAttemptAt,
    DeliveredAt,
}

#[derive(DeriveIden)]
enum TicketRequests {
    Table,
    Id,
}

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(TicketRequestNotifications::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use TicketRequestNotifications as N;
        manager
            .create_table(
                Table::create()
                    .table(N::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(N::RequestId).uuid().not_null())
                    .col(ColumnDef::new(N::Destination).string_len(16).not_null())
                    .col(
                        ColumnDef::new(N::NextAttemptAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(ColumnDef::new(N::DeliveredAt).timestamp_with_time_zone())
                    .primary_key(Index::create().col(N::RequestId).col(N::Destination))
                    .foreign_key(
                        ForeignKey::create()
                            .from(N::Table, N::RequestId)
                            .to(TicketRequests::Table, TicketRequests::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_ticket_notification_due")
                    .table(N::Table)
                    .col(N::Destination)
                    .col(N::DeliveredAt)
                    .col(N::NextAttemptAt)
                    .to_owned(),
            )
            .await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sea_orm::{ConnectionTrait, DbBackend, SqlxSqliteConnector};
    use sea_orm_migration::MigratorTrait;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use crate::{Migrator, migrate_database, migrate_database_down, migrate_database_up};

    async fn table_exists(db: &impl ConnectionTrait) -> bool {
        db.query_one_raw(sea_orm::Statement::from_string(
            DbBackend::Sqlite,
            "SELECT COUNT(*) FROM sqlite_master \
             WHERE type = 'table' AND name = 'ticket_request_notifications'",
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get_by_index::<i64>(0)
        .unwrap()
            == 1
    }

    /// Up drops the table; down creates it again, usable; up drops it again.
    #[tokio::test]
    async fn the_table_is_dropped_and_down_creates_it_again() {
        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("drop.sqlite3"))
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);

        migrate_database(&db).await.unwrap();
        assert!(!table_exists(&db).await);

        // This migration and every one added after it
        let steps = Migrator::migrations()
            .iter()
            .rev()
            .position(|m| m.name() == "mfork00035_drop_ticket_request_notifications")
            .unwrap()
            + 1;
        let steps = u32::try_from(steps).unwrap();
        migrate_database_down(&db, steps).await.unwrap();
        assert!(table_exists(&db).await);
        db.execute_unprepared(
            "SELECT request_id, destination, next_attempt_at, delivered_at \
             FROM ticket_request_notifications",
        )
        .await
        .unwrap();

        migrate_database_up(&db, steps).await.unwrap();
        assert!(!table_exists(&db).await);
        db.close().await.unwrap();
    }
}
