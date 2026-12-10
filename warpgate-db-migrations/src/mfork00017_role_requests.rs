//! Ticket requests ask for a role instead of a target: `role_id` is added
//! and `target_id` becomes nullable (it stays set on requests filed before
//! this). Requests for a target that are still pending are denied, since
//! nothing can approve them any more. See `mfork00002_agent_accounts` for
//! the naming of fork migrations.

use sea_orm::{ConnectionTrait, DatabaseTransaction, DbBackend, StatementBuilder};
use sea_orm_migration::prelude::*;
use time::OffsetDateTime;
use warpgate_db_entities::begin_write;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum TicketRequests {
    Table,
    Id,
    UserId,
    TargetId,
    RoleId,
    RequestedDurationSeconds,
    Permanent,
    Description,
    Status,
    ResolvedByUserId,
    TicketId,
    Created,
    ResolvedAt,
    DenyReason,
    DeniedVia,
}

#[derive(DeriveIden)]
enum Roles {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum Targets {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum Tickets {
    Table,
    Id,
}

const TMP: &str = "ticket_requests_new";
const KEEP_NOTIFICATIONS: &str = "ticket_request_notifications_keep";
const ROLE_FK: &str = "fk_ticket_requests_role_id";

/// The fixed reason recorded on pending target requests this migration denies
pub const LEGACY_DENY_REASON: &str =
    "Requests for a target were replaced by requests for a role; file a new request for a role.";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() == DbBackend::Sqlite {
            rebuild_sqlite(manager).await?;
        } else {
            manager
                .alter_table(
                    Table::alter()
                        .table(TicketRequests::Table)
                        .add_column(ColumnDef::new(TicketRequests::RoleId).uuid().null())
                        .to_owned(),
                )
                .await?;
            manager
                .create_foreign_key(
                    ForeignKey::create()
                        .name(ROLE_FK)
                        .from(TicketRequests::Table, TicketRequests::RoleId)
                        .to(Roles::Table, Roles::Id)
                        .on_delete(ForeignKeyAction::Cascade)
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(TicketRequests::Table)
                        .modify_column(ColumnDef::new(TicketRequests::TargetId).uuid().null())
                        .to_owned(),
                )
                .await?;
        }

        manager
            .exec_stmt(
                Query::update()
                    .table(TicketRequests::Table)
                    .value(TicketRequests::Status, "denied")
                    .value(TicketRequests::ResolvedAt, OffsetDateTime::now_utc())
                    .value(TicketRequests::DenyReason, LEGACY_DENY_REASON)
                    .and_where(Expr::col(TicketRequests::Status).eq("pending"))
                    .and_where(Expr::col(TicketRequests::RoleId).is_null())
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .exec_stmt(
                Query::delete()
                    .from_table(TicketRequests::Table)
                    .and_where(Expr::col(TicketRequests::TargetId).is_null())
                    .to_owned(),
            )
            .await?;
        if manager.get_database_backend() != DbBackend::Sqlite {
            manager
                .drop_foreign_key(
                    ForeignKey::drop()
                        .name(ROLE_FK)
                        .table(TicketRequests::Table)
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(TicketRequests::Table)
                        .modify_column(ColumnDef::new(TicketRequests::TargetId).uuid().not_null())
                        .to_owned(),
                )
                .await?;
        }
        // SQLite keeps `target_id` nullable and `role_id` (a column in a
        // foreign key cannot be dropped there); with the role requests gone
        // the table holds what the older schema expects
        if manager.get_database_backend() != DbBackend::Sqlite {
            manager
                .alter_table(
                    Table::alter()
                        .table(TicketRequests::Table)
                        .drop_column(TicketRequests::RoleId)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

/// SQLite cannot drop NOT NULL or add a foreign key in place, so the table is
/// rebuilt in one write transaction on one connection (see
/// `m00093_log_session_id_nullable`). Dropping the old table deletes the
/// queued notifications through their cascading foreign key (the pragma that
/// would stop it cannot change inside a transaction), so they are kept aside
/// and put back.
async fn rebuild_sqlite(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    use TicketRequests as T;
    let db = begin_write(manager.get_connection()).await?;

    let select = Query::select()
        .column(Alias::new("sql"))
        .from(Alias::new("sqlite_master"))
        .and_where(Expr::col(Alias::new("type")).eq("index"))
        .and_where(Expr::col(Alias::new("tbl_name")).eq("ticket_requests"))
        .and_where(Expr::col(Alias::new("sql")).is_not_null())
        .to_owned();
    let indexes: Vec<String> = db
        .query_all(&select)
        .await?
        .into_iter()
        .map(|row| row.try_get::<String>("", "sql"))
        .collect::<Result<_, _>>()?;

    exec(
        &db,
        &Table::create()
            .table(Alias::new(TMP))
            .col(ColumnDef::new(T::Id).uuid().not_null().primary_key())
            .col(ColumnDef::new(T::UserId).uuid().not_null())
            .col(ColumnDef::new(T::TargetId).uuid().null())
            .col(ColumnDef::new(T::RoleId).uuid().null())
            .col(
                ColumnDef::new(T::RequestedDurationSeconds)
                    .big_integer()
                    .null(),
            )
            .col(ColumnDef::new(T::Description).text().not_null())
            .col(ColumnDef::new(T::Status).string_len(16).not_null())
            .col(ColumnDef::new(T::ResolvedByUserId).uuid().null())
            .col(ColumnDef::new(T::TicketId).uuid().null())
            .col(
                ColumnDef::new(T::Created)
                    .timestamp_with_time_zone()
                    .not_null(),
            )
            .col(
                ColumnDef::new(T::ResolvedAt)
                    .timestamp_with_time_zone()
                    .null(),
            )
            .col(ColumnDef::new(T::DenyReason).text().null())
            .col(
                ColumnDef::new(T::Permanent)
                    .boolean()
                    .not_null()
                    .default(false),
            )
            .col(ColumnDef::new(T::DeniedVia).string_len(16).null())
            .foreign_key(
                ForeignKey::create()
                    .from(Alias::new(TMP), T::UserId)
                    .to(Users::Table, Users::Id),
            )
            .foreign_key(
                ForeignKey::create()
                    .from(Alias::new(TMP), T::TargetId)
                    .to(Targets::Table, Targets::Id),
            )
            .foreign_key(
                ForeignKey::create()
                    .from(Alias::new(TMP), T::TicketId)
                    .to(Tickets::Table, Tickets::Id),
            )
            .foreign_key(
                ForeignKey::create()
                    .from(Alias::new(TMP), T::RoleId)
                    .to(Roles::Table, Roles::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            )
            .to_owned(),
    )
    .await?;

    let columns = r#""id", "user_id", "target_id", "requested_duration_seconds", "description", "status", "resolved_by_user_id", "ticket_id", "created", "resolved_at", "deny_reason", "permanent", "denied_via""#;
    db.execute_unprepared(&format!(
        r#"INSERT INTO "{TMP}" ({columns}) SELECT {columns} FROM "ticket_requests""#
    ))
    .await?;

    db.execute_unprepared(&format!(
        r#"CREATE TABLE "{KEEP_NOTIFICATIONS}" AS SELECT * FROM "ticket_request_notifications""#
    ))
    .await?;
    db.execute_unprepared(r#"DROP TABLE "ticket_requests""#)
        .await?;
    db.execute_unprepared(&format!(
        r#"ALTER TABLE "{TMP}" RENAME TO "ticket_requests""#
    ))
    .await?;
    db.execute_unprepared(&format!(
        r#"INSERT INTO "ticket_request_notifications" SELECT * FROM "{KEEP_NOTIFICATIONS}""#
    ))
    .await?;
    db.execute_unprepared(&format!(r#"DROP TABLE "{KEEP_NOTIFICATIONS}""#))
        .await?;

    for sql in indexes {
        db.execute_unprepared(&sql).await?;
    }

    db.commit().await
}

async fn exec<S: StatementBuilder>(db: &DatabaseTransaction, stmt: &S) -> Result<(), DbErr> {
    db.execute(stmt).await?;
    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sea_orm::{SqlxSqliteConnector, TransactionTrait};
    use sea_orm_migration::{MigrationTrait, MigratorTrait};
    use uuid::Uuid;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use super::*;
    use crate::{Migrator, migrate_database, migrate_database_down, migrate_database_up};

    /// Every migration before this one
    struct Before;

    impl MigratorTrait for Before {
        fn migrations() -> Vec<Box<dyn MigrationTrait>> {
            Migrator::migrations()
                .into_iter()
                .take_while(|m| m.name() != "mfork00017_role_requests")
                .collect()
        }
    }

    async fn count(db: &impl ConnectionTrait, sql: &str) -> i64 {
        db.query_one_raw(sea_orm::Statement::from_string(DbBackend::Sqlite, sql))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index::<i64>(0)
            .unwrap()
    }

    /// The SQLite rebuild keeps every request and the queued notifications
    /// (which the dropped table would otherwise take with it), denies the
    /// pending requests for a target, and steps down and up again.
    #[tokio::test]
    async fn the_sqlite_rebuild_keeps_the_rows_and_denies_pending_target_requests() {
        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let pool = SqlitePoolOptions::new()
            .max_connections(100)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("requests.sqlite3"))
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);
        let tx = db.begin().await.unwrap();
        Before::up(&tx, None).await.unwrap();
        tx.commit().await.unwrap();

        let (user, target) = (Uuid::new_v4(), Uuid::new_v4());
        let (pending, approved) = (Uuid::new_v4(), Uuid::new_v4());
        db.execute_unprepared(&format!(
            "INSERT INTO users (id, username, credential_policy, description) \
             VALUES (x'{}', 'u', '{{}}', '')",
            user.simple()
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO targets (id, name, kind, options, description) \
             VALUES (x'{}', 't', 'Ssh', '{{}}', '')",
            target.simple()
        ))
        .await
        .unwrap();
        for (id, status) in [(pending, "pending"), (approved, "approved")] {
            db.execute_unprepared(&format!(
                "INSERT INTO ticket_requests (id, user_id, target_id, description, status, created, permanent) \
                 VALUES (x'{}', x'{}', x'{}', '', '{status}', '2026-01-01 00:00:00+00:00', 0)",
                id.simple(),
                user.simple(),
                target.simple()
            ))
            .await
            .unwrap();
            db.execute_unprepared(&format!(
                "INSERT INTO ticket_request_notifications (request_id, destination, next_attempt_at) \
                 VALUES (x'{}', 'slack', '2026-01-01 00:00:00+00:00')",
                id.simple()
            ))
            .await
            .unwrap();
        }

        // This migration alone first: a later one drops the notifications
        migrate_database_up(&db, 1).await.unwrap();
        assert_eq!(
            count(&db, "SELECT COUNT(*) FROM ticket_request_notifications").await,
            2
        );
        migrate_database(&db).await.unwrap();

        assert_eq!(count(&db, "SELECT COUNT(*) FROM ticket_requests").await, 2);
        assert_eq!(
            count(
                &db,
                &format!(
                    "SELECT COUNT(*) FROM ticket_requests WHERE id = x'{}' \
                     AND status = 'denied' AND deny_reason IS NOT NULL AND resolved_at IS NOT NULL",
                    pending.simple()
                )
            )
            .await,
            1
        );
        assert_eq!(
            count(
                &db,
                &format!(
                    "SELECT COUNT(*) FROM ticket_requests WHERE id = x'{}' AND status = 'approved'",
                    approved.simple()
                )
            )
            .await,
            1
        );
        assert!(
            db.query_all_raw(sea_orm::Statement::from_string(
                DbBackend::Sqlite,
                "PRAGMA foreign_key_check"
            ))
            .await
            .unwrap()
            .is_empty()
        );

        // A request for a role has no target
        db.execute_unprepared(&format!(
            "INSERT INTO ticket_requests (id, user_id, description, status, created, permanent) \
             VALUES (x'{}', x'{}', '', 'pending', '2026-01-01 00:00:00+00:00', 0)",
            Uuid::new_v4().simple(),
            user.simple(),
        ))
        .await
        .unwrap();

        // Down through this migration and every one after it, then up again
        let steps = <u32 as TryFrom<usize>>::try_from(
            Migrator::migrations().len() - Before::migrations().len(),
        )
        .unwrap();
        migrate_database_down(&db, steps).await.unwrap();
        assert_eq!(count(&db, "SELECT COUNT(*) FROM ticket_requests").await, 2);
        migrate_database_up(&db, steps).await.unwrap();
        db.close().await.unwrap();
    }
}
