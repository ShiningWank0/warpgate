//! Agent credentials may be issued without an expiry: `agent_credentials.expiry`
//! becomes nullable, NULL meaning the credential does not expire. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.
//!
//! SQLite cannot change a column's nullability in place, so there the table is
//! rebuilt with the same columns, constraints and index. Nothing references
//! `agent_credentials`, so dropping the old table touches no other row.
//!
//! Going down drops the credentials that do not expire, since the earlier
//! schema cannot hold them; the agents concerned need new credentials.

use sea_orm::DbBackend;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
}

#[derive(DeriveIden, Clone, Copy)]
enum AgentCredentials {
    Table,
    Id,
    UserId,
    Label,
    SecretHash,
    Created,
    Expiry,
    CreatedByUserId,
    AllowedSourceRanges,
    LastUsedAt,
    LastUsedIp,
}

const INDEX: &str = "idx_agent_credentials_user_id";
const REBUILT: &str = "agent_credentials_rebuilt";

fn expiry_column(nullable: bool) -> ColumnDef {
    let mut column = ColumnDef::new(AgentCredentials::Expiry);
    column.timestamp_with_time_zone();
    if nullable {
        column.null();
    } else {
        column.not_null();
    }
    column
}

/// SQLite: rebuilds the table as created by `mfork00002_agent_accounts`, with
/// the expiry column's nullability as given
async fn rebuild_sqlite(manager: &SchemaManager<'_>, nullable: bool) -> Result<(), DbErr> {
    use AgentCredentials as C;
    let rebuilt = Alias::new(REBUILT);
    manager
        .create_table(
            Table::create()
                .table(rebuilt.clone())
                .col(ColumnDef::new(C::Id).uuid().not_null().primary_key())
                .col(ColumnDef::new(C::UserId).uuid().not_null())
                .col(ColumnDef::new(C::Label).string_len(255).not_null())
                .col(
                    ColumnDef::new(C::SecretHash)
                        .string_len(64)
                        .not_null()
                        .unique_key(),
                )
                .col(
                    ColumnDef::new(C::Created)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .col(expiry_column(nullable))
                .col(ColumnDef::new(C::CreatedByUserId).uuid())
                .col(ColumnDef::new(C::AllowedSourceRanges).text())
                .col(ColumnDef::new(C::LastUsedAt).timestamp_with_time_zone())
                .col(ColumnDef::new(C::LastUsedIp).string_len(64))
                .foreign_key(
                    ForeignKey::create()
                        .from(rebuilt.clone(), C::UserId)
                        .to(Users::Table, Users::Id)
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;
    let columns = [
        C::Id,
        C::UserId,
        C::Label,
        C::SecretHash,
        C::Created,
        C::Expiry,
        C::CreatedByUserId,
        C::AllowedSourceRanges,
        C::LastUsedAt,
        C::LastUsedIp,
    ];
    manager
        .exec_stmt(
            Query::insert()
                .into_table(rebuilt.clone())
                .columns(columns)
                .select_from(Query::select().columns(columns).from(C::Table).to_owned())
                .map_err(|e| DbErr::Migration(e.to_string()))?
                .to_owned(),
        )
        .await?;
    manager
        .drop_table(Table::drop().table(C::Table).to_owned())
        .await?;
    manager
        .rename_table(Table::rename().table(rebuilt, C::Table).to_owned())
        .await?;
    manager
        .create_index(
            Index::create()
                .name(INDEX)
                .table(C::Table)
                .col(C::UserId)
                .to_owned(),
        )
        .await
}

async fn set_nullable(manager: &SchemaManager<'_>, nullable: bool) -> Result<(), DbErr> {
    if manager.get_database_backend() == DbBackend::Sqlite {
        rebuild_sqlite(manager, nullable).await
    } else {
        manager
            .alter_table(
                Table::alter()
                    .table(AgentCredentials::Table)
                    .modify_column(expiry_column(nullable))
                    .to_owned(),
            )
            .await
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        set_nullable(manager, true).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .exec_stmt(
                Query::delete()
                    .from_table(AgentCredentials::Table)
                    .and_where(Expr::col(AgentCredentials::Expiry).is_null())
                    .to_owned(),
            )
            .await?;
        set_nullable(manager, false).await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{ConnectionTrait, Database, Statement};
    use sea_orm_migration::MigratorTrait;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use crate::{Migrator, migrate_up_to};

    async fn count(db: &sea_orm::DatabaseConnection, sql: &str) -> i64 {
        db.query_one_raw(Statement::from_string(db.get_database_backend(), sql))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index::<i64>(0)
            .unwrap()
    }

    /// Existing credentials keep every column; afterwards a credential without
    /// an expiry can be stored, the secret hash stays unique, and going down
    /// drops only the credentials that do not expire.
    #[tokio::test]
    async fn expiry_becomes_optional_and_rows_survive() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared("PRAGMA foreign_keys = ON")
            .await
            .unwrap();
        migrate_up_to(&db, "mfork00010_agent_credential_optional_expiry").await;

        db.execute_unprepared(
            "INSERT INTO users (id, username, description, credential_policy, is_agent) \
             VALUES ('00000000-0000-0000-0000-000000000001', 'agent-a', '', 'null', 1)",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO agent_credentials (id, user_id, label, secret_hash, created, expiry, \
             allowed_source_ranges, last_used_ip) VALUES ('00000000-0000-0000-0000-00000000000a', \
             '00000000-0000-0000-0000-000000000001', 'ci', 'h1', '2026-01-01 00:00:00 +00:00', \
             '2027-01-01 00:00:00 +00:00', '[\"10.0.0.0/8\"]', '10.0.0.1')",
        )
        .await
        .unwrap();
        // Before: no expiry is refused
        assert!(
            db.execute_unprepared(
                "INSERT INTO agent_credentials (id, user_id, label, secret_hash, created) VALUES \
                 ('00000000-0000-0000-0000-00000000000b', '00000000-0000-0000-0000-000000000001', \
                 'x', 'h2', '2026-01-01 00:00:00 +00:00')",
            )
            .await
            .is_err()
        );

        Migrator::up(&db, Some(1)).await.unwrap();

        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM agent_credentials WHERE label = 'ci' AND secret_hash = 'h1' \
                 AND expiry = '2027-01-01 00:00:00 +00:00' \
                 AND allowed_source_ranges = '[\"10.0.0.0/8\"]' AND last_used_ip = '10.0.0.1'"
            )
            .await,
            1
        );
        db.execute_unprepared(
            "INSERT INTO agent_credentials (id, user_id, label, secret_hash, created) VALUES \
             ('00000000-0000-0000-0000-00000000000b', '00000000-0000-0000-0000-000000000001', \
             'forever', 'h2', '2026-01-01 00:00:00 +00:00')",
        )
        .await
        .unwrap();
        // Unique secret hash and the foreign key are kept
        assert!(
            db.execute_unprepared(
                "INSERT INTO agent_credentials (id, user_id, label, secret_hash, created) VALUES \
                 ('00000000-0000-0000-0000-00000000000c', '00000000-0000-0000-0000-000000000001', \
                 'dup', 'h2', '2026-01-01 00:00:00 +00:00')",
            )
            .await
            .is_err()
        );
        assert!(
            db.execute_unprepared(
                "INSERT INTO agent_credentials (id, user_id, label, secret_hash, created) VALUES \
                 ('00000000-0000-0000-0000-00000000000d', '00000000-0000-0000-0000-0000000000ff', \
                 'orphan', 'h3', '2026-01-01 00:00:00 +00:00')",
            )
            .await
            .is_err()
        );
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' \
                 AND name = 'idx_agent_credentials_user_id'"
            )
            .await,
            1
        );

        Migrator::down(&db, Some(1)).await.unwrap();
        assert_eq!(
            count(&db, "SELECT COUNT(*) FROM agent_credentials").await,
            1
        );
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM agent_credentials WHERE label = 'ci'"
            )
            .await,
            1
        );
    }
}
