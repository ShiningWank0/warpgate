//! A masked secret holds one or more values: they move from
//! `masked_secrets.value` to their own table, `masked_secret_values`. Each
//! existing value moves as it is stored (encrypted or not), with the id and
//! creation time of its secret. See `mfork00002_agent_accounts` for the naming
//! of fork migrations.
//!
//! Going down keeps one value per secret (the oldest) and drops the others.

use sea_orm::ConnectionTrait;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden, Clone, Copy)]
enum MaskedSecrets {
    Table,
    Id,
    Value,
    Created,
}

#[derive(DeriveIden, Clone, Copy)]
enum MaskedSecretValues {
    Table,
    Id,
    SecretId,
    Value,
    Created,
}

const INDEX: &str = "idx_masked_secret_values_secret_id";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use MaskedSecretValues as V;
        manager
            .create_table(
                Table::create()
                    .table(V::Table)
                    .col(ColumnDef::new(V::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(V::SecretId).uuid().not_null())
                    .col(ColumnDef::new(V::Value).text().not_null())
                    .col(
                        ColumnDef::new(V::Created)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .from(V::Table, V::SecretId)
                            .to(MaskedSecrets::Table, MaskedSecrets::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name(INDEX)
                    .table(V::Table)
                    .col(V::SecretId)
                    .to_owned(),
            )
            .await?;
        manager
            .exec_stmt(
                Query::insert()
                    .into_table(V::Table)
                    .columns([V::Id, V::SecretId, V::Value, V::Created])
                    .select_from(
                        Query::select()
                            .columns([
                                MaskedSecrets::Id,
                                MaskedSecrets::Id,
                                MaskedSecrets::Value,
                                MaskedSecrets::Created,
                            ])
                            .from(MaskedSecrets::Table)
                            .to_owned(),
                    )
                    .map_err(|e| DbErr::Migration(e.to_string()))?
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(MaskedSecrets::Table)
                    .drop_column(MaskedSecrets::Value)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Nullable: a column cannot be added as NOT NULL without a default
        // everywhere. Every secret holds a value, so every row is filled
        manager
            .alter_table(
                Table::alter()
                    .table(MaskedSecrets::Table)
                    .add_column(ColumnDef::new(MaskedSecrets::Value).text().null())
                    .to_owned(),
            )
            .await?;
        manager
            .get_connection()
            .execute_unprepared(
                "UPDATE masked_secrets SET value = (SELECT v.value FROM masked_secret_values v \
                 WHERE v.secret_id = masked_secrets.id ORDER BY v.created, v.id LIMIT 1)",
            )
            .await?;
        manager
            .drop_table(Table::drop().table(MaskedSecretValues::Table).to_owned())
            .await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{ConnectionTrait, Database, Statement};
    use sea_orm_migration::MigratorTrait;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use crate::{Migrator, migrate_up_to};

    async fn strings(db: &sea_orm::DatabaseConnection, sql: &str) -> Vec<String> {
        db.query_all_raw(Statement::from_string(db.get_database_backend(), sql))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get_by_index::<String>(0).unwrap())
            .collect()
    }

    /// Each value moves as stored, under its secret's id; a secret can then
    /// hold several, its values go with it, and going down keeps the oldest
    #[tokio::test]
    async fn values_move_to_their_own_table_as_stored() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared("PRAGMA foreign_keys = ON")
            .await
            .unwrap();
        migrate_up_to(&db, "mfork00026_masked_secret_values").await;

        // One stored in the clear, one as the encrypted form would be stored
        db.execute_unprepared(
            "INSERT INTO masked_secrets (id, name, value, replacement, created, updated) VALUES \
             ('00000000-0000-0000-0000-00000000000a', 'db', 'plain-value-1', NULL, \
             '2026-01-01 00:00:00 +00:00', '2026-01-02 00:00:00 +00:00'), \
             ('00000000-0000-0000-0000-00000000000b', 'api', 'enc:v1:opaque', '<api>', \
             '2026-01-03 00:00:00 +00:00', '2026-01-03 00:00:00 +00:00')",
        )
        .await
        .unwrap();

        Migrator::up(&db, Some(1)).await.unwrap();

        assert_eq!(
            strings(
                &db,
                "SELECT id || ' ' || secret_id || ' ' || value || ' ' || created \
                 FROM masked_secret_values ORDER BY id"
            )
            .await,
            [
                "00000000-0000-0000-0000-00000000000a 00000000-0000-0000-0000-00000000000a \
                 plain-value-1 2026-01-01 00:00:00 +00:00",
                "00000000-0000-0000-0000-00000000000b 00000000-0000-0000-0000-00000000000b \
                 enc:v1:opaque 2026-01-03 00:00:00 +00:00",
            ]
        );
        assert_eq!(
            strings(
                &db,
                "SELECT name || ' ' || coalesce(replacement, '-') FROM masked_secrets ORDER BY name"
            )
            .await,
            ["api <api>", "db -"]
        );
        db.execute_unprepared(
            "INSERT INTO masked_secret_values (id, secret_id, value, created) VALUES \
             ('00000000-0000-0000-0000-0000000000a2', '00000000-0000-0000-0000-00000000000a', \
             'plain-value-2', '2026-02-01 00:00:00 +00:00')",
        )
        .await
        .unwrap();
        // A value belongs to a secret that exists...
        assert!(
            db.execute_unprepared(
                "INSERT INTO masked_secret_values (id, secret_id, value, created) VALUES \
                 ('00000000-0000-0000-0000-0000000000ff', '00000000-0000-0000-0000-0000000000ee', \
                 'orphan-value', '2026-02-01 00:00:00 +00:00')",
            )
            .await
            .is_err()
        );
        // ...and goes with it
        db.execute_unprepared(
            "DELETE FROM masked_secrets WHERE id = '00000000-0000-0000-0000-00000000000b'",
        )
        .await
        .unwrap();
        assert_eq!(
            strings(&db, "SELECT value FROM masked_secret_values ORDER BY value").await,
            ["plain-value-1", "plain-value-2"]
        );

        Migrator::down(&db, Some(1)).await.unwrap();
        assert_eq!(
            strings(&db, "SELECT name || ' ' || value FROM masked_secrets").await,
            ["db plain-value-1"]
        );
    }
}
