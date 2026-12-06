//! Public keys that session recordings are encrypted to. The gateway holds
//! only public keys; the private keys stay with the owner, off the gateway.
//! See `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum RecordingKeys {
    Table,
    Id,
    Kind,
    PublicKey,
    Fingerprint,
    Label,
    Created,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use RecordingKeys as K;
        manager
            .create_table(
                Table::create()
                    .table(K::Table)
                    .col(ColumnDef::new(K::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(K::Kind).string_len(64).not_null())
                    .col(ColumnDef::new(K::PublicKey).text().not_null())
                    .col(
                        ColumnDef::new(K::Fingerprint)
                            .string_len(64)
                            .not_null()
                            .unique_key(),
                    )
                    .col(ColumnDef::new(K::Label).string_len(64).not_null())
                    .col(
                        ColumnDef::new(K::Created)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(RecordingKeys::Table).to_owned())
            .await
    }
}
