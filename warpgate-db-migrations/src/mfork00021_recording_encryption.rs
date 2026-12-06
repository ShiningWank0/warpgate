//! Whether new recordings are encrypted, and for each recording what it was
//! encrypted to. Both start empty: until an administrator turns encryption
//! on, recordings are written as before. See `mfork00002_agent_accounts` for
//! the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Parameters {
    Table,
    RecordingsEncryptionEnable,
}

#[derive(DeriveIden)]
enum Recordings {
    Table,
    Encryption,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Parameters::Table)
                    .add_column(
                        ColumnDef::new(Parameters::RecordingsEncryptionEnable)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Recordings::Table)
                    .add_column(ColumnDef::new(Recordings::Encryption).text().null())
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Recordings::Table)
                    .drop_column(Recordings::Encryption)
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Parameters::Table)
                    .drop_column(Parameters::RecordingsEncryptionEnable)
                    .to_owned(),
            )
            .await
    }
}
