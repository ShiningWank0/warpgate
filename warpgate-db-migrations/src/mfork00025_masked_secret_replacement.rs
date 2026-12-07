//! The text that replaces a masked secret's value, or none (`[MASKED]`).
//! None for every secret that exists. See `mfork00002_agent_accounts` for
//! the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum MaskedSecrets {
    Table,
    Replacement,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(MaskedSecrets::Table)
                    .add_column(
                        ColumnDef::new(MaskedSecrets::Replacement)
                            .string_len(32)
                            .null(),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(MaskedSecrets::Table)
                    .drop_column(MaskedSecrets::Replacement)
                    .to_owned(),
            )
            .await
    }
}
