//! Chat integration settings saved in the admin interface (one row per
//! integration). See `mfork00002_agent_accounts` for the naming of fork
//! migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum ChatIntegrationSettings {
    Table,
    Integration,
    Values,
    BotToken,
    AppToken,
    Updated,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use ChatIntegrationSettings as S;
        manager
            .create_table(
                Table::create()
                    .table(S::Table)
                    .col(
                        ColumnDef::new(S::Integration)
                            .string_len(16)
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(S::Values).json().not_null())
                    .col(ColumnDef::new(S::BotToken).text())
                    .col(ColumnDef::new(S::AppToken).text())
                    .col(
                        ColumnDef::new(S::Updated)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(ChatIntegrationSettings::Table)
                    .to_owned(),
            )
            .await
    }
}
