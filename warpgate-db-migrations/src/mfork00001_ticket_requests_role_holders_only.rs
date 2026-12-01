//! Fork migration. The `mfork` prefix keeps the name apart from upstream's
//! `mNNNNN_` series, so a later upstream migration cannot reuse it.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Targets {
    Table,
    TicketRequestsRoleHoldersOnly,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Targets::Table)
                    .add_column(
                        ColumnDef::new(Targets::TicketRequestsRoleHoldersOnly)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Targets::Table)
                    .drop_column(Targets::TicketRequestsRoleHoldersOnly)
                    .to_owned(),
            )
            .await
    }
}
