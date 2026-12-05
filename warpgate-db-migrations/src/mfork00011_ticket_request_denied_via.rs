//! Where a ticket request was denied: the admin interface or API, Slack or
//! Discord. One nullable column; requests denied before it have none. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum TicketRequests {
    Table,
    DeniedVia,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(TicketRequests::Table)
                    .add_column(
                        ColumnDef::new(TicketRequests::DeniedVia)
                            .string_len(16)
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
                    .table(TicketRequests::Table)
                    .drop_column(TicketRequests::DeniedVia)
                    .to_owned(),
            )
            .await
    }
}
