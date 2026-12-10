//! How long a ticket request may stay pending before it is denied
//! automatically. One nullable column; unset keeps the earlier behaviour
//! (requests stay pending until someone decides them). See
//! `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Parameters {
    Table,
    TicketRequestExpirySeconds,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Parameters::Table)
                    .add_column(
                        ColumnDef::new(Parameters::TicketRequestExpirySeconds)
                            .big_integer()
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
                    .table(Parameters::Table)
                    .drop_column(Parameters::TicketRequestExpirySeconds)
                    .to_owned(),
            )
            .await
    }
}
