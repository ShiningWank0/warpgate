//! What a ticket grants beyond the target's own named operations: the
//! operation lines copied from a bundle (or one operation with its
//! arguments) when the request was filed, and the bundle's name. Kept on the
//! request, where the approver sees them, and copied onto the ticket at
//! activation. Nullable; unset means the ticket grants nothing extra. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum TicketRequests {
    Table,
    OperationGrant,
    OperationGrantLabel,
}

#[derive(DeriveIden)]
enum Tickets {
    Table,
    OperationGrant,
    OperationGrantLabel,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // One column per statement: SQLite alters one column at a time
        for column in [
            TicketRequests::OperationGrant,
            TicketRequests::OperationGrantLabel,
        ] {
            manager
                .alter_table(
                    Table::alter()
                        .table(TicketRequests::Table)
                        .add_column(ColumnDef::new(column).text().null())
                        .to_owned(),
                )
                .await?;
        }
        for column in [Tickets::OperationGrant, Tickets::OperationGrantLabel] {
            manager
                .alter_table(
                    Table::alter()
                        .table(Tickets::Table)
                        .add_column(ColumnDef::new(column).text().null())
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [
            TicketRequests::OperationGrant,
            TicketRequests::OperationGrantLabel,
        ] {
            manager
                .alter_table(
                    Table::alter()
                        .table(TicketRequests::Table)
                        .drop_column(column)
                        .to_owned(),
                )
                .await?;
        }
        for column in [Tickets::OperationGrant, Tickets::OperationGrantLabel] {
            manager
                .alter_table(
                    Table::alter()
                        .table(Tickets::Table)
                        .drop_column(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
