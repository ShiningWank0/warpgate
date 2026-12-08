//! How recent a user's web login must be for them to approve one of their own
//! logins in the browser. Always set: existing databases get the default of
//! five minutes. See `mfork00002_agent_accounts` for the naming of fork
//! migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Parameters {
    Table,
    WebApprovalLoginMaxAgeSeconds,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Parameters::Table)
                    .add_column(
                        ColumnDef::new(Parameters::WebApprovalLoginMaxAgeSeconds)
                            .big_integer()
                            .not_null()
                            .default(300),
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
                    .drop_column(Parameters::WebApprovalLoginMaxAgeSeconds)
                    .to_owned(),
            )
            .await
    }
}
