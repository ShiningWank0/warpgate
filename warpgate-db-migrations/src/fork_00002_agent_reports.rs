//! Reports filed by agent accounts. See `fork_00001_agent_accounts` for the
//! naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum Targets {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum AgentReports {
    Table,
    Id,
    AgentId,
    AgentUsername,
    CredentialId,
    Kind,
    Severity,
    Title,
    TargetId,
    TargetName,
    TicketRequestId,
    UserSessionId,
    Body,
    Created,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use AgentReports as R;
        manager
            .create_table(
                Table::create()
                    .table(R::Table)
                    .col(ColumnDef::new(R::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(R::AgentId).uuid())
                    .col(ColumnDef::new(R::AgentUsername).string_len(255).not_null())
                    .col(ColumnDef::new(R::CredentialId).uuid())
                    .col(ColumnDef::new(R::Kind).string_len(32).not_null())
                    .col(ColumnDef::new(R::Severity).string_len(16).not_null())
                    .col(ColumnDef::new(R::Title).text().not_null())
                    .col(ColumnDef::new(R::TargetId).uuid())
                    .col(ColumnDef::new(R::TargetName).string_len(255))
                    .col(ColumnDef::new(R::TicketRequestId).uuid())
                    .col(ColumnDef::new(R::UserSessionId).uuid())
                    .col(ColumnDef::new(R::Body).text().not_null())
                    .col(
                        ColumnDef::new(R::Created)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .from(R::Table, R::AgentId)
                            .to(Users::Table, Users::Id)
                            .on_delete(ForeignKeyAction::SetNull),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .from(R::Table, R::TargetId)
                            .to(Targets::Table, Targets::Id)
                            .on_delete(ForeignKeyAction::SetNull),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_reports_created")
                    .table(R::Table)
                    .col(R::Created)
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_reports_agent_id_created")
                    .table(R::Table)
                    .col(R::AgentId)
                    .col(R::Created)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AgentReports::Table).to_owned())
            .await
    }
}
