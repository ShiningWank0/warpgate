//! The targets a registered command runs on. A command either runs on all
//! targets (every command that exists, and the default for new ones, so
//! nothing changes when this is applied) or only on the targets listed in
//! `command_targets`. It only narrows what a role allows. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Targets {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum Commands {
    Table,
    Id,
    AllTargets,
}

#[derive(DeriveIden)]
enum CommandTargets {
    Table,
    CommandId,
    TargetId,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Commands::Table)
                    .add_column(
                        ColumnDef::new(Commands::AllTargets)
                            .boolean()
                            .not_null()
                            .default(true),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(CommandTargets::Table)
                    .col(ColumnDef::new(CommandTargets::CommandId).uuid().not_null())
                    .col(ColumnDef::new(CommandTargets::TargetId).uuid().not_null())
                    .primary_key(
                        Index::create()
                            .col(CommandTargets::CommandId)
                            .col(CommandTargets::TargetId),
                    )
                    // A row goes with the command and the target it joins, so
                    // a later object can never inherit it
                    .foreign_key(
                        ForeignKey::create()
                            .from(CommandTargets::Table, CommandTargets::CommandId)
                            .to(Commands::Table, Commands::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .from(CommandTargets::Table, CommandTargets::TargetId)
                            .to(Targets::Table, Targets::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(CommandTargets::Table).to_owned())
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Commands::Table)
                    .drop_column(Commands::AllTargets)
                    .to_owned(),
            )
            .await
    }
}
