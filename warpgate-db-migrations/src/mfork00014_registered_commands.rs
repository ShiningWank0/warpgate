//! Registered commands: what a role without "any command" may run, by name.
//! Warpgate checks a request against them and builds the command line
//! itself. Two new tables; existing tables are not changed. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Roles {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum Commands {
    Table,
    Id,
    Name,
    Description,
    Program,
    Args,
    Params,
}

#[derive(DeriveIden)]
enum RoleCommands {
    Table,
    RoleId,
    CommandId,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Commands::Table)
                    .col(ColumnDef::new(Commands::Id).uuid().not_null().primary_key())
                    .col(
                        ColumnDef::new(Commands::Name)
                            .string_len(64)
                            .not_null()
                            .unique_key(),
                    )
                    .col(ColumnDef::new(Commands::Description).text().not_null())
                    .col(ColumnDef::new(Commands::Program).text().not_null())
                    .col(ColumnDef::new(Commands::Args).text().not_null())
                    .col(ColumnDef::new(Commands::Params).text().not_null())
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(RoleCommands::Table)
                    .col(ColumnDef::new(RoleCommands::RoleId).uuid().not_null())
                    .col(ColumnDef::new(RoleCommands::CommandId).uuid().not_null())
                    .primary_key(
                        Index::create()
                            .col(RoleCommands::RoleId)
                            .col(RoleCommands::CommandId),
                    )
                    // An assignment goes with the role and the command it
                    // joins, so a later object can never inherit it
                    .foreign_key(
                        ForeignKey::create()
                            .from(RoleCommands::Table, RoleCommands::RoleId)
                            .to(Roles::Table, Roles::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .from(RoleCommands::Table, RoleCommands::CommandId)
                            .to(Commands::Table, Commands::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(RoleCommands::Table).to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table(Commands::Table).to_owned())
            .await
    }
}
