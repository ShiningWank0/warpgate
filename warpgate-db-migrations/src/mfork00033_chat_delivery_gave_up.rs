//! When Warpgate stopped retrying a chat post (a permanent error, or too
//! many attempts): a nullable `gave_up_at` on each table of posts waiting
//! for Slack or Discord, so that a post given up is told apart from one
//! delivered. Rows from before stay as they are. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum DiscordOutbox {
    Table,
}

#[derive(DeriveIden)]
enum DiscordLoginPosts {
    Table,
}

#[derive(DeriveIden)]
enum SlackOutbox {
    Table,
}

#[derive(DeriveIden)]
enum SlackPosts {
    Table,
}

#[derive(DeriveIden)]
enum SlackLoginPosts {
    Table,
}

#[derive(DeriveIden)]
enum Column {
    GaveUpAt,
}

fn tables() -> [DynIden; 5] {
    [
        DiscordOutbox::Table.into_iden(),
        DiscordLoginPosts::Table.into_iden(),
        SlackOutbox::Table.into_iden(),
        SlackPosts::Table.into_iden(),
        SlackLoginPosts::Table.into_iden(),
    ]
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // One column per statement: SQLite adds one at a time
        for table in tables() {
            manager
                .alter_table(
                    Table::alter()
                        .table(table)
                        .add_column(
                            ColumnDef::new(Column::GaveUpAt)
                                .timestamp_with_time_zone()
                                .null(),
                        )
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in tables() {
            manager
                .alter_table(
                    Table::alter()
                        .table(table)
                        .drop_column(Column::GaveUpAt)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
