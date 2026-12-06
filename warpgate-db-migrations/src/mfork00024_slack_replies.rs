//! The Slack replies under a ticket request's message (its role's targets
//! and command lines, in one or more parts), so that they can be rewritten
//! in place when the role changes. See `mfork00002_agent_accounts` for the
//! naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum SlackReplies {
    Table,
    Id,
    RequestId,
    Part,
    ChannelId,
    ThreadTs,
    MessageTs,
    Created,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use SlackReplies as R;
        manager
            .create_table(
                Table::create()
                    .table(R::Table)
                    .col(ColumnDef::new(R::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(R::RequestId).uuid().not_null())
                    .col(ColumnDef::new(R::Part).integer().not_null())
                    .col(ColumnDef::new(R::ChannelId).string_len(32).not_null())
                    .col(ColumnDef::new(R::ThreadTs).string_len(32).not_null())
                    .col(ColumnDef::new(R::MessageTs).string_len(32).not_null())
                    .col(
                        ColumnDef::new(R::Created)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await?;
        // One message per part of a request's reply
        manager
            .create_index(
                Index::create()
                    .name("idx_slack_replies_request_part")
                    .table(R::Table)
                    .col(R::RequestId)
                    .col(R::Part)
                    .unique()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(SlackReplies::Table).to_owned())
            .await
    }
}
