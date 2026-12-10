//! Discord login approvals: the Discord message posted for each pending
//! browser approval that is the only thing its login still needs (which
//! doubles as its posting queue), as `mfork00028_slack_login_approvals` did
//! for Slack. See `mfork00002_agent_accounts` for the naming of fork
//! migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveIden)]
enum DiscordLoginPosts {
    Table,
    Id,
    SessionId,
    Target,
    Started,
    ChannelId,
    MessageId,
    Created,
    NextAttemptAt,
    Attempts,
    FinishedAt,
}

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use DiscordLoginPosts as P;
        manager
            .create_table(
                Table::create()
                    .table(P::Table)
                    .col(ColumnDef::new(P::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(P::SessionId).uuid().not_null())
                    .col(ColumnDef::new(P::Target).string().not_null())
                    .col(
                        ColumnDef::new(P::Started)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(ColumnDef::new(P::ChannelId).string_len(32).not_null())
                    .col(ColumnDef::new(P::MessageId).string_len(32).null())
                    .col(
                        ColumnDef::new(P::Created)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(P::NextAttemptAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(ColumnDef::new(P::Attempts).integer().not_null())
                    .col(
                        ColumnDef::new(P::FinishedAt)
                            .timestamp_with_time_zone()
                            .null(),
                    )
                    .to_owned(),
            )
            .await?;
        // One message per approval asked: a session's approval for a target,
        // asked at `started`
        manager
            .create_index(
                Index::create()
                    .name("idx_discord_login_posts_approval")
                    .table(P::Table)
                    .col(P::SessionId)
                    .col(P::Target)
                    .col(P::Started)
                    .unique()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(DiscordLoginPosts::Table).to_owned())
            .await
    }
}
