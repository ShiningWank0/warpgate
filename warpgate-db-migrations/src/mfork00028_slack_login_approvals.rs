//! Slack login approvals: whether a pending browser approval is the only
//! thing its login still needs (only then is it posted to Slack), and the
//! Slack message posted for each such approval (which doubles as its posting
//! queue). See `mfork00002_agent_accounts` for the naming of fork
//! migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum SessionApprovalRequests {
    Table,
    OnlyApprovalLeft,
}

#[derive(DeriveIden)]
enum SlackLoginPosts {
    Table,
    Id,
    SessionId,
    Target,
    Started,
    TeamId,
    ChannelId,
    MessageTs,
    Created,
    NextAttemptAt,
    Attempts,
    FinishedAt,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use SlackLoginPosts as P;
        // False for every row that exists: none of them is posted
        manager
            .alter_table(
                Table::alter()
                    .table(SessionApprovalRequests::Table)
                    .add_column(
                        ColumnDef::new(SessionApprovalRequests::OnlyApprovalLeft)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;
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
                    .col(ColumnDef::new(P::TeamId).string_len(32).not_null())
                    .col(ColumnDef::new(P::ChannelId).string_len(32).not_null())
                    .col(ColumnDef::new(P::MessageTs).string_len(32).null())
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
                    .name("idx_slack_login_posts_approval")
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
            .drop_table(Table::drop().table(SlackLoginPosts::Table).to_owned())
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(SessionApprovalRequests::Table)
                    .drop_column(SessionApprovalRequests::OnlyApprovalLeft)
                    .to_owned(),
            )
            .await
    }
}
