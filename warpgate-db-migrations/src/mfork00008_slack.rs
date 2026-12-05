//! The Slack integration: linked Slack accounts, the message posted for each
//! ticket request (which doubles as its posting queue), and the scan
//! position. See `mfork00002_agent_accounts` for the naming of fork
//! migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum SlackUserLinks {
    Table,
    Id,
    TeamId,
    SlackUserId,
    UserId,
    Created,
    CreatedByUserId,
}

#[derive(DeriveIden)]
enum SlackPosts {
    Table,
    Id,
    RequestId,
    TeamId,
    ChannelId,
    MessageTs,
    Created,
    NextAttemptAt,
    Attempts,
    FinishedAt,
}

#[derive(DeriveIden)]
enum SlackCursors {
    Table,
    Name,
    Position,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use SlackUserLinks as L;
        manager
            .create_table(
                Table::create()
                    .table(L::Table)
                    .col(ColumnDef::new(L::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(L::TeamId).string_len(32).not_null())
                    .col(ColumnDef::new(L::SlackUserId).string_len(32).not_null())
                    .col(ColumnDef::new(L::UserId).uuid().not_null())
                    .col(
                        ColumnDef::new(L::Created)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(ColumnDef::new(L::CreatedByUserId).uuid())
                    .foreign_key(
                        ForeignKey::create()
                            .from(L::Table, L::UserId)
                            .to(Users::Table, Users::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        // One Warpgate user per Slack account
        manager
            .create_index(
                Index::create()
                    .name("idx_slack_user_links_account")
                    .table(L::Table)
                    .col(L::TeamId)
                    .col(L::SlackUserId)
                    .unique()
                    .to_owned(),
            )
            .await?;

        use SlackPosts as P;
        manager
            .create_table(
                Table::create()
                    .table(P::Table)
                    .col(ColumnDef::new(P::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(P::RequestId).uuid().not_null().unique_key())
                    .col(ColumnDef::new(P::TeamId).string_len(32).not_null())
                    .col(ColumnDef::new(P::ChannelId).string_len(32).not_null())
                    .col(ColumnDef::new(P::MessageTs).string_len(32))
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
                    .col(ColumnDef::new(P::Attempts).integer().not_null().default(0))
                    .col(ColumnDef::new(P::FinishedAt).timestamp_with_time_zone())
                    .to_owned(),
            )
            .await?;
        // A message belongs to one request
        manager
            .create_index(
                Index::create()
                    .name("idx_slack_posts_message")
                    .table(P::Table)
                    .col(P::ChannelId)
                    .col(P::MessageTs)
                    .unique()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_slack_posts_open")
                    .table(P::Table)
                    .col(P::FinishedAt)
                    .col(P::NextAttemptAt)
                    .to_owned(),
            )
            .await?;

        use SlackCursors as K;
        manager
            .create_table(
                Table::create()
                    .table(K::Table)
                    .col(
                        ColumnDef::new(K::Name)
                            .string_len(32)
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(K::Position)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in [
            SlackCursors::Table.into_iden(),
            SlackPosts::Table.into_iden(),
            SlackUserLinks::Table.into_iden(),
        ] {
            manager
                .drop_table(Table::drop().table(table).to_owned())
                .await?;
        }
        Ok(())
    }
}
