//! Cancelling approvals from Discord, as `mfork00030_approval_cancel` did
//! for Slack: the reply with the Cancel button under each approval's
//! message, and the confirmations a first press asks for. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveIden)]
enum DiscordApprovalReplies {
    Table,
    Id,
    Kind,
    RefId,
    ChannelId,
    ReplyToId,
    MessageId,
    Shown,
    Created,
}

#[derive(DeriveIden)]
enum DiscordCancelConfirms {
    Table,
    Id,
    Kind,
    RefId,
    DiscordUserId,
    MessageId,
    ExpiresAt,
}

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use DiscordApprovalReplies as R;
        use DiscordCancelConfirms as C;

        manager
            .create_table(
                Table::create()
                    .table(R::Table)
                    .col(ColumnDef::new(R::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(R::Kind).string_len(16).not_null())
                    .col(ColumnDef::new(R::RefId).uuid().not_null())
                    .col(ColumnDef::new(R::ChannelId).string_len(32).not_null())
                    .col(ColumnDef::new(R::ReplyToId).string_len(32).not_null())
                    .col(ColumnDef::new(R::MessageId).string_len(32).not_null())
                    .col(ColumnDef::new(R::Shown).string_len(16).not_null())
                    .col(
                        ColumnDef::new(R::Created)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await?;
        // One reply per approval
        manager
            .create_index(
                Index::create()
                    .name("idx_discord_approval_replies_approval")
                    .table(R::Table)
                    .col(R::Kind)
                    .col(R::RefId)
                    .unique()
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(C::Table)
                    .col(ColumnDef::new(C::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(C::Kind).string_len(16).not_null())
                    .col(ColumnDef::new(C::RefId).uuid().not_null())
                    .col(ColumnDef::new(C::DiscordUserId).string_len(32).not_null())
                    .col(ColumnDef::new(C::MessageId).string_len(32).null())
                    .col(
                        ColumnDef::new(C::ExpiresAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(DiscordCancelConfirms::Table).to_owned())
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(DiscordApprovalReplies::Table)
                    .to_owned(),
            )
            .await
    }
}
