//! The Slack posts that are output only (security alerts, agent report
//! notices): a queue like `discord_outbox`. See `mfork00002_agent_accounts`
//! for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum SlackOutbox {
    Table,
    Id,
    Kind,
    RefId,
    Created,
    NextAttemptAt,
    DeliveredAt,
    Attempts,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use SlackOutbox as O;
        manager
            .create_table(
                Table::create()
                    .table(O::Table)
                    .col(ColumnDef::new(O::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(O::Kind).string_len(32).not_null())
                    .col(ColumnDef::new(O::RefId).string_len(64).not_null())
                    .col(
                        ColumnDef::new(O::Created)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(O::NextAttemptAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(ColumnDef::new(O::DeliveredAt).timestamp_with_time_zone())
                    .col(ColumnDef::new(O::Attempts).integer().not_null().default(0))
                    .to_owned(),
            )
            .await?;
        // One post per event, however often the scan sees it
        manager
            .create_index(
                Index::create()
                    .name("idx_slack_outbox_kind_ref")
                    .table(O::Table)
                    .col(O::Kind)
                    .col(O::RefId)
                    .unique()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_slack_outbox_due")
                    .table(O::Table)
                    .col(O::DeliveredAt)
                    .col(O::NextAttemptAt)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(SlackOutbox::Table).to_owned())
            .await
    }
}
