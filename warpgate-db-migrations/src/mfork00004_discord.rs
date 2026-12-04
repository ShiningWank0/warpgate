//! The Discord integration: linked Discord accounts, the notification outbox,
//! posted messages and their threads, comments recorded from those threads,
//! and the scan positions. See `mfork00002_agent_accounts` for the naming
//! of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum DiscordUserLinks {
    Table,
    Id,
    DiscordUserId,
    UserId,
    Created,
    CreatedByUserId,
}

#[derive(DeriveIden)]
enum DiscordOutbox {
    Table,
    Id,
    Kind,
    RefId,
    Created,
    NextAttemptAt,
    DeliveredAt,
    Attempts,
}

#[derive(DeriveIden)]
enum DiscordPosts {
    Table,
    Id,
    Kind,
    RefId,
    ChannelId,
    MessageId,
    ThreadId,
    Created,
}

#[derive(DeriveIden)]
enum DiscordComments {
    Table,
    Id,
    DiscordMessageId,
    ThreadId,
    Kind,
    RefId,
    AuthorDiscordId,
    AuthorUserId,
    Content,
    Created,
}

#[derive(DeriveIden)]
enum DiscordCursors {
    Table,
    Name,
    Position,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use DiscordUserLinks as L;
        manager
            .create_table(
                Table::create()
                    .table(L::Table)
                    .col(ColumnDef::new(L::Id).uuid().not_null().primary_key())
                    .col(
                        ColumnDef::new(L::DiscordUserId)
                            .string_len(32)
                            .not_null()
                            .unique_key(),
                    )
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

        use DiscordOutbox as O;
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
        // One notification per event, however often the scan sees it
        manager
            .create_index(
                Index::create()
                    .name("idx_discord_outbox_kind_ref")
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
                    .name("idx_discord_outbox_due")
                    .table(O::Table)
                    .col(O::DeliveredAt)
                    .col(O::NextAttemptAt)
                    .to_owned(),
            )
            .await?;

        use DiscordPosts as P;
        manager
            .create_table(
                Table::create()
                    .table(P::Table)
                    .col(ColumnDef::new(P::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(P::Kind).string_len(32).not_null())
                    .col(ColumnDef::new(P::RefId).string_len(64).not_null())
                    .col(ColumnDef::new(P::ChannelId).string_len(32).not_null())
                    .col(
                        ColumnDef::new(P::MessageId)
                            .string_len(32)
                            .not_null()
                            .unique_key(),
                    )
                    .col(ColumnDef::new(P::ThreadId).string_len(32).unique_key())
                    .col(
                        ColumnDef::new(P::Created)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_discord_posts_kind_ref")
                    .table(P::Table)
                    .col(P::Kind)
                    .col(P::RefId)
                    .to_owned(),
            )
            .await?;

        use DiscordComments as C;
        manager
            .create_table(
                Table::create()
                    .table(C::Table)
                    .col(ColumnDef::new(C::Id).uuid().not_null().primary_key())
                    .col(
                        ColumnDef::new(C::DiscordMessageId)
                            .string_len(32)
                            .not_null()
                            .unique_key(),
                    )
                    .col(ColumnDef::new(C::ThreadId).string_len(32).not_null())
                    .col(ColumnDef::new(C::Kind).string_len(32).not_null())
                    .col(ColumnDef::new(C::RefId).string_len(64).not_null())
                    .col(ColumnDef::new(C::AuthorDiscordId).string_len(32).not_null())
                    .col(ColumnDef::new(C::AuthorUserId).uuid())
                    .col(ColumnDef::new(C::Content).text().not_null())
                    .col(
                        ColumnDef::new(C::Created)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .from(C::Table, C::AuthorUserId)
                            .to(Users::Table, Users::Id)
                            .on_delete(ForeignKeyAction::SetNull),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_discord_comments_kind_ref")
                    .table(C::Table)
                    .col(C::Kind)
                    .col(C::RefId)
                    .col(C::Created)
                    .to_owned(),
            )
            .await?;

        use DiscordCursors as K;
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
            DiscordCursors::Table.into_iden(),
            DiscordComments::Table.into_iden(),
            DiscordPosts::Table.into_iden(),
            DiscordOutbox::Table.into_iden(),
            DiscordUserLinks::Table.into_iden(),
        ] {
            manager
                .drop_table(Table::drop().table(table).to_owned())
                .await?;
        }
        Ok(())
    }
}
