//! Agent accounts: a flag on `users` and the `agent_credentials` table.
//!
//! Fork migrations are named `mforkNNNNN_*` so they cannot collide with
//! upstream's `mNNNNN_*` names (SeaORM records applied migrations by name).

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
    IsAgent,
}

#[derive(DeriveIden)]
enum AgentCredentials {
    Table,
    Id,
    UserId,
    Label,
    SecretHash,
    Created,
    Expiry,
    CreatedByUserId,
    AllowedSourceRanges,
    LastUsedAt,
    LastUsedIp,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Users::Table)
                    .add_column(
                        ColumnDef::new(Users::IsAgent)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;

        use AgentCredentials as C;
        manager
            .create_table(
                Table::create()
                    .table(C::Table)
                    .col(ColumnDef::new(C::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(C::UserId).uuid().not_null())
                    .col(ColumnDef::new(C::Label).string_len(255).not_null())
                    .col(
                        ColumnDef::new(C::SecretHash)
                            .string_len(64)
                            .not_null()
                            .unique_key(),
                    )
                    .col(
                        ColumnDef::new(C::Created)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(C::Expiry)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(ColumnDef::new(C::CreatedByUserId).uuid())
                    .col(ColumnDef::new(C::AllowedSourceRanges).text())
                    .col(ColumnDef::new(C::LastUsedAt).timestamp_with_time_zone())
                    .col(ColumnDef::new(C::LastUsedIp).string_len(64))
                    .foreign_key(
                        ForeignKey::create()
                            .from(C::Table, C::UserId)
                            .to(Users::Table, Users::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_agent_credentials_user_id")
                    .table(C::Table)
                    .col(C::UserId)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AgentCredentials::Table).to_owned())
            .await?;
        // Without the flag an agent row would read as an ordinary user with no
        // credentials; remove agents (and, by cascade, their grants) first.
        manager
            .exec_stmt(
                Query::delete()
                    .from_table(Users::Table)
                    .and_where(Expr::col(Users::IsAgent).eq(true))
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Users::Table)
                    .drop_column(Users::IsAgent)
                    .to_owned(),
            )
            .await
    }
}
