//! The web UI language each user chose for themselves. A new table only;
//! existing tables are not changed. See `mfork00002_agent_accounts` for the
//! naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum UiLanguages {
    Table,
    UserId,
    Language,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use UiLanguages as L;
        manager
            .create_table(
                Table::create()
                    .table(L::Table)
                    .col(ColumnDef::new(L::UserId).uuid().not_null().primary_key())
                    .col(ColumnDef::new(L::Language).string_len(8).not_null())
                    // The choice goes with the user, so a later user can never
                    // inherit it
                    .foreign_key(
                        ForeignKey::create()
                            .from(L::Table, L::UserId)
                            .to(Users::Table, Users::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(UiLanguages::Table).to_owned())
            .await
    }
}
