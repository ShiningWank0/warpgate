//! Appearance marks: a colour and icon per user, role or target, shown in the
//! web UI. A new table only; existing tables are not changed. See
//! `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum Roles {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum Targets {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum AppearanceMarks {
    Table,
    Id,
    UserId,
    RoleId,
    TargetId,
    Color,
    Icon,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use AppearanceMarks as M;
        manager
            .create_table(
                Table::create()
                    .table(M::Table)
                    .col(ColumnDef::new(M::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(M::UserId).uuid().unique_key())
                    .col(ColumnDef::new(M::RoleId).uuid().unique_key())
                    .col(ColumnDef::new(M::TargetId).uuid().unique_key())
                    .col(ColumnDef::new(M::Color).string_len(16))
                    .col(ColumnDef::new(M::Icon).string_len(32))
                    // A mark goes with the object it belongs to, so a later
                    // object can never inherit it
                    .foreign_key(
                        ForeignKey::create()
                            .from(M::Table, M::UserId)
                            .to(Users::Table, Users::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .from(M::Table, M::RoleId)
                            .to(Roles::Table, Roles::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .from(M::Table, M::TargetId)
                            .to(Targets::Table, Targets::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AppearanceMarks::Table).to_owned())
            .await
    }
}
