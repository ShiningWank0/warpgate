//! Roles that can be requested through a ticket request, with the longest
//! duration a grant may last and, optionally, the role a requester must
//! already hold. A new table only; no role is requestable until an
//! administrator makes it so. See `mfork00002_agent_accounts` for the naming
//! of fork migrations.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Roles {
    Table,
    Id,
}

#[derive(DeriveIden)]
enum RequestableRoles {
    Table,
    RoleId,
    MaxDurationSeconds,
    RequestableByRoleId,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use RequestableRoles as R;
        manager
            .create_table(
                Table::create()
                    .table(R::Table)
                    .col(ColumnDef::new(R::RoleId).uuid().not_null().primary_key())
                    .col(ColumnDef::new(R::MaxDurationSeconds).big_integer().null())
                    .col(ColumnDef::new(R::RequestableByRoleId).uuid().null())
                    .foreign_key(
                        ForeignKey::create()
                            .from(R::Table, R::RoleId)
                            .to(Roles::Table, Roles::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    // Fails closed: when the required role is deleted, the
                    // setting goes with it rather than opening to everyone
                    .foreign_key(
                        ForeignKey::create()
                            .from(R::Table, R::RequestableByRoleId)
                            .to(Roles::Table, Roles::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(RequestableRoles::Table).to_owned())
            .await
    }
}
