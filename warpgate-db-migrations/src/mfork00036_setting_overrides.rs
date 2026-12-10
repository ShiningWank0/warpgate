//! Settings from the configuration file that an administrator has saved
//! over in the admin interface (`warpgate_common::setting_overrides`), as
//! JSON. Existing databases start with nothing saved, so the file applies.
//! See `mfork00002_agent_accounts` for the naming of fork migrations.

use sea_orm_migration::prelude::*;

use crate::helpers::string_default_value;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Parameters {
    Table,
    SettingOverrides,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        manager
            .alter_table(
                Table::alter()
                    .table(Parameters::Table)
                    .add_column(
                        ColumnDef::new(Parameters::SettingOverrides)
                            .text()
                            .not_null()
                            .default(string_default_value(backend, "{}")),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Parameters::Table)
                    .drop_column(Parameters::SettingOverrides)
                    .to_owned(),
            )
            .await
    }
}
