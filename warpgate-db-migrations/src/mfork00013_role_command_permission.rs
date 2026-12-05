//! What a role allows on its targets: any command, or only the registered
//! commands assigned to it (`mfork00014_registered_commands`), and whether
//! secrets in the output stay unmasked. Roles that exist before this
//! migration keep today's behaviour: any command, secrets masked. A role
//! created later starts with no commands. See `mfork00002_agent_accounts`
//! for the naming of fork migrations.
//!
//! The per-target named operations (`ssh.named_operations` in a target's
//! options) end here. A role that includes a target which had them gets no
//! commands instead of any command, so such a target does not open up on
//! upgrade; an administrator registers its commands again. The option is
//! dropped from the target.

use std::collections::HashSet;

use sea_orm::{ActiveModelTrait, ConnectionTrait, EntityTrait, Set};
use sea_orm_migration::prelude::*;
use uuid::Uuid;

mod target {
    use sea_orm::entity::prelude::*;

    /// Only the primary key and the options: reading `kind` would tie this
    /// migration to whichever protocols existed when it was written
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "targets")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub options: serde_json::Value,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

#[derive(DeriveIden)]
enum TargetRoles {
    Table,
    TargetId,
    RoleId,
}

/// Drops `ssh.named_operations`; whether it was set
fn take_named_operations(options: &mut serde_json::Value) -> Option<bool> {
    let ssh = options.get_mut("ssh")?.as_object_mut()?;
    let removed = ssh.remove("named_operations")?;
    Some(!serde_json::Value::is_null(&removed))
}

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Roles {
    Table,
    Id,
    AnyCommand,
    SecretsUnmasked,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // SQLite adds one column per statement
        manager
            .alter_table(
                Table::alter()
                    .table(Roles::Table)
                    .add_column(
                        ColumnDef::new(Roles::AnyCommand)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Roles::Table)
                    .add_column(
                        ColumnDef::new(Roles::SecretsUnmasked)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;
        let db = manager.get_connection();
        let mut restricted_targets = vec![];
        for t in target::Entity::find().all(db).await? {
            let mut options = t.options.clone();
            let Some(was_set) = take_named_operations(&mut options) else {
                continue;
            };
            if was_set {
                restricted_targets.push(t.id);
            }
            let mut model: target::ActiveModel = t.into();
            model.options = Set(options);
            model.update(db).await?;
        }
        let mut restricted_roles: HashSet<Uuid> = HashSet::new();
        if !restricted_targets.is_empty() {
            let rows = db
                .query_all(
                    &Query::select()
                        .column(TargetRoles::RoleId)
                        .from(TargetRoles::Table)
                        .and_where(Expr::col(TargetRoles::TargetId).is_in(restricted_targets))
                        .to_owned(),
                )
                .await?;
            for row in rows {
                restricted_roles.insert(row.try_get("", "role_id")?);
            }
        }
        let mut update = Query::update()
            .table(Roles::Table)
            .value(Roles::AnyCommand, true)
            .to_owned();
        if !restricted_roles.is_empty() {
            update.and_where(Expr::col(Roles::Id).is_not_in(restricted_roles));
        }
        manager.exec_stmt(update).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Roles::Table)
                    .drop_column(Roles::SecretsUnmasked)
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Roles::Table)
                    .drop_column(Roles::AnyCommand)
                    .to_owned(),
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::take_named_operations;

    #[test]
    fn only_the_named_operations_are_dropped() {
        let mut options =
            json!({"kind": "Ssh", "ssh": {"host": "h", "named_operations": {"catalog": ""}}});
        assert_eq!(take_named_operations(&mut options), Some(true));
        assert_eq!(options, json!({"kind": "Ssh", "ssh": {"host": "h"}}));
        assert_eq!(take_named_operations(&mut options), None);
        let mut null = json!({"ssh": {"named_operations": null}});
        assert_eq!(take_named_operations(&mut null), Some(false));
        assert_eq!(take_named_operations(&mut json!({"http": {}})), None);
    }
}
