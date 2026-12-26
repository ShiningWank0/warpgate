//! What a user may run on a target: the union of the roles they hold that
//! include the target (see `warpgate_common::role_command_policy`).
//!
//! [`effective_access`] is the one place that reads it. The SSH server asks
//! at every request, so a role that is revoked or expires, or a command that
//! is limited to other targets, stops new commands in a session that is
//! already open. A session that used "any command" is closed once the roles
//! no longer give it (see [`AnyCommandUse`]).

use std::collections::HashSet;

use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder};
use uuid::Uuid;
use warpgate_common::role_command_policy::{RoleCommands, combine, runs_on_target};
use warpgate_common::{RoleId, TargetId, UserId, WarpgateError};
use warpgate_db_entities::{
    CommandTarget, RegisteredCommand, Role, RoleCommand, TargetRoleAssignment, UserRoleAssignment,
};

/// What may run on the target
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandPermission {
    /// Any command, as the client sends it
    Any,
    /// Only these registered commands, by name, each at most once: those the
    /// roles assign that may run on the target
    Only(Vec<RegisteredCommand::Model>),
}

impl CommandPermission {
    /// Names of the registered commands allowed, or `None` for any command
    pub fn names(&self) -> Option<Vec<&str>> {
        match self {
            Self::Any => None,
            Self::Only(commands) => Some(commands.iter().map(|c| c.name.as_str()).collect()),
        }
    }
}

/// A user's access to one target
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveAccess {
    pub commands: CommandPermission,
    /// Secrets in the output are masked unless a role turns masking off
    pub secrets_masked: bool,
    /// The roles it comes from
    pub roles: Vec<RoleId>,
}

/// A session let something run on a target because the user's roles gave
/// "any command": a shell, a forwarding, a command as the client wrote it.
/// Such a session ends when the roles stop giving it, as what it started is
/// not limited to registered commands
/// ([`crate::Services::close_sessions_without_any_command`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AnyCommandUse {
    pub user_id: UserId,
    pub target_id: TargetId,
    /// Opened with a ticket: without any role for the target, the ticket
    /// itself still gives any command
    pub ticket: bool,
}

impl AnyCommandUse {
    pub(crate) async fn still_held(
        &self,
        db: &impl ConnectionTrait,
    ) -> Result<bool, WarpgateError> {
        Ok(
            match effective_access(db, self.user_id, self.target_id).await? {
                Some(access) => access.commands == CommandPermission::Any,
                None => self.ticket,
            },
        )
    }
}

/// `None` when the user holds no active role that includes the target
pub async fn effective_access(
    db: &impl ConnectionTrait,
    user_id: UserId,
    target_id: TargetId,
) -> Result<Option<EffectiveAccess>, WarpgateError> {
    let held: HashSet<RoleId> = UserRoleAssignment::Entity::find_active()
        .filter(UserRoleAssignment::Column::UserId.eq(user_id))
        .all(db)
        .await?
        .into_iter()
        .map(|assignment| assignment.role_id)
        .collect();
    if held.is_empty() {
        return Ok(None);
    }
    let role_ids: Vec<RoleId> = TargetRoleAssignment::Entity::find()
        .filter(TargetRoleAssignment::Column::TargetId.eq(target_id))
        .filter(TargetRoleAssignment::Column::RoleId.is_in(held))
        .all(db)
        .await?
        .into_iter()
        .map(|assignment| assignment.role_id)
        .collect();
    let roles = Role::Entity::find()
        .filter(Role::Column::Id.is_in(role_ids))
        .order_by_asc(Role::Column::Id)
        .all(db)
        .await?;
    let grants: Vec<RoleCommands> = roles
        .iter()
        .map(|role| RoleCommands {
            any_command: role.any_command,
            secrets_unmasked: role.secrets_unmasked,
        })
        .collect();
    let Some(combined) = combine(&grants) else {
        return Ok(None);
    };
    let commands = if combined.any_command {
        CommandPermission::Any
    } else {
        let command_ids: HashSet<Uuid> = RoleCommand::Entity::find()
            .filter(RoleCommand::Column::RoleId.is_in(roles.iter().map(|role| role.id)))
            .all(db)
            .await?
            .into_iter()
            .map(|assignment| assignment.command_id)
            .collect();
        // The assigned commands limited to this target, in one query
        let listed: HashSet<Uuid> = CommandTarget::Entity::find()
            .filter(CommandTarget::Column::TargetId.eq(target_id))
            .filter(CommandTarget::Column::CommandId.is_in(command_ids.iter().copied()))
            .all(db)
            .await?
            .into_iter()
            .map(|row| row.command_id)
            .collect();
        CommandPermission::Only(
            RegisteredCommand::Entity::find()
                .filter(RegisteredCommand::Column::Id.is_in(command_ids))
                .order_by_asc(RegisteredCommand::Column::Name)
                .all(db)
                .await?
                .into_iter()
                .filter(|command| runs_on_target(command.all_targets, listed.contains(&command.id)))
                .collect(),
        )
    };
    Ok(Some(EffectiveAccess {
        commands,
        secrets_masked: combined.secrets_masked,
        roles: roles.into_iter().map(|role| role.id).collect(),
    }))
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database, DatabaseConnection};
    use time::OffsetDateTime;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::{Target, User};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    struct Fixture {
        db: DatabaseConnection,
        user: UserId,
        target: TargetId,
    }

    async fn fixture() -> Fixture {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let user = UserId(Uuid::new_v4());
        User::ActiveModel {
            id: Set(user),
            username: Set("someone".into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        let target = TargetId(Uuid::new_v4());
        add_target(&db, target, "db").await;
        Fixture { db, user, target }
    }

    async fn add_target(db: &DatabaseConnection, target: TargetId, name: &str) {
        Target::ActiveModel {
            id: Set(target),
            name: Set(name.into()),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::Ssh),
            // What deleting a target reads
            options: Set(serde_json::json!({"ssh": {"host": "h"}})),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_requests_role_holders_only: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn role(
        f: &Fixture,
        name: &str,
        any_command: bool,
        secrets_unmasked: bool,
        on_target: bool,
        held: Option<Option<OffsetDateTime>>,
    ) -> RoleId {
        let id = RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(id),
            name: Set(name.into()),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
            any_command: Set(any_command),
            secrets_unmasked: Set(secrets_unmasked),
            marked_heavy: Set(false),
        }
        .insert(&f.db)
        .await
        .unwrap();
        if on_target {
            TargetRoleAssignment::ActiveModel {
                target_id: Set(f.target),
                role_id: Set(id),
            }
            .insert(&f.db)
            .await
            .unwrap();
        }
        if let Some(expires_at) = held {
            UserRoleAssignment::ActiveModel {
                user_id: Set(f.user),
                role_id: Set(id),
                granted_at: Set(None),
                expires_at: Set(expires_at),
                revoked_at: Set(None),
            }
            .insert(&f.db)
            .await
            .unwrap();
        }
        id
    }

    async fn command(f: &Fixture, name: &str, roles: &[RoleId]) -> Uuid {
        let id = Uuid::new_v4();
        RegisteredCommand::ActiveModel {
            id: Set(id),
            name: Set(name.into()),
            description: Set(String::new()),
            program: Set("/usr/bin/true".into()),
            args: Set(String::new()),
            params: Set(String::new()),
            all_targets: Set(true),
        }
        .insert(&f.db)
        .await
        .unwrap();
        for role in roles {
            RoleCommand::ActiveModel {
                role_id: Set(*role),
                command_id: Set(id),
            }
            .insert(&f.db)
            .await
            .unwrap();
        }
        id
    }

    /// Limits the command to `targets` ("selected targets only")
    async fn limit(f: &Fixture, command: Uuid, targets: &[TargetId]) {
        let mut row: RegisteredCommand::ActiveModel =
            RegisteredCommand::Entity::find_by_id(command)
                .one(&f.db)
                .await
                .unwrap()
                .unwrap()
                .into();
        row.all_targets = Set(false);
        row.update(&f.db).await.unwrap();
        for target in targets {
            CommandTarget::ActiveModel {
                command_id: Set(command),
                target_id: Set(*target),
            }
            .insert(&f.db)
            .await
            .unwrap();
        }
    }

    async fn access(f: &Fixture) -> Option<EffectiveAccess> {
        effective_access(&f.db, f.user, f.target).await.unwrap()
    }

    #[tokio::test]
    async fn without_a_role_on_the_target_nothing_is_allowed() {
        let f = fixture().await;
        assert_eq!(access(&f).await, None);
        // Held, but not on this target
        let elsewhere = role(&f, "elsewhere", true, true, false, Some(None)).await;
        command(&f, "uptime", &[elsewhere]).await;
        assert_eq!(access(&f).await, None);
        // On this target, but not held
        role(&f, "unheld", true, true, true, None).await;
        assert_eq!(access(&f).await, None);
        // Held until a moment ago
        role(
            &f,
            "expired",
            true,
            true,
            true,
            Some(Some(OffsetDateTime::now_utc() - time::Duration::seconds(1))),
        )
        .await;
        assert_eq!(access(&f).await, None);
    }

    #[tokio::test]
    async fn restricted_roles_give_their_commands_together() {
        let f = fixture().await;
        let a = role(&f, "a", false, false, true, Some(None)).await;
        let b = role(&f, "b", false, false, true, Some(None)).await;
        let elsewhere = role(&f, "elsewhere", false, true, false, Some(None)).await;
        command(&f, "uptime", &[a, b]).await;
        command(&f, "unit-status", &[b]).await;
        command(&f, "reboot", &[elsewhere]).await;
        let access = access(&f).await.unwrap();
        assert_eq!(access.commands.names(), Some(vec!["unit-status", "uptime"]));
        // The role that turns masking off is not on this target
        assert!(access.secrets_masked);
        assert_eq!(access.roles.len(), 2);
    }

    #[tokio::test]
    async fn one_role_with_any_command_or_unmasked_decides() {
        let f = fixture().await;
        let restricted = role(&f, "restricted", false, false, true, Some(None)).await;
        command(&f, "uptime", &[restricted]).await;
        role(&f, "any", true, false, true, Some(None)).await;
        let access = access(&f).await.unwrap();
        assert_eq!(access.commands, CommandPermission::Any);
        assert!(access.secrets_masked);
        role(&f, "unmasked", false, true, true, Some(None)).await;
        assert!(
            !effective_access(&f.db, f.user, f.target)
                .await
                .unwrap()
                .unwrap()
                .secrets_masked
        );
    }

    #[tokio::test]
    async fn a_command_limited_to_targets_runs_only_on_them() {
        let f = fixture().await;
        let elsewhere = TargetId(Uuid::new_v4());
        add_target(&f.db, elsewhere, "elsewhere").await;
        let r = role(&f, "r", false, false, true, Some(None)).await;
        let uptime = command(&f, "uptime", &[r]).await;
        let restart = command(&f, "service-restart", &[r]).await;
        command(&f, "unit-status", &[r]).await;
        limit(&f, restart, &[elsewhere]).await;
        assert_eq!(
            access(&f).await.unwrap().commands.names(),
            Some(vec!["unit-status", "uptime"])
        );
        // Listed for this target too
        limit(&f, restart, &[f.target]).await;
        assert_eq!(
            access(&f).await.unwrap().commands.names(),
            Some(vec!["service-restart", "unit-status", "uptime"])
        );
        // "Selected targets only" with no target runs nowhere
        limit(&f, uptime, &[]).await;
        let narrowed = access(&f).await.unwrap();
        assert_eq!(
            narrowed.commands.names(),
            Some(vec!["service-restart", "unit-status"])
        );
        // The role still applies: only its commands are narrowed
        assert_eq!(narrowed.roles, vec![r]);
    }

    #[tokio::test]
    async fn a_deleted_target_does_not_widen_a_limited_command() {
        let f = fixture().await;
        let gone = TargetId(Uuid::new_v4());
        add_target(&f.db, gone, "gone").await;
        let r = role(&f, "r", false, false, true, Some(None)).await;
        let restart = command(&f, "service-restart", &[r]).await;
        limit(&f, restart, &[gone]).await;
        let (_, _) = crate::resources::targets::delete(&f.db, crate::resources::Actor::Admin, gone)
            .await
            .unwrap();
        assert!(
            CommandTarget::Entity::find()
                .all(&f.db)
                .await
                .unwrap()
                .is_empty()
        );
        let row = RegisteredCommand::Entity::find_by_id(restart)
            .one(&f.db)
            .await
            .unwrap()
            .unwrap();
        assert!(!row.all_targets);
        assert_eq!(access(&f).await.unwrap().commands.names(), Some(vec![]));
    }

    #[tokio::test]
    async fn a_role_with_any_command_is_not_limited() {
        let f = fixture().await;
        let restricted = role(&f, "restricted", false, false, true, Some(None)).await;
        let uptime = command(&f, "uptime", &[restricted]).await;
        limit(&f, uptime, &[]).await;
        role(&f, "any", true, false, true, Some(None)).await;
        assert_eq!(access(&f).await.unwrap().commands, CommandPermission::Any);
    }

    #[tokio::test]
    async fn the_limit_is_the_same_through_every_role() {
        let f = fixture().await;
        let elsewhere = TargetId(Uuid::new_v4());
        add_target(&f.db, elsewhere, "elsewhere").await;
        let a = role(&f, "a", false, false, true, Some(None)).await;
        let b = role(&f, "b", false, false, true, Some(None)).await;
        let restart = command(&f, "service-restart", &[a, b]).await;
        command(&f, "uptime", &[b]).await;
        limit(&f, restart, &[elsewhere]).await;
        assert_eq!(
            access(&f).await.unwrap().commands.names(),
            Some(vec!["uptime"])
        );
    }

    struct NoHandle;

    impl crate::SessionHandle for NoHandle {
        fn close(&mut self) {}
    }

    /// Sessions close once the "any command" they used is gone, also while
    /// another role still includes the target; the others stay.
    #[tokio::test]
    async fn sessions_that_used_any_command_close_when_it_is_lost() {
        use warpgate_common::Protocol;
        use warpgate_common::auth::AuthStateUserInfo;
        use warpgate_db_entities::UserSession;

        use crate::{State, UserSessionStateInit};

        let f = fixture().await;
        let services = crate::approvals::tests::delivery::test_services(&f.db).await;
        let limited = role(&f, "limited", false, false, true, Some(None)).await;
        command(&f, "uptime", &[limited]).await;
        let any = role(&f, "any", true, false, true, Some(None)).await;

        let used = |ticket| AnyCommandUse {
            user_id: f.user,
            target_id: f.target,
            ticket,
        };
        let mut handles = vec![];
        for used in [Some(used(false)), Some(used(true)), None] {
            let handle = State::register_node_local_user_session(
                &services.state,
                Protocol::Ssh,
                UserSessionStateInit {
                    remote_address: None,
                    handle: Box::new(NoHandle),
                },
            )
            .await
            .unwrap();
            {
                let handle = handle.lock().await;
                handle
                    .set_user_info(AuthStateUserInfo {
                        id: f.user,
                        username: "someone".into(),
                    })
                    .await
                    .unwrap();
                if let Some(used) = used {
                    handle.note_any_command_use(used).await;
                }
            }
            handles.push(handle);
        }
        let open = async || {
            let mut open = vec![];
            for handle in &handles {
                let id = handle.lock().await.user_session_id();
                let row = UserSession::Entity::find_by_id(id)
                    .one(&f.db)
                    .await
                    .unwrap()
                    .unwrap();
                open.push(row.ended.is_none());
            }
            open
        };

        services.close_sessions_without_any_command().await.unwrap();
        assert_eq!(open().await, [true, true, true]);

        crate::role_assignments::revoke(&f.db, f.user, any)
            .await
            .unwrap();
        services.close_sessions_without_any_command().await.unwrap();
        assert_eq!(open().await, [false, false, true]);
    }

    /// Without any role for the target, only a ticket still gives any command
    #[tokio::test]
    async fn any_command_is_held_through_a_role_or_a_ticket_alone() {
        let f = fixture().await;
        let used = |ticket| AnyCommandUse {
            user_id: f.user,
            target_id: f.target,
            ticket,
        };
        assert!(!used(false).still_held(&f.db).await.unwrap());
        assert!(used(true).still_held(&f.db).await.unwrap());

        role(&f, "limited", false, false, true, Some(None)).await;
        assert!(!used(false).still_held(&f.db).await.unwrap());
        assert!(!used(true).still_held(&f.db).await.unwrap());

        // Expired, then in force
        let past = OffsetDateTime::now_utc() - time::Duration::minutes(1);
        role(&f, "was-any", true, false, true, Some(Some(past))).await;
        assert!(!used(false).still_held(&f.db).await.unwrap());
        role(&f, "any", true, false, true, Some(None)).await;
        assert!(used(false).still_held(&f.db).await.unwrap());
        assert!(used(true).still_held(&f.db).await.unwrap());
    }
}
