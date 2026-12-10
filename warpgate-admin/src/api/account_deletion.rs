//! Deleting an account, a person (`DELETE /users/{id}`) or an agent
//! (`DELETE /agents/{id}`), with an audit record of when it started and how
//! it ended.
//!
//! The caller first runs the checks that refuse the request (not found, the
//! caller's own account, the last full administrator). Then
//! [`delete_account`] records that the deletion started, closes the
//! account's sessions and removes the account in one write transaction
//! ([`AdminRemovalTxn`], which refuses at commit if no full administrator
//! would remain). It records the deletion only after the commit; if anything
//! after the start fails, it rolls the transaction back, records the
//! failure with the error's text, and returns the error.

use std::future::Future;

use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, ModelTrait, QueryFilter,
};
use tracing::warn;
use warpgate_common::{UserId, WarpgateError};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{AgentCredential, User, UserAdminRoleAssignment, UserRoleAssignment};

use super::admin_self_guard::AdminRemovalTxn;

/// Which kind of account is deleted, for its audit events and its rows
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountKind {
    Person,
    Agent,
}

impl AccountKind {
    fn started(self, user: &User::Model, actor_user_id: UserId) -> AuditEvent {
        let (user_id, username) = (user.id, user.username.clone());
        match self {
            Self::Person => AuditEvent::UserDeletionStarted {
                user_id,
                username,
                actor_user_id,
            },
            Self::Agent => AuditEvent::AgentDeletionStarted {
                user_id,
                username,
                actor_user_id,
            },
        }
    }

    fn deleted(self, user: &User::Model, actor_user_id: UserId) -> AuditEvent {
        let (user_id, username) = (user.id, user.username.clone());
        match self {
            Self::Person => AuditEvent::UserDeleted {
                user_id,
                username,
                actor_user_id,
            },
            Self::Agent => AuditEvent::AgentDeleted {
                user_id,
                username,
                actor_user_id,
            },
        }
    }

    fn failed(self, user: &User::Model, actor_user_id: UserId, reason: String) -> AuditEvent {
        let (user_id, username) = (user.id, user.username.clone());
        match self {
            Self::Person => AuditEvent::UserDeletionFailed {
                user_id,
                username,
                actor_user_id,
                reason,
            },
            Self::Agent => AuditEvent::AgentDeletionFailed {
                user_id,
                username,
                actor_user_id,
                reason,
            },
        }
    }
}

/// Deletes `user`, whose deletion the caller's checks already allowed.
/// `close_sessions` closes the account's sessions; it runs after the start
/// is recorded. Each audit event goes to `emit` (in the API,
/// [`AuditEvent::emit`]): the start, then the deletion or the failure.
pub async fn delete_account<F>(
    db: &DatabaseConnection,
    user: &User::Model,
    kind: AccountKind,
    actor_user_id: UserId,
    close_sessions: F,
    emit: &mut impl FnMut(AuditEvent),
) -> Result<(), WarpgateError>
where
    F: Future<Output = Result<(), WarpgateError>>,
{
    emit(kind.started(user, actor_user_id));
    match remove(db, user, kind, close_sessions).await {
        Ok(()) => {
            emit(kind.deleted(user, actor_user_id));
            Ok(())
        }
        Err(error) => {
            emit(kind.failed(user, actor_user_id, error.to_string()));
            Err(error)
        }
    }
}

async fn remove<F>(
    db: &DatabaseConnection,
    user: &User::Model,
    kind: AccountKind,
    close_sessions: F,
) -> Result<(), WarpgateError>
where
    F: Future<Output = Result<(), WarpgateError>>,
{
    close_sessions.await?;
    let guard = AdminRemovalTxn::begin(db).await?;
    if let Err(error) = remove_rows(guard.conn(), user, kind).await {
        if let Err(rollback) = guard.rollback().await {
            warn!(%rollback, "Could not roll back a failed account deletion");
        }
        return Err(error);
    }
    // Refuses, rolling back, if no full administrator would remain
    guard.finish().await
}

async fn remove_rows(
    txn: &DatabaseTransaction,
    user: &User::Model,
    kind: AccountKind,
) -> Result<(), WarpgateError> {
    UserRoleAssignment::Entity::delete_many()
        .filter(UserRoleAssignment::Column::UserId.eq(user.id))
        .exec(txn)
        .await?;
    UserAdminRoleAssignment::Entity::delete_many()
        .filter(UserAdminRoleAssignment::Column::UserId.eq(user.id))
        .exec(txn)
        .await?;
    if kind == AccountKind::Agent {
        AgentCredential::Entity::delete_many()
            .filter(AgentCredential::Column::UserId.eq(user.id))
            .exec(txn)
            .await?;
    }
    user.clone().delete(txn).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use sea_orm::{ActiveModelTrait, ConnectionTrait, PaginatorTrait, Set};
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::{AdminPermission, RoleId};
    use warpgate_db_entities::{Role, TicketRequest};

    use super::*;
    use crate::api::admin_self_guard::tests::{assign, role, test_db, user};

    /// What the events say, in order: the event and the reason of a failure
    fn kinds(events: &[AuditEvent]) -> Vec<(&'static str, Option<String>)> {
        events
            .iter()
            .map(|e| match e {
                AuditEvent::UserDeletionStarted { .. } => ("UserDeletionStarted", None),
                AuditEvent::UserDeleted { .. } => ("UserDeleted", None),
                AuditEvent::UserDeletionFailed { reason, .. } => {
                    ("UserDeletionFailed", Some(reason.clone()))
                }
                AuditEvent::AgentDeletionStarted { .. } => ("AgentDeletionStarted", None),
                AuditEvent::AgentDeleted { .. } => ("AgentDeleted", None),
                AuditEvent::AgentDeletionFailed { reason, .. } => {
                    ("AgentDeletionFailed", Some(reason.clone()))
                }
                _ => ("other", None),
            })
            .collect()
    }

    /// An account with an access role, an admin role (a person only, since
    /// agents hold none) and, for an agent, a credential
    async fn account(db: &DatabaseConnection, name: &str, kind: AccountKind) -> User::Model {
        let is_agent = kind == AccountKind::Agent;
        let id = user(db, name, is_agent).await;
        let access_role = RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(access_role),
            name: Set(format!("{name}-role")),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
            any_command: Set(false),
            secrets_unmasked: Set(false),
            marked_heavy: Set(false),
        }
        .insert(db)
        .await
        .unwrap();
        UserRoleAssignment::ActiveModel {
            user_id: Set(id),
            role_id: Set(access_role),
            granted_at: Set(None),
            expires_at: Set(None),
            revoked_at: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        if is_agent {
            AgentCredential::ActiveModel {
                id: Set(Uuid::new_v4()),
                user_id: Set(id),
                label: Set("ci".into()),
                secret_hash: Set(format!("hash-{name}")),
                created: Set(OffsetDateTime::now_utc()),
                expiry: Set(None),
                created_by_user_id: Set(None),
                allowed_source_ranges: Set(None),
                last_used_at: Set(None),
                last_used_ip: Set(None),
            }
            .insert(db)
            .await
            .unwrap();
        } else {
            let limited = role(
                db,
                &format!("{name}-admin"),
                &[AdminPermission::SessionsView],
            )
            .await;
            assign(db, id, limited).await;
        }
        User::Entity::find_by_id(id).one(db).await.unwrap().unwrap()
    }

    /// Rows the account still has: itself, access roles, admin roles,
    /// credentials
    async fn left(db: &DatabaseConnection, id: UserId) -> [u64; 4] {
        [
            User::Entity::find_by_id(id).count(db).await.unwrap(),
            UserRoleAssignment::Entity::find()
                .filter(UserRoleAssignment::Column::UserId.eq(id))
                .count(db)
                .await
                .unwrap(),
            UserAdminRoleAssignment::Entity::find()
                .filter(UserAdminRoleAssignment::Column::UserId.eq(id))
                .count(db)
                .await
                .unwrap(),
            AgentCredential::Entity::find()
                .filter(AgentCredential::Column::UserId.eq(id))
                .count(db)
                .await
                .unwrap(),
        ]
    }

    const fn full(kind: AccountKind) -> [u64; 4] {
        match kind {
            AccountKind::Person => [1, 1, 1, 0],
            AccountKind::Agent => [1, 1, 0, 1],
        }
    }

    fn names(kind: AccountKind) -> (&'static str, &'static str, &'static str) {
        match kind {
            AccountKind::Person => ("UserDeletionStarted", "UserDeleted", "UserDeletionFailed"),
            AccountKind::Agent => (
                "AgentDeletionStarted",
                "AgentDeleted",
                "AgentDeletionFailed",
            ),
        }
    }

    const KINDS: [(AccountKind, &str); 2] = [
        (AccountKind::Person, "alice"),
        (AccountKind::Agent, "agent-ci"),
    ];

    /// Success: started, then deleted, and every row of the account is gone
    #[tokio::test]
    async fn a_deletion_records_started_then_deleted() {
        for (kind, name) in KINDS {
            let t = test_db().await;
            let actor = user(&t.db, "admin", false).await;
            let account = account(&t.db, name, kind).await;
            assert_eq!(left(&t.db, account.id).await, full(kind));

            let mut events = vec![];
            delete_account(&t.db, &account, kind, actor, async { Ok(()) }, &mut |e| {
                events.push(e);
            })
            .await
            .unwrap();

            let (started, deleted, _) = names(kind);
            assert_eq!(kinds(&events), vec![(started, None), (deleted, None)]);
            assert_eq!(left(&t.db, account.id).await, [0, 0, 0, 0]);
        }
    }

    /// A statement fails inside the transaction (the account row cannot be
    /// deleted): started, then failed with the database's error, nothing
    /// deleted (the roles and credentials deleted before it are back), and
    /// no "deleted"
    #[tokio::test]
    async fn a_failed_statement_records_started_then_failed_and_keeps_everything() {
        for (kind, name) in KINDS {
            let t = test_db().await;
            let actor = user(&t.db, "admin", false).await;
            let account = account(&t.db, name, kind).await;
            t.db.execute_unprepared(
                "CREATE TRIGGER refuse_user_delete BEFORE DELETE ON users \
                 BEGIN SELECT RAISE(ABORT, 'forced failure'); END",
            )
            .await
            .unwrap();

            let mut events = vec![];
            let result = delete_account(&t.db, &account, kind, actor, async { Ok(()) }, &mut |e| {
                events.push(e);
            })
            .await;

            assert!(matches!(result, Err(WarpgateError::DatabaseError(_))));
            let (started, _, failed) = names(kind);
            let seen = kinds(&events);
            assert_eq!(seen.len(), 2, "{seen:?}");
            assert_eq!(seen[0], (started, None));
            assert_eq!(seen[1].0, failed);
            let reason = seen[1].1.clone().unwrap();
            assert!(reason.contains("forced failure"), "{reason}");
            assert_eq!(left(&t.db, account.id).await, full(kind));
        }
    }

    /// Closing the sessions fails: started, then failed, nothing deleted
    #[tokio::test]
    async fn closing_sessions_failing_records_started_then_failed() {
        for (kind, name) in KINDS {
            let t = test_db().await;
            let actor = user(&t.db, "admin", false).await;
            let account = account(&t.db, name, kind).await;

            let mut events = vec![];
            let result = delete_account(
                &t.db,
                &account,
                kind,
                actor,
                async { Err(WarpgateError::InconsistentState("sessions".into())) },
                &mut |e| events.push(e),
            )
            .await;

            assert!(result.is_err());
            let (started, _, failed) = names(kind);
            assert_eq!(
                kinds(&events),
                vec![
                    (started, None),
                    (failed, Some("Inconsistent state: sessions".into()))
                ]
            );
            assert_eq!(left(&t.db, account.id).await, full(kind));
        }
    }

    /// The last full administrator is refused at commit: started, then
    /// failed with the refusal, and the account and its roles stay
    #[tokio::test]
    async fn the_last_full_administrator_refused_at_commit_records_failed() {
        let t = test_db().await;
        let actor = user(&t.db, "admin", false).await;
        let last = user(&t.db, "last", false).await;
        let everything = role(&t.db, "everything", &[]).await;
        assign(&t.db, last, everything).await;
        let account = User::Entity::find_by_id(last)
            .one(&t.db)
            .await
            .unwrap()
            .unwrap();

        let mut events = vec![];
        let result = delete_account(
            &t.db,
            &account,
            AccountKind::Person,
            actor,
            async { Ok(()) },
            &mut |e| {
                events.push(e);
            },
        )
        .await;

        assert!(matches!(result, Err(WarpgateError::LastFullAdministrator)));
        assert_eq!(
            kinds(&events),
            vec![
                ("UserDeletionStarted", None),
                (
                    "UserDeletionFailed",
                    Some(WarpgateError::LastFullAdministrator.to_string())
                )
            ]
        );
        assert_eq!(left(&t.db, last).await, [1, 0, 1, 0]);
    }

    /// An account that filed a request. `ticket_requests.user_id` references
    /// `users.id` with no delete action, and neither deletion removes the
    /// account's requests. On SQLite (foreign keys on, as sqlx connects) the
    /// delete of the account row fails, so the deletion is recorded as
    /// failed and the account, its roles, its credentials and the request
    /// all stay. This test records what happens; it does not decide it.
    #[tokio::test]
    async fn an_account_with_a_request_fails_to_delete_and_keeps_everything() {
        for (kind, name) in KINDS {
            let t = test_db().await;
            let actor = user(&t.db, "admin", false).await;
            let account = account(&t.db, name, kind).await;
            let request = Uuid::new_v4();
            TicketRequest::ActiveModel {
                id: Set(request),
                user_id: Set(account.id),
                target_id: Set(None),
                role_id: Set(None),
                requested_duration_seconds: Set(Some(600)),
                permanent: Set(false),
                description: Set("check disk".into()),
                status: Set(TicketRequest::TicketRequestStatus::Pending),
                resolved_by_user_id: Set(None),
                ticket_id: Set(None),
                created: Set(OffsetDateTime::now_utc()),
                resolved_at: Set(None),
                deny_reason: Set(None),
                denied_via: Set(None),
            }
            .insert(&t.db)
            .await
            .unwrap();

            let mut events = vec![];
            let result = delete_account(&t.db, &account, kind, actor, async { Ok(()) }, &mut |e| {
                events.push(e);
            })
            .await;

            assert!(
                matches!(result, Err(WarpgateError::DatabaseError(_))),
                "{result:?}"
            );
            let (started, _, failed) = names(kind);
            let seen = kinds(&events);
            assert_eq!(seen.len(), 2, "{seen:?}");
            assert_eq!(seen[0], (started, None));
            assert_eq!(seen[1].0, failed);
            let reason = seen[1].1.clone().unwrap();
            assert!(reason.contains("FOREIGN KEY constraint failed"), "{reason}");
            assert_eq!(left(&t.db, account.id).await, full(kind));
            assert_eq!(
                TicketRequest::Entity::find_by_id(request)
                    .count(&t.db)
                    .await
                    .unwrap(),
                1
            );
        }
    }

    /// Every foreign key that references `users.id`, with its delete
    /// action, as the migrated SQLite schema has it. Printed for the record
    /// (`--nocapture`); asserts only that the request's one has none.
    #[tokio::test]
    async fn foreign_keys_to_users() {
        let t = test_db().await;
        let rows =
            t.db.query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Sqlite,
                "SELECT m.name, p.\"from\", p.on_delete FROM sqlite_master m \
                 JOIN pragma_foreign_key_list(m.name) p \
                 WHERE m.type = 'table' AND p.\"table\" = 'users' ORDER BY m.name, p.\"from\"",
            ))
            .await
            .unwrap();
        let keys: Vec<(String, String, String)> = rows
            .iter()
            .map(|r| {
                (
                    r.try_get_by_index(0).unwrap(),
                    r.try_get_by_index(1).unwrap(),
                    r.try_get_by_index(2).unwrap(),
                )
            })
            .collect();
        for key in &keys {
            println!("users.id <- {}.{} ON DELETE {}", key.0, key.1, key.2);
        }
        assert!(keys.contains(&(
            "ticket_requests".into(),
            "user_id".into(),
            "NO ACTION".into()
        )));
    }
}
