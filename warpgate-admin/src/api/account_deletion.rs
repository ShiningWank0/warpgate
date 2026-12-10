//! Deleting an account, a person (`DELETE /users/{id}`) or an agent
//! (`DELETE /agents/{id}`), with an audit record of when it started and how
//! it ended.
//!
//! Both endpoints run this one function; they only look the account up
//! (any user, or an agent) and turn the result into their response.
//! [`delete_account`] first refuses deleting the caller's own account or the
//! last full administrator (neither can be true for an agent, which holds
//! no admin role, so the checks are harmless there). Then it records that
//! the deletion started, closes the account's sessions and removes the
//! account in one write transaction ([`AdminRemovalTxn`], which refuses at
//! commit if no full administrator would remain). It records the deletion
//! only after the commit; if anything after the start fails, it rolls the
//! transaction back, records the failure with the error's text, and returns
//! the error.
//!
//! The account's agent credentials, links and other rows that reference it
//! with `ON DELETE CASCADE` go with the account row, in the same
//! transaction.

use std::future::Future;

use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, ModelTrait, QueryFilter,
};
use tracing::warn;
use warpgate_common::{UserId, WarpgateError};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{User, UserAdminRoleAssignment, UserRoleAssignment};

use super::admin_self_guard::{
    AdminRemovalTxn, deleting_user_removes_last_full_admin, refuse_own_user,
};

/// Which kind of account is deleted, for the names of its audit events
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

/// Deletes `user`. `actor_user_id` is who asks, for the audit events;
/// `acting_user` is the same person when they are a user account (the
/// admin token is nobody), for the refusal of one's own account.
/// `close_sessions` closes the account's sessions; it runs after the start
/// is recorded. Each audit event goes to `emit` (in the API,
/// [`AuditEvent::emit`]): the start, then the deletion or the failure. A
/// refused request records nothing.
pub async fn delete_account<F>(
    db: &DatabaseConnection,
    user: &User::Model,
    kind: AccountKind,
    actor_user_id: UserId,
    acting_user: Option<UserId>,
    close_sessions: F,
    emit: &mut impl FnMut(AuditEvent),
) -> Result<(), WarpgateError>
where
    F: Future<Output = Result<(), WarpgateError>>,
{
    refuse_own_user(acting_user, user.id)?;
    // Before closing the sessions, so a refused deletion leaves them open.
    // The transaction below still decides.
    if deleting_user_removes_last_full_admin(db, user.id).await? {
        return Err(WarpgateError::LastFullAdministrator);
    }

    emit(kind.started(user, actor_user_id));
    match remove(db, user, close_sessions).await {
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
    close_sessions: F,
) -> Result<(), WarpgateError>
where
    F: Future<Output = Result<(), WarpgateError>>,
{
    close_sessions.await?;
    let guard = AdminRemovalTxn::begin(db).await?;
    if let Err(error) = remove_rows(guard.conn(), user).await {
        if let Err(rollback) = guard.rollback().await {
            warn!(%rollback, "Could not roll back a failed account deletion");
        }
        return Err(error);
    }
    // Refuses, rolling back, if no full administrator would remain
    guard.finish().await
}

async fn remove_rows(txn: &DatabaseTransaction, user: &User::Model) -> Result<(), WarpgateError> {
    UserRoleAssignment::Entity::delete_many()
        .filter(UserRoleAssignment::Column::UserId.eq(user.id))
        .exec(txn)
        .await?;
    UserAdminRoleAssignment::Entity::delete_many()
        .filter(UserAdminRoleAssignment::Column::UserId.eq(user.id))
        .exec(txn)
        .await?;
    // Agent credentials go by ON DELETE CASCADE
    user.clone().delete(txn).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use sea_orm::{ActiveModelTrait, ConnectionTrait, PaginatorTrait, Set};
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::{AdminPermission, RoleId};
    use warpgate_db_entities::{AgentCredential, Role, TicketRequest};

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
            assert!(
                left(&t.db, account.id).await == full(kind),
                "rows the account still has"
            );

            let mut events = vec![];
            let result = delete_account(
                &t.db,
                &account,
                kind,
                actor,
                None,
                async { Ok(()) },
                &mut |e| {
                    events.push(e);
                },
            )
            .await;
            assert!(result.is_ok(), "the deletion succeeds");

            let (started, deleted, _) = names(kind);
            assert!(
                kinds(&events) == vec![(started, None), (deleted, None)],
                "audit events, in order"
            );
            assert!(
                left(&t.db, account.id).await == [0, 0, 0, 0],
                "rows the account still has"
            );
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
            let result = delete_account(
                &t.db,
                &account,
                kind,
                actor,
                None,
                async { Ok(()) },
                &mut |e| {
                    events.push(e);
                },
            )
            .await;

            assert!(matches!(result, Err(WarpgateError::DatabaseError(_))));
            let (started, _, failed) = names(kind);
            let seen = kinds(&events);
            assert!(seen.len() == 2, "two events: started, failed");
            assert!(seen[0] == (started, None), "audit events, in order");
            assert!(seen[1].0 == failed, "audit events, in order");
            let reason = seen[1].1.clone().unwrap();
            assert!(
                reason.contains("forced failure"),
                "the reason holds the database error"
            );
            assert!(
                left(&t.db, account.id).await == full(kind),
                "rows the account still has"
            );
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
                None,
                async { Err(WarpgateError::InconsistentState("sessions".into())) },
                &mut |e| events.push(e),
            )
            .await;

            assert!(result.is_err());
            let (started, _, failed) = names(kind);
            assert!(
                kinds(&events)
                    == vec![
                        (started, None),
                        (failed, Some("Inconsistent state: sessions".into()))
                    ],
                "audit events, in order"
            );
            assert!(
                left(&t.db, account.id).await == full(kind),
                "rows the account still has"
            );
        }
    }

    /// The refusals come before the start: deleting one's own account or
    /// the last full administrator records nothing and changes nothing
    #[tokio::test]
    async fn a_refused_deletion_records_nothing() {
        let t = test_db().await;
        let me = user(&t.db, "me", false).await;
        let last = user(&t.db, "last", false).await;
        let everything = role(&t.db, "everything", &[]).await;
        assign(&t.db, last, everything).await;
        let find = |id| {
            let db = t.db.clone();
            async move {
                User::Entity::find_by_id(id)
                    .one(&db)
                    .await
                    .unwrap()
                    .unwrap()
            }
        };

        let mut events = vec![];
        let own = delete_account(
            &t.db,
            &find(me).await,
            AccountKind::Person,
            me,
            Some(me),
            async { Ok(()) },
            &mut |e| events.push(e),
        )
        .await;
        assert!(matches!(own, Err(WarpgateError::OwnAdminRightsRemoval)));
        let only_admin = delete_account(
            &t.db,
            &find(last).await,
            AccountKind::Person,
            me,
            Some(me),
            async { Ok(()) },
            &mut |e| events.push(e),
        )
        .await;
        assert!(matches!(
            only_admin,
            Err(WarpgateError::LastFullAdministrator)
        ));
        assert!(kinds(&events).is_empty());
        assert!(
            left(&t.db, last).await == [1, 0, 1, 0],
            "rows the account still has"
        );
    }

    /// The last full administrator refused at commit (another one lost the
    /// role between the early check and the transaction): started, then
    /// failed with the refusal, and the account and its roles stay
    #[tokio::test]
    async fn the_last_full_administrator_refused_at_commit_records_failed() {
        let t = test_db().await;
        let actor = user(&t.db, "admin", false).await;
        let last = user(&t.db, "last", false).await;
        let other = user(&t.db, "other", false).await;
        let everything = role(&t.db, "everything", &[]).await;
        assign(&t.db, last, everything).await;
        assign(&t.db, other, everything).await;
        let account = User::Entity::find_by_id(last)
            .one(&t.db)
            .await
            .unwrap()
            .unwrap();

        // Runs after the early check, before the transaction
        let other_loses_the_role = {
            let db = t.db.clone();
            async move {
                UserAdminRoleAssignment::Entity::delete_many()
                    .filter(UserAdminRoleAssignment::Column::UserId.eq(other))
                    .exec(&db)
                    .await?;
                Ok(())
            }
        };
        let mut events = vec![];
        let result = delete_account(
            &t.db,
            &account,
            AccountKind::Person,
            actor,
            None,
            other_loses_the_role,
            &mut |e| events.push(e),
        )
        .await;

        assert!(matches!(result, Err(WarpgateError::LastFullAdministrator)));
        assert!(
            kinds(&events)
                == vec![
                    ("UserDeletionStarted", None),
                    (
                        "UserDeletionFailed",
                        Some(WarpgateError::LastFullAdministrator.to_string())
                    )
                ],
            "audit events, in order"
        );
        assert!(
            left(&t.db, last).await == [1, 0, 1, 0],
            "rows the account still has"
        );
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
            let result = delete_account(
                &t.db,
                &account,
                kind,
                actor,
                None,
                async { Ok(()) },
                &mut |e| {
                    events.push(e);
                },
            )
            .await;

            assert!(matches!(result, Err(WarpgateError::DatabaseError(_))));
            let (started, _, failed) = names(kind);
            let seen = kinds(&events);
            assert!(seen.len() == 2, "two events: started, failed");
            assert!(seen[0] == (started, None), "audit events, in order");
            assert!(seen[1].0 == failed, "audit events, in order");
            let reason = seen[1].1.clone().unwrap();
            assert!(
                reason.contains("FOREIGN KEY constraint failed"),
                "the reason holds the foreign key error"
            );
            assert!(
                left(&t.db, account.id).await == full(kind),
                "rows the account still has"
            );
            assert!(
                TicketRequest::Entity::find_by_id(request)
                    .count(&t.db)
                    .await
                    .unwrap()
                    == 1,
                "the request is still there"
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
