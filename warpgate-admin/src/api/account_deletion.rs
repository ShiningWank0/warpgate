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
//! In the same transaction, before the account row: the account's ticket
//! requests (with the records of what their approvals granted) and its
//! tickets. A session record admitted by one of those tickets keeps the
//! session but no longer says which ticket admitted it (the schema's
//! `ON DELETE SET NULL`). Rows that only name a request by its id (Discord
//! thread comments, agent reports, chat posts) stay, as after the retention
//! cleanup of old requests. The account's agent credentials, links and other
//! rows that reference it with `ON DELETE CASCADE` go with the account row.

use std::future::Future;

use sea_orm::sea_query::{Expr, Query};
use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, ModelTrait, QueryFilter,
};
use tracing::warn;
use uuid::Uuid;
use warpgate_common::{UserId, WarpgateError};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{
    RoleRequestGrant, Ticket, TicketRequest, User, UserAdminRoleAssignment, UserRoleAssignment,
};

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
    let own_requests = Query::select()
        .column(TicketRequest::Column::Id)
        .from(TicketRequest::Entity)
        .and_where(TicketRequest::Column::UserId.eq(user.id))
        .to_owned();
    let own_tickets = Query::select()
        .column(Ticket::Column::Id)
        .from(Ticket::Entity)
        .and_where(Ticket::Column::UserId.eq(user.id))
        .to_owned();
    // What the approvals of the account's requests granted: the state of
    // requests that will no longer exist
    RoleRequestGrant::Entity::delete_many()
        .filter(RoleRequestGrant::Column::RequestId.in_subquery(own_requests))
        .exec(txn)
        .await?;
    // `ticket_requests.ticket_id` has no delete action: another account's
    // request naming one of these tickets (not expected, a ticket goes to its
    // requester) lets go of it rather than make the deletion fail
    TicketRequest::Entity::update_many()
        .col_expr(
            TicketRequest::Column::TicketId,
            Expr::value(Option::<Uuid>::None),
        )
        .filter(TicketRequest::Column::TicketId.in_subquery(own_tickets))
        .filter(TicketRequest::Column::UserId.ne(user.id))
        .exec(txn)
        .await?;
    TicketRequest::Entity::delete_many()
        .filter(TicketRequest::Column::UserId.eq(user.id))
        .exec(txn)
        .await?;
    // Session records admitted by them keep the session, not the ticket
    // (ON DELETE SET NULL)
    Ticket::Entity::delete_many()
        .filter(Ticket::Column::UserId.eq(user.id))
        .exec(txn)
        .await?;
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
    use warpgate_common::{AdminPermission, RoleId, TargetId, TargetSessionId, UserSessionId};
    use warpgate_db_entities::{
        AgentCredential, AgentReport, DiscordComment, Role, Target, TargetSession, UserSession,
    };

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
            delete_account(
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
                None,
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
        assert_eq!(left(&t.db, last).await, [1, 0, 1, 0]);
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

    /// What an account filed and was given, and what refers to it: a
    /// pending request, a decided request with a ticket (its approval's
    /// grant record and a session admitted by the ticket), an old ticket, a
    /// Discord thread comment on the pending request, for an agent a report
    /// naming it. `other` has a request, ticket and grant of its own, and a
    /// request naming the account's old ticket.
    struct History {
        pending: Uuid,
        decided: Uuid,
        ticket: Uuid,
        old_ticket: Uuid,
        session: TargetSessionId,
        comment: Uuid,
        report: Option<Uuid>,
        other_request: Uuid,
        other_ticket: Uuid,
        other_naming_old_ticket: Uuid,
    }

    async fn ticket_request(
        db: &DatabaseConnection,
        user_id: UserId,
        status: TicketRequest::TicketRequestStatus,
        ticket_id: Option<Uuid>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        TicketRequest::ActiveModel {
            id: Set(id),
            user_id: Set(user_id),
            target_id: Set(None),
            role_id: Set(None),
            requested_duration_seconds: Set(Some(600)),
            permanent: Set(false),
            description: Set("check disk".into()),
            status: Set(status),
            resolved_by_user_id: Set(None),
            ticket_id: Set(ticket_id),
            created: Set(OffsetDateTime::now_utc()),
            resolved_at: Set(None),
            deny_reason: Set(None),
            denied_via: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn ticket(db: &DatabaseConnection, user_id: UserId, target_id: TargetId) -> Uuid {
        let id = Uuid::new_v4();
        Ticket::ActiveModel {
            id: Set(id),
            secret_hash: Set(format!("hash-{id}")),
            user_id: Set(user_id),
            description: Set(String::new()),
            target_id: Set(target_id),
            uses_left: Set(None),
            origin: Set(Ticket::TicketOrigin::AdminApproved),
            expiry: Set(None),
            created: Set(OffsetDateTime::now_utc()),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn grant(db: &DatabaseConnection, request_id: Uuid, user_id: UserId) {
        let role_id = RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(role_id),
            name: Set(format!("granted-{request_id}")),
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
        let now = OffsetDateTime::now_utc();
        RoleRequestGrant::ActiveModel {
            request_id: Set(request_id),
            user_id: Set(user_id),
            role_id: Set(role_id),
            granted_at: Set(now),
            ends_at: Set(now + time::Duration::hours(1)),
            changed: Set(true),
            assigned_standing: Set(false),
            assigned_until: Set(None),
            cancelled_at: Set(None),
            cancelled_by_user_id: Set(None),
            role_kept: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn history(db: &DatabaseConnection, account: &User::Model, other: UserId) -> History {
        use warpgate_db_entities::Target::TargetKind;
        let target_id = TargetId(Uuid::new_v4());
        Target::ActiveModel {
            id: Set(target_id),
            name: Set(format!("target-{target_id}")),
            description: Set(String::new()),
            kind: Set(TargetKind::Ssh),
            options: Set(serde_json::Value::Null),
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

        use TicketRequest::TicketRequestStatus::{Approved, Pending};
        let pending = ticket_request(db, account.id, Pending, None).await;
        let ticket = ticket(db, account.id, target_id).await;
        let decided = ticket_request(db, account.id, Approved, Some(ticket)).await;
        grant(db, decided, account.id).await;
        let old_ticket = self::ticket(db, account.id, target_id).await;

        let user_session = UserSessionId(Uuid::new_v4());
        UserSession::ActiveModel {
            id: Set(user_session),
            username: Set(Some(account.username.clone())),
            user_id: Set(Some(account.id)),
            remote_address: Set(String::new()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(Some(OffsetDateTime::now_utc())),
            protocol: Set("SSH".into()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        let session = TargetSessionId(Uuid::new_v4());
        TargetSession::ActiveModel {
            id: Set(session),
            user_session_id: Set(user_session),
            target_snapshot: Set("{}".into()),
            target_id: Set(target_id),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(Some(OffsetDateTime::now_utc())),
            ticket_id: Set(Some(ticket)),
            node_id: Set(None),
        }
        .insert(db)
        .await
        .unwrap();

        let comment = Uuid::new_v4();
        DiscordComment::ActiveModel {
            id: Set(comment),
            discord_message_id: Set("1".into()),
            thread_id: Set("2".into()),
            kind: Set("ticket_request".into()),
            ref_id: Set(pending.to_string()),
            author_discord_id: Set("3".into()),
            author_user_id: Set(None),
            content: Set("looks fine".into()),
            created: Set(OffsetDateTime::now_utc()),
        }
        .insert(db)
        .await
        .unwrap();
        let report = if account.is_agent {
            let id = Uuid::new_v4();
            AgentReport::ActiveModel {
                id: Set(id),
                agent_id: Set(Some(account.id)),
                agent_username: Set(account.username.clone()),
                credential_id: Set(None),
                kind: Set("work_log".into()),
                severity: Set("info".into()),
                title: Set("disk checked".into()),
                target_id: Set(None),
                target_name: Set(None),
                ticket_request_id: Set(Some(pending)),
                user_session_id: Set(None),
                body: Set(String::new()),
                created: Set(OffsetDateTime::now_utc()),
            }
            .insert(db)
            .await
            .unwrap();
            Some(id)
        } else {
            None
        };

        let other_ticket = self::ticket(db, other, target_id).await;
        let other_request = ticket_request(db, other, Approved, Some(other_ticket)).await;
        grant(db, other_request, other).await;
        let other_naming_old_ticket = ticket_request(db, other, Approved, Some(old_ticket)).await;
        History {
            pending,
            decided,
            ticket,
            old_ticket,
            session,
            comment,
            report,
            other_request,
            other_ticket,
            other_naming_old_ticket,
        }
    }

    /// The account's requests, tickets and grant records still stored
    async fn requests_and_tickets(db: &DatabaseConnection, id: UserId) -> [u64; 3] {
        [
            TicketRequest::Entity::find()
                .filter(TicketRequest::Column::UserId.eq(id))
                .count(db)
                .await
                .unwrap(),
            Ticket::Entity::find()
                .filter(Ticket::Column::UserId.eq(id))
                .count(db)
                .await
                .unwrap(),
            RoleRequestGrant::Entity::find()
                .filter(RoleRequestGrant::Column::UserId.eq(id))
                .count(db)
                .await
                .unwrap(),
        ]
    }

    async fn session_ticket(db: &DatabaseConnection, id: TargetSessionId) -> Option<Uuid> {
        TargetSession::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .ticket_id
    }

    async fn request_ticket(db: &DatabaseConnection, id: Uuid) -> Option<Uuid> {
        TicketRequest::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .ticket_id
    }

    /// The other account's request, ticket and grant are untouched
    async fn others_untouched(db: &DatabaseConnection, other: UserId, h: &History) {
        assert_eq!(requests_and_tickets(db, other).await, [2, 1, 1]);
        assert_eq!(
            request_ticket(db, h.other_request).await,
            Some(h.other_ticket)
        );
    }

    /// The account's requests (pending and decided), its tickets and the
    /// grant record of its approval go with it, in the same transaction:
    /// started, then deleted. A session the ticket admitted stays without
    /// the ticket; the Discord comment and the agent's report stay, naming
    /// the request by its id. Another account's rows are untouched, and its
    /// request naming the account's old ticket lets go of it.
    #[tokio::test]
    async fn an_accounts_requests_and_tickets_go_with_it() {
        for (kind, name) in KINDS {
            let t = test_db().await;
            let actor = user(&t.db, "admin", false).await;
            let other = user(&t.db, "bob", false).await;
            let account = account(&t.db, name, kind).await;
            let h = history(&t.db, &account, other).await;
            assert_eq!(requests_and_tickets(&t.db, account.id).await, [2, 2, 1]);

            let mut events = vec![];
            delete_account(
                &t.db,
                &account,
                kind,
                actor,
                None,
                async { Ok(()) },
                &mut |e| events.push(e),
            )
            .await
            .unwrap();

            let (started, deleted, _) = names(kind);
            assert_eq!(kinds(&events), vec![(started, None), (deleted, None)]);
            assert_eq!(left(&t.db, account.id).await, [0, 0, 0, 0]);
            assert_eq!(requests_and_tickets(&t.db, account.id).await, [0, 0, 0]);
            for id in [h.pending, h.decided] {
                assert_eq!(
                    TicketRequest::Entity::find_by_id(id)
                        .count(&t.db)
                        .await
                        .unwrap(),
                    0
                );
            }
            for id in [h.ticket, h.old_ticket] {
                assert_eq!(
                    Ticket::Entity::find_by_id(id).count(&t.db).await.unwrap(),
                    0
                );
            }
            assert_eq!(session_ticket(&t.db, h.session).await, None);
            let comment = DiscordComment::Entity::find_by_id(h.comment)
                .one(&t.db)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(comment.ref_id, h.pending.to_string());
            if let Some(report) = h.report {
                let report = AgentReport::Entity::find_by_id(report)
                    .one(&t.db)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(report.agent_id, None);
                assert_eq!(report.agent_username, name);
                assert_eq!(report.ticket_request_id, Some(h.pending));
            }
            others_untouched(&t.db, other, &h).await;
            assert_eq!(request_ticket(&t.db, h.other_naming_old_ticket).await, None);
        }
    }

    /// A statement failing after the requests and tickets are deleted (the
    /// account row cannot be deleted) rolls them back with everything else:
    /// started, then failed, and every row is as it was
    #[tokio::test]
    async fn a_failure_after_the_requests_are_deleted_keeps_them() {
        for (kind, name) in KINDS {
            let t = test_db().await;
            let actor = user(&t.db, "admin", false).await;
            let other = user(&t.db, "bob", false).await;
            let account = account(&t.db, name, kind).await;
            let h = history(&t.db, &account, other).await;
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
                &mut |e| events.push(e),
            )
            .await;

            assert!(matches!(result, Err(WarpgateError::DatabaseError(_))));
            let (started, _, failed) = names(kind);
            let seen = kinds(&events);
            assert_eq!(seen.len(), 2, "{seen:?}");
            assert_eq!(seen[0], (started, None));
            assert_eq!(seen[1].0, failed);
            assert_eq!(left(&t.db, account.id).await, full(kind));
            assert_eq!(requests_and_tickets(&t.db, account.id).await, [2, 2, 1]);
            assert_eq!(request_ticket(&t.db, h.decided).await, Some(h.ticket));
            assert_eq!(session_ticket(&t.db, h.session).await, Some(h.ticket));
            others_untouched(&t.db, other, &h).await;
            assert_eq!(
                request_ticket(&t.db, h.other_naming_old_ticket).await,
                Some(h.old_ticket)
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

    /// The foreign keys that point at `tickets` and `ticket_requests` on the
    /// migrated SQLite schema, which the deletion's order relies on: a
    /// request naming a ticket has no delete action (so requests go first,
    /// and another account's request lets go of the ticket), a session
    /// admitted by a ticket keeps the session (SET NULL)
    #[tokio::test]
    async fn foreign_keys_to_tickets_and_requests() {
        let t = test_db().await;
        let rows =
            t.db.query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Sqlite,
                "SELECT m.name, p.\"from\", p.\"table\", p.on_delete FROM sqlite_master m \
                 JOIN pragma_foreign_key_list(m.name) p \
                 WHERE m.type = 'table' AND p.\"table\" IN ('tickets', 'ticket_requests') \
                 ORDER BY m.name, p.\"from\"",
            ))
            .await
            .unwrap();
        let keys: Vec<[String; 4]> = rows
            .iter()
            .map(|r| {
                [
                    r.try_get_by_index(0).unwrap(),
                    r.try_get_by_index(1).unwrap(),
                    r.try_get_by_index(2).unwrap(),
                    r.try_get_by_index(3).unwrap(),
                ]
            })
            .collect();
        for key in &keys {
            println!("{}.{} -> {} ON DELETE {}", key[0], key[1], key[2], key[3]);
        }
        let key = |a: &str, b: &str, c: &str, d: &str| [a.into(), b.into(), c.into(), d.into()];
        assert!(keys.contains(&key("ticket_requests", "ticket_id", "tickets", "NO ACTION")));
        assert!(keys.contains(&key("target_sessions", "ticket_id", "tickets", "SET NULL")));
        // Besides those, only the request notifications (ON DELETE CASCADE)
        // of the removed environment webhooks, while that table exists
        assert!(
            keys.iter()
                .all(|k| k[0] != "ticket_request_notifications" || k[3] == "CASCADE")
        );
        assert!(keys.len() <= 3);
    }
}
