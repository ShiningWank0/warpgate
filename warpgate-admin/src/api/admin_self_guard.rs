//! Keeps the system administrable.
//!
//! - Nobody removes their own admin standing: deleting their own user, taking an admin role
//!   away from themself, deleting an admin role they hold, or editing such a role so that it
//!   grants less. Another administrator may do all of it.
//! - Whoever does it, an operation that would take away the last *full administrator* is
//!   refused. It runs in one write transaction that first locks every admin role row, so two
//!   administrators removing each other at the same moment are serialised and the second one
//!   sees the first one's change.
//!
//! A full administrator is a user that is not an agent and whose admin roles together grant
//! every admin permission. Whether the account can currently log in (credentials, lockout,
//! the authentication policy) is not considered. The admin token is not a user and never
//! counts. When there is no full administrator to begin with, nothing is refused for this
//! reason: the rule only stops the count from dropping to zero.

use std::collections::{BTreeSet, HashMap};

use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    QueryFilter, QuerySelect,
};
use uuid::Uuid;
use warpgate_common::{AdminPermissionSet, AdminRole as AdminRoleConfig, UserId, WarpgateError};
use warpgate_db_entities::{AdminRole, User, UserAdminRoleAssignment, begin_write};

use super::AdminContext;

/// The user behind the request, if it is one (the admin token is not a user).
pub fn acting_user(admin: &AdminContext) -> Option<UserId> {
    admin.auth.as_full_user().map(|user| user.user_id())
}

/// Refuses deleting one's own user or taking an admin role away from oneself.
pub fn refuse_own_user(actor: Option<UserId>, target: UserId) -> Result<(), WarpgateError> {
    if actor == Some(target) {
        return Err(WarpgateError::OwnAdminRightsRemoval);
    }
    Ok(())
}

/// Refuses deleting an admin role the actor holds (`new_permissions` is `None`) or changing it
/// so that it no longer grants everything it grants now.
pub async fn refuse_own_role_shrink<C: ConnectionTrait>(
    db: &C,
    actor: Option<UserId>,
    role: &AdminRole::Model,
    new_permissions: Option<AdminPermissionSet>,
) -> Result<(), WarpgateError> {
    let Some(actor) = actor else {
        return Ok(());
    };
    let held = UserAdminRoleAssignment::Entity::find()
        .filter(UserAdminRoleAssignment::Column::UserId.eq(actor))
        .filter(UserAdminRoleAssignment::Column::AdminRoleId.eq(role.id))
        .one(db)
        .await?
        .is_some();
    if !held {
        return Ok(());
    }
    let shrinks = match new_permissions {
        None => true,
        Some(new) => !new.is_superset_of(role_permissions(role)),
    };
    if shrinks {
        return Err(WarpgateError::OwnAdminRightsRemoval);
    }
    Ok(())
}

fn role_permissions(role: &AdminRole::Model) -> AdminPermissionSet {
    AdminPermissionSet::from_roles([role.clone().into()])
}

/// Who holds which admin permissions, as far as "is there a full administrator" needs it.
#[derive(Debug, Clone, Default)]
pub struct AdminSnapshot {
    /// Users that may hold admin permissions (agents never do).
    users: BTreeSet<UserId>,
    roles: HashMap<Uuid, AdminRoleConfig>,
    assignments: Vec<(UserId, Uuid)>,
}

impl AdminSnapshot {
    pub async fn load<C: ConnectionTrait>(db: &C) -> Result<Self, WarpgateError> {
        let users = User::Entity::find()
            .filter(User::Column::IsAgent.eq(false))
            .all(db)
            .await?
            .into_iter()
            .map(|user| user.id)
            .collect();
        let roles = AdminRole::Entity::find()
            .all(db)
            .await?
            .into_iter()
            .map(|role| (role.id, role.into()))
            .collect();
        let assignments = UserAdminRoleAssignment::Entity::find()
            .all(db)
            .await?
            .into_iter()
            .map(|assignment| (assignment.user_id, assignment.admin_role_id))
            .collect();
        Ok(Self {
            users,
            roles,
            assignments,
        })
    }

    /// Users whose admin roles together grant every permission.
    pub fn full_admins(&self) -> BTreeSet<UserId> {
        let mut held: HashMap<UserId, Vec<AdminRoleConfig>> = HashMap::new();
        for (user, role) in &self.assignments {
            if !self.users.contains(user) {
                continue;
            }
            if let Some(role) = self.roles.get(role) {
                held.entry(*user).or_default().push(role.clone());
            }
        }
        let all = AdminPermissionSet::all();
        held.into_iter()
            .filter(|(_, roles)| AdminPermissionSet::from_roles(roles.iter().cloned()) == all)
            .map(|(user, _)| user)
            .collect()
    }

    /// This snapshot with `user` gone.
    pub fn without_user(&self, user: UserId) -> Self {
        let mut next = self.clone();
        next.users.remove(&user);
        next.assignments.retain(|(holder, _)| *holder != user);
        next
    }
}

/// The last full administrator would be gone.
pub const fn removes_last_full_admin(before: &BTreeSet<UserId>, after: &BTreeSet<UserId>) -> bool {
    !before.is_empty() && after.is_empty()
}

/// A write transaction for an operation that may take admin permissions away. Begin it before
/// the change, make the change through [`Self::conn`], and [`Self::finish`] it.
pub struct AdminRemovalTxn {
    txn: DatabaseTransaction,
    before: BTreeSet<UserId>,
}

impl AdminRemovalTxn {
    pub async fn begin(db: &DatabaseConnection) -> Result<Self, WarpgateError> {
        let txn = begin_write(db).await?;
        // First statement of the transaction, so that on MySQL the snapshot of later reads is
        // taken after the lock is held. SQLite's write transaction already excludes others.
        AdminRole::Entity::find().lock_exclusive().all(&txn).await?;
        let before = AdminSnapshot::load(&txn).await?.full_admins();
        Ok(Self { txn, before })
    }

    pub const fn conn(&self) -> &DatabaseTransaction {
        &self.txn
    }

    /// Commits, or rolls back and refuses if no full administrator would remain.
    pub async fn finish(self) -> Result<(), WarpgateError> {
        let after = AdminSnapshot::load(&self.txn).await?.full_admins();
        if removes_last_full_admin(&self.before, &after) {
            self.txn.rollback().await?;
            return Err(WarpgateError::LastFullAdministrator);
        }
        self.txn.commit().await?;
        Ok(())
    }
}

/// A quick check before an operation with side effects outside the database (closing the
/// sessions of a user about to be deleted). [`AdminRemovalTxn`] still decides.
pub async fn deleting_user_removes_last_full_admin(
    db: &DatabaseConnection,
    user: UserId,
) -> Result<bool, WarpgateError> {
    let snapshot = AdminSnapshot::load(db).await?;
    Ok(removes_last_full_admin(
        &snapshot.full_admins(),
        &snapshot.without_user(user).full_admins(),
    ))
}

#[cfg(test)]
mod tests {
    use sea_orm::{ActiveModelTrait, Database, Iterable, ModelTrait, Set};
    use warpgate_common::AdminPermission;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    /// A file database: an in-memory one would be a separate database per pooled connection,
    /// and the concurrent test needs two connections on the same data.
    struct TestDb {
        db: DatabaseConnection,
        path: std::path::PathBuf,
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
            }
        }
    }

    async fn test_db() -> TestDb {
        set_config_migration_values(ConfigMigrationValues::default());
        let path = std::env::temp_dir().join(format!("wg-admin-guard-{}.sqlite3", Uuid::new_v4()));
        let db = Database::connect(format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .unwrap();
        migrate_database(&db).await.unwrap();
        // The migrations create the built-in role; start from no roles at all.
        AdminRole::Entity::delete_many().exec(&db).await.unwrap();
        TestDb { db, path }
    }

    async fn user(db: &DatabaseConnection, name: &str, is_agent: bool) -> UserId {
        let id = UserId(Uuid::new_v4());
        User::ActiveModel {
            id: Set(id),
            username: Set(name.into()),
            credential_policy: Set(serde_json::Value::Null),
            description: Set(String::new()),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            provider: Set(None),
            is_agent: Set(is_agent),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn role(db: &DatabaseConnection, name: &str, grant: &[AdminPermission]) -> Uuid {
        let all = grant.is_empty();
        let has = |p: AdminPermission| all || grant.contains(&p);
        let id = Uuid::new_v4();
        AdminRole::ActiveModel {
            id: Set(id),
            name: Set(name.into()),
            description: Set(String::new()),
            builtin: Set(false),
            targets_create: Set(has(AdminPermission::TargetsCreate)),
            targets_edit: Set(has(AdminPermission::TargetsEdit)),
            targets_delete: Set(has(AdminPermission::TargetsDelete)),
            users_create: Set(has(AdminPermission::UsersCreate)),
            users_edit: Set(has(AdminPermission::UsersEdit)),
            users_delete: Set(has(AdminPermission::UsersDelete)),
            access_roles_create: Set(has(AdminPermission::AccessRolesCreate)),
            access_roles_edit: Set(has(AdminPermission::AccessRolesEdit)),
            access_roles_delete: Set(has(AdminPermission::AccessRolesDelete)),
            access_roles_assign: Set(has(AdminPermission::AccessRolesAssign)),
            sessions_view: Set(has(AdminPermission::SessionsView)),
            sessions_terminate: Set(has(AdminPermission::SessionsTerminate)),
            approve_sessions: Set(has(AdminPermission::ApproveSessions)),
            recordings_view: Set(has(AdminPermission::RecordingsView)),
            tickets_create: Set(has(AdminPermission::TicketsCreate)),
            tickets_delete: Set(has(AdminPermission::TicketsDelete)),
            config_edit: Set(has(AdminPermission::ConfigEdit)),
            admin_roles_manage: Set(has(AdminPermission::AdminRolesManage)),
            ticket_requests_manage: Set(has(AdminPermission::TicketRequestsManage)),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn assign(db: &DatabaseConnection, user: UserId, role: Uuid) {
        UserAdminRoleAssignment::ActiveModel {
            user_id: Set(user),
            admin_role_id: Set(role),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn revoke(
        db: &DatabaseConnection,
        user: UserId,
        role: Uuid,
    ) -> Result<(), WarpgateError> {
        let guard = AdminRemovalTxn::begin(db).await?;
        UserAdminRoleAssignment::Entity::delete_many()
            .filter(UserAdminRoleAssignment::Column::UserId.eq(user))
            .filter(UserAdminRoleAssignment::Column::AdminRoleId.eq(role))
            .exec(guard.conn())
            .await?;
        guard.finish().await
    }

    #[test]
    fn own_user_is_refused_and_others_are_not() {
        let me = UserId(Uuid::new_v4());
        let other = UserId(Uuid::new_v4());
        assert!(matches!(
            refuse_own_user(Some(me), me),
            Err(WarpgateError::OwnAdminRightsRemoval)
        ));
        assert!(refuse_own_user(Some(me), other).is_ok());
        assert!(
            refuse_own_user(None, me).is_ok(),
            "the admin token is nobody"
        );
    }

    #[test]
    fn only_the_drop_to_zero_counts() {
        let a = UserId(Uuid::new_v4());
        let b = UserId(Uuid::new_v4());
        let set = |ids: &[UserId]| ids.iter().copied().collect::<BTreeSet<_>>();
        assert!(removes_last_full_admin(&set(&[a]), &set(&[])));
        assert!(!removes_last_full_admin(&set(&[a, b]), &set(&[b])));
        assert!(!removes_last_full_admin(&set(&[]), &set(&[])));
    }

    #[tokio::test]
    async fn full_admin_needs_every_permission_and_no_agent_counts() {
        let t = test_db().await;
        let db = &t.db;
        let full = role(db, "full", &[]).await;
        let half = role(db, "half", &[AdminPermission::UsersEdit]).await;
        let rest: Vec<AdminPermission> = AdminPermission::iter()
            .filter(|p| *p != AdminPermission::UsersEdit)
            .collect();
        let other_half = role(db, "other-half", &rest).await;

        let a = user(db, "a", false).await;
        let b = user(db, "b", false).await;
        let c = user(db, "c", false).await;
        let agent = user(db, "agent", true).await;
        assign(db, a, full).await;
        assign(db, b, half).await;
        assign(db, c, half).await;
        assign(db, c, other_half).await;
        assign(db, agent, full).await;

        let admins = AdminSnapshot::load(db).await.unwrap().full_admins();
        assert_eq!(admins, [a, c].into_iter().collect());
    }

    #[tokio::test]
    async fn own_role_may_grow_but_not_shrink_or_go() {
        let t = test_db().await;
        let db = &t.db;
        let partial = role(db, "partial", &[AdminPermission::UsersEdit]).await;
        let me = user(db, "me", false).await;
        let other = user(db, "other", false).await;
        assign(db, me, partial).await;
        let model = AdminRole::Entity::find_by_id(partial)
            .one(db)
            .await
            .unwrap()
            .unwrap();
        let current = role_permissions(&model);

        let refused =
            |r: Result<(), WarpgateError>| matches!(r, Err(WarpgateError::OwnAdminRightsRemoval));
        assert!(refused(
            refuse_own_role_shrink(db, Some(me), &model, None).await
        ));
        assert!(refused(
            refuse_own_role_shrink(db, Some(me), &model, Some(AdminPermissionSet::none())).await
        ));
        assert!(
            refuse_own_role_shrink(db, Some(me), &model, Some(current))
                .await
                .is_ok()
        );
        assert!(
            refuse_own_role_shrink(db, Some(me), &model, Some(AdminPermissionSet::all()))
                .await
                .is_ok()
        );
        // Someone who does not hold it, and the admin token
        assert!(
            refuse_own_role_shrink(db, Some(other), &model, None)
                .await
                .is_ok()
        );
        assert!(refuse_own_role_shrink(db, None, &model, None).await.is_ok());
    }

    #[tokio::test]
    async fn the_last_full_admin_stays_and_the_change_is_rolled_back() {
        let t = test_db().await;
        let db = &t.db;
        let full = role(db, "full", &[]).await;
        let a = user(db, "a", false).await;
        let b = user(db, "b", false).await;
        assign(db, a, full).await;
        assign(db, b, full).await;

        revoke(db, b, full).await.unwrap();
        assert!(matches!(
            revoke(db, a, full).await,
            Err(WarpgateError::LastFullAdministrator)
        ));
        let admins = AdminSnapshot::load(db).await.unwrap().full_admins();
        assert_eq!(admins, [a].into_iter().collect(), "rolled back");

        // Deleting the user and shrinking the role go the same way. (A role that is still
        // assigned cannot be deleted at all: the assignments reference it.)
        assert!(deleting_user_removes_last_full_admin(db, a).await.unwrap());
        assert!(!deleting_user_removes_last_full_admin(db, b).await.unwrap());

        let guard = AdminRemovalTxn::begin(db).await.unwrap();
        let model = AdminRole::Entity::find_by_id(full)
            .one(guard.conn())
            .await
            .unwrap()
            .unwrap();
        let mut shrunk: AdminRole::ActiveModel = model.into();
        shrunk.config_edit = Set(false);
        shrunk.update(guard.conn()).await.unwrap();
        assert!(matches!(
            guard.finish().await,
            Err(WarpgateError::LastFullAdministrator)
        ));

        let guard = AdminRemovalTxn::begin(db).await.unwrap();
        let model = User::Entity::find_by_id(a)
            .one(guard.conn())
            .await
            .unwrap()
            .unwrap();
        UserAdminRoleAssignment::Entity::delete_many()
            .filter(UserAdminRoleAssignment::Column::UserId.eq(a))
            .exec(guard.conn())
            .await
            .unwrap();
        model.delete(guard.conn()).await.unwrap();
        assert!(matches!(
            guard.finish().await,
            Err(WarpgateError::LastFullAdministrator)
        ));
        assert!(User::Entity::find_by_id(a).one(db).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn without_a_full_admin_to_begin_with_nothing_is_refused() {
        let t = test_db().await;
        let db = &t.db;
        let partial = role(db, "partial", &[AdminPermission::UsersEdit]).await;
        let a = user(db, "a", false).await;
        assign(db, a, partial).await;
        revoke(db, a, partial).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_admins_removing_each_other_at_once_leave_one() {
        for _ in 0..10 {
            let t = test_db().await;
            let db = &t.db;
            let full = role(db, "full", &[]).await;
            let a = user(db, "a", false).await;
            let b = user(db, "b", false).await;
            assign(db, a, full).await;
            assign(db, b, full).await;

            let (first, second) = tokio::join!(
                tokio::spawn({
                    let db = db.clone();
                    async move { revoke(&db, a, full).await }
                }),
                tokio::spawn({
                    let db = db.clone();
                    async move { revoke(&db, b, full).await }
                }),
            );
            let results = [first.unwrap(), second.unwrap()];
            assert_eq!(
                results.iter().filter(|r| r.is_ok()).count(),
                1,
                "{results:?}"
            );
            assert!(
                results
                    .iter()
                    .any(|r| matches!(r, Err(WarpgateError::LastFullAdministrator)))
            );
            assert_eq!(
                AdminSnapshot::load(db).await.unwrap().full_admins().len(),
                1
            );
        }
    }
}
