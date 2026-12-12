//! Keeps the system administrable.
//!
//! - Nobody removes their own admin standing: deleting or disabling their own user, taking an
//!   admin role away from themself, deleting an admin role they hold, or editing such a role so
//!   that it grants less. Another administrator may do all of it.
//! - Whoever does it, an operation that would take away the last *full administrator* is
//!   refused, disabling one included. It runs in one write transaction that first locks every
//!   admin role row, so two administrators removing each other at the same moment are
//!   serialised and the second one sees the first one's change.
//!
//! A full administrator is a user that is not an agent, is not disabled, and whose admin roles
//! together grant every admin permission. Apart from a disabled account, whether the account
//! can currently log in (credentials, lockout, the authentication policy, its disabled entry
//! points) is not considered. The admin token is not a user and never counts. When there is no
//! full administrator to begin with, nothing is refused for this reason: the rule only stops
//! the count from dropping to zero.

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
    /// Users that may hold admin permissions (agents and disabled accounts never do).
    users: BTreeSet<UserId>,
    roles: HashMap<Uuid, AdminRoleConfig>,
    assignments: Vec<(UserId, Uuid)>,
}

impl AdminSnapshot {
    pub async fn load<C: ConnectionTrait>(db: &C) -> Result<Self, WarpgateError> {
        let users = User::Entity::find()
            .filter(User::Column::IsAgent.eq(false))
            .filter(User::Column::Disabled.eq(false))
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

    /// Rolls back every change made through [`Self::conn`].
    pub async fn rollback(self) -> Result<(), WarpgateError> {
        self.txn.rollback().await?;
        Ok(())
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
pub(crate) mod tests {
    use sea_orm::{ActiveModelTrait, Database, Iterable, ModelTrait, Set};
    use warpgate_common::AdminPermission;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    /// A file database: an in-memory one would be a separate database per pooled connection,
    /// and the concurrent test needs two connections on the same data.
    pub(crate) struct TestDb {
        pub(crate) db: DatabaseConnection,
        path: std::path::PathBuf,
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
            }
        }
    }

    pub(crate) async fn test_db() -> TestDb {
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

    pub(crate) async fn user(db: &DatabaseConnection, name: &str, is_agent: bool) -> UserId {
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
            disabled: Set(false),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    pub(crate) async fn role(
        db: &DatabaseConnection,
        name: &str,
        grant: &[AdminPermission],
    ) -> Uuid {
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
            gitops_manage: Set(has(AdminPermission::GitopsManage)),
            ssh_keys_create: Set(has(AdminPermission::SshKeysCreate)),
            ssh_keys_edit: Set(has(AdminPermission::SshKeysEdit)),
            ssh_keys_delete: Set(has(AdminPermission::SshKeysDelete)),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    pub(crate) async fn assign(db: &DatabaseConnection, user: UserId, role: Uuid) {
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
    async fn the_permissions_added_in_v0320_count_for_a_full_admin() {
        for missing in [
            AdminPermission::GitopsManage,
            AdminPermission::SshKeysCreate,
            AdminPermission::SshKeysEdit,
            AdminPermission::SshKeysDelete,
        ] {
            let t = test_db().await;
            let db = &t.db;
            let rest: Vec<AdminPermission> =
                AdminPermission::iter().filter(|p| *p != missing).collect();
            let almost = role(db, "almost", &rest).await;
            let admin = user(db, "admin", false).await;
            assign(db, admin, almost).await;
            let admins = AdminSnapshot::load(db).await.unwrap().full_admins();
            assert!(admins.is_empty(), "full without {missing:?}");
        }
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
    // Disabling a whole account (`account_disable`).

    async fn set_disabled(
        db: &DatabaseConnection,
        actor: Option<UserId>,
        user: UserId,
        disabled: bool,
    ) -> Result<bool, WarpgateError> {
        super::super::account_disable::set_account_disabled(db, actor, user, disabled).await
    }

    async fn is_disabled(db: &DatabaseConnection, user: UserId) -> bool {
        User::Entity::find_by_id(user)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .disabled
    }

    #[tokio::test]
    async fn a_disabled_account_is_no_full_admin() {
        let t = test_db().await;
        let db = &t.db;
        let full = role(db, "full", &[]).await;
        let a = user(db, "a", false).await;
        let b = user(db, "b", false).await;
        assign(db, a, full).await;
        assign(db, b, full).await;

        assert!(set_disabled(db, Some(a), b, true).await.unwrap());
        let admins = AdminSnapshot::load(db).await.unwrap().full_admins();
        assert_eq!(admins, [a].into_iter().collect());
        // So a is the last one now: removing a's role is refused
        assert!(matches!(
            revoke(db, a, full).await,
            Err(WarpgateError::LastFullAdministrator)
        ));

        assert!(set_disabled(db, Some(a), b, false).await.unwrap());
        let admins = AdminSnapshot::load(db).await.unwrap().full_admins();
        assert_eq!(admins, [a, b].into_iter().collect());
    }

    #[tokio::test]
    async fn nobody_disables_their_own_account() {
        let t = test_db().await;
        let db = &t.db;
        let full = role(db, "full", &[]).await;
        let me = user(db, "me", false).await;
        let other = user(db, "other", false).await;
        assign(db, me, full).await;
        assign(db, other, full).await;

        assert!(matches!(
            set_disabled(db, Some(me), me, true).await,
            Err(WarpgateError::InvalidRequest(_))
        ));
        assert!(!is_disabled(db, me).await);
        // Another administrator, or the admin token, may
        assert!(set_disabled(db, Some(other), me, true).await.unwrap());
        assert!(set_disabled(db, None, me, false).await.unwrap());
        assert!(set_disabled(db, None, me, true).await.unwrap());
        // Already so: nothing changes
        assert!(!set_disabled(db, None, me, true).await.unwrap());
    }

    #[tokio::test]
    async fn disabling_the_last_enabled_full_admin_is_refused() {
        let t = test_db().await;
        let db = &t.db;
        let full = role(db, "full", &[]).await;
        let a = user(db, "a", false).await;
        let b = user(db, "b", false).await;
        let plain = user(db, "plain", false).await;
        let agent = user(db, "agent", true).await;
        assign(db, a, full).await;
        assign(db, b, full).await;

        assert!(set_disabled(db, None, b, true).await.unwrap());
        assert!(matches!(
            set_disabled(db, None, a, true).await,
            Err(WarpgateError::LastFullAdministrator)
        ));
        assert!(!is_disabled(db, a).await, "rolled back");
        // Accounts that are no full administrators can still be disabled
        assert!(set_disabled(db, None, plain, true).await.unwrap());
        assert!(set_disabled(db, None, agent, true).await.unwrap());
    }

    /// Nothing about the account changes but the flag: its roles (a
    /// time-limited one keeps its end, so its expiry runs on), admin roles,
    /// credentials, API tokens and per-entry settings stay as they were.
    #[tokio::test]
    async fn disabling_and_enabling_change_nothing_else() {
        use time::{Duration, OffsetDateTime};
        use warpgate_common::RoleId;
        use warpgate_db_entities::{ApiToken, PasswordCredential, Role, UserRoleAssignment};

        let t = test_db().await;
        let db = &t.db;
        let full = role(db, "full", &[]).await;
        let other = user(db, "other", false).await;
        assign(db, other, full).await;
        let alice = user(db, "alice", false).await;
        assign(db, alice, full).await;
        let mut model: User::ActiveModel = User::Entity::find_by_id(alice)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .into();
        model.credential_policy = Set(serde_json::json!({"disabled": ["ssh"]}));
        model.update(db).await.unwrap();
        let role_id = RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(role_id),
            name: Set("ops".into()),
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
        let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
        UserRoleAssignment::ActiveModel {
            user_id: Set(alice),
            role_id: Set(role_id),
            granted_at: Set(Some(now)),
            expires_at: Set(Some(now + Duration::hours(1))),
            revoked_at: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(alice),
            argon_hash: Set("hash".into()),
        }
        .insert(db)
        .await
        .unwrap();
        ApiToken::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(alice),
            label: Set("ci".into()),
            secret_hash: Set("secret-hash".into()),
            created: Set(now),
            expiry: Set(now + Duration::days(1)),
        }
        .insert(db)
        .await
        .unwrap();

        let snapshot = || async {
            let mut user = User::Entity::find_by_id(alice)
                .one(db)
                .await
                .unwrap()
                .unwrap();
            let disabled = user.disabled;
            user.disabled = false;
            (
                disabled,
                user,
                UserRoleAssignment::Entity::find()
                    .filter(UserRoleAssignment::Column::UserId.eq(alice))
                    .all(db)
                    .await
                    .unwrap(),
                UserAdminRoleAssignment::Entity::find()
                    .filter(UserAdminRoleAssignment::Column::UserId.eq(alice))
                    .all(db)
                    .await
                    .unwrap(),
                PasswordCredential::Entity::find()
                    .filter(PasswordCredential::Column::UserId.eq(alice))
                    .all(db)
                    .await
                    .unwrap(),
                ApiToken::Entity::find()
                    .filter(ApiToken::Column::UserId.eq(alice))
                    .all(db)
                    .await
                    .unwrap(),
            )
        };
        let before = snapshot().await;
        assert!(!before.0);

        assert!(set_disabled(db, Some(other), alice, true).await.unwrap());
        let disabled = snapshot().await;
        assert!(disabled.0);
        assert_eq!(disabled.1, before.1);
        assert_eq!(disabled.2, before.2);
        assert_eq!(disabled.3, before.3);
        assert_eq!(disabled.4, before.4);
        assert_eq!(disabled.5, before.5);

        assert!(set_disabled(db, Some(other), alice, false).await.unwrap());
        assert_eq!(snapshot().await, before);
    }
}
