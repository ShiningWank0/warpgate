use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, IntoActiveModel};
use serde_json::json;
use warpgate_db_entities::{TargetRoleAssignment, User, UserRoleAssignment};

use super::*;
use crate::DatabaseConfigProvider;
use crate::resources::roles::{self, RoleDataRequest};
use crate::resources::tests::{db, target};
use crate::resources::{Actor, targets};

async fn requester(db: &DatabaseConnection, username: &str) -> UserId {
    let id = UserId(Uuid::new_v4());
    User::ActiveModel {
        id: Set(id),
        username: Set(username.into()),
        description: Set(String::new()),
        credential_policy: Set(json!({})),
        rate_limit_bytes_per_second: Set(None),
        ldap_server_id: Set(None),
        ldap_object_uuid: Set(None),
        allowed_ip_ranges: Set(serde_json::Value::Null),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap();
    id
}

async fn request(
    db: &DatabaseConnection,
    user_id: UserId,
    target_id: TargetId,
    status: TicketRequestStatus,
    permanent: bool,
) -> Uuid {
    let id = Uuid::new_v4();
    TicketRequest::ActiveModel {
        id: Set(id),
        user_id: Set(user_id),
        target_id: Set(target_id),
        requested_duration_seconds: Set(Some(300)),
        permanent: Set(permanent),
        description: Set(String::new()),
        status: Set(status),
        resolved_by_user_id: Set(None),
        ticket_id: Set(None),
        created: Set(OffsetDateTime::now_utc()),
        resolved_at: Set(None),
        deny_reason: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

/// The owners in these tests hold no role, so their requests stand only
/// where users may request any target; activation checks that again.
async fn show_all_targets(db: &DatabaseConnection) {
    use sea_orm::{ActiveModelTrait, IntoActiveModel};
    let mut model = Parameters::Entity::get(db)
        .await
        .unwrap()
        .into_active_model();
    model.ticket_request_show_all_targets = Set(true);
    model.update(db).await.unwrap();
}

#[tokio::test]
async fn security_invariant_only_the_owner_can_activate_an_approved_temporary_request() {
    let db = db().await;
    show_all_targets(&db).await;
    let owner = requester(&db, "owner").await;
    let other = requester(&db, "other").await;
    let target = targets::create(
        &db,
        Actor::Admin,
        &target("test", json!({"ssh": {"host": "test.invalid"}})),
    )
    .await
    .unwrap()
    .skip_audit();

    for (status, permanent, user) in [
        (TicketRequestStatus::Pending, false, owner),
        (TicketRequestStatus::Denied, false, owner),
        (TicketRequestStatus::Approved, true, owner),
        (TicketRequestStatus::Approved, false, other),
    ] {
        let id = request(&db, owner, target.id, status, permanent).await;
        assert!(matches!(
            activate_ticket_request(&db, id, user).await,
            Err(ActivateTicketRequestError::NotFound)
        ));
    }
    assert_eq!(Ticket::Entity::find().count(&db).await.unwrap(), 0);

    let id = request(&db, owner, target.id, TicketRequestStatus::Approved, false).await;
    let (a, b) = tokio::join!(
        activate_ticket_request(&db, id, owner),
        activate_ticket_request(&db, id, owner)
    );
    let (approved, duplicate) = if a.is_ok() { (a, b) } else { (b, a) };
    let approved = approved.unwrap();
    assert!(matches!(
        duplicate,
        Err(ActivateTicketRequestError::AlreadyActivated)
    ));
    let ticket = Ticket::Entity::find().one(&db).await.unwrap().unwrap();
    assert_eq!(Ticket::Entity::find().count(&db).await.unwrap(), 1);
    assert_eq!(approved.request.ticket_id, Some(ticket.id));
    assert_eq!(ticket.user_id, owner);
    assert_eq!(ticket.target_id, target.id);
}

#[test]
fn only_role_holders_may_request_a_role_holders_only_target() {
    for show_all in [false, true] {
        assert!(may_request_ticket_for(show_all, true, true));
        assert!(!may_request_ticket_for(show_all, true, false));
        assert!(may_request_ticket_for(show_all, false, true));
    }
    // Without the per-target option, the global setting decides as before
    assert!(may_request_ticket_for(true, false, false));
    assert!(!may_request_ticket_for(false, false, false));
}

async fn enable_self_service(db: &DatabaseConnection, show_all_targets: bool) {
    let mut parameters = Parameters::Entity::get(db)
        .await
        .unwrap()
        .into_active_model();
    parameters.ticket_self_service_enabled = Set(true);
    parameters.ticket_request_show_all_targets = Set(show_all_targets);
    parameters.ticket_auto_approve_existing_access = Set(false);
    parameters.update(db).await.unwrap();
}

fn params(user_id: UserId, target_name: &str) -> CreateTicketRequestParams {
    CreateTicketRequestParams {
        user_id,
        username: String::new(),
        target_name: target_name.into(),
        duration_seconds: Some(300),
        permanent: false,
        description: "maintenance".into(),
        agents_auto_approve: false,
    }
}

#[tokio::test]
async fn a_role_holders_only_target_refuses_requests_from_users_without_the_role() {
    let db = db().await;
    // The global setting would show every target to everyone
    enable_self_service(&db, true).await;
    let config_provider = Arc::new(DatabaseConfigProvider::new(&db).into());

    let holder = requester(&db, "holder").await;
    let outsider = requester(&db, "outsider").await;
    let mut data = target("admin-tier", json!({"ssh": {"host": "test.invalid"}}));
    data.ticket_requests_role_holders_only = true;
    data.ticket_require_approval = true;
    let admin_target = targets::create(&db, Actor::Admin, &data)
        .await
        .unwrap()
        .skip_audit();
    targets::create(
        &db,
        Actor::Admin,
        &target("observe-tier", json!({"ssh": {"host": "test.invalid"}})),
    )
    .await
    .unwrap()
    .skip_audit();

    let role = roles::create(
        &db,
        Actor::Admin,
        &RoleDataRequest {
            name: "admins".into(),
            description: None,
            is_default: Some(false),
        },
    )
    .await
    .unwrap()
    .skip_audit();
    TargetRoleAssignment::ActiveModel {
        target_id: Set(admin_target.id),
        role_id: Set(role.id),
    }
    .insert(&db)
    .await
    .unwrap();
    UserRoleAssignment::ActiveModel {
        user_id: Set(holder),
        role_id: Set(role.id),
        granted_at: Set(None),
        expires_at: Set(None),
        revoked_at: Set(None),
    }
    .insert(&db)
    .await
    .unwrap();

    // The refusal is the same as for a target that does not exist
    let Err(CreateTicketRequestError::TargetNotFound) =
        create_ticket_request(&db, &config_provider, params(outsider, "admin-tier")).await
    else {
        panic!("a user without the role must not be able to request the target");
    };
    assert!(matches!(
        create_ticket_request(&db, &config_provider, params(outsider, "no-such-target")).await,
        Err(CreateTicketRequestError::TargetNotFound)
    ));
    assert_eq!(TicketRequest::Entity::find().count(&db).await.unwrap(), 0);

    // Other targets stay requestable as the global setting says
    create_ticket_request(&db, &config_provider, params(outsider, "observe-tier"))
        .await
        .unwrap();

    // A role holder can request it, and it still needs approval
    let result = create_ticket_request(&db, &config_provider, params(holder, "admin-tier"))
        .await
        .unwrap();
    assert!(result.auto_approved_secret.is_none());
    assert_eq!(result.request.status, TicketRequestStatus::Pending);
}

/// The minted ticket's lifetime is capped by the five-minute rule for a
/// permanent request approved as temporary, and by a maximum lowered between
/// approval and activation. Both caps are read from the database when the
/// ticket is minted, so this runs the real transaction path.
#[tokio::test]
async fn security_invariant_activation_caps_the_ticket_lifetime() {
    let db = db().await;
    show_all_targets(&db).await;
    let owner = requester(&db, "owner").await;
    let target = targets::create(
        &db,
        Actor::Admin,
        &target("ttl", json!({"ssh": {"host": "test.invalid"}})),
    )
    .await
    .unwrap()
    .skip_audit();

    let lifetime =
        |ticket: Ticket::Model| (ticket.expiry.unwrap() - ticket.created).whole_seconds();

    // A permanent request approved as temporary: at most five minutes
    let id = request(&db, owner, target.id, TicketRequestStatus::Pending, true).await;
    let approved = approve_ticket_request(&db, id, None, Some(false))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approved.requested_duration_seconds, Some(300));
    let activated = activate_ticket_request(&db, id, owner).await.unwrap();
    let ticket = Ticket::Entity::find_by_id(activated.request.ticket_id.unwrap())
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!((299..=300).contains(&lifetime(ticket)));

    // A maximum lowered after approval shortens the ticket
    let id = request(&db, owner, target.id, TicketRequestStatus::Pending, false).await;
    approve_ticket_request(&db, id, None, None)
        .await
        .unwrap()
        .unwrap();
    let mut row = Target::Entity::find_by_id(target.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into_active_model();
    row.ticket_max_duration_seconds = Set(Some(120));
    row.update(&db).await.unwrap();
    let activated = activate_ticket_request(&db, id, owner).await.unwrap();
    let ticket = Ticket::Entity::find_by_id(activated.request.ticket_id.unwrap())
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!((119..=120).contains(&lifetime(ticket)));
}

/// A user who holds a role for a new target `name`
async fn role_holder(
    db: &DatabaseConnection,
    username: &str,
    name: &str,
) -> (UserId, Target::Model) {
    let user = requester(db, username).await;
    let target = targets::create(
        db,
        Actor::Admin,
        &target(name, json!({"ssh": {"host": "test.invalid"}})),
    )
    .await
    .unwrap()
    .skip_audit();
    let role = roles::create(
        db,
        Actor::Admin,
        &RoleDataRequest {
            name: format!("{name}-role"),
            description: None,
            is_default: Some(false),
        },
    )
    .await
    .unwrap()
    .skip_audit();
    TargetRoleAssignment::ActiveModel {
        target_id: Set(target.id),
        role_id: Set(role.id),
    }
    .insert(db)
    .await
    .unwrap();
    UserRoleAssignment::ActiveModel {
        user_id: Set(user),
        role_id: Set(role.id),
        granted_at: Set(None),
        expires_at: Set(None),
        revoked_at: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    (user, target)
}

/// Self-service requests with a lifetime past the last representable time
/// used to panic while minting the ticket when no maximum was configured.
/// They are now refused like any invalid request, before anything is written.
#[tokio::test]
async fn security_invariant_an_unrepresentable_ticket_lifetime_is_refused() {
    let db = db().await;
    let mut parameters = Parameters::Entity::get(&db)
        .await
        .unwrap()
        .into_active_model();
    parameters.ticket_self_service_enabled = Set(true);
    parameters.ticket_auto_approve_existing_access = Set(true);
    parameters.ticket_max_duration_seconds = Set(None);
    parameters.update(&db).await.unwrap();
    let config_provider: Arc<ConfigProviderEnum> =
        Arc::new(DatabaseConfigProvider::new(&db).into());
    let (holder, _) = role_holder(&db, "holder", "t").await;

    // About 12,700 years, and the largest value the API accepts
    for duration in [400_000_000_000, i64::MAX] {
        let mut request = params(holder, "t");
        request.duration_seconds = Some(duration);
        let (db, config_provider) = (db.clone(), config_provider.clone());
        let outcome = tokio::spawn(async move {
            create_ticket_request(&db, &config_provider, request)
                .await
                .map(|_| ())
        })
        .await
        .expect("the request must not panic");
        assert!(
            matches!(&outcome, Err(CreateTicketRequestError::InvalidInput(message)) if message == "Ticket duration is out of range"),
            "{outcome:?}"
        );
    }

    // A maximum the administrator set too high is refused the same way
    let mut parameters = Parameters::Entity::get(&db)
        .await
        .unwrap()
        .into_active_model();
    parameters.ticket_max_duration_seconds = Set(Some(i64::MAX));
    parameters.update(&db).await.unwrap();
    let mut request = params(holder, "t");
    request.duration_seconds = None;
    assert!(matches!(
        create_ticket_request(&db, &config_provider, request).await,
        Err(CreateTicketRequestError::InvalidInput(_))
    ));

    assert_eq!(TicketRequest::Entity::find().count(&db).await.unwrap(), 0);
    assert_eq!(Ticket::Entity::find().count(&db).await.unwrap(), 0);

    // The database is not left locked: an ordinary request still goes through
    let mut parameters = Parameters::Entity::get(&db)
        .await
        .unwrap()
        .into_active_model();
    parameters.ticket_max_duration_seconds = Set(None);
    parameters.update(&db).await.unwrap();
    let result = create_ticket_request(&db, &config_provider, params(holder, "t"))
        .await
        .unwrap();
    assert_eq!(result.request.status, TicketRequestStatus::Approved);
}

/// An approved request whose stored lifetime cannot be represented (stored
/// before this check existed) fails to activate with an error, mints nothing
/// and can be retried.
#[tokio::test]
async fn security_invariant_activation_refuses_an_unrepresentable_lifetime() {
    let db = db().await;
    let mut parameters = Parameters::Entity::get(&db)
        .await
        .unwrap()
        .into_active_model();
    parameters.ticket_max_duration_seconds = Set(None);
    parameters.update(&db).await.unwrap();
    let owner = requester(&db, "owner").await;
    let target = targets::create(
        &db,
        Actor::Admin,
        &target("t", json!({"ssh": {"host": "test.invalid"}})),
    )
    .await
    .unwrap()
    .skip_audit();
    let id = request(&db, owner, target.id, TicketRequestStatus::Approved, false).await;
    let mut row = TicketRequest::Entity::find_by_id(id)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into_active_model();
    row.requested_duration_seconds = Set(Some(i64::MAX));
    row.update(&db).await.unwrap();

    let db2 = db.clone();
    let outcome = tokio::spawn(async move { activate_ticket_request(&db2, id, owner).await })
        .await
        .expect("activation must not panic");
    assert!(matches!(
        outcome,
        Err(ActivateTicketRequestError::Internal(_))
    ));
    assert_eq!(Ticket::Entity::find().count(&db).await.unwrap(), 0);
    let row = TicketRequest::Entity::find_by_id(id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.ticket_id, None);
}

/// `ticket_expiry` is total and exact: for every lifetime it either returns
/// an expiry exactly that far from the creation time, or refuses. It refuses
/// only lifetimes that reach past the representable range.
#[test]
fn ticket_expiry_is_total_and_exact() {
    let creations = [
        OffsetDateTime::now_utc(),
        OffsetDateTime::UNIX_EPOCH,
        time::PrimitiveDateTime::MIN.assume_utc(),
        time::PrimitiveDateTime::MAX.assume_utc(),
    ];
    let (min, max) = (
        time::PrimitiveDateTime::MIN.assume_utc(),
        time::PrimitiveDateTime::MAX.assume_utc(),
    );

    let mut durations = vec![0, 1, -1, 59, 60, 300, 28_800, i64::MAX, i64::MIN];
    for bit in 0..63 {
        let power = 1_i64 << bit;
        durations.extend([power - 1, power, power + 1, -power, -power + 1, -power - 1]);
    }
    for created in creations {
        // Both edges of the representable range, seen from this creation time
        let to_max = (max - created).whole_seconds();
        let to_min = (min - created).whole_seconds();
        durations.extend((-3..=3).flat_map(|delta| [to_max + delta, to_min + delta]));
    }
    // A cheap deterministic generator for many more lifetimes in between
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..200_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        durations.push(x as i64);
        durations.push((x % 1_000_000_000_000) as i64);
    }

    for created in creations {
        for &duration in &durations {
            let exact = i128::from(created.unix_timestamp()) + i128::from(duration);
            let representable = exact >= i128::from(min.unix_timestamp())
                && exact <= i128::from(max.unix_timestamp());
            match ticket_expiry(created, duration) {
                Ok(expiry) => {
                    assert!(representable);
                    assert_eq!(expiry - created, Duration::seconds(duration));
                }
                Err(DurationOutOfRange) => assert!(!representable, "{created} + {duration}"),
            }
        }
    }
}

mod agents {
    use sea_orm::{ActiveModelTrait, IntoActiveModel, PaginatorTrait};
    use warpgate_db_entities::Ticket::TicketOrigin;
    use warpgate_db_entities::{Role, TargetRoleAssignment, UserRoleAssignment};

    use super::*;
    use crate::DatabaseConfigProvider;
    use crate::resources::roles::{self, RoleDataRequest};

    async fn agent(db: &DatabaseConnection, username: &str) -> UserId {
        let id = requester(db, username).await;
        let mut model = User::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        model.is_agent = Set(true);
        model.update(db).await.unwrap();
        id
    }

    async fn ssh_target(db: &DatabaseConnection, name: &str, require_approval: bool) -> TargetId {
        let mut data = crate::resources::tests::target(name, json!({"ssh": {"host": "h.invalid"}}));
        data.ticket_require_approval = require_approval;
        targets::create(db, Actor::Admin, &data)
            .await
            .unwrap()
            .skip_audit()
            .id
    }

    async fn grant(db: &DatabaseConnection, user: UserId, target: TargetId) {
        let role: Role::Model = roles::create(
            db,
            Actor::Admin,
            &RoleDataRequest {
                name: format!("r-{}", Uuid::new_v4()),
                description: None,
                is_default: None,
            },
        )
        .await
        .unwrap()
        .skip_audit();
        TargetRoleAssignment::ActiveModel {
            target_id: Set(target),
            role_id: Set(role.id),
        }
        .insert(db)
        .await
        .unwrap();
        UserRoleAssignment::Entity::idempotent_grant(db, user, role.id, None)
            .await
            .unwrap();
    }

    async fn policy(db: &DatabaseConnection) {
        let mut model = Parameters::Entity::get(db)
            .await
            .unwrap()
            .into_active_model();
        model.ticket_self_service_enabled = Set(true);
        model.ticket_auto_approve_existing_access = Set(true);
        // Humans may ask for targets outside their roles; agents still may not.
        model.ticket_request_show_all_targets = Set(true);
        model.update(db).await.unwrap();
    }

    fn params(
        user_id: UserId,
        target: &str,
        duration: Option<i64>,
        permanent: bool,
        agents_auto_approve: bool,
    ) -> CreateTicketRequestParams {
        CreateTicketRequestParams {
            user_id,
            username: "x".into(),
            target_name: target.into(),
            duration_seconds: duration,
            permanent,
            description: "reason".into(),
            agents_auto_approve,
        }
    }

    /// With every setting at its default (self-service off, auto-approval of
    /// existing access on, `agents.auto_approve` on), an agent's request for
    /// a target its roles grant and that does not require approval is
    /// approved without a human. Beyond that scope it waits or is refused,
    /// and a person is refused as before while self-service is off.
    #[tokio::test]
    async fn security_invariant_defaults_approve_an_agent_only_within_its_scope() {
        let db = db().await;
        let defaults = Parameters::Entity::get(&db).await.unwrap();
        assert!(!defaults.ticket_self_service_enabled);
        assert!(defaults.ticket_auto_approve_existing_access);
        let agents_auto_approve = warpgate_common::AgentsConfig::default().auto_approve;
        assert!(agents_auto_approve);
        let provider = Arc::new(ConfigProviderEnum::Database(DatabaseConfigProvider::new(
            &db,
        )));
        let bot = agent(&db, "agent-bot").await;
        let human = requester(&db, "human").await;
        let read_only = ssh_target(&db, "read-only", false).await;
        let change = ssh_target(&db, "change", true).await;
        ssh_target(&db, "not-granted", false).await;
        grant(&db, bot, read_only).await;
        grant(&db, bot, change).await;
        grant(&db, human, read_only).await;

        let approved = create_ticket_request(
            &db,
            &provider,
            params(bot, "read-only", Some(300), false, agents_auto_approve),
        )
        .await
        .unwrap();
        assert_eq!(approved.request.status, TicketRequestStatus::Approved);
        assert_eq!(approved.request.resolved_by_user_id, None);
        let activated = activate_ticket_request(&db, approved.request.id, bot)
            .await
            .unwrap();
        let ticket = Ticket::Entity::find_by_id(activated.request.ticket_id.unwrap())
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ticket.user_id, bot);
        assert!(ticket.expiry.is_some());

        let waiting = create_ticket_request(
            &db,
            &provider,
            params(bot, "change", Some(300), false, agents_auto_approve),
        )
        .await
        .unwrap();
        assert_eq!(waiting.request.status, TicketRequestStatus::Pending);

        assert!(matches!(
            create_ticket_request(
                &db,
                &provider,
                params(bot, "not-granted", Some(300), false, agents_auto_approve),
            )
            .await,
            Err(CreateTicketRequestError::TargetNotFound)
        ));
        assert!(matches!(
            create_ticket_request(
                &db,
                &provider,
                params(bot, "read-only", Some(300), true, agents_auto_approve),
            )
            .await,
            Err(CreateTicketRequestError::InvalidInput(_))
        ));

        // A person, even with the role, is refused while self-service is off
        assert!(matches!(
            create_ticket_request(
                &db,
                &provider,
                params(human, "read-only", Some(300), false, agents_auto_approve),
            )
            .await,
            Err(CreateTicketRequestError::InvalidInput(message))
                if message == "Self-service tickets are not enabled"
        ));
    }

    #[tokio::test]
    async fn security_invariant_agent_requests_stay_within_roles_and_wait_for_a_human() {
        let db = db().await;
        policy(&db).await;
        let provider = Arc::new(ConfigProviderEnum::Database(DatabaseConfigProvider::new(
            &db,
        )));
        let bot = agent(&db, "agent-bot").await;
        let human = requester(&db, "human").await;
        let granted = ssh_target(&db, "granted", false).await;
        ssh_target(&db, "other", false).await;
        grant(&db, bot, granted).await;
        grant(&db, human, granted).await;

        // Outside its roles: indistinguishable from a missing target, even
        // though humans may request it here.
        for target in ["other", "missing"] {
            assert!(matches!(
                create_ticket_request(&db, &provider, params(bot, target, Some(300), false, true))
                    .await,
                Err(CreateTicketRequestError::TargetNotFound)
            ));
        }
        let human_escalation = create_ticket_request(
            &db,
            &provider,
            params(human, "other", Some(300), false, true),
        )
        .await
        .unwrap();
        assert_eq!(
            human_escalation.request.status,
            TicketRequestStatus::Pending
        );

        // Never permanent, never open-ended
        assert!(matches!(
            create_ticket_request(&db, &provider, params(bot, "granted", None, true, true)).await,
            Err(CreateTicketRequestError::InvalidInput(_))
        ));
        assert!(matches!(
            create_ticket_request(&db, &provider, params(bot, "granted", None, false, true)).await,
            Err(CreateTicketRequestError::InvalidInput(_))
        ));

        // With `agents.auto_approve` turned off a human approves, although
        // the same request from a human is approved automatically.
        let pending = create_ticket_request(
            &db,
            &provider,
            params(bot, "granted", Some(300), false, false),
        )
        .await
        .unwrap();
        assert_eq!(pending.request.status, TicketRequestStatus::Pending);
        assert!(pending.auto_approved_secret.is_none());
        let human_auto = create_ticket_request(
            &db,
            &provider,
            params(human, "granted", Some(300), false, false),
        )
        .await
        .unwrap();
        assert_eq!(human_auto.request.status, TicketRequestStatus::Approved);
        assert!(human_auto.auto_approved_secret.is_some());

        // A pending agent request cannot be approved as permanent.
        assert!(
            approve_ticket_request(&db, pending.request.id, None, Some(true))
                .await
                .is_err()
        );
        let approved = approve_ticket_request(&db, pending.request.id, None, None)
            .await
            .unwrap()
            .unwrap();
        assert!(!approved.permanent);
        let activated = activate_ticket_request(&db, pending.request.id, bot)
            .await
            .unwrap();
        let ticket = Ticket::Entity::find_by_id(activated.request.ticket_id.unwrap())
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ticket.user_id, bot);
        assert!(ticket.expiry.is_some(), "an agent ticket always expires");
    }

    #[tokio::test]
    async fn security_invariant_agent_auto_approval_needs_opt_in_and_defers_the_ticket() {
        let db = db().await;
        policy(&db).await;
        let provider = Arc::new(ConfigProviderEnum::Database(DatabaseConfigProvider::new(
            &db,
        )));
        let bot = agent(&db, "agent-bot").await;
        let read_only = ssh_target(&db, "read-only", false).await;
        let sensitive = ssh_target(&db, "sensitive", true).await;
        grant(&db, bot, read_only).await;
        grant(&db, bot, sensitive).await;

        // A target that requires approval always waits, opt-in or not.
        let waiting = create_ticket_request(
            &db,
            &provider,
            params(bot, "sensitive", Some(300), false, true),
        )
        .await
        .unwrap();
        assert_eq!(waiting.request.status, TicketRequestStatus::Pending);

        // Opted in: approved, but no ticket exists until activation.
        let auto = create_ticket_request(
            &db,
            &provider,
            params(bot, "read-only", Some(300), false, true),
        )
        .await
        .unwrap();
        assert_eq!(auto.request.status, TicketRequestStatus::Approved);
        assert!(auto.request.ticket_id.is_none());
        assert!(auto.auto_approved_secret.is_none());
        assert_eq!(Ticket::Entity::find().count(&db).await.unwrap(), 0);
        activate_ticket_request(&db, auto.request.id, bot)
            .await
            .unwrap();
        assert_eq!(Ticket::Entity::find().count(&db).await.unwrap(), 1);
    }

    async fn origin(db: &DatabaseConnection, ticket_id: Option<Uuid>) -> TicketOrigin {
        Ticket::Entity::find_by_id(ticket_id.unwrap())
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .origin
    }

    /// A ticket that exists because the agent's role let its request be
    /// approved automatically needs that role while it is used, like a
    /// human's automatically approved ticket. One that a named administrator
    /// approved does not.
    #[tokio::test]
    async fn an_automatically_approved_agent_ticket_needs_its_role() {
        let db = db().await;
        policy(&db).await;
        let provider = Arc::new(ConfigProviderEnum::Database(DatabaseConfigProvider::new(
            &db,
        )));
        let bot = agent(&db, "agent-bot").await;
        let approver = requester(&db, "approver").await;
        let automatic = ssh_target(&db, "automatic", false).await;
        let reviewed = ssh_target(&db, "reviewed", true).await;
        grant(&db, bot, automatic).await;
        grant(&db, bot, reviewed).await;

        let auto = create_ticket_request(
            &db,
            &provider,
            params(bot, "automatic", Some(300), false, true),
        )
        .await
        .unwrap();
        let auto = activate_ticket_request(&db, auto.request.id, bot)
            .await
            .unwrap();
        assert_eq!(
            origin(&db, auto.request.ticket_id).await,
            TicketOrigin::RoleAccess
        );

        let pending = create_ticket_request(
            &db,
            &provider,
            params(bot, "reviewed", Some(300), false, true),
        )
        .await
        .unwrap();
        approve_ticket_request(&db, pending.request.id, Some(approver), None)
            .await
            .unwrap()
            .unwrap();
        let reviewed = activate_ticket_request(&db, pending.request.id, bot)
            .await
            .unwrap();
        assert_eq!(
            origin(&db, reviewed.request.ticket_id).await,
            TicketOrigin::AdminApproved
        );
    }
}

/// An approval is not a standing grant: it is activated only while the
/// requester could still request the target, decided from the state at
/// activation time.
mod activation_eligibility {
    use sea_orm::{ActiveModelTrait, ColumnTrait, IntoActiveModel, PaginatorTrait, QueryFilter};
    use warpgate_db_entities::{Role, TargetRoleAssignment, UserRoleAssignment};

    use super::*;
    use crate::DatabaseConfigProvider;
    use crate::resources::roles::{self, RoleDataRequest};

    async fn grant(db: &DatabaseConnection, user: UserId, target: TargetId) {
        let role: Role::Model = roles::create(
            db,
            Actor::Admin,
            &RoleDataRequest {
                name: format!("r-{}", Uuid::new_v4()),
                description: None,
                is_default: None,
            },
        )
        .await
        .unwrap()
        .skip_audit();
        TargetRoleAssignment::ActiveModel {
            target_id: Set(target),
            role_id: Set(role.id),
        }
        .insert(db)
        .await
        .unwrap();
        UserRoleAssignment::Entity::idempotent_grant(db, user, role.id, None)
            .await
            .unwrap();
    }

    async fn approved_request(
        db: &DatabaseConnection,
        provider: &Arc<ConfigProviderEnum>,
        user_id: UserId,
        target: &str,
    ) -> Uuid {
        let created = create_ticket_request(
            db,
            provider,
            CreateTicketRequestParams {
                user_id,
                username: "x".into(),
                target_name: target.into(),
                duration_seconds: Some(300),
                permanent: false,
                description: "reason".into(),
                agents_auto_approve: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(created.request.status, TicketRequestStatus::Pending);
        approve_ticket_request(db, created.request.id, None, Some(false))
            .await
            .unwrap()
            .unwrap();
        created.request.id
    }

    #[tokio::test]
    async fn security_invariant_an_approval_is_used_only_while_the_requester_is_eligible() {
        let db = db().await;
        let mut model = Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        model.ticket_self_service_enabled = Set(true);
        model.ticket_request_show_all_targets = Set(true);
        model.update(&db).await.unwrap();
        let provider = Arc::new(ConfigProviderEnum::Database(DatabaseConfigProvider::new(
            &db,
        )));

        let mut data = target("guarded", json!({"ssh": {"host": "h.invalid"}}));
        data.ticket_require_approval = true;
        let guarded = targets::create(&db, Actor::Admin, &data)
            .await
            .unwrap()
            .skip_audit();

        // An agent approved while it held the role, activated after removal
        let bot = requester(&db, "agent-bot").await;
        let mut agent = User::Entity::find_by_id(bot)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        agent.is_agent = Set(true);
        agent.update(&db).await.unwrap();
        grant(&db, bot, guarded.id).await;
        let request_id = approved_request(&db, &provider, bot, "guarded").await;
        UserRoleAssignment::Entity::delete_many()
            .filter(UserRoleAssignment::Column::UserId.eq(bot))
            .exec(&db)
            .await
            .unwrap();
        assert!(matches!(
            activate_ticket_request(&db, request_id, bot).await,
            Err(ActivateTicketRequestError::NoLongerEligible)
        ));
        assert_eq!(Ticket::Entity::find().count(&db).await.unwrap(), 0);
        let stored = TicketRequest::Entity::find_by_id(request_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.ticket_id.is_none());
        // With the role back, the same approval can be used
        grant(&db, bot, guarded.id).await;
        activate_ticket_request(&db, request_id, bot).await.unwrap();
        assert_eq!(Ticket::Entity::find().count(&db).await.unwrap(), 1);

        // A person approved for an open target, activated after it was
        // limited to role holders they are not
        let person = requester(&db, "person").await;
        let request_id = approved_request(&db, &provider, person, "guarded").await;
        let mut limited = Target::Entity::find_by_id(guarded.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        limited.ticket_requests_role_holders_only = Set(true);
        limited.update(&db).await.unwrap();
        assert!(matches!(
            activate_ticket_request(&db, request_id, person).await,
            Err(ActivateTicketRequestError::NoLongerEligible)
        ));
        assert_eq!(Ticket::Entity::find().count(&db).await.unwrap(), 1);
    }
}

/// A request that names no lifetime gets the configured default, capped by
/// the global and the target's maximum. A named lifetime is used as before,
/// and without a default an unnamed one still gets the maximum. Agents must
/// still name one.
#[tokio::test]
async fn a_request_without_a_duration_gets_the_capped_default() {
    let db = db().await;
    show_all_targets(&db).await;
    let set_policy = async |default: Option<i64>, max: Option<i64>| {
        let mut parameters = Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        parameters.ticket_self_service_enabled = Set(true);
        parameters.ticket_default_duration_seconds = Set(default);
        parameters.ticket_max_duration_seconds = Set(max);
        parameters.update(&db).await.unwrap();
    };
    let config_provider: Arc<ConfigProviderEnum> =
        Arc::new(DatabaseConfigProvider::new(&db).into());
    targets::create(
        &db,
        Actor::Admin,
        &target("open", json!({"ssh": {"host": "test.invalid"}})),
    )
    .await
    .unwrap()
    .skip_audit();
    let mut capped = target("capped", json!({"ssh": {"host": "test.invalid"}}));
    capped.ticket_max_duration_seconds = Some(600);
    targets::create(&db, Actor::Admin, &capped)
        .await
        .unwrap()
        .skip_audit();

    // Requests from someone without a role wait for approval, so each one
    // stores the lifetime it was given
    let stored = async |target: &str, duration: Option<i64>| {
        let user = requester(&db, &Uuid::new_v4().to_string()).await;
        let mut request = params(user, target);
        request.duration_seconds = duration;
        let result = create_ticket_request(&db, &config_provider, request).await;
        result.map(|r| {
            assert_eq!(r.request.status, TicketRequestStatus::Pending);
            r.request.requested_duration_seconds
        })
    };

    // No default: as before
    set_policy(None, Some(7200)).await;
    assert_eq!(stored("open", None).await.unwrap(), Some(7200));
    assert_eq!(stored("capped", None).await.unwrap(), Some(600));
    set_policy(None, None).await;
    assert_eq!(stored("open", None).await.unwrap(), None);

    // The default, capped by the global and the target's maximum
    set_policy(Some(300), Some(7200)).await;
    assert_eq!(stored("open", None).await.unwrap(), Some(300));
    set_policy(Some(3600), Some(1800)).await;
    assert_eq!(stored("open", None).await.unwrap(), Some(1800));
    assert_eq!(stored("capped", None).await.unwrap(), Some(600));
    set_policy(Some(3600), None).await;
    assert_eq!(stored("open", None).await.unwrap(), Some(3600));

    // A named lifetime wins, and is still checked
    assert_eq!(stored("open", Some(120)).await.unwrap(), Some(120));
    assert!(matches!(
        stored("capped", Some(900)).await,
        Err(CreateTicketRequestError::InvalidInput(_))
    ));
    assert!(matches!(
        stored("open", Some(30)).await,
        Err(CreateTicketRequestError::InvalidInput(_))
    ));

    // A permanent request stores none
    let user = requester(&db, "permanent").await;
    let mut request = params(user, "open");
    request.duration_seconds = None;
    request.permanent = true;
    let result = create_ticket_request(&db, &config_provider, request)
        .await
        .unwrap();
    assert_eq!(result.request.requested_duration_seconds, None);

    // An agent must still name a lifetime, on a target its role grants
    let (agent, _) = role_holder(&db, "agent", "agent-target").await;
    let mut model = User::Entity::find_by_id(agent)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into_active_model();
    model.is_agent = Set(true);
    model.update(&db).await.unwrap();
    let mut request = params(agent, "agent-target");
    request.duration_seconds = None;
    assert!(matches!(
        create_ticket_request(&db, &config_provider, request).await,
        Err(CreateTicketRequestError::InvalidInput(message)) if message == "Agents must request a duration"
    ));
}
