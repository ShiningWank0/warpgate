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

#[tokio::test]
async fn security_invariant_only_the_owner_can_activate_an_approved_temporary_request() {
    let db = db().await;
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
    let Err(CreateTicketRequestError::InvalidInput(message)) =
        create_ticket_request(&db, &config_provider, params(outsider, "admin-tier")).await
    else {
        panic!("a user without the role must not be able to request the target");
    };
    assert_eq!(message, "Target not found");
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
