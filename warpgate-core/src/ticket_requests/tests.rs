use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, IntoActiveModel};
use serde_json::json;
use warpgate_db_entities::{
    TargetRoleAssignment, Ticket, TicketRequestNotification, UserRoleAssignment,
};

use super::*;
use crate::resources::roles::{self, RoleDataRequest};
use crate::resources::tests::{db, target};
use crate::resources::{Actor, targets};
use crate::{ConfigProvider, DatabaseConfigProvider};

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

async fn role(db: &DatabaseConnection, name: &str) -> Role::Model {
    roles::create(
        db,
        Actor::Admin,
        &RoleDataRequest {
            name: name.into(),
            description: None,
            is_default: Some(false),
        },
    )
    .await
    .unwrap()
    .skip_audit()
}

/// A role `name` that grants a new target of the same name
async fn role_with_target(db: &DatabaseConnection, name: &str) -> (Role::Model, Uuid) {
    let role = role(db, name).await;
    let target = targets::create(
        db,
        Actor::Admin,
        &target(name, json!({"ssh": {"host": "test.invalid"}})),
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
    (role, target.id.0)
}

async fn requestable(db: &DatabaseConnection, role: RoleId, max: Option<i64>, by: Option<RoleId>) {
    RequestableRole::ActiveModel {
        role_id: Set(role),
        max_duration_seconds: Set(max),
        requestable_by_role_id: Set(by),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn assign(
    db: &DatabaseConnection,
    user: UserId,
    role: RoleId,
    expires: Option<OffsetDateTime>,
) {
    UserRoleAssignment::ActiveModel {
        user_id: Set(user),
        role_id: Set(role),
        granted_at: Set(None),
        expires_at: Set(expires),
        revoked_at: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn enable(db: &DatabaseConnection, global_max: Option<i64>) {
    let mut model = Parameters::Entity::get(db)
        .await
        .unwrap()
        .into_active_model();
    model.ticket_self_service_enabled = Set(true);
    model.ticket_max_duration_seconds = Set(global_max);
    model.update(db).await.unwrap();
}

fn params(user_id: UserId, role: &str, duration: Option<i64>) -> CreateTicketRequestParams {
    CreateTicketRequestParams {
        user_id,
        username: "requester".into(),
        role_name: role.into(),
        duration_seconds: duration,
        description: "why".into(),
    }
}

fn config_provider(db: &DatabaseConnection) -> DatabaseConfigProvider {
    DatabaseConfigProvider::new(db)
}

#[tokio::test]
async fn filing_follows_the_settings() {
    let db = db().await;
    let alice = requester(&db, "alice").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    let (gate, _) = role_with_target(&db, "gate").await;

    // Switched off
    requestable(&db, ops.id, None, None).await;
    assert!(matches!(
        create_ticket_request(&db, params(alice, "ops", Some(600))).await,
        Err(CreateTicketRequestError::InvalidInput(_))
    ));
    enable(&db, None).await;

    // Not requestable, unknown, or limited to holders of another role: one answer
    for name in ["gate", "no-such-role"] {
        assert!(matches!(
            create_ticket_request(&db, params(alice, name, Some(600))).await,
            Err(CreateTicketRequestError::RoleNotFound)
        ));
    }
    let (limited, _) = role_with_target(&db, "limited").await;
    requestable(&db, limited.id, None, Some(gate.id)).await;
    assert!(matches!(
        create_ticket_request(&db, params(alice, "limited", Some(600))).await,
        Err(CreateTicketRequestError::RoleNotFound)
    ));
    assign(&db, alice, gate.id, None).await;
    create_ticket_request(&db, params(alice, "limited", Some(600)))
        .await
        .unwrap();

    // A role one holds needs no request
    let bob = requester(&db, "bob").await;
    assign(&db, bob, ops.id, None).await;
    assert!(matches!(
        create_ticket_request(&db, params(bob, "ops", Some(600))).await,
        Err(CreateTicketRequestError::AlreadyHeld)
    ));

    // Filed: pending, for the role, queued for notification; once at a time
    let filed = create_ticket_request(&db, params(alice, "ops", Some(600)))
        .await
        .unwrap();
    assert_eq!(filed.request.status, TicketRequestStatus::Pending);
    assert_eq!(filed.request.role_id, Some(ops.id));
    assert_eq!(filed.request.target_id, None);
    assert_eq!(filed.request.requested_duration_seconds, Some(600));
    assert!(
        TicketRequestNotification::Entity::find()
            .filter(TicketRequestNotification::Column::RequestId.eq(filed.request.id))
            .count(&db)
            .await
            .unwrap()
            > 0
    );
    assert!(matches!(
        create_ticket_request(&db, params(alice, "ops", Some(600))).await,
        Err(CreateTicketRequestError::InvalidInput(_))
    ));

    let listed: Vec<String> = requestable_roles(&db, alice)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.role.name)
        .collect();
    assert_eq!(listed, vec!["limited".to_string(), "ops".to_string()]);
    assert!(requestable_roles(&db, bob).await.unwrap().is_empty());
}

#[tokio::test]
async fn durations_are_capped_and_always_set() {
    let db = db().await;
    enable(&db, Some(3600)).await;
    let alice = requester(&db, "alice").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    requestable(&db, ops.id, Some(1800), None).await;
    assert!(matches!(
        create_ticket_request(&db, params(alice, "ops", Some(1801))).await,
        Err(CreateTicketRequestError::InvalidInput(message)) if message.contains("1800")
    ));
    assert!(matches!(
        create_ticket_request(&db, params(alice, "ops", Some(59))).await,
        Err(CreateTicketRequestError::InvalidInput(_))
    ));
    // No duration and no default: the maximum
    let filed = create_ticket_request(&db, params(alice, "ops", None))
        .await
        .unwrap();
    assert_eq!(filed.request.requested_duration_seconds, Some(1800));
    assert_eq!(
        requestable_roles(&db, requester(&db, "bob").await)
            .await
            .unwrap()[0]
            .max_duration_seconds,
        Some(1800)
    );
}

#[tokio::test]
async fn security_invariant_approval_grants_the_role_until_the_time_is_up() {
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    let (ops, target_id) = role_with_target(&db, "ops").await;
    requestable(&db, ops.id, None, None).await;
    let provider = config_provider(&db);
    assert!(
        !provider
            .authorized_target_ids(alice)
            .await
            .unwrap()
            .contains(&warpgate_common::TargetId(target_id))
    );

    let filed = create_ticket_request(&db, params(alice, "ops", Some(600)))
        .await
        .unwrap();
    // The maximum was lowered after the request was filed
    let mut row = RequestableRole::Entity::find_by_id(ops.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into_active_model();
    row.max_duration_seconds = Set(Some(300));
    row.update(&db).await.unwrap();

    let approver = requester(&db, "approver").await;
    let approved =
        approve_ticket_request(&db, filed.request.id, Some(approver), RequestWeight::ALL)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(approved.status, TicketRequestStatus::Approved);
    assert_eq!(approved.requested_duration_seconds, Some(300));
    assert_eq!(approved.ticket_id, None);
    let assignment = UserRoleAssignment::Entity::find()
        .filter(UserRoleAssignment::Column::UserId.eq(alice))
        .filter(UserRoleAssignment::Column::RoleId.eq(ops.id))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let left = (assignment.expires_at.unwrap() - OffsetDateTime::now_utc()).whole_seconds();
    assert!((298..=300).contains(&left), "{left}");
    assert_eq!(grant_ends_at(&approved), assignment.expires_at);
    assert!(
        provider
            .authorized_target_ids(alice)
            .await
            .unwrap()
            .contains(&warpgate_common::TargetId(target_id))
    );

    // Decided once
    assert!(
        approve_ticket_request(&db, filed.request.id, Some(approver), RequestWeight::ALL)
            .await
            .unwrap()
            .is_none()
    );

    // When the time is up, the access is gone
    let mut model = assignment.into_active_model();
    model.expires_at = Set(Some(OffsetDateTime::now_utc() - Duration::seconds(1)));
    model.update(&db).await.unwrap();
    assert!(
        !provider
            .authorized_target_ids(alice)
            .await
            .unwrap()
            .contains(&warpgate_common::TargetId(target_id))
    );
}

#[tokio::test]
async fn security_invariant_approval_never_shortens_a_standing_role() {
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    requestable(&db, ops.id, None, None).await;
    let filed = create_ticket_request(&db, params(alice, "ops", Some(600)))
        .await
        .unwrap();
    // Granted by settings while the request was pending
    assign(&db, alice, ops.id, None).await;
    approve_ticket_request(&db, filed.request.id, None, RequestWeight::ALL)
        .await
        .unwrap()
        .unwrap();
    let assignment = UserRoleAssignment::Entity::find()
        .filter(UserRoleAssignment::Column::UserId.eq(alice))
        .filter(UserRoleAssignment::Column::RoleId.eq(ops.id))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(assignment.expires_at, None);
}

#[tokio::test]
async fn an_expired_grant_is_renewed_by_a_new_approval() {
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    requestable(&db, ops.id, None, None).await;
    assign(
        &db,
        alice,
        ops.id,
        Some(OffsetDateTime::now_utc() - Duration::seconds(10)),
    )
    .await;
    let filed = create_ticket_request(&db, params(alice, "ops", Some(600)))
        .await
        .unwrap();
    approve_ticket_request(&db, filed.request.id, None, RequestWeight::ALL)
        .await
        .unwrap()
        .unwrap();
    let assignment = UserRoleAssignment::Entity::find()
        .filter(UserRoleAssignment::Column::UserId.eq(alice))
        .filter(UserRoleAssignment::Column::RoleId.eq(ops.id))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(assignment.active());
    assert!(assignment.expires_at.is_some());
}

#[tokio::test]
async fn security_invariant_approval_reads_the_settings_again() {
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    requestable(&db, ops.id, None, None).await;
    let filed = create_ticket_request(&db, params(alice, "ops", Some(600)))
        .await
        .unwrap();
    RequestableRole::Entity::delete_by_id(ops.id)
        .exec(&db)
        .await
        .unwrap();
    assert!(matches!(
        approve_ticket_request(&db, filed.request.id, None, RequestWeight::ALL).await,
        Err(WarpgateError::InvalidRequest(_))
    ));
    assert!(
        UserRoleAssignment::Entity::find_active()
            .filter(UserRoleAssignment::Column::UserId.eq(alice))
            .count(&db)
            .await
            .unwrap()
            == 0
    );
    let stored = TicketRequest::Entity::find_by_id(filed.request.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, TicketRequestStatus::Pending);
}

/// An approver who was shown a lighter role than the one granted now
/// decides nothing: a role made heavier after the request was shown needs
/// a fresh look. A role that became lighter is approved as shown.
#[tokio::test]
async fn security_invariant_approval_refuses_a_role_heavier_than_shown() {
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    requestable(&db, ops.id, None, None).await;
    let filed = create_ticket_request(&db, params(alice, "ops", Some(600)))
        .await
        .unwrap();
    let shown = request_weight(&RequestSubject::Role(ops.clone()));
    assert!(!shown.is_heavy());

    // Made heavier after it was shown: each setting on its own refuses
    for (any_command, secrets_unmasked) in [(true, false), (false, true), (true, true)] {
        let mut model = ops.clone().into_active_model();
        model.any_command = Set(any_command);
        model.secrets_unmasked = Set(secrets_unmasked);
        model.update(&db).await.unwrap();
        assert!(matches!(
            approve_ticket_request(&db, filed.request.id, None, shown).await,
            Err(WarpgateError::RequestHeavierThanShown)
        ));
        // Shown one setting but not the other: still refused
        let partly = RequestWeight {
            any_command: !any_command,
            secrets_unmasked: !secrets_unmasked,
        };
        if any_command != secrets_unmasked {
            assert!(matches!(
                approve_ticket_request(&db, filed.request.id, None, partly).await,
                Err(WarpgateError::RequestHeavierThanShown)
            ));
        }
    }
    assert_eq!(
        TicketRequest::Entity::find_by_id(filed.request.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .status,
        TicketRequestStatus::Pending
    );
    assert!(
        UserRoleAssignment::Entity::find_active()
            .filter(UserRoleAssignment::Column::UserId.eq(alice))
            .count(&db)
            .await
            .unwrap()
            == 0
    );

    // Shown as heavy as it is: approved. A lighter role than shown is fine
    let mut model = ops.clone().into_active_model();
    model.any_command = Set(false);
    model.secrets_unmasked = Set(true);
    model.update(&db).await.unwrap();
    let approved = approve_ticket_request(&db, filed.request.id, None, RequestWeight::ALL)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approved.status, TicketRequestStatus::Approved);
}

/// A request filed for a target before requests asked for a role
async fn legacy_request(db: &DatabaseConnection, user_id: UserId) -> Uuid {
    let target = targets::create(
        db,
        Actor::Admin,
        &target("legacy", json!({"ssh": {"host": "test.invalid"}})),
    )
    .await
    .unwrap()
    .skip_audit();
    let id = Uuid::new_v4();
    TicketRequest::ActiveModel {
        id: Set(id),
        user_id: Set(user_id),
        target_id: Set(Some(target.id)),
        role_id: Set(None),
        requested_duration_seconds: Set(Some(300)),
        permanent: Set(false),
        description: Set(String::new()),
        status: Set(TicketRequestStatus::Pending),
        resolved_by_user_id: Set(None),
        ticket_id: Set(None),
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

#[tokio::test]
async fn a_request_for_a_target_is_never_approved() {
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    let id = legacy_request(&db, alice).await;
    assert!(matches!(
        approve_ticket_request(&db, id, None, RequestWeight::ALL).await,
        Err(WarpgateError::InvalidRequest(_))
    ));
    assert_eq!(
        Ticket::Entity::find().count(&db).await.unwrap(),
        0,
        "no ticket is minted"
    );
}

/// A denial records where it was made, for the requester; an approval
/// records nothing there
#[tokio::test]
async fn a_denial_records_where_it_was_made() {
    let db = db().await;
    enable(&db, None).await;
    let owner = requester(&db, "owner").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    requestable(&db, ops.id, None, None).await;

    for via in [
        TicketRequestDeniedVia::Admin,
        TicketRequestDeniedVia::Slack,
        TicketRequestDeniedVia::Discord,
    ] {
        let id = create_ticket_request(&db, params(owner, "ops", Some(600)))
            .await
            .unwrap()
            .request
            .id;
        let denied = deny_ticket_request(&db, id, None, None, via)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(denied.denied_via, Some(via));
        let stored = TicketRequest::Entity::find_by_id(id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.status, TicketRequestStatus::Denied);
        assert_eq!(stored.denied_via, Some(via));
        // Decided once: a second denial changes nothing
        assert!(
            deny_ticket_request(&db, id, None, None, TicketRequestDeniedVia::Admin)
                .await
                .unwrap()
                .is_none()
        );
    }

    let id = create_ticket_request(&db, params(owner, "ops", Some(600)))
        .await
        .unwrap()
        .request
        .id;
    let approved = approve_ticket_request(&db, id, None, RequestWeight::ALL)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approved.denied_via, None);
}

/// `grant_end` is total and exact: for every lifetime it either returns
/// an expiry exactly that far from the creation time, or refuses. It refuses
/// only lifetimes that reach past the representable range.
#[test]
fn grant_end_is_total_and_exact() {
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
            match grant_end(created, duration) {
                Ok(expiry) => {
                    assert!(representable);
                    assert_eq!(expiry - created, Duration::seconds(duration));
                }
                Err(DurationOutOfRange) => assert!(!representable, "{created} + {duration}"),
            }
        }
    }
}
