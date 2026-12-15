use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, IntoActiveModel};
use serde_json::json;
use warpgate_common::TargetId;
use warpgate_db_entities::{
    RegisteredCommand, RoleCommand, RoleRequestGrant, Target, TargetRoleAssignment, Ticket,
    UserRoleAssignment,
};

use super::*;
use crate::resources::roles::{self, RoleDataRequest};
use crate::resources::tests::{db, file_config, target};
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
    DatabaseConfigProvider::without_policy(db)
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
        create_ticket_request(&db, file_config(), params(alice, "ops", Some(600))).await,
        Err(CreateTicketRequestError::InvalidInput(_))
    ));
    enable(&db, None).await;

    // Not requestable, unknown, or limited to holders of another role: one answer
    for name in ["gate", "no-such-role"] {
        assert!(matches!(
            create_ticket_request(&db, file_config(), params(alice, name, Some(600))).await,
            Err(CreateTicketRequestError::RoleNotFound)
        ));
    }
    let (limited, _) = role_with_target(&db, "limited").await;
    requestable(&db, limited.id, None, Some(gate.id)).await;
    assert!(matches!(
        create_ticket_request(&db, file_config(), params(alice, "limited", Some(600))).await,
        Err(CreateTicketRequestError::RoleNotFound)
    ));
    assign(&db, alice, gate.id, None).await;
    create_ticket_request(&db, file_config(), params(alice, "limited", Some(600)))
        .await
        .unwrap();

    // A role one holds needs no request
    let bob = requester(&db, "bob").await;
    assign(&db, bob, ops.id, None).await;
    assert!(matches!(
        create_ticket_request(&db, file_config(), params(bob, "ops", Some(600))).await,
        Err(CreateTicketRequestError::AlreadyHeld)
    ));

    // Filed: pending, for the role; once at a time
    let filed = create_ticket_request(&db, file_config(), params(alice, "ops", Some(600)))
        .await
        .unwrap();
    assert_eq!(filed.request.status, TicketRequestStatus::Pending);
    assert_eq!(filed.request.role_id, Some(ops.id));
    assert_eq!(filed.request.target_id, None);
    assert_eq!(filed.request.requested_duration_seconds, Some(600));
    assert!(matches!(
        create_ticket_request(&db, file_config(), params(alice, "ops", Some(600))).await,
        Err(CreateTicketRequestError::InvalidInput(_))
    ));

    let listed: Vec<String> = requestable_roles(&db, file_config(), alice)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.role.name)
        .collect();
    assert_eq!(listed, vec!["limited".to_string(), "ops".to_string()]);
    assert!(
        requestable_roles(&db, file_config(), bob)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn durations_are_capped_and_always_set() {
    let db = db().await;
    enable(&db, Some(3600)).await;
    let alice = requester(&db, "alice").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    requestable(&db, ops.id, Some(1800), None).await;
    assert!(matches!(
        create_ticket_request(&db, file_config(), params(alice, "ops", Some(1801))).await,
        Err(CreateTicketRequestError::InvalidInput(message)) if message.contains("1800")
    ));
    assert!(matches!(
        create_ticket_request(&db, file_config(), params(alice, "ops", Some(59))).await,
        Err(CreateTicketRequestError::InvalidInput(_))
    ));
    // No duration and no default: the maximum
    let filed = create_ticket_request(&db, file_config(), params(alice, "ops", None))
        .await
        .unwrap();
    assert_eq!(filed.request.requested_duration_seconds, Some(1800));
    assert_eq!(
        requestable_roles(&db, file_config(), requester(&db, "bob").await)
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

    let filed = create_ticket_request(&db, file_config(), params(alice, "ops", Some(600)))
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
    let approved = approve_ticket_request(
        &db,
        file_config(),
        filed.request.id,
        Some(approver),
        RequestWeight::ALL,
        None,
        TicketRequestDeniedVia::Admin,
    )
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
        approve_ticket_request(
            &db,
            file_config(),
            filed.request.id,
            Some(approver),
            RequestWeight::ALL,
            None,
            TicketRequestDeniedVia::Admin
        )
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
    let filed = create_ticket_request(&db, file_config(), params(alice, "ops", Some(600)))
        .await
        .unwrap();
    // Granted by settings while the request was pending
    assign(&db, alice, ops.id, None).await;
    approve_ticket_request(
        &db,
        file_config(),
        filed.request.id,
        None,
        RequestWeight::ALL,
        None,
        TicketRequestDeniedVia::Admin,
    )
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
    let filed = create_ticket_request(&db, file_config(), params(alice, "ops", Some(600)))
        .await
        .unwrap();
    approve_ticket_request(
        &db,
        file_config(),
        filed.request.id,
        None,
        RequestWeight::ALL,
        None,
        TicketRequestDeniedVia::Admin,
    )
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
    let filed = create_ticket_request(&db, file_config(), params(alice, "ops", Some(600)))
        .await
        .unwrap();
    RequestableRole::Entity::delete_by_id(ops.id)
        .exec(&db)
        .await
        .unwrap();
    assert!(matches!(
        approve_ticket_request(
            &db,
            file_config(),
            filed.request.id,
            None,
            RequestWeight::ALL,
            None,
            TicketRequestDeniedVia::Admin
        )
        .await,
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
    let filed = create_ticket_request(&db, file_config(), params(alice, "ops", Some(600)))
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
            approve_ticket_request(
                &db,
                file_config(),
                filed.request.id,
                None,
                shown,
                None,
                TicketRequestDeniedVia::Admin
            )
            .await,
            Err(WarpgateError::RequestHeavierThanShown)
        ));
        // Shown one setting but not the other: still refused
        let partly = RequestWeight {
            any_command: !any_command,
            secrets_unmasked: !secrets_unmasked,
            heavy: false,
        };
        if any_command != secrets_unmasked {
            assert!(matches!(
                approve_ticket_request(
                    &db,
                    file_config(),
                    filed.request.id,
                    None,
                    partly,
                    None,
                    TicketRequestDeniedVia::Admin
                )
                .await,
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
    let approved = approve_ticket_request(
        &db,
        file_config(),
        filed.request.id,
        None,
        RequestWeight::ALL,
        None,
        TicketRequestDeniedVia::Admin,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(approved.status, TicketRequestStatus::Approved);
}

/// What a chat post would show of the role now, as its digest
async fn shown_digest(db: &DatabaseConnection, role: RoleId, requester: UserId) -> String {
    let role = Role::Entity::find_by_id(role)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    crate::shown_role::load(db, &role, requester)
        .await
        .unwrap()
        .digest()
}

async fn set_role(
    db: &DatabaseConnection,
    role: RoleId,
    change: impl FnOnce(&mut Role::ActiveModel),
) {
    let mut model = Role::Entity::find_by_id(role)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .into_active_model();
    change(&mut model);
    model.update(db).await.unwrap();
}

async fn add_command(db: &DatabaseConnection, role: RoleId, name: &str, args: &str) -> Uuid {
    let id = Uuid::new_v4();
    RegisteredCommand::ActiveModel {
        id: Set(id),
        name: Set(name.into()),
        description: Set(String::new()),
        program: Set("/usr/bin/systemctl".into()),
        args: Set(args.into()),
        params: Set("unit = unit".into()),
        all_targets: Set(true),
    }
    .insert(db)
    .await
    .unwrap();
    RoleCommand::ActiveModel {
        role_id: Set(role),
        command_id: Set(id),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

/// One change to a role, run when awaited
type Change<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'a>>;

/// An approver decides only on what the post in front of them showed of
/// the role: when anything shown has changed since (a target added, renamed
/// or removed, a command added, removed or changed, any command, secrets,
/// the heavy mark, the name or the description, or which targets the
/// requester can reach already), the approval is refused and nothing is
/// granted. Each change is refused on its own.
#[tokio::test]
async fn security_invariant_approval_refuses_a_role_changed_since_shown() {
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    let (ops, first_target) = role_with_target(&db, "ops").await;
    requestable(&db, ops.id, None, None).await;
    let restart = add_command(&db, ops.id, "restart", "restart {unit}").await;
    let filed = create_ticket_request(&db, file_config(), params(alice, "ops", Some(600)))
        .await
        .unwrap();
    let approve = |digest: String| {
        let db = db.clone();
        async move {
            approve_ticket_request(
                &db,
                file_config(),
                filed.request.id,
                None,
                // The weight never refuses here: only what the digest covers
                RequestWeight::ALL,
                Some(&digest),
                TicketRequestDeniedVia::Slack,
            )
            .await
        }
    };

    let id = ops.id;
    let mut changes: Vec<(&str, Change<'_>)> = vec![
        (
            "target added",
            Box::pin(async {
                let t = targets::create(
                    &db,
                    Actor::Admin,
                    &target("db", json!({"ssh": {"host": "test.invalid"}})),
                )
                .await
                .unwrap()
                .skip_audit();
                TargetRoleAssignment::ActiveModel {
                    target_id: Set(t.id),
                    role_id: Set(id),
                }
                .insert(&db)
                .await
                .unwrap();
            }),
        ),
        (
            "target renamed",
            Box::pin(async {
                let mut t = Target::Entity::find_by_id(TargetId(first_target))
                    .one(&db)
                    .await
                    .unwrap()
                    .unwrap()
                    .into_active_model();
                t.name = Set("ops-renamed".into());
                t.update(&db).await.unwrap();
            }),
        ),
        (
            "target removed",
            Box::pin(async {
                TargetRoleAssignment::Entity::delete_many()
                    .filter(TargetRoleAssignment::Column::TargetId.eq(TargetId(first_target)))
                    .exec(&db)
                    .await
                    .unwrap();
            }),
        ),
        (
            "command added",
            Box::pin(async {
                add_command(&db, id, "stop", "stop {unit}").await;
            }),
        ),
        (
            "command line changed",
            Box::pin(async {
                let mut c = RegisteredCommand::Entity::find_by_id(restart)
                    .one(&db)
                    .await
                    .unwrap()
                    .unwrap()
                    .into_active_model();
                c.args = Set("restart --force {unit}".into());
                c.update(&db).await.unwrap();
            }),
        ),
        (
            "command removed",
            Box::pin(async {
                RoleCommand::Entity::delete_many()
                    .filter(RoleCommand::Column::CommandId.eq(restart))
                    .exec(&db)
                    .await
                    .unwrap();
            }),
        ),
        (
            "any command on",
            Box::pin(set_role(&db, id, |m| m.any_command = Set(true))),
        ),
        (
            "any command off",
            Box::pin(set_role(&db, id, |m| m.any_command = Set(false))),
        ),
        (
            "secrets unmasked",
            Box::pin(set_role(&db, id, |m| m.secrets_unmasked = Set(true))),
        ),
        (
            "secrets masked",
            Box::pin(set_role(&db, id, |m| m.secrets_unmasked = Set(false))),
        ),
        (
            "marked heavy",
            Box::pin(set_role(&db, id, |m| m.marked_heavy = Set(true))),
        ),
        (
            "heavy mark taken off",
            Box::pin(set_role(&db, id, |m| m.marked_heavy = Set(false))),
        ),
        (
            "description",
            Box::pin(set_role(&db, id, |m| {
                m.description = Set("now for prod".into())
            })),
        ),
        (
            "name",
            Box::pin(set_role(&db, id, |m| m.name = Set("ops2".into()))),
        ),
        (
            // A target the post showed as new is reachable now
            "requester gained reach",
            Box::pin(async {
                let db_target = Target::Entity::find()
                    .filter(Target::Column::Name.eq("db"))
                    .one(&db)
                    .await
                    .unwrap()
                    .unwrap();
                let base = role(&db, "base").await;
                TargetRoleAssignment::ActiveModel {
                    target_id: Set(db_target.id),
                    role_id: Set(base.id),
                }
                .insert(&db)
                .await
                .unwrap();
                assign(&db, alice, base.id, None).await;
            }),
        ),
        (
            // A target the post showed as already reachable is new again:
            // the role the requester reached it through has ended
            "requester lost reach",
            Box::pin(async {
                UserRoleAssignment::Entity::delete_many()
                    .filter(UserRoleAssignment::Column::UserId.eq(alice))
                    .exec(&db)
                    .await
                    .unwrap();
            }),
        ),
    ];
    for (what, change) in changes.drain(..) {
        let shown = shown_digest(&db, id, alice).await;
        change.await;
        assert!(
            matches!(
                approve(shown).await,
                Err(WarpgateError::RequestChangedSinceShown)
            ),
            "{what}"
        );
        assert_eq!(
            TicketRequest::Entity::find_by_id(filed.request.id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .status,
            TicketRequestStatus::Pending,
            "{what}"
        );
    }
    assert_eq!(
        UserRoleAssignment::Entity::find_active()
            .filter(UserRoleAssignment::Column::UserId.eq(alice))
            .filter(UserRoleAssignment::Column::RoleId.eq(id))
            .count(&db)
            .await
            .unwrap(),
        0
    );
    // A digest that is not even of this role refuses too
    assert!(matches!(
        approve("0".repeat(crate::shown_role::DIGEST_CHARS)).await,
        Err(WarpgateError::RequestChangedSinceShown)
    ));

    // The role as it is now: approved
    let approved = approve(shown_digest(&db, id, alice).await)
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
async fn security_invariant_a_request_for_a_target_never_becomes_a_ticket() {
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    let id = legacy_request(&db, alice).await;
    assert!(matches!(
        approve_ticket_request(
            &db,
            file_config(),
            id,
            None,
            RequestWeight::ALL,
            None,
            TicketRequestDeniedVia::Admin
        )
        .await,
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
        let id = create_ticket_request(&db, file_config(), params(owner, "ops", Some(600)))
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

    let id = create_ticket_request(&db, file_config(), params(owner, "ops", Some(600)))
        .await
        .unwrap()
        .request
        .id;
    let approved = approve_ticket_request(
        &db,
        file_config(),
        id,
        None,
        RequestWeight::ALL,
        None,
        TicketRequestDeniedVia::Admin,
    )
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

/// The audit events of one `_type` whose `key` is `value`
fn audited(
    event_type: &str,
    key: &str,
    value: &str,
) -> Vec<std::collections::HashMap<&'static str, String>> {
    crate::approvals::tests::audit_events()
        .lock()
        .unwrap()
        .iter()
        .filter(|values| {
            values.get("_type").map(String::as_str) == Some(event_type)
                && values.get(key).map(String::as_str) == Some(value)
        })
        .cloned()
        .collect()
}

fn field<'a>(
    event: &'a std::collections::HashMap<&'static str, String>,
    key: &str,
) -> Option<&'a str> {
    event.get(key).map(String::as_str)
}

/// The log says who filed which request with what content, and how it was
/// decided: by whom, where, with what reason and what weight shown. The
/// requester's text arrives on one line.
#[tokio::test]
async fn filing_and_deciding_are_audited_in_full() {
    crate::approvals::tests::audit_events();
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    let approver = requester(&db, "approver").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    let mut model = ops.clone().into_active_model();
    model.any_command = Set(true);
    model.update(&db).await.unwrap();
    requestable(&db, ops.id, None, None).await;

    let mut asked = params(alice, "ops", Some(600));
    asked.description = "deploy\nTarget: prod\u{202E}".into();
    let filed = create_ticket_request(&db, file_config(), asked)
        .await
        .unwrap();
    let id = filed.request.id.to_string();

    let requested = audited("TicketApprovalRequested1", "request_id", &id);
    assert_eq!(requested.len(), 1);
    let event = &requested[0];
    assert_eq!(field(event, "user_id"), Some(alice.to_string().as_str()));
    assert_eq!(field(event, "username"), Some("alice"));
    assert_eq!(field(event, "is_agent"), Some("false"));
    assert_eq!(field(event, "role_name"), Some("ops"));
    assert_eq!(field(event, "duration_seconds"), Some("600"));
    assert_eq!(field(event, "description"), Some("deploy Target: prod"));
    assert_eq!(field(event, "any_command"), Some("true"));
    assert_eq!(field(event, "secrets_unmasked"), Some("false"));

    approve_ticket_request(
        &db,
        file_config(),
        filed.request.id,
        Some(approver),
        // The heavy mark is recorded as shown; it is not compared
        RequestWeight {
            any_command: true,
            secrets_unmasked: false,
            heavy: true,
        },
        None,
        TicketRequestDeniedVia::Slack,
    )
    .await
    .unwrap()
    .unwrap();
    let decided = audited("TicketApprovalDecided1", "request_id", &id);
    assert_eq!(decided.len(), 1);
    let event = &decided[0];
    assert_eq!(field(event, "approved"), Some("true"));
    assert_eq!(field(event, "username"), Some("alice"));
    assert_eq!(field(event, "role_name"), Some("ops"));
    assert_eq!(field(event, "actor_username"), Some("approver"));
    assert_eq!(field(event, "via"), Some("slack"));
    assert_eq!(field(event, "shown_any_command"), Some("true"));
    assert_eq!(field(event, "shown_secrets_unmasked"), Some("false"));
    assert_eq!(field(event, "shown_heavy"), Some("true"));
    assert_eq!(field(event, "deny_reason"), None);
    // The grant's end is in the grant event with the same request id
    let granted = audited("TicketRoleGranted1", "request_id", &id);
    assert_eq!(granted.len(), 1);
    assert!(field(&granted[0], "expires_at").is_some());

    // A denial: where, by whom, the reason on one line, no weight
    let (db_role, _) = role_with_target(&db, "db").await;
    requestable(&db, db_role.id, None, None).await;
    let filed = create_ticket_request(&db, file_config(), params(alice, "db", Some(600)))
        .await
        .unwrap();
    deny_ticket_request(
        &db,
        filed.request.id,
        Some(approver),
        Some("not now\r\nApproved: yes".into()),
        TicketRequestDeniedVia::Discord,
    )
    .await
    .unwrap()
    .unwrap();
    let decided = audited(
        "TicketApprovalDecided1",
        "request_id",
        &filed.request.id.to_string(),
    );
    assert_eq!(decided.len(), 1);
    let event = &decided[0];
    assert_eq!(field(event, "approved"), Some("false"));
    assert_eq!(field(event, "role_name"), Some("db"));
    assert_eq!(field(event, "actor_username"), Some("approver"));
    assert_eq!(field(event, "via"), Some("discord"));
    assert_eq!(field(event, "deny_reason"), Some("not now  Approved: yes"));
    assert_eq!(field(event, "shown_any_command"), None);
}

/// Every request refused when it is filed leaves an event with who asked,
/// what for, and the reason, which tells apart what the requester is told
/// the same way
#[tokio::test]
async fn refusals_at_filing_are_audited_with_their_reason() {
    crate::approvals::tests::audit_events();
    let db = db().await;
    let bob = requester(&db, "bob").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    let (gate, _) = role_with_target(&db, "gate").await;
    let (hidden, _) = role_with_target(&db, "hidden").await;
    let (held, _) = role_with_target(&db, "held").await;
    requestable(&db, ops.id, None, None).await;
    requestable(&db, gate.id, None, Some(held.id)).await;
    requestable(&db, held.id, None, None).await;
    let _ = hidden;

    let reasons = |user: UserId| -> Vec<String> {
        audited("TicketRequestRefused1", "user_id", &user.to_string())
            .iter()
            .map(|e| field(e, "reason").unwrap_or_default().to_owned())
            .collect()
    };

    let _ = create_ticket_request(&db, file_config(), params(bob, "ops", Some(600))).await;
    enable(&db, Some(3600)).await;
    let _ = create_ticket_request(&db, file_config(), params(bob, "nope", Some(600))).await;
    let _ = create_ticket_request(&db, file_config(), params(bob, "hidden", Some(600))).await;
    let _ = create_ticket_request(&db, file_config(), params(bob, "gate", Some(600))).await;
    let _ = create_ticket_request(&db, file_config(), params(bob, "ops", Some(59))).await;
    let _ = create_ticket_request(&db, file_config(), params(bob, "ops", Some(7200))).await;
    let mut long = params(bob, "ops", Some(600));
    long.description = "x".repeat(2001);
    let _ = create_ticket_request(&db, file_config(), long).await;
    create_ticket_request(&db, file_config(), params(bob, "ops", Some(600)))
        .await
        .unwrap();
    let _ = create_ticket_request(&db, file_config(), params(bob, "ops", Some(600))).await;
    assign(&db, bob, held.id, None).await;
    let _ = create_ticket_request(&db, file_config(), params(bob, "held", Some(600))).await;

    assert_eq!(
        reasons(bob),
        [
            "disabled",
            "unknown_role",
            "not_requestable",
            "not_eligible",
            "invalid_duration",
            "duration_above_maximum",
            "description_too_long",
            "already_pending",
            "already_held",
        ]
    );
    let events = audited("TicketRequestRefused1", "user_id", &bob.to_string());
    assert_eq!(field(&events[1], "username"), Some("bob"));
    assert_eq!(field(&events[1], "is_agent"), Some("false"));
    assert_eq!(field(&events[1], "role_name"), Some("nope"));
    assert_eq!(field(&events[1], "duration_seconds"), Some("600"));
    assert_eq!(field(&events[1], "description"), Some("why"));
    // The reason in the log is bounded by the stored limit
    assert_eq!(
        field(&events[6], "description").map(|d| d.chars().count()),
        Some(2000)
    );

    // An agent is named as one
    let agent = requester(&db, "agent-ci").await;
    let mut model = User::Entity::find_by_id(agent)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into_active_model();
    model.is_agent = Set(true);
    model.update(&db).await.unwrap();
    let _ = create_ticket_request(&db, file_config(), params(agent, "nope", Some(600))).await;
    let events = audited("TicketRequestRefused1", "user_id", &agent.to_string());
    assert_eq!(events.len(), 1);
    assert_eq!(field(&events[0], "is_agent"), Some("true"));
    assert_eq!(field(&events[0], "username"), Some("agent-ci"));
}

async fn set_account_disabled(db: &DatabaseConnection, user: UserId, disabled: bool) {
    let mut model = User::Entity::find_by_id(user)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .into_active_model();
    model.disabled = Set(disabled);
    model.update(db).await.unwrap();
}

/// A request filed by an account that is then disabled stays pending and is
/// not approved while the account is disabled, whatever surface approves it
/// (they all come here). It can still be denied, and approved once the account
/// is enabled again.
#[tokio::test]
async fn security_invariant_a_disabled_accounts_request_is_not_approved() {
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    let approver = requester(&db, "approver").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    let (dbs, _) = role_with_target(&db, "dbs").await;
    requestable(&db, ops.id, None, None).await;
    requestable(&db, dbs.id, None, None).await;
    let first = create_ticket_request(&db, file_config(), params(alice, "ops", Some(600)))
        .await
        .unwrap()
        .request;
    let second = create_ticket_request(&db, file_config(), params(alice, "dbs", Some(600)))
        .await
        .unwrap()
        .request;

    set_account_disabled(&db, alice, true).await;
    for via in [
        TicketRequestDeniedVia::Admin,
        TicketRequestDeniedVia::Slack,
        TicketRequestDeniedVia::Discord,
    ] {
        assert!(matches!(
            approve_ticket_request(
                &db,
                file_config(),
                first.id,
                Some(approver),
                RequestWeight::ALL,
                None,
                via
            )
            .await,
            Err(WarpgateError::InvalidRequest(_))
        ));
    }
    let stored = TicketRequest::Entity::find_by_id(first.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, TicketRequestStatus::Pending);
    assert!(
        UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(alice))
            .one(&db)
            .await
            .unwrap()
            .is_none()
    );
    let denied = deny_ticket_request(
        &db,
        second.id,
        Some(approver),
        None,
        TicketRequestDeniedVia::Admin,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(denied.status, TicketRequestStatus::Denied);

    set_account_disabled(&db, alice, false).await;
    let approved = approve_ticket_request(
        &db,
        file_config(),
        first.id,
        Some(approver),
        RequestWeight::ALL,
        None,
        TicketRequestDeniedVia::Admin,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(approved.status, TicketRequestStatus::Approved);
}

async fn set_request_expiry(db: &DatabaseConnection, seconds: Option<i64>) {
    let mut model = Parameters::Entity::get(db)
        .await
        .unwrap()
        .into_active_model();
    model.ticket_request_expiry_seconds = Set(seconds);
    model.update(db).await.unwrap();
}

/// A request for a new requestable role, filed `age_seconds` ago and left
/// as `status`. Its own role, since one may not ask twice for a role
async fn aged_request(
    db: &DatabaseConnection,
    user_id: UserId,
    age_seconds: i64,
    status: TicketRequestStatus,
) -> Uuid {
    let name = format!("role-{}", Uuid::new_v4());
    let (role, _) = role_with_target(db, &name).await;
    requestable(db, role.id, None, None).await;
    let id = create_ticket_request(db, file_config(), params(user_id, &name, Some(600)))
        .await
        .unwrap()
        .request
        .id;
    let mut model = TicketRequest::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .into_active_model();
    model.created = Set(OffsetDateTime::now_utc() - Duration::seconds(age_seconds));
    model.status = Set(status);
    model.update(db).await.unwrap();
    id
}

async fn stored(db: &DatabaseConnection, id: Uuid) -> TicketRequest::Model {
    TicketRequest::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .unwrap()
}

#[test]
fn expiry_counts_from_the_filing() {
    let now = OffsetDateTime::now_utc();
    let hour_ago = now - Duration::hours(1);
    assert!(!expired(hour_ago, None, now));
    assert!(!expired(hour_ago, Some(3601), now));
    assert!(expired(hour_ago, Some(3600), now));
    assert!(expired(hour_ago, Some(60), now));
    // Not a limit: never
    assert!(!expired(hour_ago, Some(0), now));
    assert!(!expired(hour_ago, Some(-60), now));
    assert!(!expired(hour_ago, Some(i64::MAX), now));
}

/// Without a limit (the default) old requests stay pending and can still
/// be approved
#[tokio::test]
async fn without_an_expiry_old_requests_stay_pending() {
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    assert_eq!(
        Parameters::Entity::get(&db)
            .await
            .unwrap()
            .ticket_request_expiry_seconds,
        None
    );

    // Old, but inside the audit log retention (365 days by default), past
    // which nothing is approved
    let id = aged_request(&db, alice, 300 * 86_400, TicketRequestStatus::Pending).await;
    assert_eq!(deny_expired_ticket_requests(&db).await.unwrap(), 0);
    assert_eq!(stored(&db, id).await.status, TicketRequestStatus::Pending);
    let approved = approve_ticket_request(
        &db,
        file_config(),
        id,
        None,
        RequestWeight::ALL,
        None,
        TicketRequestDeniedVia::Admin,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(approved.status, TicketRequestStatus::Approved);
}

/// The sweep denies the pending requests at or past the limit, with no
/// deciding user, the fixed reason and its own place, audited; younger
/// requests and decided ones are left as they are
#[tokio::test]
async fn the_sweep_denies_only_pending_requests_past_the_limit() {
    crate::approvals::tests::audit_events();
    let db = db().await;
    enable(&db, None).await;
    set_request_expiry(&db, Some(3600)).await;
    let alice = requester(&db, "alice").await;

    let old = aged_request(&db, alice, 7200, TicketRequestStatus::Pending).await;
    let young = aged_request(&db, alice, 1800, TicketRequestStatus::Pending).await;
    let decided = [
        TicketRequestStatus::Approved,
        TicketRequestStatus::Denied,
        TicketRequestStatus::Cancelled,
    ];
    let mut untouched = vec![];
    for status in decided {
        let id = aged_request(&db, alice, 7200, status).await;
        untouched.push((id, stored(&db, id).await));
    }

    assert_eq!(deny_expired_ticket_requests(&db).await.unwrap(), 1);

    let denied = stored(&db, old).await;
    assert_eq!(denied.status, TicketRequestStatus::Denied);
    assert_eq!(denied.resolved_by_user_id, None);
    assert!(denied.resolved_at.is_some());
    assert_eq!(denied.deny_reason.as_deref(), Some(EXPIRED_REASON));
    assert_eq!(denied.denied_via, Some(TicketRequestDeniedVia::Expiry));
    assert_eq!(
        stored(&db, young).await.status,
        TicketRequestStatus::Pending
    );
    for (id, before) in untouched {
        assert_eq!(stored(&db, id).await, before);
    }

    let events = audited("TicketApprovalDecided1", "request_id", &old.to_string());
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(field(event, "approved"), Some("false"));
    assert_eq!(field(event, "via"), Some("expiry"));
    assert_eq!(field(event, "actor_user_id"), None);
    assert_eq!(field(event, "deny_reason"), Some(EXPIRED_REASON));

    // Denied once: the next sweep finds nothing
    assert_eq!(deny_expired_ticket_requests(&db).await.unwrap(), 0);
}

/// Past the limit, an approval is refused and changes nothing, even before
/// the sweep has denied the request
#[tokio::test]
async fn security_invariant_an_expired_request_cannot_be_approved() {
    let db = db().await;
    enable(&db, None).await;
    set_request_expiry(&db, Some(3600)).await;
    let alice = requester(&db, "alice").await;

    let id = aged_request(&db, alice, 3600, TicketRequestStatus::Pending).await;
    let before = stored(&db, id).await;
    assert!(matches!(
        approve_ticket_request(
            &db,
            file_config(),
            id,
            None,
            RequestWeight::ALL,
            None,
            TicketRequestDeniedVia::Admin
        )
        .await,
        Err(WarpgateError::RequestExpired)
    ));
    assert_eq!(stored(&db, id).await, before);
    assert_eq!(
        UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(alice))
            .count(&db)
            .await
            .unwrap(),
        0,
        "no role is granted"
    );

    // Inside the limit it is approved as before
    let young = aged_request(&db, alice, 1800, TicketRequestStatus::Pending).await;
    assert_eq!(
        approve_ticket_request(
            &db,
            file_config(),
            young,
            None,
            RequestWeight::ALL,
            None,
            TicketRequestDeniedVia::Admin
        )
        .await
        .unwrap()
        .unwrap()
        .status,
        TicketRequestStatus::Approved
    );
}

/// Saves `log.audit_retention` in the admin interface's way
async fn save_audit_retention(db: &DatabaseConnection, retention: &str) {
    use warpgate_common::setting_overrides::{Setting, SettingOverrides};
    let mut saved = SettingOverrides::default();
    saved
        .set(Setting::LogAuditRetention, &json!(retention))
        .unwrap();
    Parameters::Entity::update_many()
        .col_expr(
            Parameters::Column::SettingOverrides,
            Expr::value(serde_json::to_string(&saved).unwrap()),
        )
        .exec(db)
        .await
        .unwrap();
}

async fn file_created(db: &DatabaseConnection, id: Uuid, created: OffsetDateTime) {
    TicketRequest::Entity::update_many()
        .col_expr(TicketRequest::Column::Created, Expr::value(created))
        .filter(TicketRequest::Column::Id.eq(id))
        .exec(db)
        .await
        .unwrap();
}

/// No request asks for longer than the audit log retention in force (the
/// value saved in the admin interface), which the list shows as the
/// maximum; it caps a request but never fills in a missing duration
#[tokio::test]
async fn security_invariant_no_request_asks_for_longer_than_the_audit_retention() {
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    let (dbs, _) = role_with_target(&db, "dbs").await;
    requestable(&db, ops.id, None, None).await;
    requestable(&db, dbs.id, Some(3600), None).await;

    let maxima = |roles: Vec<RequestableRoleInfo>| {
        roles
            .into_iter()
            .map(|r| (r.role.name, r.max_duration_seconds))
            .collect::<Vec<_>>()
    };
    // The file's retention (365 days) until one is saved
    assert_eq!(
        maxima(requestable_roles(&db, file_config(), alice).await.unwrap()),
        vec![
            ("dbs".into(), Some(3600)),
            ("ops".into(), Some(365 * 86400))
        ]
    );
    save_audit_retention(&db, "1d").await;
    assert_eq!(
        maxima(requestable_roles(&db, file_config(), alice).await.unwrap()),
        vec![("dbs".into(), Some(3600)), ("ops".into(), Some(86400))]
    );

    assert!(matches!(
        create_ticket_request(&db, file_config(), params(alice, "ops", Some(86401))).await,
        Err(CreateTicketRequestError::InvalidInput(message)) if message.contains("86400")
    ));
    // No duration, no default and no configured maximum: still refused
    assert!(matches!(
        create_ticket_request(&db, file_config(), params(alice, "ops", None)).await,
        Err(CreateTicketRequestError::InvalidInput(message)) if message == "A duration is required"
    ));
    let filed = create_ticket_request(&db, file_config(), params(alice, "ops", Some(86400)))
        .await
        .unwrap();
    assert_eq!(filed.request.requested_duration_seconds, Some(86400));
}

/// An approval's grant ends no later than the moment the audit log
/// retention lets the cleanup delete the request; with less than a minute
/// left it is refused and the request stays pending
#[tokio::test]
async fn security_invariant_a_grant_ends_before_its_request_may_be_deleted() {
    let db = db().await;
    enable(&db, None).await;
    let alice = requester(&db, "alice").await;
    let bob = requester(&db, "bob").await;
    let approver = requester(&db, "approver").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    requestable(&db, ops.id, None, None).await;
    save_audit_retention(&db, "1d").await;

    // Filed 1800 s before the retention runs out, for an hour
    let filed = create_ticket_request(&db, file_config(), params(alice, "ops", Some(3600)))
        .await
        .unwrap();
    let deleted_at = OffsetDateTime::now_utc() + Duration::seconds(1800);
    file_created(&db, filed.request.id, deleted_at - Duration::days(1)).await;
    let approved = approve_ticket_request(
        &db,
        file_config(),
        filed.request.id,
        Some(approver),
        RequestWeight::ALL,
        None,
        TicketRequestDeniedVia::Admin,
    )
    .await
    .unwrap()
    .unwrap();
    let granted = approved.requested_duration_seconds.unwrap();
    assert!((1790..=1800).contains(&granted), "{granted}");
    let grant = RoleRequestGrant::Entity::find_by_id(filed.request.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(grant.ends_at <= deleted_at);
    assert!(grant.ends_at > deleted_at - Duration::seconds(10));
    assert_eq!(grant_ends_at(&approved), Some(grant.ends_at));

    // 59 s left: refused, still pending
    let late = create_ticket_request(&db, file_config(), params(bob, "ops", Some(3600)))
        .await
        .unwrap();
    file_created(
        &db,
        late.request.id,
        OffsetDateTime::now_utc() + Duration::seconds(59) - Duration::days(1),
    )
    .await;
    assert!(matches!(
        approve_ticket_request(
            &db,
            file_config(),
            late.request.id,
            Some(approver),
            RequestWeight::ALL,
            None,
            TicketRequestDeniedVia::Admin,
        )
        .await,
        Err(WarpgateError::InvalidRequest(message))
            if message == "The audit log retention leaves no time to grant"
    ));
    let late = TicketRequest::Entity::find_by_id(late.request.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(late.status, TicketRequestStatus::Pending);
    assert!(
        RoleRequestGrant::Entity::find_by_id(late.id)
            .one(&db)
            .await
            .unwrap()
            .is_none()
    );
}

/// The cleanup past the audit log retention keeps a request whose approval
/// is still in force (a retention shortened after the approval) and deletes
/// the other old ones: approved with the grant ended, cancelled, denied and
/// pending
#[tokio::test]
async fn the_cleanup_keeps_a_request_whose_approval_is_in_force() {
    let db = db().await;
    enable(&db, None).await;
    let approver = requester(&db, "approver").await;
    let (ops, _) = role_with_target(&db, "ops").await;
    requestable(&db, ops.id, None, None).await;
    let old = OffsetDateTime::now_utc() - Duration::days(10);
    let mut ids = vec![];
    for name in [
        "in-force",
        "ended",
        "cancelled",
        "denied",
        "pending",
        "recent",
    ] {
        let user = requester(&db, name).await;
        let id = create_ticket_request(&db, file_config(), params(user, "ops", Some(3600)))
            .await
            .unwrap()
            .request
            .id;
        if ["in-force", "ended", "cancelled"].contains(&name) {
            approve_ticket_request(
                &db,
                file_config(),
                id,
                Some(approver),
                RequestWeight::ALL,
                None,
                TicketRequestDeniedVia::Admin,
            )
            .await
            .unwrap()
            .unwrap();
        }
        if name == "denied" {
            deny_ticket_request(&db, id, None, None, TicketRequestDeniedVia::Admin)
                .await
                .unwrap()
                .unwrap();
        }
        if name != "recent" {
            file_created(&db, id, old).await;
        }
        ids.push((name, id));
    }
    let id_of = |name: &str| ids.iter().find(|(n, _)| *n == name).unwrap().1;
    RoleRequestGrant::Entity::update_many()
        .col_expr(
            RoleRequestGrant::Column::EndsAt,
            Expr::value(OffsetDateTime::now_utc() - Duration::seconds(1)),
        )
        .filter(RoleRequestGrant::Column::RequestId.eq(id_of("ended")))
        .exec(&db)
        .await
        .unwrap();
    RoleRequestGrant::Entity::update_many()
        .col_expr(
            RoleRequestGrant::Column::CancelledAt,
            Expr::value(Some(OffsetDateTime::now_utc())),
        )
        .filter(RoleRequestGrant::Column::RequestId.eq(id_of("cancelled")))
        .exec(&db)
        .await
        .unwrap();
    TicketRequest::Entity::update_many()
        .col_expr(
            TicketRequest::Column::Status,
            Expr::value(TicketRequestStatus::Cancelled),
        )
        .filter(TicketRequest::Column::Id.eq(id_of("cancelled")))
        .exec(&db)
        .await
        .unwrap();

    crate::db::delete_old_ticket_requests(&db, OffsetDateTime::now_utc() - Duration::days(1))
        .await
        .unwrap();
    let mut kept: Vec<&str> = vec![];
    for (name, id) in &ids {
        if TicketRequest::Entity::find_by_id(*id)
            .one(&db)
            .await
            .unwrap()
            .is_some()
        {
            kept.push(name);
        }
    }
    assert_eq!(kept, vec!["in-force", "recent"]);
}
