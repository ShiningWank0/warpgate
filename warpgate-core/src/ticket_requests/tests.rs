use sea_orm::{DatabaseConnection, EntityTrait};
use serde_json::json;
use warpgate_db_entities::User;

use super::*;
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

mod agents {
    use sea_orm::{ActiveModelTrait, IntoActiveModel, PaginatorTrait};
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

        // Without the operator's opt-in a human approves, although the same
        // request from a human is approved automatically.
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
}
