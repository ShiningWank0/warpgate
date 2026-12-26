use std::time::Duration as StdDuration;

use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, IntoActiveModel};
use serde_json::json;
use time::Duration;
use warpgate_common::auth::{
    RememberApprovalBy, StoredCredential, StoredCredentialFingerprint, StoredCredentialKind,
    WebApprovalMatchKey,
};
use warpgate_common::request_weight::RequestWeight;
use warpgate_common::{NodeId, Protocol, TargetId, TargetSessionId};
use warpgate_db_entities::SessionApprovalRequest::{
    ApprovalActor, NewRequest, RequestAsk, upsert_request,
};
use warpgate_db_entities::{RequestableRole, TargetRoleAssignment, TargetSession};

use super::*;
use crate::approvals::{ApprovalDecision, approval_is_remembered, record_decision};
use crate::resources::roles::{self, RoleDataRequest};
use crate::resources::tests::{db, file_config, target};
use crate::resources::{Actor, targets};
use crate::ticket_requests::approve_ticket_request;
use crate::{ConfigProvider, DatabaseConfigProvider, role_assignments};

async fn user(db: &DatabaseConnection, username: &str) -> UserId {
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

/// A requestable role `name` that grants a new target of the same name
async fn role(db: &DatabaseConnection, name: &str) -> (RoleId, TargetId) {
    let role = roles::create(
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
    .skip_audit();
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
    RequestableRole::ActiveModel {
        role_id: Set(role.id),
        max_duration_seconds: Set(None),
        requestable_by_role_id: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    (role.id, target.id)
}

async fn setup() -> DatabaseConnection {
    let db = db().await;
    let mut model = Parameters::Entity::get(&db)
        .await
        .unwrap()
        .into_active_model();
    model.ticket_self_service_enabled = Set(true);
    model.ticket_max_duration_seconds = Set(None);
    model.update(&db).await.unwrap();
    db
}

/// An administrator's assignment, outside requests
async fn assign(
    db: &DatabaseConnection,
    user: UserId,
    role: RoleId,
    until: Option<OffsetDateTime>,
) {
    UserRoleAssignment::ActiveModel {
        user_id: Set(user),
        role_id: Set(role),
        granted_at: Set(None),
        expires_at: Set(until),
        revoked_at: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
}

/// Files a request for `role` lasting `seconds` and approves it. Filed
/// directly: filing refuses a second request while one is pending, which a
/// second approval of the same role needs here.
async fn approved(db: &DatabaseConnection, user: UserId, role: RoleId, seconds: i64) -> Uuid {
    let id = Uuid::new_v4();
    TicketRequest::ActiveModel {
        id: Set(id),
        user_id: Set(user),
        target_id: Set(None),
        role_id: Set(Some(role)),
        requested_duration_seconds: Set(Some(seconds)),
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
    approve_ticket_request(
        db,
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
    id
}

async fn assignment(
    db: &DatabaseConnection,
    user: UserId,
    role: RoleId,
) -> UserRoleAssignment::Model {
    UserRoleAssignment::Entity::find()
        .filter(UserRoleAssignment::Column::UserId.eq(user))
        .filter(UserRoleAssignment::Column::RoleId.eq(role))
        .one(db)
        .await
        .unwrap()
        .unwrap()
}

async fn reaches(db: &DatabaseConnection, user: UserId, target: TargetId) -> bool {
    DatabaseConfigProvider::without_policy(db)
        .authorized_target_ids(user)
        .await
        .unwrap()
        .contains(&target)
}

fn admin() -> CancelActor {
    CancelActor {
        user_id: None,
        username: Some("admin".into()),
    }
}

async fn cancel(db: &DatabaseConnection, request: Uuid) -> CancelOutcome<RoleCancelled> {
    cancel_role_approval_in_db(db, request, &admin())
        .await
        .unwrap()
}

fn cancelled(outcome: CancelOutcome<RoleCancelled>) -> RoleCancelled {
    match outcome {
        CancelOutcome::Cancelled(cancelled) => cancelled,
        other => panic!("expected a cancel, got {other:?}"),
    }
}

async fn status(db: &DatabaseConnection, request: Uuid) -> TicketRequestStatus {
    TicketRequest::Entity::find_by_id(request)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .status
}

// Rule 5: what only the cancelled approval granted ends now

#[tokio::test]
async fn cancelling_the_only_grant_ends_the_role_now() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, ops_target) = role(&db, "ops").await;
    let request = approved(&db, alice, ops, 3600).await;
    assert!(reaches(&db, alice, ops_target).await);
    let row = TicketRequest::Entity::find_by_id(request)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        role_approval_state(&db, &row).await.unwrap(),
        ApprovalState::InForce
    );

    let done = cancelled(cancel(&db, request).await);
    assert!(!done.role_kept);
    assert_eq!(done.kept_until, None);
    assert_eq!(done.request.status, TicketRequestStatus::Cancelled);
    assert!(!assignment(&db, alice, ops).await.active());
    assert!(!reaches(&db, alice, ops_target).await);
    assert_eq!(status(&db, request).await, TicketRequestStatus::Cancelled);

    let row = TicketRequest::Entity::find_by_id(request)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        role_approval_state(&db, &row).await.unwrap(),
        ApprovalState::Cancelled {
            role_kept: false,
            ..
        }
    ));
}

#[tokio::test]
async fn a_role_assigned_by_an_administrator_without_end_stays() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, ops_target) = role(&db, "ops").await;
    assign(&db, alice, ops, None).await;
    let request = approved(&db, alice, ops, 3600).await;

    let done = cancelled(cancel(&db, request).await);
    assert!(done.role_kept);
    assert_eq!(done.kept_until, None);
    let a = assignment(&db, alice, ops).await;
    assert!(a.active());
    assert_eq!(a.expires_at, None);
    assert!(reaches(&db, alice, ops_target).await);
}

/// An administrator's assignment ending before the approval's end was
/// extended by the approval; cancelling puts the administrator's end back
#[tokio::test]
async fn a_role_assigned_by_an_administrator_keeps_its_own_end() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, ops_target) = role(&db, "ops").await;
    let admin_end = (OffsetDateTime::now_utc() + Duration::minutes(10))
        .replace_nanosecond(0)
        .unwrap();
    assign(&db, alice, ops, Some(admin_end)).await;
    let request = approved(&db, alice, ops, 3600).await;
    assert!(assignment(&db, alice, ops).await.expires_at.unwrap() > admin_end);

    let done = cancelled(cancel(&db, request).await);
    assert!(done.role_kept);
    assert_eq!(done.kept_until, Some(admin_end));
    let a = assignment(&db, alice, ops).await;
    assert!(a.active());
    assert_eq!(a.expires_at, Some(admin_end));
    assert!(reaches(&db, alice, ops_target).await);
}

/// An administrator's assignment lasting longer than the approval was not
/// changed by it, and is not changed by the cancel
#[tokio::test]
async fn a_longer_administrator_assignment_is_left_as_it_is() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, _) = role(&db, "ops").await;
    let admin_end = (OffsetDateTime::now_utc() + Duration::days(2))
        .replace_nanosecond(0)
        .unwrap();
    assign(&db, alice, ops, Some(admin_end)).await;
    let request = approved(&db, alice, ops, 3600).await;

    let done = cancelled(cancel(&db, request).await);
    assert!(done.role_kept);
    assert_eq!(
        assignment(&db, alice, ops).await.expires_at,
        Some(admin_end)
    );
}

/// A second approval running longer: cancelling the first changes nothing;
/// cancelling the second puts back the first's end
#[tokio::test]
async fn another_approval_with_a_later_end_keeps_the_role() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, ops_target) = role(&db, "ops").await;
    let first = approved(&db, alice, ops, 600).await;
    let first_end = assignment(&db, alice, ops).await.expires_at.unwrap();
    let second = approved(&db, alice, ops, 7200).await;
    let second_end = assignment(&db, alice, ops).await.expires_at.unwrap();
    assert!(second_end > first_end);

    let done = cancelled(cancel(&db, first).await);
    assert!(done.role_kept);
    assert_eq!(done.kept_until, Some(second_end));
    assert_eq!(
        assignment(&db, alice, ops).await.expires_at,
        Some(second_end)
    );

    // With the first cancelled, nothing else is left
    let done = cancelled(cancel(&db, second).await);
    assert!(!done.role_kept);
    assert!(!assignment(&db, alice, ops).await.active());
    assert!(!reaches(&db, alice, ops_target).await);
}

#[tokio::test]
async fn cancelling_the_later_approval_puts_back_the_earlier_end() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, ops_target) = role(&db, "ops").await;
    let _first = approved(&db, alice, ops, 600).await;
    let first_end = assignment(&db, alice, ops).await.expires_at.unwrap();
    let second = approved(&db, alice, ops, 7200).await;

    let done = cancelled(cancel(&db, second).await);
    assert!(done.role_kept);
    assert_eq!(done.kept_until, Some(first_end));
    assert_eq!(
        assignment(&db, alice, ops).await.expires_at,
        Some(first_end)
    );
    assert!(reaches(&db, alice, ops_target).await);
}

/// A second approval ending earlier did not change the assignment;
/// cancelling the first leaves the role until the second's end
#[tokio::test]
async fn another_approval_with_an_earlier_end_keeps_the_role_until_its_end() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, ops_target) = role(&db, "ops").await;
    let first = approved(&db, alice, ops, 7200).await;
    let first_end = assignment(&db, alice, ops).await.expires_at.unwrap();
    let second = approved(&db, alice, ops, 600).await;
    // The shorter approval did not shorten the role
    assert_eq!(
        assignment(&db, alice, ops).await.expires_at,
        Some(first_end)
    );
    let second_end = RoleRequestGrant::Entity::find_by_id(second)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .ends_at;

    let done = cancelled(cancel(&db, first).await);
    assert!(done.role_kept);
    assert_eq!(done.kept_until, Some(second_end));
    assert_eq!(
        assignment(&db, alice, ops).await.expires_at,
        Some(second_end)
    );
    assert!(reaches(&db, alice, ops_target).await);
}

#[tokio::test]
async fn cancelling_the_shorter_approval_leaves_the_longer_one() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, _) = role(&db, "ops").await;
    let _first = approved(&db, alice, ops, 7200).await;
    let first_end = assignment(&db, alice, ops).await.expires_at.unwrap();
    let second = approved(&db, alice, ops, 600).await;

    let done = cancelled(cancel(&db, second).await);
    assert!(done.role_kept);
    assert_eq!(
        assignment(&db, alice, ops).await.expires_at,
        Some(first_end)
    );
}

async fn grant_end(db: &DatabaseConnection, request: Uuid) -> OffsetDateTime {
    RoleRequestGrant::Entity::find_by_id(request)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .ends_at
}

/// After a cancel moved the role's end onto a shorter approval's end,
/// cancelling that approval too ends the role
#[tokio::test]
async fn cancelling_both_approvals_after_the_end_moved_ends_the_role() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, ops_target) = role(&db, "ops").await;
    let first = approved(&db, alice, ops, 7200).await;
    let second = approved(&db, alice, ops, 600).await;
    assert!(cancelled(cancel(&db, first).await).role_kept);

    let done = cancelled(cancel(&db, second).await);
    assert!(!done.role_kept);
    assert!(!assignment(&db, alice, ops).await.active());
    assert!(!reaches(&db, alice, ops_target).await);
}

/// After a cancel moved the role's end onto a shorter approval's end, a
/// longer approval does not take that end for one held outside requests
#[tokio::test]
async fn an_end_moved_by_a_cancel_is_not_taken_for_one_held_outside_requests() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, ops_target) = role(&db, "ops").await;
    let first = approved(&db, alice, ops, 7200).await;
    let second = approved(&db, alice, ops, 600).await;
    assert!(cancelled(cancel(&db, first).await).role_kept);
    let third = approved(&db, alice, ops, 10800).await;

    let done = cancelled(cancel(&db, second).await);
    assert!(done.role_kept);
    assert_eq!(done.kept_until, Some(grant_end(&db, third).await));
    let done = cancelled(cancel(&db, third).await);
    assert!(!done.role_kept);
    assert!(!assignment(&db, alice, ops).await.active());
    assert!(!reaches(&db, alice, ops_target).await);
}

fn orders() -> Vec<[usize; 3]> {
    vec![
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ]
}

/// What an administrator assigned outside requests in [`every_order`]
#[derive(Clone, Copy, Debug)]
enum Outside {
    Nothing,
    Standing,
    /// Ending this many minutes from now
    Minutes(i64),
}

/// Three approvals of different lengths, approved in every order and then
/// cancelled in every order. After each cancel the role ends at the latest
/// of the outside part and the ends of the approvals still approved; after
/// the last one it is exactly what the administrator assigned, or not in
/// force when nothing was.
async fn every_order(outside: Outside) {
    let db = setup().await;
    let (ops, _) = role(&db, "ops").await;
    let lengths = [3600, 7200, 10800];
    let outside_end = match outside {
        Outside::Minutes(m) => Some(
            (OffsetDateTime::now_utc() + Duration::minutes(m))
                .replace_nanosecond(0)
                .unwrap(),
        ),
        _ => None,
    };
    for approve_order in orders() {
        for cancel_order in orders() {
            let case =
                format!("{outside:?}, approved {approve_order:?}, cancelled {cancel_order:?}");
            let alice = user(&db, &format!("u-{}", Uuid::new_v4())).await;
            match outside {
                Outside::Nothing => {}
                Outside::Standing => assign(&db, alice, ops, None).await,
                Outside::Minutes(_) => assign(&db, alice, ops, outside_end).await,
            }
            let mut requests = [Uuid::nil(); 3];
            for i in approve_order {
                requests[i] = approved(&db, alice, ops, lengths[i]).await;
            }
            let mut ends = [OffsetDateTime::UNIX_EPOCH; 3];
            for i in 0..3 {
                ends[i] = grant_end(&db, requests[i]).await;
            }
            let mut running = vec![0, 1, 2];
            for (step, i) in cancel_order.into_iter().enumerate() {
                let done = cancelled(cancel(&db, requests[i]).await);
                running.retain(|r| *r != i);
                let approvals_end = running.iter().map(|r| ends[*r]).max();
                let a = assignment(&db, alice, ops).await;
                let expected = match outside {
                    Outside::Standing => Some(None),
                    _ => outside_end.max(approvals_end).map(Some),
                };
                match expected {
                    None => {
                        assert!(!a.active(), "{case}, step {step}: {a:?}");
                        assert!(!done.role_kept, "{case}, step {step}");
                    }
                    Some(end) => {
                        assert!(a.active(), "{case}, step {step}: {a:?}");
                        assert_eq!(a.expires_at, end, "{case}, step {step}");
                        assert!(done.role_kept, "{case}, step {step}");
                        assert_eq!(done.kept_until, end, "{case}, step {step}");
                    }
                }
            }
            let a = assignment(&db, alice, ops).await;
            match outside {
                Outside::Nothing => assert!(!a.active(), "{case}: {a:?}"),
                Outside::Standing => {
                    assert!(
                        a.revoked_at.is_none() && a.expires_at.is_none(),
                        "{case}: {a:?}"
                    )
                }
                Outside::Minutes(_) => assert!(
                    a.revoked_at.is_none() && a.expires_at == outside_end,
                    "{case}: {a:?}"
                ),
            }
        }
    }
}

#[tokio::test]
async fn every_order_with_nothing_assigned_outside_requests() {
    every_order(Outside::Nothing).await;
}

#[tokio::test]
async fn every_order_with_an_administrator_assignment_without_end() {
    every_order(Outside::Standing).await;
}

#[tokio::test]
async fn every_order_with_an_administrator_assignment_ending_before() {
    every_order(Outside::Minutes(30)).await;
}

#[tokio::test]
async fn every_order_with_an_administrator_assignment_ending_between() {
    every_order(Outside::Minutes(90)).await;
    every_order(Outside::Minutes(150)).await;
}

#[tokio::test]
async fn every_order_with_an_administrator_assignment_ending_after() {
    every_order(Outside::Minutes(240)).await;
}

// An administrator's change of the role counts for the approvals before it

/// Cancelling an approval given after a revocation does not go back to the
/// end of one given before it
#[tokio::test]
async fn an_approval_from_before_a_revocation_does_not_count_after_it() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, ops_target) = role(&db, "ops").await;
    let before = approved(&db, alice, ops, 7200).await;
    assert!(role_assignments::revoke(&db, alice, ops).await.unwrap());
    assert!(!reaches(&db, alice, ops_target).await);
    assert!(matches!(
        cancel(&db, before).await,
        CancelOutcome::NothingLeft
    ));

    let after = approved(&db, alice, ops, 600).await;
    let done = cancelled(cancel(&db, after).await);
    assert!(!done.role_kept);
    assert!(!assignment(&db, alice, ops).await.active());
    assert!(!reaches(&db, alice, ops_target).await);
}

/// An end moved closer is the administrator's: no cancel moves it back out
#[tokio::test]
async fn an_end_moved_closer_holds_through_later_cancels() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, _) = role(&db, "ops").await;
    let long = approved(&db, alice, ops, 10800).await;
    let short = approved(&db, alice, ops, 600).await;
    let short_end = grant_end(&db, short).await;
    let end = (OffsetDateTime::now_utc() + Duration::hours(1))
        .replace_nanosecond(0)
        .unwrap();
    let set = role_assignments::set_end(&db, alice, ops, Some(end))
        .await
        .unwrap()
        .unwrap();
    assert!(!set.revocation_cleared);
    assert_eq!(set.assignment.expires_at, Some(end));
    assert_eq!(grant_end(&db, long).await, end);
    // It ends before, so it is as it was
    assert_eq!(grant_end(&db, short).await, short_end);

    let later = approved(&db, alice, ops, 7200).await;
    for request in [later, long, short] {
        let done = cancelled(cancel(&db, request).await);
        assert_eq!(done.kept_until, Some(end));
        assert_eq!(assignment(&db, alice, ops).await.expires_at, Some(end));
    }
}

/// An end moved further out, or removed, leaves the approvals as they are
#[tokio::test]
async fn an_end_moved_out_leaves_the_approvals() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, _) = role(&db, "ops").await;
    let request = approved(&db, alice, ops, 3600).await;
    let end = grant_end(&db, request).await;
    for until in [Some(end + Duration::hours(1)), None] {
        role_assignments::set_end(&db, alice, ops, until)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(grant_end(&db, request).await, end);
    }
    let done = cancelled(cancel(&db, request).await);
    assert!(done.role_kept);
    assert_eq!(assignment(&db, alice, ops).await.expires_at, None);
}

/// Only the approvals of that user and role are cut, and setting an end puts
/// a revoked role back
#[tokio::test]
async fn a_revocation_is_of_one_user_and_role() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let bob = user(&db, "bob").await;
    let (ops, _) = role(&db, "ops").await;
    let (dev, _) = role(&db, "dev").await;
    let others = [
        approved(&db, alice, dev, 3600).await,
        approved(&db, bob, ops, 3600).await,
    ];
    let mut ends = vec![];
    for request in others {
        ends.push(grant_end(&db, request).await);
    }
    assert!(!role_assignments::revoke(&db, alice, ops).await.unwrap());
    let none = role_assignments::set_end(&db, alice, ops, None).await;
    assert!(none.unwrap().is_none());

    approved(&db, alice, ops, 3600).await;
    assert!(role_assignments::revoke(&db, alice, ops).await.unwrap());
    for (request, end) in others.into_iter().zip(ends) {
        assert_eq!(grant_end(&db, request).await, end);
    }
    let set = role_assignments::set_end(&db, alice, ops, None).await;
    assert!(set.unwrap().unwrap().revocation_cleared);
    assert!(assignment(&db, alice, ops).await.active());
}

/// Other roles and the account are not touched
#[tokio::test]
async fn other_roles_are_not_touched() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, _) = role(&db, "ops").await;
    let (dev, dev_target) = role(&db, "dev").await;
    let dev_request = approved(&db, alice, dev, 3600).await;
    let dev_end = assignment(&db, alice, dev).await.expires_at;
    let request = approved(&db, alice, ops, 3600).await;

    cancelled(cancel(&db, request).await);
    assert_eq!(assignment(&db, alice, dev).await.expires_at, dev_end);
    assert!(reaches(&db, alice, dev_target).await);
    assert_eq!(
        status(&db, dev_request).await,
        TicketRequestStatus::Approved
    );
    assert!(
        User::Entity::find_by_id(alice)
            .one(&db)
            .await
            .unwrap()
            .is_some()
    );
}

// Rule 8 (role requests): once, and only while something is left

#[tokio::test]
async fn a_second_cancel_changes_nothing() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, _) = role(&db, "ops").await;
    let request = approved(&db, alice, ops, 3600).await;
    cancelled(cancel(&db, request).await);
    // Assigned again by an administrator since: a late press must not end it
    let mut a = assignment(&db, alice, ops).await.into_active_model();
    a.revoked_at = Set(None);
    a.expires_at = Set(None);
    a.update(&db).await.unwrap();

    assert!(matches!(
        cancel(&db, request).await,
        CancelOutcome::AlreadyCancelled
    ));
    assert!(assignment(&db, alice, ops).await.active());
}

#[tokio::test]
async fn presses_at_the_same_time_cancel_once() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, _) = role(&db, "ops").await;
    let request = approved(&db, alice, ops, 3600).await;

    let actor = admin();
    let outcomes =
        futures::future::join_all((0..4).map(|_| cancel_role_approval_in_db(&db, request, &actor)))
            .await;
    let done = outcomes
        .iter()
        .filter(|o| matches!(o, Ok(CancelOutcome::Cancelled(_))))
        .count();
    assert_eq!(done, 1, "{outcomes:?}");
    assert!(outcomes.iter().all(|o| matches!(
        o,
        Ok(CancelOutcome::Cancelled(_) | CancelOutcome::AlreadyCancelled)
    )));
}

/// Rule 10: once the granted time is up there is nothing to cancel
#[tokio::test]
async fn an_approval_whose_time_ran_out_cannot_be_cancelled() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, _) = role(&db, "ops").await;
    let request = approved(&db, alice, ops, 3600).await;
    let past = OffsetDateTime::now_utc() - Duration::seconds(1);
    let mut grant = RoleRequestGrant::Entity::find_by_id(request)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into_active_model();
    grant.ends_at = Set(past);
    grant.update(&db).await.unwrap();
    let mut a = assignment(&db, alice, ops).await.into_active_model();
    a.expires_at = Set(Some(past));
    a.update(&db).await.unwrap();

    let row = TicketRequest::Entity::find_by_id(request)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        role_approval_state(&db, &row).await.unwrap(),
        ApprovalState::Ended
    );
    assert!(matches!(
        cancel(&db, request).await,
        CancelOutcome::NothingLeft
    ));
    assert_eq!(status(&db, request).await, TicketRequestStatus::Approved);
}

#[tokio::test]
async fn only_approved_requests_with_a_recorded_grant_can_be_cancelled() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, _) = role(&db, "ops").await;
    let request = approved(&db, alice, ops, 3600).await;
    // Approved before grants were recorded
    RoleRequestGrant::Entity::delete_by_id(request)
        .exec(&db)
        .await
        .unwrap();
    let row = TicketRequest::Entity::find_by_id(request)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        role_approval_state(&db, &row).await.unwrap(),
        ApprovalState::NotCancellable
    );
    assert!(matches!(
        cancel(&db, request).await,
        CancelOutcome::NothingLeft
    ));
    assert!(assignment(&db, alice, ops).await.active());
    assert!(matches!(
        cancel(&db, Uuid::new_v4()).await,
        CancelOutcome::NotFound
    ));
}

// Rule 6: the requester's sessions that lose their target close at once

async fn open_session(db: &DatabaseConnection, user: UserId, target: TargetId) -> UserSessionId {
    let id = UserSessionId(Uuid::new_v4());
    UserSession::ActiveModel {
        id: Set(id),
        username: Set(None),
        user_id: Set(Some(user)),
        remote_address: Set(String::new()),
        started: Set(OffsetDateTime::now_utc()),
        ended: Set(None),
        protocol: Set("SSH".into()),
        node_id: Set(None),
        auth_state_node_id: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    TargetSession::ActiveModel {
        id: Set(TargetSessionId(Uuid::new_v4())),
        user_session_id: Set(id),
        target_snapshot: Set("{}".into()),
        target_id: Set(target),
        started: Set(OffsetDateTime::now_utc()),
        ended: Set(None),
        ticket_id: Set(None),
        node_id: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

async fn is_open(db: &DatabaseConnection, id: UserSessionId) -> bool {
    UserSession::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .ended
        .is_none()
}

#[tokio::test]
async fn sessions_reaching_their_target_only_through_the_grant_close() {
    let db = setup().await;
    let services = crate::approvals::tests::delivery::test_services(&db).await;
    let alice = user(&db, "alice").await;
    let bob = user(&db, "bob").await;
    let (ops, ops_target) = role(&db, "ops").await;
    let (dev, dev_target) = role(&db, "dev").await;
    assign(&db, alice, dev, None).await;
    assign(&db, bob, ops, None).await;
    let request = approved(&db, alice, ops, 3600).await;
    let on_ops = open_session(&db, alice, ops_target).await;
    let on_dev = open_session(&db, alice, dev_target).await;
    let bobs = open_session(&db, bob, ops_target).await;

    let outcome = services
        .cancel_role_approval(request, &admin(), TicketRequestDeniedVia::Admin)
        .await
        .unwrap();
    assert!(matches!(outcome, CancelOutcome::Cancelled(_)));
    assert!(!is_open(&db, on_ops).await);
    assert!(is_open(&db, on_dev).await);
    assert!(is_open(&db, bobs).await);
}

#[tokio::test]
async fn sessions_stay_when_the_role_stays() {
    let db = setup().await;
    let services = crate::approvals::tests::delivery::test_services(&db).await;
    let alice = user(&db, "alice").await;
    let (ops, ops_target) = role(&db, "ops").await;
    assign(&db, alice, ops, None).await;
    let request = approved(&db, alice, ops, 3600).await;
    let on_ops = open_session(&db, alice, ops_target).await;

    services
        .cancel_role_approval(request, &admin(), TicketRequestDeniedVia::Slack)
        .await
        .unwrap();
    assert!(is_open(&db, on_ops).await);
}

// Rule 9: the cancel is audited with who, which request and what ended

#[tokio::test]
async fn a_role_cancel_is_audited() {
    crate::approvals::tests::audit_events();
    let db = setup().await;
    let services = crate::approvals::tests::delivery::test_services(&db).await;
    let alice = user(&db, "alice").await;
    let (ops, _) = role(&db, "ops").await;
    let request = approved(&db, alice, ops, 3600).await;
    let actor = CancelActor {
        user_id: Some(user(&db, "carol").await),
        username: Some("carol".into()),
    };
    services
        .cancel_role_approval(request, &actor, TicketRequestDeniedVia::Slack)
        .await
        .unwrap();
    services
        .cancel_role_approval(request, &actor, TicketRequestDeniedVia::Slack)
        .await
        .unwrap();

    let id = request.to_string();
    let events: Vec<_> = crate::approvals::tests::audit_events()
        .lock()
        .unwrap()
        .iter()
        .filter(|v| {
            v.get("_type").map(String::as_str) == Some("TicketApprovalCancelled1")
                && v.get("request_id") == Some(&id)
        })
        .cloned()
        .collect();
    assert_eq!(events.len(), 1, "audited once: {events:?}");
    let event = &events[0];
    let get = |key: &str| event.get(key).map(String::as_str);
    assert_eq!(get("actor_username"), Some("carol"));
    assert_eq!(get("username"), Some("alice"));
    assert_eq!(get("role_name"), Some("ops"));
    assert_eq!(get("via"), Some("slack"));
    assert_eq!(get("role_ended"), Some("true"));
}

// Rule 7: a login's approval

const GRACE_SECONDS: i64 = 3600;

fn credentials() -> RememberApprovalBy {
    RememberApprovalBy::from_credentials(vec![StoredCredential::new(
        StoredCredentialKind::Password,
        Uuid::from_u128(7),
        StoredCredentialFingerprint::of_stored_verifier([7u8; 32].as_slice()),
    )])
}

fn login_key(target: &str) -> WebApprovalMatchKey {
    WebApprovalMatchKey::build(
        ApprovalKind::User,
        "10.0.0.5".parse().unwrap(),
        Protocol::Ssh,
        "alice",
        target,
        &credentials(),
    )
    .unwrap()
}

async fn set_grace(db: &DatabaseConnection, seconds: Option<i64>) {
    let mut model = Parameters::Entity::get(db)
        .await
        .unwrap()
        .into_active_model();
    model.web_approval_grace_period_seconds = Set(seconds);
    model.update(db).await.unwrap();
}

/// A login of alice to `target`, approved in the browser with `scope`;
/// `open` says whether its connection is still open
async fn approved_login(
    db: &DatabaseConnection,
    alice: UserId,
    target: &str,
    scope: ApprovalScope,
    open: bool,
) -> UserSessionId {
    let session_id = UserSessionId(Uuid::new_v4());
    UserSession::ActiveModel {
        id: Set(session_id),
        username: Set(Some("alice".into())),
        user_id: Set(Some(alice)),
        remote_address: Set("10.0.0.5:1".into()),
        started: Set(OffsetDateTime::now_utc()),
        ended: Set((!open).then(OffsetDateTime::now_utc)),
        protocol: Set("SSH".into()),
        node_id: Set(None),
        auth_state_node_id: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    upsert_request(
        db,
        NewRequest {
            session_id,
            target: target.into(),
            node_id: NodeId(Uuid::new_v4()),
            protocol: Protocol::Ssh.to_string(),
            username: "alice".into(),
            user_id: alice,
            remote_address: Some("10.0.0.5".into()),
            match_digest: Some(login_key(target).identity().digest()),
            started: OffsetDateTime::now_utc(),
            about: RequestAsk::User {
                identification_string: "TEST".into(),
                only_approval_left: false,
            },
        },
    )
    .await
    .unwrap();
    assert!(
        record_decision(
            db,
            session_id,
            ApprovalKind::User,
            target,
            ApprovalDecision::Approved(scope),
            ApprovalActor {
                username: Some("alice".into()),
                user_id: alice,
            },
        )
        .await
        .unwrap()
    );
    session_id
}

async fn login_row(db: &DatabaseConnection, session_id: UserSessionId, target: &str) -> Sar::Model {
    Sar::Entity::find_by_id((session_id, ApprovalKind::User, target.to_owned()))
        .one(db)
        .await
        .unwrap()
        .unwrap()
}

async fn remembered(db: &DatabaseConnection, target: &str) -> bool {
    approval_is_remembered(
        db,
        &login_key(target),
        StdDuration::from_secs(GRACE_SECONDS.unsigned_abs()),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn cancelling_a_login_closes_only_that_connection() {
    let db = setup().await;
    let services = crate::approvals::tests::delivery::test_services(&db).await;
    let alice = user(&db, "alice").await;
    let login = approved_login(&db, alice, "prod", ApprovalScope::Once, true).await;
    let other = approved_login(&db, alice, "prod", ApprovalScope::Once, true).await;
    assert_eq!(
        login_approval_state(&db, &login_row(&db, login, "prod").await)
            .await
            .unwrap(),
        ApprovalState::InForce
    );

    let outcome = services
        .cancel_login_approval(login, "prod", None, &admin(), TicketRequestDeniedVia::Admin)
        .await
        .unwrap();
    let CancelOutcome::Cancelled(done) = outcome else {
        panic!("expected a cancel, got {outcome:?}");
    };
    assert!(done.connection_open);
    assert!(!done.reuse_ended);
    assert!(!is_open(&db, login).await);
    assert!(is_open(&db, other).await);
    let row = login_row(&db, login, "prod").await;
    assert_eq!(row.status, ApprovalRequestStatus::Cancelled);
    assert_eq!(row.cancelled_by_username.as_deref(), Some("admin"));
    assert!(matches!(
        login_approval_state(&db, &row).await.unwrap(),
        ApprovalState::Cancelled { .. }
    ));
    assert_eq!(
        login_row(&db, other, "prod").await.status,
        ApprovalRequestStatus::Approved
    );
}

#[tokio::test]
async fn cancelling_a_reusable_login_approval_ends_its_reuse() {
    let db = setup().await;
    set_grace(&db, Some(GRACE_SECONDS)).await;
    let services = crate::approvals::tests::delivery::test_services(&db).await;
    let alice = user(&db, "alice").await;
    let login = approved_login(&db, alice, "prod", ApprovalScope::AllTargets, true).await;
    assert!(remembered(&db, "prod").await);
    assert!(remembered(&db, "staging").await);

    let outcome = services
        .cancel_login_approval(login, "prod", None, &admin(), TicketRequestDeniedVia::Slack)
        .await
        .unwrap();
    let CancelOutcome::Cancelled(done) = outcome else {
        panic!("expected a cancel, got {outcome:?}");
    };
    assert!(done.connection_open);
    assert!(done.reuse_ended);
    assert!(!is_open(&db, login).await);
    assert!(!remembered(&db, "prod").await);
    assert!(!remembered(&db, "staging").await);
}

/// The connection ended, but the approval may still be reused: that is
/// left to cancel
#[tokio::test]
async fn a_reusable_approval_of_an_ended_connection_can_be_cancelled() {
    let db = setup().await;
    set_grace(&db, Some(GRACE_SECONDS)).await;
    let alice = user(&db, "alice").await;
    let login = approved_login(&db, alice, "prod", ApprovalScope::Target, false).await;
    assert!(remembered(&db, "prod").await);

    let outcome = cancel_login_approval_in_db(&db, login, "prod", None, &admin())
        .await
        .unwrap();
    let CancelOutcome::Cancelled(done) = outcome else {
        panic!("expected a cancel, got {outcome:?}");
    };
    assert!(!done.connection_open);
    assert!(done.reuse_ended);
    assert!(!remembered(&db, "prod").await);
}

/// Rule 10: nothing is left once the connection ended and no reuse remains
#[tokio::test]
async fn a_login_approval_with_nothing_left_cannot_be_cancelled() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    // Once, connection ended
    let once = approved_login(&db, alice, "prod", ApprovalScope::Once, false).await;
    // Reusable, but no reuse period is set
    let reusable = approved_login(&db, alice, "prod", ApprovalScope::Target, false).await;
    for login in [once, reusable] {
        assert_eq!(
            login_approval_state(&db, &login_row(&db, login, "prod").await)
                .await
                .unwrap(),
            ApprovalState::Ended
        );
        assert!(matches!(
            cancel_login_approval_in_db(&db, login, "prod", None, &admin())
                .await
                .unwrap(),
            CancelOutcome::NothingLeft
        ));
        assert_eq!(
            login_row(&db, login, "prod").await.status,
            ApprovalRequestStatus::Approved
        );
    }

    // The reuse period ran out
    set_grace(&db, Some(GRACE_SECONDS)).await;
    let late = approved_login(&db, alice, "prod", ApprovalScope::Target, false).await;
    let mut row = login_row(&db, late, "prod").await.into_active_model();
    row.resolved_at = Set(Some(
        OffsetDateTime::now_utc() - Duration::seconds(GRACE_SECONDS + 1),
    ));
    row.update(&db).await.unwrap();
    assert!(matches!(
        cancel_login_approval_in_db(&db, late, "prod", None, &admin())
            .await
            .unwrap(),
        CancelOutcome::NothingLeft
    ));
}

#[tokio::test]
async fn a_login_approval_is_cancelled_once() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let login = approved_login(&db, alice, "prod", ApprovalScope::Once, true).await;
    let actor = admin();
    let outcomes = futures::future::join_all(
        (0..4).map(|_| cancel_login_approval_in_db(&db, login, "prod", None, &actor)),
    )
    .await;
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| matches!(o, Ok(CancelOutcome::Cancelled(_))))
            .count(),
        1,
        "{outcomes:?}"
    );
    assert!(matches!(
        cancel_login_approval_in_db(&db, login, "prod", None, &admin())
            .await
            .unwrap(),
        CancelOutcome::AlreadyCancelled
    ));
    // A question asked at another time is not this one
    assert!(matches!(
        cancel_login_approval_in_db(
            &db,
            login,
            "prod",
            Some(OffsetDateTime::now_utc() + Duration::days(1)),
            &admin()
        )
        .await
        .unwrap(),
        CancelOutcome::NotFound
    ));
}

/// A login still waiting for its answer has nothing to cancel
#[tokio::test]
async fn a_rejected_or_pending_login_cannot_be_cancelled() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let session_id = UserSessionId(Uuid::new_v4());
    upsert_request(
        &db,
        NewRequest {
            session_id,
            target: "prod".into(),
            node_id: NodeId(Uuid::new_v4()),
            protocol: Protocol::Ssh.to_string(),
            username: "alice".into(),
            user_id: alice,
            remote_address: None,
            match_digest: None,
            started: OffsetDateTime::now_utc(),
            about: RequestAsk::User {
                identification_string: "TEST".into(),
                only_approval_left: false,
            },
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        cancel_login_approval_in_db(&db, session_id, "prod", None, &admin())
            .await
            .unwrap(),
        CancelOutcome::NothingLeft
    ));
}

// The lists the admin interface offers Cancel on

#[tokio::test]
async fn only_approvals_in_force_are_listed() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, _) = role(&db, "ops").await;
    let (dev, _) = role(&db, "dev").await;
    let (web, _) = role(&db, "web").await;
    let running = approved(&db, alice, ops, 3600).await;
    let cancelled_request = approved(&db, alice, dev, 3600).await;
    cancelled(cancel(&db, cancelled_request).await);
    let over = approved(&db, alice, web, 3600).await;
    let mut grant = RoleRequestGrant::Entity::find_by_id(over)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into_active_model();
    grant.ends_at = Set(OffsetDateTime::now_utc() - Duration::seconds(1));
    grant.update(&db).await.unwrap();
    let listed: Vec<Uuid> = role_approvals_in_force(&db)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(listed, [running]);

    set_grace(&db, Some(GRACE_SECONDS)).await;
    let open = approved_login(&db, alice, "prod", ApprovalScope::Once, true).await;
    let reusable = approved_login(&db, alice, "prod", ApprovalScope::Target, false).await;
    let ended = approved_login(&db, alice, "prod", ApprovalScope::Once, false).await;
    let gone = approved_login(&db, alice, "prod", ApprovalScope::Once, true).await;
    cancel_login_approval_in_db(&db, gone, "prod", None, &admin())
        .await
        .unwrap();
    let listed: Vec<UserSessionId> = login_approvals_in_force(&db)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.session_id)
        .collect();
    assert_eq!(listed, [open, reusable]);
    assert!(!listed.contains(&ended));
}

#[tokio::test]
async fn a_login_cancel_is_audited() {
    crate::approvals::tests::audit_events();
    let db = setup().await;
    let services = crate::approvals::tests::delivery::test_services(&db).await;
    let alice = user(&db, "alice").await;
    let login = approved_login(&db, alice, "prod", ApprovalScope::Once, true).await;
    let actor = CancelActor {
        user_id: Some(user(&db, "carol").await),
        username: Some("carol".into()),
    };
    services
        .cancel_login_approval(login, "prod", None, &actor, TicketRequestDeniedVia::Admin)
        .await
        .unwrap();
    let session = login.0.to_string();
    let events: Vec<_> = crate::approvals::tests::audit_events()
        .lock()
        .unwrap()
        .iter()
        .filter(|v| {
            v.get("_type").map(String::as_str) == Some("LoginApprovalCancelled1")
                && v.get("session") == Some(&session)
        })
        .cloned()
        .collect();
    assert_eq!(events.len(), 1, "{events:?}");
    let get = |key: &str| events[0].get(key).map(String::as_str);
    assert_eq!(get("actor_username"), Some("carol"));
    assert_eq!(get("username"), Some("alice"));
    assert_eq!(get("via"), Some("admin"));
    assert_eq!(get("connection_closed"), Some("true"));
    assert_eq!(get("reuse_ended"), Some("false"));
}

/// A cancel that takes the role back is not taken for an expiry when the
/// session it closes is told why
#[tokio::test]
async fn a_cancel_that_ends_the_role_is_not_an_expiry() {
    let db = setup().await;
    let alice = user(&db, "alice").await;
    let (ops, ops_target) = role(&db, "ops").await;
    let since = OffsetDateTime::now_utc() - Duration::seconds(1);
    let request = approved(&db, alice, ops, 3600).await;
    cancelled(cancel(&db, request).await);
    assert!(!reaches(&db, alice, ops_target).await);
    assert!(
        !crate::access_end::access_expired(&db, alice, ops_target, None, since)
            .await
            .unwrap()
    );
}
