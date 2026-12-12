//! The unauthenticated deadline against a real SSH listener: a login waiting
//! for out-of-band approval outlives it, and a silent connection does not.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use russh::client::{Handle, KeyboardInteractiveAuthResponse};
use russh::keys::PublicKeyOrCertificate;
use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, EntityTrait, IntoActiveModel, PaginatorTrait};
use uuid::Uuid;
use warpgate_common::{RoleId, TargetId, UserId};
use warpgate_core::Services;
use warpgate_core::approvals::{ApprovalDecision, ApprovalScope, record_decision_on_row};
use warpgate_core::test_support::{sqlite_services, user_with_password};
use warpgate_db_entities::SessionApprovalRequest::ApprovalActor;
use warpgate_db_entities::{
    FailedLoginAttempt, Parameters, Role, SessionApprovalRequest, Target, TargetRoleAssignment,
    UserRoleAssignment,
};

use super::bind_server;
use crate::keys::ensure_host_keys;

/// The unauthenticated deadline every test here runs with
const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(1);

struct AnyHostKey;

impl russh::client::Handler for AnyHostKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// A running SSH listener with host keys, login protection on and a
/// `PRE_AUTH_TIMEOUT` deadline
async fn gateway() -> (Services, SocketAddr) {
    let services = sqlite_services().await.unwrap();
    let keys = tempfile::tempdir().unwrap();
    ensure_host_keys(&services.db, keys.path()).await.unwrap();
    let mut parameters = Parameters::Entity::get(&services.db)
        .await
        .unwrap()
        .into_active_model();
    parameters.lp_preauth_timeout_seconds = Set(i32::try_from(PRE_AUTH_TIMEOUT.as_secs()).unwrap());
    parameters.login_protection_enabled = Set(true);
    parameters.update(&services.db).await.unwrap();

    // A free port: bind_server does not report the one it picked
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let server = bind_server(services.clone(), address.into(), false)
        .await
        .unwrap();
    tokio::spawn(server);
    (services, address)
}

/// An SSH target named `name` that `user` may use
async fn target_for(services: &Services, name: &str, user: UserId) {
    let target = TargetId(Uuid::new_v4());
    Target::ActiveModel {
        id: Set(target),
        name: Set(name.into()),
        description: Set(String::new()),
        kind: Set(Target::TargetKind::Ssh),
        options: Set(serde_json::json!({
            "ssh": {"host": "127.0.0.1", "auth": {"kind": "publickey"}}
        })),
        ..Default::default()
    }
    .insert(&services.db)
    .await
    .unwrap();
    let role = RoleId(Uuid::new_v4());
    Role::ActiveModel {
        id: Set(role),
        name: Set(name.into()),
        description: Set(String::new()),
        is_default: Set(false),
        any_command: Set(true),
        ..Default::default()
    }
    .insert(&services.db)
    .await
    .unwrap();
    TargetRoleAssignment::ActiveModel {
        target_id: Set(target),
        role_id: Set(role),
    }
    .insert(&services.db)
    .await
    .unwrap();
    UserRoleAssignment::ActiveModel {
        user_id: Set(user),
        role_id: Set(role),
        ..Default::default()
    }
    .insert(&services.db)
    .await
    .unwrap();
}

async fn connect(address: SocketAddr) -> Handle<AnyHostKey> {
    let config = Arc::new(russh::client::Config::default());
    russh::client::connect(config, address, AnyHostKey)
        .await
        .unwrap()
}

/// Waits up to `limit` for the gateway to close the connection
async fn closed_within(handle: &Handle<AnyHostKey>, limit: Duration) -> bool {
    tokio::time::timeout(limit, async {
        while !handle.is_closed() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .is_ok()
}

/// A client that completes the handshake and sends no credential is closed
/// at the deadline
#[tokio::test]
async fn a_connection_without_a_credential_is_closed_at_the_deadline() {
    let (_services, address) = gateway().await;
    let handle = connect(address).await;

    assert!(!closed_within(&handle, PRE_AUTH_TIMEOUT / 2).await);
    assert!(closed_within(&handle, PRE_AUTH_TIMEOUT * 3).await);
}

/// A keyboard-interactive login that waits for web approval stays open past
/// the deadline, is not counted as a failed login while it waits, and
/// completes once the approval is recorded and delivered the way the Slack
/// and Discord buttons do it
#[tokio::test]
async fn a_login_waiting_for_approval_outlives_the_deadline() {
    let (services, address) = gateway().await;
    let (alice, _) = user_with_password(&services, "alice", serde_json::json!({"ssh": ["web"]}))
        .await
        .unwrap();
    target_for(&services, "somewhere", alice).await;
    let mut handle = connect(address).await;

    let first = handle
        .authenticate_keyboard_interactive_start("alice:somewhere", None)
        .await
        .unwrap();
    let KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } = first else {
        panic!("expected the approval prompt, got {first:?}");
    };

    // Well past the deadline
    tokio::time::sleep(PRE_AUTH_TIMEOUT * 3).await;
    assert!(!handle.is_closed());
    assert_eq!(
        FailedLoginAttempt::Entity::find()
            .count(&services.db)
            .await
            .unwrap(),
        0
    );

    let row = SessionApprovalRequest::Entity::find()
        .one(&services.db)
        .await
        .unwrap()
        .expect("the login should have asked for approval");
    let (approver, _) = user_with_password(&services, "approver", serde_json::json!({}))
        .await
        .unwrap();
    assert!(
        record_decision_on_row(
            &services.db,
            &row,
            ApprovalDecision::Approved(ApprovalScope::Once),
            ApprovalActor {
                username: Some("approver".into()),
                user_id: approver,
            },
        )
        .await
        .unwrap()
    );
    services
        .apply_recorded_user_decision(&row.session_id)
        .await
        .unwrap();

    let answer = handle
        .authenticate_keyboard_interactive_respond(vec![String::new(); prompts.len()])
        .await
        .unwrap();
    assert!(
        matches!(answer, KeyboardInteractiveAuthResponse::Success),
        "{answer:?}"
    );
    assert_eq!(
        FailedLoginAttempt::Entity::find()
            .count(&services.db)
            .await
            .unwrap(),
        0
    );
}
