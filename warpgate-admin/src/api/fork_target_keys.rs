//! Fork: SSH client keys that belong to one target

use std::time::Duration;

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Enum, Object, OpenApi};
use sea_orm::EntityTrait;
use uuid::Uuid;
use warpgate_common::{
    AdminPermission, SshClientKeyId, Target as TargetConfig, TargetDataRequest, TargetId,
    UserFacingReason, UserSessionId, WarpgateError,
};
use warpgate_common_http::errors::invalid_field;
use warpgate_core::resources::fork_target_keys::{self, OldKey, OldKeyKept, TargetKey};
use warpgate_core::resources::{Actor, ResourceError};
use warpgate_db_entities::SshClientKey;
use warpgate_protocol_ssh::{
    RCCommand, RCEvent, RCState, RemoteClient, resolve_ssh_chain_for_admin,
};

use super::AdminContext;
use super::common::audited;
use super::ssh_keys::SSHClientKey;
use super::targets::maybe_redacted_target;

pub struct Api;

/// A target and the key generated for it. Never contains a private key.
#[derive(Object)]
struct TargetSSHKey {
    target: TargetConfig,
    key: SSHClientKey,
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum CreateTargetSSHKeyResponse {
    #[oai(status = 201)]
    Created(Json<TargetSSHKey>),
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum CreateTargetWithSSHKeyResponse {
    #[oai(status = 201)]
    Created(Json<TargetSSHKey>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(Object)]
struct TestSSHClientKeyRequest {
    target_id: TargetId,
    key_id: SshClientKeyId,
}

#[derive(Object)]
struct TestSSHClientKeyResult {
    /// Whether the target accepted the key
    accepted: bool,
    /// Why not, for the admin to read
    reason: Option<String>,
}

#[derive(ApiResponse)]
enum TestSSHClientKeyResponse {
    #[oai(status = 200)]
    Ok(Json<TestSSHClientKeyResult>),
    #[oai(status = 404)]
    NotFound(Json<String>),
}

#[derive(ApiResponse)]
enum CreateReplacementKeyResponse {
    #[oai(status = 201)]
    Created(Json<SSHClientKey>),
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(Object)]
struct SwitchTargetSSHKeyRequest {
    /// The key the target is to use from now on
    key_id: SshClientKeyId,
    /// The key the target uses now (none: the shared keys). If the target
    /// uses another one, someone changed it meanwhile and nothing is done.
    previous_key_id: Option<SshClientKeyId>,
}

#[derive(Enum)]
enum PreviousKeyOutcome {
    /// The target used the shared keys, or a key that no longer exists
    NoneUsed,
    Deleted,
    /// Kept: a shared (default) key
    KeptShared,
    /// Kept: other targets still use it
    KeptUsedByOtherTargets,
    /// Kept: a provider (GitOps) manages it
    KeptManaged,
}

#[derive(Object)]
struct SwitchedTargetSSHKey {
    target: TargetConfig,
    previous_key: PreviousKeyOutcome,
    /// The previous key's label, so the admin can find it on the target
    previous_key_label: Option<String>,
    /// The previous key's public key, to remove from the target
    previous_public_key: Option<String>,
    /// Targets that still use the previous key
    still_used_by: Vec<String>,
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum SwitchTargetSSHKeyResponse {
    #[oai(status = 200)]
    Ok(Json<SwitchedTargetSSHKey>),
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

/// How long a key test may take before it counts as failed
const KEY_TEST_TIMEOUT: Duration = Duration::from_secs(60);

async fn logged(admin: &AdminContext, made: TargetKey) -> Result<TargetSSHKey, WarpgateError> {
    let key = audited(admin, made.key).await;
    let target = audited(admin, made.target).await;
    Ok(TargetSSHKey {
        target: maybe_redacted_target(admin, target)?,
        key: key.into(),
    })
}

#[OpenApi]
impl Api {
    /// Generates an Ed25519 key named after the target and makes the target
    /// use it, for a target that uses the shared (default) keys
    #[oai(
        path = "/targets/:id/ssh-own-key",
        method = "post",
        operation_id = "create_target_ssh_own_key"
    )]
    async fn api_create_target_ssh_own_key(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
    ) -> Result<CreateTargetSSHKeyResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;
        admin.require(AdminPermission::SshKeysCreate)?;

        match fork_target_keys::create_for_target(&admin.services().db, Actor::Admin, id.0).await {
            Ok(made) => Ok(CreateTargetSSHKeyResponse::Created(Json(
                logged(&admin, made).await?,
            ))),
            Err(ResourceError::NotFound) => Ok(CreateTargetSSHKeyResponse::NotFound),
            Err(
                err @ (ResourceError::TargetKey(_)
                | ResourceError::OwnedBy(_)
                | ResourceError::NameTaken),
            ) => Ok(CreateTargetSSHKeyResponse::Conflict(Json(err.to_string()))),
            Err(err) => Err(err.into()),
        }
    }

    /// Creates an SSH target together with a new Ed25519 key of its own,
    /// named after the target. If either cannot be stored, neither is. The
    /// key selected in the request, if any, is replaced by the new one.
    #[oai(
        path = "/targets-with-ssh-own-key",
        method = "post",
        operation_id = "create_target_with_ssh_own_key"
    )]
    async fn api_create_target_with_ssh_own_key(
        &self,
        admin: AdminContext,
        body: Json<TargetDataRequest>,
    ) -> Result<CreateTargetWithSSHKeyResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsCreate)?;
        admin.require(AdminPermission::SshKeysCreate)?;

        match fork_target_keys::create_target_with_key(&admin.services().db, Actor::Admin, body.0)
            .await
        {
            Ok(made) => Ok(CreateTargetWithSSHKeyResponse::Created(Json(
                logged(&admin, made).await?,
            ))),
            Err(ResourceError::EmptyName) => Ok(CreateTargetWithSSHKeyResponse::BadRequest(
                invalid_field("name", "target name is empty"),
            )),
            Err(err @ ResourceError::TargetKey(_)) => Ok(
                CreateTargetWithSSHKeyResponse::BadRequest(Json(err.to_string())),
            ),
            Err(err @ ResourceError::NameTaken) => Ok(CreateTargetWithSSHKeyResponse::Conflict(
                Json(err.to_string()),
            )),
            Err(err) => Err(err.into()),
        }
    }

    /// Logs in to the target with exactly this stored key, then disconnects.
    /// Other keys and keyboard-interactive are not tried, and an untrusted
    /// host key fails the test. Nothing about the target changes.
    #[oai(
        path = "/ssh/test-client-key",
        method = "post",
        operation_id = "test_ssh_client_key"
    )]
    async fn api_test_ssh_client_key(
        &self,
        admin: AdminContext,
        body: Json<TestSSHClientKeyRequest>,
    ) -> Result<TestSSHClientKeyResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;

        let services = admin.services();
        if SshClientKey::Entity::find_by_id(body.key_id)
            .one(&services.db)
            .await?
            .is_none()
        {
            return Ok(TestSSHClientKeyResponse::NotFound(Json(
                "The key does not exist".into(),
            )));
        }
        let chain = resolve_ssh_chain_for_admin(services, body.target_id, admin.auth.username())
            .await?
            .into_iter()
            .map(|host| host.ssh_options)
            .collect::<Vec<_>>();
        if chain.is_empty() {
            return Ok(TestSSHClientKeyResponse::NotFound(Json(
                "Not an SSH target".into(),
            )));
        }

        let mut handles = RemoteClient::create(UserSessionId(Uuid::new_v4()), services.clone())?;
        let _ = handles.command_tx.send((
            RCCommand::TestClientKey {
                chain,
                key_id: body.key_id,
                requested_by: admin
                    .auth
                    .username()
                    .cloned()
                    .unwrap_or_else(|| "admin-token".to_owned()),
            },
            None,
        ));

        let outcome = tokio::time::timeout(KEY_TEST_TIMEOUT, async {
            loop {
                match handles.event_rx.recv().await {
                    Some(RCEvent::State(RCState::Connected)) => return Ok(()),
                    Some(RCEvent::HostKeyUnknown(_, host, port, reply)) => {
                        let _ = reply.send(false);
                        return Err(format!(
                            "The host key of {host}:{port} is not trusted yet; check it on the target's page first"
                        ));
                    }
                    Some(RCEvent::ConnectionError(error)) => {
                        return Err(error.user_facing_reason());
                    }
                    Some(RCEvent::Error(_)) => return Err("SSH client error".into()),
                    Some(RCEvent::State(RCState::Disconnected)) | None => {
                        return Err("Failed to connect to the target".into());
                    }
                    _ => (),
                }
            }
        })
        .await
        .unwrap_or_else(|_| Err("The test timed out".into()));
        let _ = handles.command_tx.send((RCCommand::Disconnect, None));

        Ok(TestSSHClientKeyResponse::Ok(Json(match outcome {
            Ok(()) => TestSSHClientKeyResult {
                accepted: true,
                reason: None,
            },
            Err(reason) => TestSSHClientKeyResult {
                accepted: false,
                reason: Some(reason),
            },
        })))
    }

    /// Generates the key that is to replace the target's key ("<target> (new)",
    /// Ed25519, not offered by default). The target keeps its key until
    /// switched with `switch_target_ssh_own_key`.
    #[oai(
        path = "/targets/:id/ssh-own-key/replacement",
        method = "post",
        operation_id = "create_target_ssh_replacement_key"
    )]
    async fn api_create_target_ssh_replacement_key(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
    ) -> Result<CreateReplacementKeyResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;
        admin.require(AdminPermission::SshKeysCreate)?;

        match fork_target_keys::create_replacement(&admin.services().db, Actor::Admin, id.0).await {
            Ok(key) => Ok(CreateReplacementKeyResponse::Created(Json(
                audited(&admin, key).await.into(),
            ))),
            Err(ResourceError::NotFound) => Ok(CreateReplacementKeyResponse::NotFound),
            Err(
                err @ (ResourceError::TargetKey(_)
                | ResourceError::OwnedBy(_)
                | ResourceError::NameTaken),
            ) => Ok(CreateReplacementKeyResponse::Conflict(Json(
                err.to_string(),
            ))),
            Err(err) => Err(err.into()),
        }
    }

    /// Makes the target use another key, then deletes the key it used before
    /// unless that key is shared, still used by another target, or managed
    /// by a provider. The new key takes over the deleted key's label.
    #[oai(
        path = "/targets/:id/ssh-own-key/switch",
        method = "post",
        operation_id = "switch_target_ssh_own_key"
    )]
    async fn api_switch_target_ssh_own_key(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
        body: Json<SwitchTargetSSHKeyRequest>,
    ) -> Result<SwitchTargetSSHKeyResponse, WarpgateError> {
        // The previous key may be deleted
        admin.require(AdminPermission::TargetsEdit)?;
        admin.require(AdminPermission::SshKeysEdit)?;
        admin.require(AdminPermission::SshKeysDelete)?;

        let switched = match fork_target_keys::switch_key(
            &admin.services().db,
            Actor::Admin,
            id.0,
            body.key_id,
            body.previous_key_id,
        )
        .await
        {
            Ok(switched) => switched,
            Err(ResourceError::NotFound) => return Ok(SwitchTargetSSHKeyResponse::NotFound),
            Err(
                err @ (ResourceError::TargetKey(_)
                | ResourceError::OwnedBy(_)
                | ResourceError::NameTaken),
            ) => return Ok(SwitchTargetSSHKeyResponse::Conflict(Json(err.to_string()))),
            Err(err) => return Err(err.into()),
        };

        let target = audited(&admin, switched.target).await;
        let (previous_key, old, still_used_by) = match switched.old_key {
            OldKey::None => (PreviousKeyOutcome::NoneUsed, None, vec![]),
            OldKey::Deleted { key, renamed } => {
                let old = audited(&admin, key).await;
                if let Some(renamed) = renamed {
                    audited(&admin, renamed).await;
                }
                (PreviousKeyOutcome::Deleted, Some(old), vec![])
            }
            OldKey::Kept(old, OldKeyKept::Shared) => {
                (PreviousKeyOutcome::KeptShared, Some(old), vec![])
            }
            OldKey::Kept(old, OldKeyKept::UsedBy(names)) => {
                (PreviousKeyOutcome::KeptUsedByOtherTargets, Some(old), names)
            }
            OldKey::Kept(old, OldKeyKept::Managed) => {
                (PreviousKeyOutcome::KeptManaged, Some(old), vec![])
            }
        };
        Ok(SwitchTargetSSHKeyResponse::Ok(Json(SwitchedTargetSSHKey {
            target: maybe_redacted_target(&admin, target)?,
            previous_key,
            previous_key_label: old.as_ref().map(|k| k.label.clone()),
            previous_public_key: old.map(|k| k.public_key),
            still_used_by,
        })))
    }
}

#[cfg(test)]
mod tests {
    use poem::EndpointExt;
    use poem::http::StatusCode;
    use poem::test::TestClient;
    use poem_openapi::OpenApiService;
    use serde_json::{Value, json};
    use warpgate_common::AdminPermission::{
        self, SshKeysCreate, SshKeysDelete, SshKeysEdit, TargetsCreate, TargetsEdit,
    };
    use warpgate_common_http::RequestAuthorization;
    use warpgate_common_http::auth::UnauthenticatedRequestContext;
    use warpgate_core::test_support::sqlite_services;

    use super::Api;
    use crate::api::admin_self_guard::tests::{assign, role, user};
    use crate::test_keyring::use_test_key;

    /// The status of `path` called by an admin who holds exactly `grant`
    async fn status(grant: &[AdminPermission], path: &str, body: Value) -> StatusCode {
        // A key made for a target is stored encrypted
        use_test_key();
        let services = sqlite_services().await.unwrap();
        let admin = user(&services.db, "admin", false).await;
        let admin_role = role(&services.db, "keys", grant).await;
        assign(&services.db, admin, admin_role).await;
        let ctx = UnauthenticatedRequestContext::new(services)
            .await
            .to_authenticated(RequestAuthorization::UserToken {
                user_id: admin,
                username: "admin".into(),
            });
        let client = TestClient::new(OpenApiService::new(Api, "test", "1.0").data(ctx));
        client
            .post(path)
            .header("X-Warpgate-Token", "token")
            .body_json(&body)
            .send()
            .await
            .0
            .status()
    }

    fn ssh_target() -> Value {
        json!({
            "name": "web",
            "options": {
                "kind": "Ssh",
                "host": "127.0.0.1",
                "port": 22,
                "username": "user",
                "allow_insecure_algos": false,
                "auth": { "kind": "PublicKey" },
            },
            "ticket_requests_disabled": false,
            "ticket_require_approval": false,
            "require_approval": false,
        })
    }

    /// Each endpoint with the permissions it needs, for a target that does
    /// not exist (the permissions are checked first)
    fn endpoints() -> Vec<(String, Value, Vec<AdminPermission>)> {
        let id = uuid::Uuid::new_v4();
        vec![
            (
                format!("/targets/{id}/ssh-own-key"),
                json!(null),
                vec![TargetsEdit, SshKeysCreate],
            ),
            (
                "/targets-with-ssh-own-key".into(),
                ssh_target(),
                vec![TargetsCreate, SshKeysCreate],
            ),
            (
                format!("/targets/{id}/ssh-own-key/replacement"),
                json!(null),
                vec![TargetsEdit, SshKeysCreate],
            ),
            (
                format!("/targets/{id}/ssh-own-key/switch"),
                json!({ "key_id": uuid::Uuid::new_v4() }),
                vec![TargetsEdit, SshKeysEdit, SshKeysDelete],
            ),
        ]
    }

    #[tokio::test]
    async fn every_endpoint_is_refused_without_one_of_its_permissions() {
        for (path, body, needed) in endpoints() {
            for missing in &needed {
                let mut grant: Vec<AdminPermission> =
                    needed.iter().copied().filter(|p| p != missing).collect();
                // The instance settings permission no longer stands in for an SSH key one
                grant.push(AdminPermission::ConfigEdit);
                assert_eq!(
                    status(&grant, &path, body.clone()).await,
                    StatusCode::FORBIDDEN,
                    "{path} without {missing:?}",
                );
            }
        }
    }

    #[tokio::test]
    async fn every_endpoint_is_reached_with_its_permissions() {
        for (path, body, needed) in endpoints() {
            let status = status(&needed, &path, body).await;
            assert!(
                status == StatusCode::NOT_FOUND || status == StatusCode::CREATED,
                "{path}: {status}",
            );
        }
    }
}
