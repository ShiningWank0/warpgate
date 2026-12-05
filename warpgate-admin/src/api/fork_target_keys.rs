//! Fork: SSH client keys that belong to one target

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use warpgate_common::{
    AdminPermission, Target as TargetConfig, TargetDataRequest, TargetId, WarpgateError,
};
use warpgate_common_http::errors::invalid_field;
use warpgate_core::resources::fork_target_keys::{self, TargetKey};
use warpgate_core::resources::{Actor, ResourceError};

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
        admin.require(AdminPermission::ConfigEdit)?;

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
        admin.require(AdminPermission::ConfigEdit)?;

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
}
