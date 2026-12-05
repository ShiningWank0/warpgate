//! Secret values to mask in session output, recordings and logs (see
//! `warpgate_core::secret_masking`). Write-only: no response carries a value,
//! and the audit log records names only.

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ActiveModelTrait, ConnectionTrait, EntityTrait, ModelTrait, QueryOrder, Set};
use serde::Serialize;
use time::OffsetDateTime;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::secret_mask::{MAX_TOTAL_LEN, MAX_VALUES, check_value};
use warpgate_common::{AdminPermission, Secret, StoredSecret, WarpgateError};
use warpgate_core::resources::audit::{self, Audited, ComparableValues, RowKind, Subject};
use warpgate_core::secret_masking;
use warpgate_db_entities::{MaskedSecret, begin_write};

use super::AdminContext;
use crate::api::common::is_unique_violation;

/// A registered secret, without its value
#[derive(Object)]
#[oai(rename = "MaskedSecret")]
pub struct MaskedSecretInfo {
    pub id: Uuid,
    pub name: String,
    pub created: OffsetDateTime,
    pub updated: OffsetDateTime,
}

impl From<MaskedSecret::Model> for MaskedSecretInfo {
    fn from(model: MaskedSecret::Model) -> Self {
        Self {
            id: model.id,
            name: model.name,
            created: model.created,
            updated: model.updated,
        }
    }
}

#[derive(Object)]
pub struct CreateMaskedSecretRequest {
    #[oai(validator(min_length = 1, max_length = 64, pattern = r"^[A-Za-z0-9._-]+$"))]
    pub name: String,
    /// Matched byte for byte, as given. Write-only
    pub value: Secret<String>,
}

#[derive(Object)]
pub struct UpdateMaskedSecretRequest {
    #[oai(validator(min_length = 1, max_length = 64, pattern = r"^[A-Za-z0-9._-]+$"))]
    pub name: String,
    /// A new value, or none to keep the current one. Write-only
    pub value: Option<Secret<String>>,
}

#[derive(ApiResponse)]
enum ListResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<MaskedSecretInfo>>),
}

#[derive(ApiResponse)]
enum CreateResponse {
    #[oai(status = 201)]
    Created(Json<MaskedSecretInfo>),
    /// The value is too short, too long or blank, or the limits are reached
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(ApiResponse)]
enum UpdateResponse {
    #[oai(status = 200)]
    Ok(Json<MaskedSecretInfo>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(ApiResponse)]
enum DeleteResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

const NAME_TAKEN: &str = "A masked secret with this name already exists";

/// The audit log names the secret and says whether its value changed,
/// never what it is
struct Audit<'a>(&'a MaskedSecret::Model);

#[derive(Serialize)]
struct Compared<'a> {
    value: &'a str,
}

impl Audited for Audit<'_> {
    fn subject(&self) -> Subject {
        Subject::Row(RowKind::MaskedSecret, self.0.id)
    }

    fn name(&self) -> String {
        self.0.name.clone()
    }

    async fn compared<C: ConnectionTrait>(
        &self,
        _db: &C,
    ) -> Result<ComparableValues, WarpgateError> {
        audit::columns(
            &Compared {
                value: &self.0.value,
            },
            &Compared { value: "" },
        )
    }
}

/// Checks a value, and that the registry stays within its limits with it.
/// `replacing` is the secret whose value it replaces, if any.
async fn check_limits<C: ConnectionTrait>(
    db: &C,
    value: &str,
    replacing: Option<Uuid>,
) -> Result<Result<(), String>, WarpgateError> {
    if let Err(problem) = check_value(value.as_bytes()) {
        return Ok(Err(problem.message().into()));
    }
    let others: Vec<MaskedSecret::Model> = MaskedSecret::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .filter(|secret| Some(secret.id) != replacing)
        .collect();
    if others.len() + 1 > MAX_VALUES {
        return Ok(Err(format!(
            "at most {MAX_VALUES} secrets can be registered"
        )));
    }
    let mut total = value.len();
    for secret in &others {
        // A value that cannot be decrypted counts as its stored length
        total += StoredSecret::new(Secret::new(secret.value.clone()))
            .reveal()
            .map_or(secret.value.len(), |v| v.expose_secret().len());
    }
    if total > MAX_TOTAL_LEN {
        return Ok(Err(format!(
            "all registered values together must be at most {MAX_TOTAL_LEN} bytes"
        )));
    }
    Ok(Ok(()))
}

async fn reload<C: ConnectionTrait>(db: &C) {
    if let Err(error) = secret_masking::reload(db).await {
        warn!("Failed to reload the masked secrets: {error}");
    }
}

pub struct Api;

#[OpenApi]
impl Api {
    #[oai(
        path = "/masked-secrets",
        method = "get",
        operation_id = "get_masked_secrets"
    )]
    async fn api_get_masked_secrets(
        &self,
        admin: AdminContext,
    ) -> Result<ListResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let secrets = MaskedSecret::Entity::find()
            .order_by_asc(MaskedSecret::Column::Name)
            .all(&admin.services().db)
            .await?
            .into_iter()
            .map(Into::into)
            .collect();
        Ok(ListResponse::Ok(Json(secrets)))
    }

    #[oai(
        path = "/masked-secrets",
        method = "post",
        operation_id = "create_masked_secret"
    )]
    async fn api_create_masked_secret(
        &self,
        admin: AdminContext,
        body: Json<CreateMaskedSecretRequest>,
    ) -> Result<CreateResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let db = &admin.services().db;
        let value = body.value.expose_secret();

        let txn = begin_write(db).await?;
        if let Err(message) = check_limits(&txn, value, None).await? {
            return Ok(CreateResponse::BadRequest(Json(message)));
        }
        let now = OffsetDateTime::now_utc();
        let model = MaskedSecret::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(body.name.clone()),
            value: Set(StoredSecret::encrypted(value.clone())?
                .stored_value()
                .to_string()),
            created: Set(now),
            updated: Set(now),
        };
        let model = match model.insert(&txn).await {
            Ok(model) => model,
            Err(e) if is_unique_violation(&e) => {
                return Ok(CreateResponse::Conflict(Json(NAME_TAKEN.into())));
            }
            Err(e) => return Err(e.into()),
        };
        txn.commit().await?;
        reload(db).await;
        audit::created(db, admin.changed_by(), &Audit(&model)).await;
        Ok(CreateResponse::Created(Json(model.into())))
    }

    #[oai(
        path = "/masked-secrets/:id",
        method = "put",
        operation_id = "update_masked_secret"
    )]
    async fn api_update_masked_secret(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
        body: Json<UpdateMaskedSecretRequest>,
    ) -> Result<UpdateResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let db = &admin.services().db;

        let txn = begin_write(db).await?;
        let Some(existing) = MaskedSecret::Entity::find_by_id(id).one(&txn).await? else {
            return Ok(UpdateResponse::NotFound);
        };
        let mut model: MaskedSecret::ActiveModel = existing.clone().into();
        model.name = Set(body.name.clone());
        if let Some(value) = &body.value {
            let value = value.expose_secret();
            if let Err(message) = check_limits(&txn, value, Some(id)).await? {
                return Ok(UpdateResponse::BadRequest(Json(message)));
            }
            model.value = Set(StoredSecret::encrypted(value.clone())?
                .stored_value()
                .to_string());
        }
        model.updated = Set(OffsetDateTime::now_utc());
        let model = match model.update(&txn).await {
            Ok(model) => model,
            Err(e) if is_unique_violation(&e) => {
                return Ok(UpdateResponse::Conflict(Json(NAME_TAKEN.into())));
            }
            Err(e) => return Err(e.into()),
        };
        txn.commit().await?;
        reload(db).await;
        audit::updated(db, admin.changed_by(), &Audit(&existing), &Audit(&model)).await;
        Ok(UpdateResponse::Ok(Json(model.into())))
    }

    #[oai(
        path = "/masked-secrets/:id",
        method = "delete",
        operation_id = "delete_masked_secret"
    )]
    async fn api_delete_masked_secret(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
    ) -> Result<DeleteResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let db = &admin.services().db;

        let Some(model) = MaskedSecret::Entity::find_by_id(id).one(db).await? else {
            return Ok(DeleteResponse::NotFound);
        };
        model.clone().delete(db).await?;
        reload(db).await;
        audit::deleted(admin.changed_by(), &Audit(&model));
        Ok(DeleteResponse::Deleted)
    }
}
