//! Public keys that session recordings are encrypted to, and whether they
//! are (see `warpgate_core::recordings::encryption`). Only public keys are
//! ever given to the gateway. Every change is audited.
//!
//! The registry holds at most [`MAX_RECORDING_KEYS`] keys. Encryption can be
//! turned on only with a key, and the last key cannot be removed while it is
//! on; each check runs in the transaction that makes the change.

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, EntityTrait, IntoActiveModel, ModelTrait, PaginatorTrait,
    QueryOrder, Set,
};
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::recording_gate::MAX_RECORDING_KEYS;
use warpgate_common::{AdminPermission, WarpgateError};
use warpgate_core::recordings::encryption::{MAX_LABEL_LEN, kind_name, parse_key};
use warpgate_core::resources::audit::{self, Audited, ComparableValues, RowKind, Subject};
use warpgate_db_entities::RecordingKey::{self, RecordingKeyKind};
use warpgate_db_entities::{Parameters, begin_write};

use super::AdminContext;
use crate::api::common::is_unique_violation;

#[derive(Object)]
#[oai(rename = "RecordingKey")]
pub struct RecordingKeyInfo {
    pub id: Uuid,
    pub kind: RecordingKeyKind,
    pub label: String,
    pub public_key: String,
    /// Lowercase hex SHA-256 of `public_key`
    pub fingerprint: String,
    pub created: OffsetDateTime,
}

impl From<RecordingKey::Model> for RecordingKeyInfo {
    fn from(model: RecordingKey::Model) -> Self {
        Self {
            id: model.id,
            kind: model.kind,
            label: model.label,
            public_key: model.public_key,
            fingerprint: model.fingerprint,
            created: model.created,
        }
    }
}

#[derive(Object)]
pub struct RecordingKeyKindInfo {
    pub kind: RecordingKeyKind,
    pub name: String,
}

#[derive(Object)]
pub struct RecordingEncryptionState {
    /// Whether new recordings are encrypted
    pub enabled: bool,
    pub keys: Vec<RecordingKeyInfo>,
    /// The kinds a key can be registered as
    pub kinds: Vec<RecordingKeyKindInfo>,
    pub max_keys: u32,
}

#[derive(Object)]
pub struct CreateRecordingKeyRequest {
    pub kind: RecordingKeyKind,
    #[oai(validator(min_length = 1, max_length = 64))]
    pub label: String,
    #[oai(validator(min_length = 1, max_length = 8192))]
    pub public_key: String,
}

#[derive(Object)]
pub struct SetRecordingEncryptionRequest {
    pub enabled: bool,
}

#[derive(ApiResponse)]
enum StateResponse {
    #[oai(status = 200)]
    Ok(Json<RecordingEncryptionState>),
}

#[derive(ApiResponse)]
enum SetResponse {
    #[oai(status = 200)]
    Ok(Json<RecordingEncryptionState>),
    /// No key is registered
    #[oai(status = 400)]
    BadRequest(Json<String>),
}

#[derive(ApiResponse)]
enum CreateResponse {
    #[oai(status = 201)]
    Created(Json<RecordingKeyInfo>),
    /// Not a key of the chosen kind, a bad label, or the limit is reached
    #[oai(status = 400)]
    BadRequest(Json<String>),
    /// The key is already registered
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(ApiResponse)]
enum DeleteResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
    /// The last key while encryption is on
    #[oai(status = 409)]
    Conflict(Json<String>),
}

const KEY_TAKEN: &str = "This key is already registered";
const NEEDS_A_KEY: &str = "Register a key first";
const LAST_KEY: &str = "Turn encryption off before removing the last key";

struct KeyAudit<'a>(&'a RecordingKey::Model);

#[derive(Serialize)]
struct KeyCompared<'a> {
    kind: RecordingKeyKind,
    label: &'a str,
    fingerprint: &'a str,
}

impl Audited for KeyAudit<'_> {
    fn subject(&self) -> Subject {
        Subject::Row(RowKind::RecordingKey, self.0.id)
    }

    fn name(&self) -> String {
        self.0.label.clone()
    }

    async fn compared<C: ConnectionTrait>(
        &self,
        _db: &C,
    ) -> Result<ComparableValues, WarpgateError> {
        let values = KeyCompared {
            kind: self.0.kind,
            label: &self.0.label,
            fingerprint: &self.0.fingerprint,
        };
        audit::columns(&values, &values)
    }
}

/// The encryption switch, audited as a change to the parameters
struct SwitchAudit<'a>(&'a Parameters::Model);

#[derive(Serialize)]
struct SwitchCompared {
    recordings_encryption_enable: bool,
}

impl Audited for SwitchAudit<'_> {
    fn subject(&self) -> Subject {
        Subject::Row(RowKind::Parameters, self.0.id)
    }

    fn name(&self) -> String {
        "recording encryption".into()
    }

    async fn compared<C: ConnectionTrait>(
        &self,
        _db: &C,
    ) -> Result<ComparableValues, WarpgateError> {
        let values = SwitchCompared {
            recordings_encryption_enable: self.0.recordings_encryption_enable,
        };
        audit::columns(&values, &values)
    }
}

fn check_label(label: &str) -> Result<(), String> {
    if label.trim().is_empty() {
        return Err("The label is blank".into());
    }
    if label.chars().count() > MAX_LABEL_LEN {
        return Err(format!(
            "The label is longer than {MAX_LABEL_LEN} characters"
        ));
    }
    if label.chars().any(char::is_control) {
        return Err("The label holds a control character".into());
    }
    Ok(())
}

async fn parameters<C: ConnectionTrait>(db: &C) -> Result<Parameters::Model, WarpgateError> {
    Parameters::Entity::find()
        .one(db)
        .await?
        .ok_or_else(|| WarpgateError::InconsistentState("the parameters row is missing".into()))
}

async fn state<C: ConnectionTrait>(db: &C) -> Result<RecordingEncryptionState, WarpgateError> {
    let enabled = parameters(db).await?.recordings_encryption_enable;
    let keys = RecordingKey::Entity::find()
        .order_by_asc(RecordingKey::Column::Created)
        .all(db)
        .await?
        .into_iter()
        .map(Into::into)
        .collect();
    let kinds = [RecordingKeyKind::AgePqMlkem768X25519]
        .into_iter()
        .map(|kind| RecordingKeyKindInfo {
            kind,
            name: kind_name(kind).into(),
        })
        .collect();
    Ok(RecordingEncryptionState {
        enabled,
        keys,
        kinds,
        max_keys: MAX_RECORDING_KEYS as u32,
    })
}

pub struct Api;

#[OpenApi]
impl Api {
    #[oai(
        path = "/recording-encryption",
        method = "get",
        operation_id = "get_recording_encryption"
    )]
    async fn api_get_recording_encryption(
        &self,
        admin: AdminContext,
    ) -> Result<StateResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        Ok(StateResponse::Ok(Json(state(&admin.services().db).await?)))
    }

    #[oai(
        path = "/recording-encryption",
        method = "put",
        operation_id = "set_recording_encryption"
    )]
    async fn api_set_recording_encryption(
        &self,
        admin: AdminContext,
        body: Json<SetRecordingEncryptionRequest>,
    ) -> Result<SetResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let db = &admin.services().db;

        let txn = begin_write(db).await?;
        let before = parameters(&txn).await?;
        if body.enabled && RecordingKey::Entity::find().count(&txn).await? == 0 {
            return Ok(SetResponse::BadRequest(Json(NEEDS_A_KEY.into())));
        }
        let mut model = before.clone().into_active_model();
        model.recordings_encryption_enable = Set(body.enabled);
        let after = model.update(&txn).await?;
        txn.commit().await?;
        if before.recordings_encryption_enable != after.recordings_encryption_enable {
            audit::updated(
                db,
                admin.changed_by(),
                &SwitchAudit(&before),
                &SwitchAudit(&after),
            )
            .await;
        }
        Ok(SetResponse::Ok(Json(state(db).await?)))
    }

    #[oai(
        path = "/recording-keys",
        method = "post",
        operation_id = "create_recording_key"
    )]
    async fn api_create_recording_key(
        &self,
        admin: AdminContext,
        body: Json<CreateRecordingKeyRequest>,
    ) -> Result<CreateResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let db = &admin.services().db;

        if let Err(message) = check_label(&body.label) {
            return Ok(CreateResponse::BadRequest(Json(message)));
        }
        let parsed = match parse_key(body.kind, &body.public_key) {
            Ok(parsed) => parsed,
            Err(error) => return Ok(CreateResponse::BadRequest(Json(error.to_string()))),
        };

        let txn = begin_write(db).await?;
        if RecordingKey::Entity::find().count(&txn).await? >= MAX_RECORDING_KEYS as u64 {
            return Ok(CreateResponse::BadRequest(Json(format!(
                "At most {MAX_RECORDING_KEYS} keys can be registered"
            ))));
        }
        let model = RecordingKey::ActiveModel {
            id: Set(Uuid::new_v4()),
            kind: Set(parsed.kind),
            public_key: Set(parsed.public_key),
            fingerprint: Set(parsed.fingerprint),
            label: Set(body.label.clone()),
            created: Set(OffsetDateTime::now_utc()),
        };
        let model = match model.insert(&txn).await {
            Ok(model) => model,
            Err(e) if is_unique_violation(&e) => {
                return Ok(CreateResponse::Conflict(Json(KEY_TAKEN.into())));
            }
            Err(e) => return Err(e.into()),
        };
        txn.commit().await?;
        audit::created(db, admin.changed_by(), &KeyAudit(&model)).await;
        Ok(CreateResponse::Created(Json(model.into())))
    }

    #[oai(
        path = "/recording-keys/:id",
        method = "delete",
        operation_id = "delete_recording_key"
    )]
    async fn api_delete_recording_key(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
    ) -> Result<DeleteResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let db = &admin.services().db;

        let txn = begin_write(db).await?;
        let Some(model) = RecordingKey::Entity::find_by_id(id).one(&txn).await? else {
            return Ok(DeleteResponse::NotFound);
        };
        if parameters(&txn).await?.recordings_encryption_enable
            && RecordingKey::Entity::find().count(&txn).await? <= 1
        {
            return Ok(DeleteResponse::Conflict(Json(LAST_KEY.into())));
        }
        model.clone().delete(&txn).await?;
        txn.commit().await?;
        audit::deleted(admin.changed_by(), &KeyAudit(&model));
        Ok(DeleteResponse::Deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        assert!(check_label("spare").is_ok());
        assert!(check_label("鍵 1").is_ok());
        assert!(check_label("   ").is_err());
        assert!(check_label("a\nb").is_err());
        assert!(check_label("a\u{1b}[31m").is_err());
        assert!(check_label(&"x".repeat(65)).is_err());
    }
}
