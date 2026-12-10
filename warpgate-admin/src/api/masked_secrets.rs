//! Secret values to mask in session output, recordings and logs (see
//! `warpgate_core::secret_masking`). A secret is a name with one to
//! [`MAX_VALUES_PER_SECRET`] values, all replaced with the same text.
//! Write-only: no response carries a value, and the audit log records names
//! and counts only. A secret's replacement text is not secret: it is returned
//! and audited as it is.

use std::collections::{BTreeSet, HashMap};

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, ModelTrait, QueryFilter,
    QueryOrder, QuerySelect, Set,
};
use serde::Serialize;
use time::OffsetDateTime;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::secret_mask::{
    MAX_TOTAL_LEN, MAX_VALUES, Replacement, check_replacement, check_value, patterns_of,
};
use warpgate_common::{AdminPermission, Secret, StoredSecret, WarpgateError};
use warpgate_core::resources::audit::{self, Audited, ComparableValues, RowKind, Subject};
use warpgate_core::secret_masking;
use warpgate_db_entities::{MaskedSecret, MaskedSecretValue, begin_write};

use super::AdminContext;
use crate::api::common::is_unique_violation;

/// Most values one secret may hold
pub const MAX_VALUES_PER_SECRET: usize = 5;

/// A saved value of a secret, without the value
#[derive(Object)]
#[oai(rename = "MaskedSecretValue")]
pub struct MaskedSecretValueInfo {
    pub id: Uuid,
    pub created: OffsetDateTime,
}

/// A registered secret, without its values
#[derive(Object)]
#[oai(rename = "MaskedSecret")]
pub struct MaskedSecretInfo {
    pub id: Uuid,
    pub name: String,
    /// The text that replaces the values; none for the name in capitals in
    /// square brackets (`db-1` gives `[DB-1]`)
    pub replacement: Option<String>,
    /// Its values, oldest first
    pub values: Vec<MaskedSecretValueInfo>,
    pub created: OffsetDateTime,
    pub updated: OffsetDateTime,
}

#[derive(Object)]
pub struct CreateMaskedSecretRequest {
    #[oai(validator(min_length = 1, max_length = 64, pattern = r"^[A-Za-z0-9._-]+$"))]
    pub name: String,
    /// One to five values, each matched byte for byte, as given. The same
    /// value given twice counts once. None is refused. Write-only
    #[oai(default, validator(max_items = 5))]
    pub values: Vec<Secret<String>>,
    /// The text that replaces the values: letters, digits and `.` `_` `-`
    /// `<` `>` `[` `]`, up to 32. None or empty for the name in capitals in
    /// square brackets
    #[oai(validator(max_length = 32, pattern = r"^[A-Za-z0-9._<>\[\]-]*$"))]
    pub replacement: Option<String>,
}

#[derive(Object)]
pub struct UpdateMaskedSecretRequest {
    #[oai(validator(min_length = 1, max_length = 64, pattern = r"^[A-Za-z0-9._-]+$"))]
    pub name: String,
    /// The text that replaces the values, as for a new secret. Replaced on
    /// every update: none or empty sets the name in capitals in square
    /// brackets
    #[oai(validator(max_length = 32, pattern = r"^[A-Za-z0-9._<>\[\]-]*$"))]
    pub replacement: Option<String>,
    /// Values to add. A value the secret already holds, or given twice,
    /// counts once. Write-only
    #[oai(default, validator(max_items = 5))]
    pub add_values: Vec<Secret<String>>,
    /// Saved values to remove, by id. The secret must keep at least one
    #[oai(default, validator(max_items = 5))]
    pub remove_values: Vec<Uuid>,
}

/// What the admin interface tells about the stored values as a whole;
/// never a value
#[derive(Object, Debug, PartialEq, Eq)]
pub struct MaskedSecretsState {
    /// Stored values that cannot be decrypted with the keys in force: they
    /// are not masked
    pub undecryptable_values: u64,
    /// Whether `WARPGATE_ENCRYPTION_KEY` is in force. Without it, new
    /// values are stored as they are
    pub encryption_key_in_force: bool,
}

/// The state shown on the page
async fn state<C: ConnectionTrait>(
    db: &C,
    encryption_key_in_force: bool,
) -> Result<MaskedSecretsState, WarpgateError> {
    Ok(MaskedSecretsState {
        undecryptable_values: secret_masking::undecryptable_values(db).await?,
        encryption_key_in_force,
    })
}

#[derive(ApiResponse)]
enum StateResponse {
    #[oai(status = 200)]
    Ok(Json<MaskedSecretsState>),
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
    /// There is no value, a value is too short, too long or blank, the
    /// replacement text is not allowed, or the limits are reached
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

/// The audit log names the secret and counts the values added and removed,
/// never shows one
struct Audit<'a> {
    secret: &'a MaskedSecret::Model,
    values_added: usize,
    values_removed: usize,
}

impl<'a> Audit<'a> {
    /// The secret as it was before a change
    const fn before(secret: &'a MaskedSecret::Model) -> Self {
        Self {
            secret,
            values_added: 0,
            values_removed: 0,
        }
    }
}

#[derive(Serialize)]
struct Compared<'a> {
    /// Not secret: audited as it is
    replacement: Option<&'a str>,
    values_added: usize,
    values_removed: usize,
}

impl Audited for Audit<'_> {
    fn subject(&self) -> Subject {
        Subject::Row(RowKind::MaskedSecret, self.secret.id)
    }

    fn name(&self) -> String {
        self.secret.name.clone()
    }

    async fn compared<C: ConnectionTrait>(
        &self,
        _db: &C,
    ) -> Result<ComparableValues, WarpgateError> {
        let compared = Compared {
            replacement: self.secret.replacement.as_deref(),
            values_added: self.values_added,
            values_removed: self.values_removed,
        };
        audit::columns(&compared, &compared)
    }
}

const REPLACEMENT_HOLDS_VALUE: &str = "the replacement must not contain a registered value";
const NAME_HOLDS_VALUE: &str =
    "the name in capitals must not contain a registered value; set a replacement";
const VALUE_IN_REPLACEMENT: &str = "the value appears in a replacement text";
const NO_VALUE: &str = "a masked secret needs at least one value";
const UNKNOWN_VALUE: &str = "a value to remove is not one of this secret's";

/// A change to a secret's values, as checked
#[derive(Debug, PartialEq, Eq)]
struct Values {
    /// New values to store: none the secret keeps, none twice
    added: Vec<String>,
    /// Saved values to remove
    removed: BTreeSet<Uuid>,
}

/// Checks a secret about to be saved: the values it gains (and that the
/// registry stays within its limits with them), the values it loses, and its
/// replacement text. A secret holds one to [`MAX_VALUES_PER_SECRET`] values.
/// No text that replaces values, set or made from a name, may contain a
/// registered value (as any of the patterns it is matched as), so that the
/// masked output never shows one. `id` is the secret being changed, if any.
/// Values that cannot be decrypted are not masked, and are left out of the
/// comparisons; they still count towards the limits.
async fn check_secret<C: ConnectionTrait>(
    db: &C,
    id: Option<Uuid>,
    name: &str,
    replacement: Option<&str>,
    add: &[&str],
    remove: &[Uuid],
) -> Result<Result<Values, String>, WarpgateError> {
    for value in add {
        if let Err(problem) = check_value(value.as_bytes()) {
            return Ok(Err(problem.message().into()));
        }
    }
    if let Err(problem) = check_replacement(replacement) {
        return Ok(Err(problem.message().into()));
    }
    let replacement = Replacement::of(name, replacement);

    let secrets: HashMap<Uuid, MaskedSecret::Model> = MaskedSecret::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .map(|secret| (secret.id, secret))
        .collect();
    let stored = MaskedSecretValue::Entity::find().all(db).await?;
    let removed: BTreeSet<Uuid> = remove.iter().copied().collect();
    if removed.iter().any(|value| {
        !stored
            .iter()
            .any(|row| row.id == *value && Some(row.secret_id) == id)
    }) {
        return Ok(Err(UNKNOWN_VALUE.into()));
    }

    // Every value that stays, revealed when it can be
    let mut values = vec![];
    let mut kept = vec![];
    let mut count = 0;
    let mut total = 0;
    for row in &stored {
        if removed.contains(&row.id) {
            continue;
        }
        let revealed = StoredSecret::new(Secret::new(row.value.clone()))
            .reveal()
            .ok()
            .map(|value| value.expose_secret().clone());
        count += 1;
        // A value that cannot be decrypted counts as its stored length
        total += revealed.as_ref().map_or(row.value.len(), String::len);
        if Some(row.secret_id) == id {
            kept.extend(revealed.clone());
        }
        values.extend(revealed);
    }
    let own = stored
        .iter()
        .filter(|row| Some(row.secret_id) == id && !removed.contains(&row.id))
        .count();

    let mut added: Vec<String> = vec![];
    for value in add {
        if !kept.iter().chain(&added).any(|other| other == value) {
            added.push((*value).to_owned());
        }
    }
    if own + added.len() == 0 {
        return Ok(Err(NO_VALUE.into()));
    }
    if own + added.len() > MAX_VALUES_PER_SECRET {
        return Ok(Err(format!(
            "a masked secret holds at most {MAX_VALUES_PER_SECRET} values"
        )));
    }
    if !added.is_empty() {
        if count + added.len() > MAX_VALUES {
            return Ok(Err(format!(
                "at most {MAX_VALUES} values can be registered"
            )));
        }
        if total + added.iter().map(String::len).sum::<usize>() > MAX_TOTAL_LEN {
            return Ok(Err(format!(
                "all registered values together must be at most {MAX_TOTAL_LEN} bytes"
            )));
        }
    }
    for secret in secrets.values().filter(|secret| Some(secret.id) != id) {
        if let Some(text) = Replacement::of(&secret.name, secret.replacement.as_deref()).text()
            && added.iter().any(|value| holds_value(text, value))
        {
            return Ok(Err(VALUE_IN_REPLACEMENT.into()));
        }
    }
    if let Some(text) = replacement.text()
        && values
            .iter()
            .chain(&added)
            .any(|value| holds_value(text, value))
    {
        return Ok(Err(match replacement {
            Replacement::Name(_) => NAME_HOLDS_VALUE,
            _ => REPLACEMENT_HOLDS_VALUE,
        }
        .into()));
    }
    Ok(Ok(Values { added, removed }))
}

/// Whether `text` contains `value` as any of the patterns it is masked as
fn holds_value(text: &str, value: &str) -> bool {
    let text = text.as_bytes();
    patterns_of(value.as_bytes()).iter().any(|pattern| {
        !pattern.is_empty()
            && text
                .windows(pattern.len())
                .any(|window| window == pattern.as_slice())
    })
}

/// A replacement text as stored: none for empty
fn stored_replacement(replacement: Option<&String>) -> Option<String> {
    replacement.filter(|text| !text.is_empty()).cloned()
}

/// The saved values of each secret (of `secret` only if given), oldest
/// first, without the values
async fn value_infos<C: ConnectionTrait>(
    db: &C,
    secret: Option<Uuid>,
) -> Result<HashMap<Uuid, Vec<MaskedSecretValueInfo>>, WarpgateError> {
    let mut query = MaskedSecretValue::Entity::find()
        .select_only()
        .column(MaskedSecretValue::Column::SecretId)
        .column(MaskedSecretValue::Column::Id)
        .column(MaskedSecretValue::Column::Created)
        .order_by_asc(MaskedSecretValue::Column::Created)
        .order_by_asc(MaskedSecretValue::Column::Id);
    if let Some(secret) = secret {
        query = query.filter(MaskedSecretValue::Column::SecretId.eq(secret));
    }
    let mut infos: HashMap<Uuid, Vec<MaskedSecretValueInfo>> = HashMap::new();
    for (secret, id, created) in query
        .into_tuple::<(Uuid, Uuid, OffsetDateTime)>()
        .all(db)
        .await?
    {
        infos
            .entry(secret)
            .or_default()
            .push(MaskedSecretValueInfo { id, created });
    }
    Ok(infos)
}

fn info(
    secret: MaskedSecret::Model,
    values: &mut HashMap<Uuid, Vec<MaskedSecretValueInfo>>,
) -> MaskedSecretInfo {
    MaskedSecretInfo {
        id: secret.id,
        values: values.remove(&secret.id).unwrap_or_default(),
        name: secret.name,
        replacement: secret.replacement,
        created: secret.created,
        updated: secret.updated,
    }
}

/// Stores new values of `secret`, encrypted when a key is set
async fn insert_values<C: ConnectionTrait>(
    db: &C,
    secret: Uuid,
    values: &[String],
    now: OffsetDateTime,
) -> Result<(), WarpgateError> {
    for value in values {
        MaskedSecretValue::ActiveModel {
            id: Set(Uuid::new_v4()),
            secret_id: Set(secret),
            value: Set(StoredSecret::encrypted(value.clone())?
                .stored_value()
                .to_string()),
            created: Set(now),
        }
        .insert(db)
        .await?;
    }
    Ok(())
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
        let db = &admin.services().db;
        let mut values = value_infos(db, None).await?;
        let secrets = MaskedSecret::Entity::find()
            .order_by_asc(MaskedSecret::Column::Name)
            .all(db)
            .await?
            .into_iter()
            .map(|secret| info(secret, &mut values))
            .collect();
        Ok(ListResponse::Ok(Json(secrets)))
    }

    #[oai(
        path = "/masked-secrets/state",
        method = "get",
        operation_id = "get_masked_secrets_state"
    )]
    async fn api_get_masked_secrets_state(
        &self,
        admin: AdminContext,
    ) -> Result<StateResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let key = warpgate_common::encryption::env_keyring()
            .primary()
            .is_some();
        Ok(StateResponse::Ok(Json(
            state(&admin.services().db, key).await?,
        )))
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
        let add: Vec<&str> = body
            .values
            .iter()
            .map(|value| value.expose_secret().as_str())
            .collect();

        let txn = begin_write(db).await?;
        let values = match check_secret(
            &txn,
            None,
            &body.name,
            body.replacement.as_deref(),
            &add,
            &[],
        )
        .await?
        {
            Ok(values) => values,
            Err(message) => return Ok(CreateResponse::BadRequest(Json(message))),
        };
        let now = OffsetDateTime::now_utc();
        let model = MaskedSecret::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(body.name.clone()),
            replacement: Set(stored_replacement(body.replacement.as_ref())),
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
        insert_values(&txn, model.id, &values.added, now).await?;
        let mut infos = value_infos(&txn, Some(model.id)).await?;
        txn.commit().await?;
        reload(db).await;
        let audit = Audit {
            values_added: values.added.len(),
            ..Audit::before(&model)
        };
        audit::created(db, admin.changed_by(), &audit).await;
        Ok(CreateResponse::Created(Json(info(model, &mut infos))))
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
        let add: Vec<&str> = body
            .add_values
            .iter()
            .map(|value| value.expose_secret().as_str())
            .collect();

        let txn = begin_write(db).await?;
        let Some(existing) = MaskedSecret::Entity::find_by_id(id).one(&txn).await? else {
            return Ok(UpdateResponse::NotFound);
        };
        let values = match check_secret(
            &txn,
            Some(id),
            &body.name,
            body.replacement.as_deref(),
            &add,
            &body.remove_values,
        )
        .await?
        {
            Ok(values) => values,
            Err(message) => return Ok(UpdateResponse::BadRequest(Json(message))),
        };
        let now = OffsetDateTime::now_utc();
        let mut model: MaskedSecret::ActiveModel = existing.clone().into();
        model.name = Set(body.name.clone());
        model.replacement = Set(stored_replacement(body.replacement.as_ref()));
        model.updated = Set(now);
        let model = match model.update(&txn).await {
            Ok(model) => model,
            Err(e) if is_unique_violation(&e) => {
                return Ok(UpdateResponse::Conflict(Json(NAME_TAKEN.into())));
            }
            Err(e) => return Err(e.into()),
        };
        if !values.removed.is_empty() {
            MaskedSecretValue::Entity::delete_many()
                .filter(MaskedSecretValue::Column::SecretId.eq(id))
                .filter(MaskedSecretValue::Column::Id.is_in(values.removed.iter().copied()))
                .exec(&txn)
                .await?;
        }
        insert_values(&txn, id, &values.added, now).await?;
        let mut infos = value_infos(&txn, Some(id)).await?;
        txn.commit().await?;
        reload(db).await;
        let after = Audit {
            values_added: values.added.len(),
            values_removed: values.removed.len(),
            ..Audit::before(&model)
        };
        audit::updated(db, admin.changed_by(), &Audit::before(&existing), &after).await;
        Ok(UpdateResponse::Ok(Json(info(model, &mut infos))))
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

        let txn = begin_write(db).await?;
        let Some(model) = MaskedSecret::Entity::find_by_id(id).one(&txn).await? else {
            return Ok(DeleteResponse::NotFound);
        };
        // Its values go with it, whether or not the database enforces the
        // foreign key
        MaskedSecretValue::Entity::delete_many()
            .filter(MaskedSecretValue::Column::SecretId.eq(id))
            .exec(&txn)
            .await?;
        model.clone().delete(&txn).await?;
        txn.commit().await?;
        reload(db).await;
        audit::deleted(admin.changed_by(), &Audit::before(&model));
        Ok(DeleteResponse::Deleted)
    }
}

#[cfg(test)]
mod tests {
    use poem_openapi::types::ParseFromJSON;
    use sea_orm::{Database, DatabaseConnection};
    use serde_json::json;
    use warpgate_common::secret_mask::ReplacementProblem;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;
    use crate::test_keyring::use_test_key;

    async fn db() -> DatabaseConnection {
        // Values are encrypted and decrypted
        use_test_key();
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        db
    }

    /// A secret named `name` holding `values`: its id and the ids of its
    /// values
    async fn register_named(
        db: &DatabaseConnection,
        name: &str,
        values: &[&str],
        replacement: Option<&str>,
    ) -> (Uuid, Vec<Uuid>) {
        let now = OffsetDateTime::now_utc();
        let id = Uuid::new_v4();
        MaskedSecret::ActiveModel {
            id: Set(id),
            name: Set(name.into()),
            replacement: Set(replacement.map(Into::into)),
            created: Set(now),
            updated: Set(now),
        }
        .insert(db)
        .await
        .unwrap();
        // One after another, so that they are listed in this order
        for (i, value) in (0..).zip(values) {
            let created = now + time::Duration::seconds(i);
            insert_values(db, id, &[(*value).to_owned()], created)
                .await
                .unwrap();
        }
        let ids = value_infos(db, Some(id))
            .await
            .unwrap()
            .remove(&id)
            .unwrap_or_default()
            .into_iter()
            .map(|value| value.id)
            .collect();
        (id, ids)
    }

    /// A secret holding `value`: its id and the id of the value
    async fn register(
        db: &DatabaseConnection,
        value: &str,
        replacement: Option<&str>,
    ) -> (Uuid, Uuid) {
        let (id, values) =
            register_named(db, &format!("s-{}", Uuid::new_v4()), &[value], replacement).await;
        (id, values[0])
    }

    async fn check(
        db: &DatabaseConnection,
        id: Option<Uuid>,
        add: &[&str],
        replacement: Option<&str>,
    ) -> Result<(), String> {
        check_named(db, id, "new", add, replacement).await
    }

    async fn check_named(
        db: &DatabaseConnection,
        id: Option<Uuid>,
        name: &str,
        add: &[&str],
        replacement: Option<&str>,
    ) -> Result<(), String> {
        change(db, id, name, add, &[], replacement)
            .await
            .map(|_| ())
    }

    async fn change(
        db: &DatabaseConnection,
        id: Option<Uuid>,
        name: &str,
        add: &[&str],
        remove: &[Uuid],
        replacement: Option<&str>,
    ) -> Result<Values, String> {
        check_secret(db, id, name, replacement, add, remove)
            .await
            .unwrap()
    }

    /// The page's state counts the values that cannot be decrypted and says
    /// whether a key is in force; it carries no value
    #[tokio::test]
    async fn the_state_counts_undecryptable_values() {
        let db = db().await;
        assert_eq!(
            state(&db, true).await.unwrap(),
            MaskedSecretsState {
                undecryptable_values: 0,
                encryption_key_in_force: true,
            }
        );
        let (id, _) = register(&db, "state-value-0001", None).await;
        // Encrypted to a key that is not in force
        MaskedSecretValue::ActiveModel {
            id: Set(Uuid::new_v4()),
            secret_id: Set(id),
            value: Set("wgenc:v1:abcdef12:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
            created: Set(OffsetDateTime::now_utc()),
        }
        .insert(&db)
        .await
        .unwrap();
        let shown = state(&db, false).await.unwrap();
        assert_eq!(
            shown,
            MaskedSecretsState {
                undecryptable_values: 1,
                encryption_key_in_force: false,
            }
        );
        let json = poem_openapi::types::ToJSON::to_json(&shown)
            .unwrap()
            .to_string();
        assert!(!json.contains("state-value-0001") && !json.contains("wgenc"));
    }

    #[test]
    fn the_request_checks_the_replacement_and_the_values() {
        let parse = |replacement: serde_json::Value| {
            CreateMaskedSecretRequest::parse_from_json(Some(json!({
                "name": "db", "values": ["some-value-123"], "replacement": replacement,
            })))
            .map(|request| request.replacement)
            .map_err(|error| error.into_message())
        };
        assert_eq!(
            parse(json!("<db-password>")).unwrap().as_deref(),
            Some("<db-password>")
        );
        assert_eq!(parse(json!("")).unwrap().as_deref(), Some(""));
        assert_eq!(parse(json!(null)).unwrap(), None);
        assert_eq!(
            parse(json!("x".repeat(32))).unwrap().map(|r| r.len()),
            Some(32)
        );
        for bad in [
            json!("x".repeat(33)),
            json!("a b"),
            json!("\u{1b}[2J"),
            json!("a\nb"),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
        // One to five values
        let values = |values: serde_json::Value| {
            CreateMaskedSecretRequest::parse_from_json(Some(json!({
                "name": "db", "values": values,
            })))
            .is_ok()
        };
        assert!(values(json!(["value-0001"])));
        assert!(values(json!(vec!["value-0001"; 5])));
        assert!(!values(json!(vec!["value-0001"; 6])));
        // None parses, and is refused by the check (`NO_VALUE`)
        assert!(values(json!([])));
        let Ok(none) = CreateMaskedSecretRequest::parse_from_json(Some(json!({ "name": "db" })))
        else {
            panic!("a secret without values does not parse");
        };
        assert!(none.values.is_empty());
        assert!(!values(json!("value-0001")));
        // An update without a replacement clears it, and changes no value
        let Ok(update) = UpdateMaskedSecretRequest::parse_from_json(Some(json!({ "name": "db" })))
        else {
            panic!("an update with a name only is refused");
        };
        assert_eq!(stored_replacement(update.replacement.as_ref()), None);
        assert!(update.add_values.is_empty() && update.remove_values.is_empty());
        assert_eq!(stored_replacement(Some(&String::new())), None);
        assert_eq!(stored_replacement(Some(&"<a>".into())), Some("<a>".into()));
    }

    #[tokio::test]
    async fn a_secret_holds_one_to_five_values() {
        let db = db().await;
        let five = [
            "value-0001",
            "value-0002",
            "value-0003",
            "value-0004",
            "value-0005",
        ];
        assert_eq!(
            change(&db, None, "new", &five, &[], None)
                .await
                .unwrap()
                .added,
            five
        );
        assert_eq!(
            change(
                &db,
                None,
                "new",
                &[five.as_slice(), &["value-0006"]].concat(),
                &[],
                None
            )
            .await,
            Err(format!(
                "a masked secret holds at most {MAX_VALUES_PER_SECRET} values"
            ))
        );
        assert_eq!(
            change(&db, None, "new", &[], &[], None).await,
            Err(NO_VALUE.into())
        );
        // The same value twice counts once
        assert_eq!(
            change(
                &db,
                None,
                "new",
                &["value-0001", "value-0002", "value-0001"],
                &[],
                None
            )
            .await
            .unwrap()
            .added,
            ["value-0001", "value-0002"]
        );
        assert_eq!(check(&db, None, &["value-0001"; 6], None).await, Ok(()));

        let (id, saved) = register_named(&db, "two", &["saved-0001", "saved-0002"], None).await;
        assert_eq!(saved.len(), 2);
        // A value it holds already is not added again
        let kept = change(
            &db,
            Some(id),
            "two",
            &["saved-0002", "value-0001"],
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(kept.added, ["value-0001"]);
        assert!(kept.removed.is_empty());
        // Removing every value is refused; removing one is not
        assert_eq!(
            change(&db, Some(id), "two", &[], &saved, None).await,
            Err(NO_VALUE.into())
        );
        assert_eq!(
            change(&db, Some(id), "two", &[], &[saved[0], saved[0]], None)
                .await
                .unwrap()
                .removed,
            BTreeSet::from([saved[0]])
        );
        // A removed value can be given again; it is stored anew
        assert_eq!(
            change(&db, Some(id), "two", &["saved-0001"], &[saved[0]], None)
                .await
                .unwrap()
                .added,
            ["saved-0001"]
        );
        // Five at most, counting the values it keeps
        assert!(
            change(&db, Some(id), "two", &five[..4], &[], None)
                .await
                .is_err()
        );
        assert_eq!(
            change(&db, Some(id), "two", &five[..4], &[saved[0]], None)
                .await
                .unwrap()
                .added
                .len(),
            4
        );
        // Only its own values can be removed
        let (_, other) = register(&db, "other-0001", None).await;
        for value in [other, Uuid::new_v4()] {
            assert_eq!(
                change(&db, Some(id), "two", &[], &[value], None).await,
                Err(UNKNOWN_VALUE.into())
            );
        }
        assert_eq!(
            change(&db, None, "new", &["value-0001"], &[saved[0]], None).await,
            Err(UNKNOWN_VALUE.into())
        );
    }

    #[tokio::test]
    async fn the_limit_counts_values() {
        let db = db().await;
        let (id, _) = register_named(&db, "many", &["many-0000"], None).await;
        let values: Vec<String> = (1..MAX_VALUES - 1)
            .map(|i| format!("many-{i:04}"))
            .collect();
        insert_values(&db, id, &values, OffsetDateTime::now_utc())
            .await
            .unwrap();
        // MAX_VALUES - 1 values in one secret: one more fits, two do not
        let message = format!("at most {MAX_VALUES} values can be registered");
        assert_eq!(check(&db, None, &["new-0001"], None).await, Ok(()));
        assert_eq!(
            check(&db, None, &["new-0001", "new-0002"], None).await,
            Err(message.clone())
        );
        // Values removed in the same change make room
        let (other, saved) = register(&db, "other-0001", None).await;
        assert_eq!(
            check(&db, Some(other), &["new-0001"], None).await,
            Err(message)
        );
        assert!(
            change(&db, Some(other), "new", &["new-0001"], &[saved], None)
                .await
                .is_ok()
        );
        // Renaming adds nothing
        assert_eq!(check(&db, Some(other), &[], None).await, Ok(()));
    }

    #[tokio::test]
    async fn replacements_are_checked_and_never_hold_a_value() {
        let db = db().await;
        assert_eq!(
            check(&db, None, &["new-value-01"], Some("<ip>")).await,
            Ok(())
        );
        assert_eq!(check(&db, None, &["new-value-01"], Some("")).await, Ok(()));
        assert_eq!(check(&db, None, &["new-value-01"], None).await, Ok(()));
        assert_eq!(
            check(&db, None, &["new-value-01"], Some(&"x".repeat(33))).await,
            Err(ReplacementProblem::TooLong.message().into())
        );
        assert_eq!(
            check(&db, None, &["new-value-01"], Some("\u{1b}[2J")).await,
            Err(ReplacementProblem::Character.message().into())
        );

        let (first, first_value) = register(&db, "abcd1234", Some("<first>")).await;
        // A replacement holding a registered value, its own or another's
        assert_eq!(
            check(&db, None, &["zzzz9999"], Some("<abcd1234>")).await,
            Err(REPLACEMENT_HOLDS_VALUE.into())
        );
        assert_eq!(
            check(&db, Some(first), &[], Some("<abcd1234>")).await,
            Err(REPLACEMENT_HOLDS_VALUE.into())
        );
        assert_eq!(
            check(&db, None, &["efgh5678"], Some("[efgh5678]")).await,
            Err(REPLACEMENT_HOLDS_VALUE.into())
        );
        // A new value alongside does not free the replacement of the old
        // one; removing the old one does
        assert_eq!(
            check(&db, Some(first), &["zzzz0000"], Some("<abcd1234>")).await,
            Err(REPLACEMENT_HOLDS_VALUE.into())
        );
        assert!(
            change(
                &db,
                Some(first),
                "new",
                &["zzzz0000"],
                &[first_value],
                Some("<abcd1234>")
            )
            .await
            .is_ok()
        );
        // A value that a replacement holds
        register(&db, "ffff0000", Some("<host.example-01>")).await;
        assert_eq!(
            check(&db, None, &["example-01"], None).await,
            Err(VALUE_IN_REPLACEMENT.into())
        );
        assert_eq!(
            check(&db, Some(first), &["example-01"], Some("<first>")).await,
            Err(VALUE_IN_REPLACEMENT.into())
        );
        // A line of a multi-line value counts too
        assert_eq!(
            check(&db, None, &["-----\nhost.example\n-----"], None).await,
            Err(VALUE_IN_REPLACEMENT.into())
        );
        assert_eq!(check(&db, None, &["example-02"], None).await, Ok(()));
        // Every new value is checked, and the text against all of them
        assert_eq!(
            check(&db, None, &["example-02", "example-01"], None).await,
            Err(VALUE_IN_REPLACEMENT.into())
        );
        assert_eq!(
            check(&db, None, &["example-02", "xyz-12345"], Some("<xyz-12345>")).await,
            Err(REPLACEMENT_HOLDS_VALUE.into())
        );
        // [MASKED] may be set as a replacement text
        assert_eq!(
            check(&db, None, &["example-03"], Some("[MASKED]")).await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn a_text_made_from_a_name_never_holds_a_value() {
        let db = db().await;
        let (upper, _) = register(&db, "WIFI-MAIN", None).await;
        // The name in capitals would show the value: refused, on a new
        // secret, a renamed one, and the secret whose value it is
        assert_eq!(
            check_named(&db, None, "wifi-main", &["other-value-1"], None).await,
            Err(NAME_HOLDS_VALUE.into())
        );
        assert_eq!(
            check_named(&db, Some(upper), "wifi-main", &[], None).await,
            Err(NAME_HOLDS_VALUE.into())
        );
        // A replacement text of its own takes the name's place
        assert_eq!(
            check_named(&db, None, "wifi-main", &["other-value-1"], Some("<w>")).await,
            Ok(())
        );
        assert_eq!(
            check_named(&db, None, "wifi-guest", &["other-value-1"], None).await,
            Ok(())
        );

        // A new value held by the text made from a secret's name
        register_named(&db, "office-router", &["router-value-1"], None).await;
        assert_eq!(
            check(&db, None, &["OFFICE-ROUTER"], None).await,
            Err(VALUE_IN_REPLACEMENT.into())
        );
        assert_eq!(
            check(&db, Some(upper), &["[OFFICE-ROUTER]"], Some("<u>")).await,
            Err(VALUE_IN_REPLACEMENT.into())
        );
        assert_eq!(check(&db, None, &["office-router"], None).await, Ok(()));
    }

    /// The audit log counts the values added and removed, and never has one
    #[tokio::test]
    async fn the_audit_counts_values() {
        let db = db().await;
        let (id, _) = register(&db, "audited-value-1", Some("<a>")).await;
        let secret = MaskedSecret::Entity::find_by_id(id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let after = Audit {
            values_added: 2,
            values_removed: 1,
            ..Audit::before(&secret)
        };
        let compared = after.compared(&db).await.unwrap();
        assert_eq!(compared.pointer("/spec/values_added"), Some(&json!(2)));
        assert_eq!(compared.pointer("/spec/values_removed"), Some(&json!(1)));
        assert_eq!(compared.pointer("/spec/replacement"), Some(&json!("<a>")));
        let shown = compared.pointer("/spec").unwrap().to_string();
        assert!(!shown.contains("audited-value-1"), "{shown}");
    }
}
