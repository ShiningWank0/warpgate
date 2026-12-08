//! Secret values to mask in session output, recordings and logs (see
//! `warpgate_core::secret_masking`). Write-only: no response carries a value,
//! and the audit log records names only. A secret's replacement text is not
//! secret: it is returned and audited as it is.

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ActiveModelTrait, ConnectionTrait, EntityTrait, ModelTrait, QueryOrder, Set};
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
use warpgate_db_entities::{MaskedSecret, begin_write};

use super::AdminContext;
use crate::api::common::is_unique_violation;

/// A registered secret, without its value
#[derive(Object)]
#[oai(rename = "MaskedSecret")]
pub struct MaskedSecretInfo {
    pub id: Uuid,
    pub name: String,
    /// The text that replaces the value; none for the name in capitals in
    /// square brackets (`db-1` gives `[DB-1]`)
    pub replacement: Option<String>,
    pub created: OffsetDateTime,
    pub updated: OffsetDateTime,
}

impl From<MaskedSecret::Model> for MaskedSecretInfo {
    fn from(model: MaskedSecret::Model) -> Self {
        Self {
            id: model.id,
            name: model.name,
            replacement: model.replacement,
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
    /// The text that replaces the value: letters, digits and `.` `_` `-`
    /// `<` `>` `[` `]`, up to 32. None or empty for the name in capitals in
    /// square brackets
    #[oai(validator(max_length = 32, pattern = r"^[A-Za-z0-9._<>\[\]-]*$"))]
    pub replacement: Option<String>,
}

#[derive(Object)]
pub struct UpdateMaskedSecretRequest {
    #[oai(validator(min_length = 1, max_length = 64, pattern = r"^[A-Za-z0-9._-]+$"))]
    pub name: String,
    /// A new value, or none to keep the current one. Write-only
    pub value: Option<Secret<String>>,
    /// The text that replaces the value, as for a new secret. Replaced on
    /// every update: none or empty sets the name in capitals in square
    /// brackets
    #[oai(validator(max_length = 32, pattern = r"^[A-Za-z0-9._<>\[\]-]*$"))]
    pub replacement: Option<String>,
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
    /// The value is too short, too long or blank, the replacement text is not
    /// allowed, or the limits are reached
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
    /// Not secret: audited as it is
    replacement: Option<&'a str>,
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
        let replacement = self.0.replacement.as_deref();
        audit::columns(
            &Compared {
                value: &self.0.value,
                replacement,
            },
            &Compared {
                value: "",
                replacement,
            },
        )
    }
}

const REPLACEMENT_HOLDS_VALUE: &str = "the replacement must not contain a registered value";
const NAME_HOLDS_VALUE: &str =
    "the name in capitals must not contain a registered value; set a replacement";
const VALUE_IN_REPLACEMENT: &str = "the value appears in a replacement text";

/// Checks a secret about to be saved: its new value if it has one (and that
/// the registry stays within its limits with it), and its replacement text.
/// No text that replaces values, set or made from a name, may contain a
/// registered value (as any of the patterns it is matched as), so that the
/// masked output never shows one. `id` is the secret being changed, if any.
/// Values that cannot be decrypted are not masked, and are left out of the
/// comparison.
async fn check_secret<C: ConnectionTrait>(
    db: &C,
    id: Option<Uuid>,
    name: &str,
    value: Option<&str>,
    replacement: Option<&str>,
) -> Result<Result<(), String>, WarpgateError> {
    if let Some(value) = value
        && let Err(problem) = check_value(value.as_bytes())
    {
        return Ok(Err(problem.message().into()));
    }
    if let Err(problem) = check_replacement(replacement) {
        return Ok(Err(problem.message().into()));
    }
    let replacement = Replacement::of(name, replacement);

    let all = MaskedSecret::Entity::find().all(db).await?;
    let reveal = |secret: &MaskedSecret::Model| {
        StoredSecret::new(Secret::new(secret.value.clone()))
            .reveal()
            .ok()
    };
    let mut values = vec![];
    let mut others = 0;
    let mut total = value.map_or(0, str::len);
    for secret in &all {
        let revealed = reveal(secret);
        if Some(secret.id) == id {
            // Its current value, unless a new one replaces it
            if value.is_none()
                && let Some(current) = revealed
            {
                values.push(current.expose_secret().clone());
            }
            continue;
        }
        others += 1;
        // A value that cannot be decrypted counts as its stored length
        total += revealed
            .as_ref()
            .map_or(secret.value.len(), |v| v.expose_secret().len());
        if let Some(other) = revealed {
            values.push(other.expose_secret().clone());
        }
        if let Some(value) = value
            && let Some(text) = Replacement::of(&secret.name, secret.replacement.as_deref()).text()
            && holds_value(text, value)
        {
            return Ok(Err(VALUE_IN_REPLACEMENT.into()));
        }
    }
    if let Some(value) = value {
        if others + 1 > MAX_VALUES {
            return Ok(Err(format!(
                "at most {MAX_VALUES} secrets can be registered"
            )));
        }
        if total > MAX_TOTAL_LEN {
            return Ok(Err(format!(
                "all registered values together must be at most {MAX_TOTAL_LEN} bytes"
            )));
        }
        values.push(value.to_owned());
    }
    if let Some(text) = replacement.text()
        && values.iter().any(|value| holds_value(text, value))
    {
        return Ok(Err(match replacement {
            Replacement::Name(_) => NAME_HOLDS_VALUE,
            _ => REPLACEMENT_HOLDS_VALUE,
        }
        .into()));
    }
    Ok(Ok(()))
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
        if let Err(message) = check_secret(
            &txn,
            None,
            &body.name,
            Some(value),
            body.replacement.as_deref(),
        )
        .await?
        {
            return Ok(CreateResponse::BadRequest(Json(message)));
        }
        let now = OffsetDateTime::now_utc();
        let model = MaskedSecret::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(body.name.clone()),
            value: Set(StoredSecret::encrypted(value.clone())?
                .stored_value()
                .to_string()),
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
        let value = body
            .value
            .as_ref()
            .map(|value| value.expose_secret().as_str());
        if let Err(message) = check_secret(
            &txn,
            Some(id),
            &body.name,
            value,
            body.replacement.as_deref(),
        )
        .await?
        {
            return Ok(UpdateResponse::BadRequest(Json(message)));
        }
        let mut model: MaskedSecret::ActiveModel = existing.clone().into();
        model.name = Set(body.name.clone());
        model.replacement = Set(stored_replacement(body.replacement.as_ref()));
        if let Some(value) = value {
            model.value = Set(StoredSecret::encrypted(value.to_owned())?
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

    async fn register(db: &DatabaseConnection, value: &str, replacement: Option<&str>) -> Uuid {
        let now = OffsetDateTime::now_utc();
        let id = Uuid::new_v4();
        MaskedSecret::ActiveModel {
            id: Set(id),
            name: Set(format!("s-{id}")),
            value: Set(StoredSecret::encrypted(value.into())
                .unwrap()
                .stored_value()
                .to_string()),
            replacement: Set(replacement.map(Into::into)),
            created: Set(now),
            updated: Set(now),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn check(
        db: &DatabaseConnection,
        id: Option<Uuid>,
        value: Option<&str>,
        replacement: Option<&str>,
    ) -> Result<(), String> {
        check_named(db, id, "new", value, replacement).await
    }

    async fn check_named(
        db: &DatabaseConnection,
        id: Option<Uuid>,
        name: &str,
        value: Option<&str>,
        replacement: Option<&str>,
    ) -> Result<(), String> {
        check_secret(db, id, name, value, replacement)
            .await
            .unwrap()
    }

    #[test]
    fn the_request_checks_the_replacement() {
        let parse = |replacement: serde_json::Value| {
            CreateMaskedSecretRequest::parse_from_json(Some(json!({
                "name": "db", "value": "some-value-123", "replacement": replacement,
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
        // An update without one clears it
        let Ok(update) = UpdateMaskedSecretRequest::parse_from_json(Some(json!({ "name": "db" })))
        else {
            panic!("an update without a replacement is refused");
        };
        assert_eq!(stored_replacement(update.replacement.as_ref()), None);
        assert_eq!(stored_replacement(Some(&String::new())), None);
        assert_eq!(stored_replacement(Some(&"<a>".into())), Some("<a>".into()));
    }

    #[tokio::test]
    async fn replacements_are_checked_and_never_hold_a_value() {
        let db = db().await;
        assert_eq!(
            check(&db, None, Some("new-value-01"), Some("<ip>")).await,
            Ok(())
        );
        assert_eq!(
            check(&db, None, Some("new-value-01"), Some("")).await,
            Ok(())
        );
        assert_eq!(check(&db, None, Some("new-value-01"), None).await, Ok(()));
        assert_eq!(
            check(&db, None, Some("new-value-01"), Some(&"x".repeat(33))).await,
            Err(ReplacementProblem::TooLong.message().into())
        );
        assert_eq!(
            check(&db, None, Some("new-value-01"), Some("\u{1b}[2J")).await,
            Err(ReplacementProblem::Character.message().into())
        );

        let first = register(&db, "abcd1234", Some("<first>")).await;
        // A replacement holding a registered value, its own or another's
        for id in [None, Some(first)] {
            assert_eq!(
                check(&db, id, None, Some("<abcd1234>")).await,
                Err(REPLACEMENT_HOLDS_VALUE.into())
            );
        }
        assert_eq!(
            check(&db, None, Some("efgh5678"), Some("[efgh5678]")).await,
            Err(REPLACEMENT_HOLDS_VALUE.into())
        );
        // A new value for the secret frees its replacement of the old one
        assert_eq!(
            check(&db, Some(first), Some("zzzz0000"), Some("<abcd1234>")).await,
            Ok(())
        );
        // A value that a replacement holds
        register(&db, "ffff0000", Some("<host.example-01>")).await;
        assert_eq!(
            check(&db, None, Some("example-01"), None).await,
            Err(VALUE_IN_REPLACEMENT.into())
        );
        assert_eq!(
            check(&db, Some(first), Some("example-01"), Some("<first>")).await,
            Err(VALUE_IN_REPLACEMENT.into())
        );
        // A line of a multi-line value counts too
        assert_eq!(
            check(&db, None, Some("-----\nhost.example\n-----"), None).await,
            Err(VALUE_IN_REPLACEMENT.into())
        );
        assert_eq!(check(&db, None, Some("example-02"), None).await, Ok(()));
        // [MASKED] may be set as a replacement text
        assert_eq!(
            check(&db, None, Some("example-03"), Some("[MASKED]")).await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn a_text_made_from_a_name_never_holds_a_value() {
        let db = db().await;
        let upper = register(&db, "WIFI-MAIN", None).await;
        // The name in capitals would show the value: refused, on a new
        // secret, a renamed one, and the secret whose value it is
        for id in [None, Some(upper)] {
            assert_eq!(
                check_named(&db, id, "wifi-main", None, None).await,
                Err(NAME_HOLDS_VALUE.into())
            );
        }
        assert_eq!(
            check_named(&db, None, "wifi-main", Some("other-value-1"), None).await,
            Err(NAME_HOLDS_VALUE.into())
        );
        // A replacement text of its own takes the name's place
        assert_eq!(
            check_named(&db, None, "wifi-main", Some("other-value-1"), Some("<w>")).await,
            Ok(())
        );
        assert_eq!(
            check_named(&db, None, "wifi-guest", Some("other-value-1"), None).await,
            Ok(())
        );

        // A new value held by the text made from a secret's name
        let now = OffsetDateTime::now_utc();
        MaskedSecret::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set("office-router".into()),
            value: Set(StoredSecret::encrypted("router-value-1".into())
                .unwrap()
                .stored_value()
                .to_string()),
            replacement: Set(None),
            created: Set(now),
            updated: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        assert_eq!(
            check(&db, None, Some("OFFICE-ROUTER"), None).await,
            Err(VALUE_IN_REPLACEMENT.into())
        );
        assert_eq!(
            check(&db, Some(upper), Some("[OFFICE-ROUTER]"), Some("<u>")).await,
            Err(VALUE_IN_REPLACEMENT.into())
        );
        assert_eq!(check(&db, None, Some("office-router"), None).await, Ok(()));
    }
}
