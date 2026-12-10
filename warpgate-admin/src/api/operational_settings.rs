//! Configuration-file settings that an administrator can also change in the
//! admin interface (`warpgate_common::setting_overrides`): agent limits, log
//! retention and SSH session limits. The file value is the default; a value
//! saved here wins; removing it makes the file value apply again.
//!
//! Viewing and changing them takes the instance settings permission
//! (`ConfigEdit`). A change is recorded like any other change to the
//! parameters row (`ResourceChanged1`).

use std::collections::BTreeMap;

use poem_openapi::payload::Json;
use poem_openapi::types::Any;
use poem_openapi::{ApiResponse, Enum, Object, OpenApi};
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::Value;
use warpgate_common::setting_overrides::{Setting, SettingOverrides};
use warpgate_common::{AdminPermission, WarpgateConfigStore, WarpgateError};
use warpgate_core::resources::audit;
use warpgate_db_entities::Parameters;

use super::AdminContext;
use super::parameters::Audit;

pub struct Api;

/// Where the value in force comes from
#[derive(Enum, Clone, Copy, Debug, PartialEq, Eq)]
#[oai(rename = "OperationalSettingSource", rename_all = "snake_case")]
enum Source {
    /// Saved in the admin interface
    Web,
    /// The configuration file, or its default when the file does not set it
    File,
}

#[derive(Object)]
struct OperationalSettingView {
    /// The setting's name in the configuration file, such as `log.retention`
    key: String,
    /// The value in force. Durations are strings such as `7d`; `null` is no
    /// limit
    value: Any<Value>,
    /// The configuration file's value, in the same form
    file_value: Any<Value>,
    source: Source,
}

#[derive(Object)]
struct OperationalSettingsView {
    settings: Vec<OperationalSettingView>,
}

#[derive(Object)]
struct OperationalSettingsUpdate {
    /// Values to save, by key. A saved value wins over the file. Durations
    /// are strings such as `30m`, `12h` or `7d`; `null` is no limit where
    /// the setting allows it.
    #[oai(default)]
    values: BTreeMap<String, Any<Value>>,
    /// Keys whose saved value is removed, so that the file applies again
    #[oai(default)]
    reset: Vec<String>,
}

#[derive(ApiResponse)]
enum GetResponse {
    #[oai(status = 200)]
    Ok(Json<OperationalSettingsView>),
}

#[derive(ApiResponse)]
enum UpdateResponse {
    #[oai(status = 200)]
    Ok(Json<OperationalSettingsView>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
}

fn view(file: &WarpgateConfigStore, saved: &SettingOverrides) -> OperationalSettingsView {
    OperationalSettingsView {
        settings: Setting::ALL
            .into_iter()
            .map(|setting| {
                let file_value = setting.file_value(file);
                let (value, source) = match saved.get(setting) {
                    Some(value) => (value, Source::Web),
                    None => (file_value.clone(), Source::File),
                };
                OperationalSettingView {
                    key: setting.key().to_string(),
                    value: Any(value),
                    file_value: Any(file_value),
                    source,
                }
            })
            .collect(),
    }
}

/// The saved values after `update`, or why it is refused
fn updated(
    file: &WarpgateConfigStore,
    mut saved: SettingOverrides,
    update: &OperationalSettingsUpdate,
) -> Result<SettingOverrides, String> {
    let setting =
        |key: &str| Setting::from_key(key).ok_or_else(|| format!("unknown setting: {key}"));
    if let Some(key) = update.values.keys().find(|k| update.reset.contains(k)) {
        return Err(format!("{key} is both saved and reset"));
    }
    for key in &update.reset {
        saved.reset(setting(key)?);
    }
    for (key, value) in &update.values {
        saved.set(setting(key)?, &value.0)?;
    }
    saved.check_against(file)?;
    Ok(saved)
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/operational-settings",
        method = "get",
        operation_id = "get_operational_settings"
    )]
    async fn api_get(&self, admin: AdminContext) -> Result<GetResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let services = admin.services();
        let file = services.config.lock().await.store.clone();
        let saved = warpgate_core::setting_overrides::load(&services.db).await?;
        Ok(GetResponse::Ok(Json(view(&file, &saved))))
    }

    #[oai(
        path = "/operational-settings",
        method = "put",
        operation_id = "update_operational_settings"
    )]
    async fn api_update(
        &self,
        admin: AdminContext,
        body: Json<OperationalSettingsUpdate>,
    ) -> Result<UpdateResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let services = admin.services();
        let file = services.config.lock().await.store.clone();

        let txn = warpgate_db_entities::begin_write(&services.db).await?;
        let before = Parameters::Entity::find().one(&txn).await?.ok_or_else(|| {
            WarpgateError::InconsistentState("the parameters row is missing".into())
        })?;
        let saved = match updated(&file, before.setting_overrides()?, &body.0) {
            Ok(saved) => saved,
            Err(message) => return Ok(UpdateResponse::BadRequest(Json(message))),
        };
        Parameters::Entity::update_many()
            .col_expr(
                Parameters::Column::SettingOverrides,
                Expr::value(serde_json::to_string(&saved)?),
            )
            .filter(Parameters::Column::Id.eq(before.id))
            .exec(&txn)
            .await?;
        let after = Parameters::Entity::find_by_id(before.id)
            .one(&txn)
            .await?
            .ok_or_else(|| {
                WarpgateError::InconsistentState("the parameters row is missing".into())
            })?;
        txn.commit().await?;
        audit::updated(
            &services.db,
            admin.changed_by(),
            &Audit(&before),
            &Audit(&after),
        )
        .await;

        Ok(UpdateResponse::Ok(Json(view(&file, &saved))))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;

    use super::*;

    fn update(values: Value, reset: &[&str]) -> OperationalSettingsUpdate {
        OperationalSettingsUpdate {
            values: serde_json::from_value::<BTreeMap<String, Value>>(values)
                .unwrap()
                .into_iter()
                .map(|(k, v)| (k, Any(v)))
                .collect(),
            reset: reset.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    fn shown<'a>(view: &'a OperationalSettingsView, key: &str) -> &'a OperationalSettingView {
        view.settings.iter().find(|s| s.key == key).unwrap()
    }

    #[test]
    fn the_file_applies_until_a_value_is_saved_and_again_after_reset() {
        let mut file = WarpgateConfigStore::default();
        file.log.retention = Duration::from_secs(10 * 86400);
        let saved = SettingOverrides::default();
        let before = view(&file, &saved);
        assert_eq!(before.settings.len(), Setting::ALL.len());
        let row = shown(&before, "log.retention");
        assert_eq!(row.source, Source::File);
        assert_eq!(row.value.0, json!("10d"));
        assert_eq!(row.file_value.0, json!("10d"));

        let saved = updated(&file, saved, &update(json!({"log.retention": "3d"}), &[])).unwrap();
        let after = view(&file, &saved);
        let row = shown(&after, "log.retention");
        assert_eq!(row.source, Source::Web);
        assert_eq!(row.value.0, json!("3d"));
        assert_eq!(row.file_value.0, json!("10d"));
        // Others still from the file
        assert_eq!(shown(&after, "log.audit_retention").source, Source::File);

        let saved = updated(&file, saved, &update(json!({}), &["log.retention"])).unwrap();
        let reset = view(&file, &saved);
        let row = shown(&reset, "log.retention");
        assert_eq!(row.source, Source::File);
        assert_eq!(row.value.0, json!("10d"));
    }

    #[test]
    fn refusals_save_nothing() {
        let file = WarpgateConfigStore::default();
        let saved = SettingOverrides::default();
        for (body, needle) in [
            (update(json!({"log.send_to": "x"}), &[]), "unknown setting"),
            (update(json!({}), &["database_url"]), "unknown setting"),
            (
                update(json!({"log.retention": "3d"}), &["log.retention"]),
                "both saved and reset",
            ),
            (update(json!({"log.retention": "1h"}), &[]), "between"),
            (
                update(json!({"log.retention": "soon"}), &[]),
                "not a duration",
            ),
            (
                update(json!({"agents.reports.max_per_agent": 0}), &[]),
                "between",
            ),
        ] {
            let refused = updated(&file, saved.clone(), &body).unwrap_err();
            assert!(refused.contains(needle), "{refused}");
        }
    }

    #[test]
    fn unlimited_ssh_limits_are_refused_while_ticket_max_ttl_is_set() {
        let mut file = WarpgateConfigStore::default();
        file.ssh.ticket_max_ttl = Some(Duration::from_secs(300));
        let refused = updated(
            &file,
            SettingOverrides::default(),
            &update(json!({"ssh.session_max_age": null}), &[]),
        )
        .unwrap_err();
        assert!(refused.contains("ssh.ticket_max_ttl"), "{refused}");
        assert!(
            updated(
                &file,
                SettingOverrides::default(),
                &update(json!({"ssh.session_max_age": "30m"}), &[]),
            )
            .is_ok()
        );
    }
}
