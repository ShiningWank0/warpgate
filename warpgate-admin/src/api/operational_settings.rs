//! Configuration-file settings that an administrator can also change in the
//! admin interface (`warpgate_common::setting_overrides`): agent limits, log
//! retention and SSH session limits. The file value is the default; a value
//! saved here wins; removing it makes the file value apply again.
//!
//! Viewing and changing them takes the instance settings permission
//! (`ConfigEdit`). A change is recorded like any other change to the
//! parameters row (`ResourceChanged1`); a refused save is not recorded.
//!
//! While a ticket request's approval is in force, the audit log retention
//! cannot be shortened below the time from the filing of the request to the
//! end of its grant, so that the audit log of a grant outlasts it.

use std::collections::BTreeMap;

use poem_openapi::payload::Json;
use poem_openapi::types::Any;
use poem_openapi::{ApiResponse, Enum, Object, OpenApi};
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use serde_json::Value;
use warpgate_common::setting_overrides::{Refusal, Setting, SettingOverrides, format_seconds};
use warpgate_common::ticket_request_policy::may_save_audit_retention;
use warpgate_common::{AdminPermission, WarpgateConfigStore, WarpgateError};
use warpgate_core::approval_cancel::audit_retention_needed;
use warpgate_core::resources::audit;
use warpgate_core::setting_overrides::parameters_for_update;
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

/// Why a save is refused
#[derive(Enum, Clone, Copy, Debug, PartialEq, Eq)]
#[oai(rename = "OperationalSettingRefusalReason", rename_all = "snake_case")]
enum RefusalReason {
    /// No such setting (`key`)
    UnknownSetting,
    /// `key` is both given a value and reset
    SavedAndReset,
    /// `key` cannot be unlimited
    CannotBeUnlimited,
    /// The value of `key` is not a duration
    NotADuration,
    /// The value of `key` is not between `min` and `max`
    OutOfRange,
    /// The value of `key` is not a whole number
    NotAWholeNumber,
    /// The value of `key` is not true or false
    NotTrueOrFalse,
    /// `key` cannot be unlimited while `ssh.ticket_max_ttl` is set in the
    /// configuration file
    UnlimitedWhileTicketMaxTtl,
    /// `key` (the audit log retention) must be at least `min` while ticket
    /// request approvals are in force
    AuditRetentionBelowApprovals,
}

/// A refused save: nothing was saved
#[derive(Object)]
#[oai(rename = "OperationalSettingRefusal")]
struct RefusalView {
    reason: RefusalReason,
    /// The setting the refusal is about, as sent
    key: String,
    /// The lower bound, written as the page writes values (`1d`, `49h`,
    /// `1`), when the reason has one
    min: Option<String>,
    /// The upper bound, in the same form, when the reason has one
    max: Option<String>,
    /// The refusal in English
    message: String,
}

impl From<Refusal> for RefusalView {
    fn from(refusal: Refusal) -> Self {
        let message = refusal.to_string();
        let key = refusal.key().to_string();
        let (reason, min, max) = match refusal {
            Refusal::UnknownSetting { .. } => (RefusalReason::UnknownSetting, None, None),
            Refusal::SavedAndReset { .. } => (RefusalReason::SavedAndReset, None, None),
            Refusal::CannotBeUnlimited { .. } => (RefusalReason::CannotBeUnlimited, None, None),
            Refusal::NotADuration { .. } => (RefusalReason::NotADuration, None, None),
            Refusal::OutOfRange { min, max, .. } => {
                (RefusalReason::OutOfRange, Some(min), Some(max))
            }
            Refusal::NotAWholeNumber { .. } => (RefusalReason::NotAWholeNumber, None, None),
            Refusal::NotTrueOrFalse { .. } => (RefusalReason::NotTrueOrFalse, None, None),
            Refusal::UnlimitedWhileTicketMaxTtl { .. } => {
                (RefusalReason::UnlimitedWhileTicketMaxTtl, None, None)
            }
            Refusal::AuditRetentionBelowApprovals { min, .. } => {
                (RefusalReason::AuditRetentionBelowApprovals, Some(min), None)
            }
        };
        Self {
            reason,
            key,
            min,
            max,
            message,
        }
    }
}

#[derive(ApiResponse)]
enum UpdateResponse {
    #[oai(status = 200)]
    Ok(Json<OperationalSettingsView>),
    /// Refused: nothing was saved
    #[oai(status = 422)]
    Refused(Json<RefusalView>),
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
) -> Result<SettingOverrides, Refusal> {
    let setting = |key: &str| {
        Setting::from_key(key).ok_or_else(|| Refusal::UnknownSetting {
            key: key.to_string(),
        })
    };
    if let Some(key) = update.values.keys().find(|k| update.reset.contains(k)) {
        return Err(Refusal::SavedAndReset { key: key.clone() });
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
        let saved = match save(&services.db, &file, &body.0).await? {
            Ok(saved) => saved,
            Err(refusal) => return Ok(UpdateResponse::Refused(Json(refusal.into()))),
        };
        audit::updated(
            &services.db,
            admin.changed_by(),
            &Audit(&saved.before),
            &Audit(&saved.after),
        )
        .await;

        Ok(UpdateResponse::Ok(Json(view(&file, &saved.values))))
    }
}

/// A save that went through: the parameters row before and after, and the
/// saved values
struct Saved {
    before: Parameters::Model,
    after: Parameters::Model,
    values: SettingOverrides,
}

/// `log.audit_retention` in force with these saved values, in seconds
fn audit_retention(file: &WarpgateConfigStore, saved: &SettingOverrides) -> i64 {
    let mut log = file.log.clone();
    saved.apply_log(&mut log);
    i64::try_from(log.audit_retention.as_secs()).unwrap_or(i64::MAX)
}

/// Why a shorter audit log retention is refused: the shortest one accepted
/// now (`needed`, or the one in force if that is shorter), rounded up to a
/// whole hour so that the value stated is accepted
fn audit_retention_refusal(current: i64, needed: i64) -> Refusal {
    let shortest = u64::try_from(needed.min(current)).unwrap_or(0);
    Refusal::AuditRetentionBelowApprovals {
        key: Setting::LogAuditRetention.key().to_string(),
        min: format_seconds(shortest.div_ceil(HOUR).saturating_mul(HOUR)),
    }
}

const HOUR: u64 = 3600;

/// Saves `update` in one write transaction, or says why it is refused
/// (nothing saved). A shorter audit log retention is refused while it would
/// delete the audit log of a ticket request whose approval is in force
/// ([`may_save_audit_retention`]).
///
/// The first statement locks the parameters row until the commit
/// ([`parameters_for_update`]); an approval takes the same lock first in
/// its own transaction. So a save and an approval never both go through
/// unseen by each other: the save waits for the approval's commit and its
/// later read of the grants in force sees the new grant, or the approval
/// waits for the save and reads the saved retention. No plain read comes
/// before the lock, so on MySQL the snapshot of that later read starts
/// after it is taken.
async fn save(
    db: &DatabaseConnection,
    file: &WarpgateConfigStore,
    update: &OperationalSettingsUpdate,
) -> Result<Result<Saved, Refusal>, WarpgateError> {
    let txn = warpgate_db_entities::begin_write(db).await?;
    let before = parameters_for_update(&txn).await?;
    let current = before.setting_overrides()?;
    let values = match updated(file, current.clone(), update) {
        Ok(values) => values,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let key = Setting::LogAuditRetention.key();
    if update.values.contains_key(key) || update.reset.iter().any(|k| k == key) {
        let current = audit_retention(file, &current);
        let new = audit_retention(file, &values);
        if new < current {
            let needed = audit_retention_needed(&txn).await?;
            if let Some(needed) = needed
                && !may_save_audit_retention(new, current, Some(needed))
            {
                return Ok(Err(audit_retention_refusal(current, needed)));
            }
        }
    }
    Parameters::Entity::update_many()
        .col_expr(
            Parameters::Column::SettingOverrides,
            Expr::value(serde_json::to_string(&values)?),
        )
        .filter(Parameters::Column::Id.eq(before.id))
        .exec(&txn)
        .await?;
    let after = Parameters::Entity::find_by_id(before.id)
        .one(&txn)
        .await?
        .ok_or_else(|| WarpgateError::InconsistentState("the parameters row is missing".into()))?;
    txn.commit().await?;
    Ok(Ok(Saved {
        before,
        after,
        values,
    }))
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

    /// Each refusal carries its reason, the key and the values of its
    /// sentence; `message` is the English sentence as before
    #[test]
    fn refusals_carry_their_reason_and_values() {
        let mut ttl = WarpgateConfigStore::default();
        ttl.ssh.ticket_max_ttl = Some(Duration::from_secs(300));
        let plain = WarpgateConfigStore::default();
        for (file, body, reason, key, min, max, message) in [
            (
                &plain,
                update(json!({"log.send_to": "x"}), &[]),
                RefusalReason::UnknownSetting,
                "log.send_to",
                None,
                None,
                "unknown setting: log.send_to",
            ),
            (
                &plain,
                update(json!({}), &["database_url"]),
                RefusalReason::UnknownSetting,
                "database_url",
                None,
                None,
                "unknown setting: database_url",
            ),
            (
                &plain,
                update(json!({"log.retention": "3d"}), &["log.retention"]),
                RefusalReason::SavedAndReset,
                "log.retention",
                None,
                None,
                "log.retention is both saved and reset",
            ),
            (
                &plain,
                update(json!({"log.retention": null}), &[]),
                RefusalReason::CannotBeUnlimited,
                "log.retention",
                None,
                None,
                "log.retention cannot be unlimited",
            ),
            (
                &plain,
                update(json!({"log.retention": "soon"}), &[]),
                RefusalReason::NotADuration,
                "log.retention",
                None,
                None,
                "log.retention: not a duration (e.g. 30m, 12h, 7d)",
            ),
            (
                &plain,
                update(json!({"log.retention": 86400}), &[]),
                RefusalReason::NotADuration,
                "log.retention",
                None,
                None,
                "log.retention: not a duration (e.g. 30m, 12h, 7d)",
            ),
            (
                &plain,
                update(json!({"log.retention": "1h"}), &[]),
                RefusalReason::OutOfRange,
                "log.retention",
                Some("1d"),
                Some("3650d"),
                "log.retention must be between 1d and 3650d",
            ),
            (
                &plain,
                update(json!({"ssh.session_open_timeout": "9s"}), &[]),
                RefusalReason::OutOfRange,
                "ssh.session_open_timeout",
                Some("10s"),
                Some("1d"),
                "ssh.session_open_timeout must be between 10s and 1d",
            ),
            (
                &plain,
                update(json!({"agents.reports.max_per_agent": 0}), &[]),
                RefusalReason::OutOfRange,
                "agents.reports.max_per_agent",
                Some("1"),
                Some("1000000"),
                "agents.reports.max_per_agent must be between 1 and 1000000",
            ),
            (
                &plain,
                update(json!({"agents.reports.max_per_agent": "5"}), &[]),
                RefusalReason::NotAWholeNumber,
                "agents.reports.max_per_agent",
                None,
                None,
                "agents.reports.max_per_agent: not a whole number",
            ),
            (
                &plain,
                update(json!({"ssh.shell_command_detection": "yes"}), &[]),
                RefusalReason::NotTrueOrFalse,
                "ssh.shell_command_detection",
                None,
                None,
                "ssh.shell_command_detection: not true or false",
            ),
            (
                &ttl,
                update(json!({"ssh.session_max_age": null}), &[]),
                RefusalReason::UnlimitedWhileTicketMaxTtl,
                "ssh.session_max_age",
                None,
                None,
                "ssh.session_max_age cannot be unlimited while ssh.ticket_max_ttl is set in the configuration file",
            ),
        ] {
            let refused: RefusalView = updated(file, SettingOverrides::default(), &body)
                .unwrap_err()
                .into();
            assert_eq!(refused.reason, reason, "{message}");
            assert_eq!(refused.key, key, "{message}");
            assert_eq!(refused.min.as_deref(), min, "{message}");
            assert_eq!(refused.max.as_deref(), max, "{message}");
            assert_eq!(refused.message, message);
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
        .unwrap_err()
        .to_string();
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

    #[test]
    fn the_refusal_states_a_value_that_is_accepted() {
        const DAY: i64 = 86400;
        let refused: RefusalView = audit_retention_refusal(365 * DAY, 3 * DAY).into();
        assert_eq!(refused.reason, RefusalReason::AuditRetentionBelowApprovals);
        assert_eq!(refused.key, "log.audit_retention");
        assert_eq!(refused.min.as_deref(), Some("3d"));
        assert_eq!(refused.max, None);
        assert_eq!(
            refused.message,
            "log.audit_retention must be at least 3d while ticket request approvals are in force"
        );
        let min = |current, needed| {
            RefusalView::from(audit_retention_refusal(current, needed))
                .min
                .unwrap()
        };
        // Rounded up to a whole hour, never down
        assert_eq!(min(365 * DAY, 3 * DAY + 1), "73h");
        // The one in force is accepted when it is shorter
        assert_eq!(min(2 * DAY, 3 * DAY), "2d");
    }

    mod with_a_grant_in_force {
        use sea_orm::{ActiveModelTrait, Database, Set};
        use time::OffsetDateTime;
        use uuid::Uuid;
        use warpgate_common::{RoleId, UserId};
        use warpgate_db_entities::Parameters::{
            ConfigMigrationValues, set_config_migration_values,
        };
        use warpgate_db_entities::TicketRequest::TicketRequestStatus;
        use warpgate_db_entities::{Role, RoleRequestGrant, TicketRequest, User};
        use warpgate_db_migrations::migrate_database;

        use super::*;

        const DAY: u64 = 86400;

        /// A database with one role request filed two days ago whose grant
        /// ends in a day: the audit log retention it needs is three days
        async fn setup() -> (DatabaseConnection, Uuid) {
            set_config_migration_values(ConfigMigrationValues::default());
            let db = Database::connect("sqlite::memory:").await.unwrap();
            migrate_database(&db).await.unwrap();
            let user_id = UserId(Uuid::new_v4());
            User::ActiveModel {
                id: Set(user_id),
                username: Set("requester".into()),
                description: Set(String::new()),
                credential_policy: Set(json!({})),
                rate_limit_bytes_per_second: Set(None),
                ldap_server_id: Set(None),
                ldap_object_uuid: Set(None),
                allowed_ip_ranges: Set(Value::Null),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();
            let role_id = RoleId(Uuid::new_v4());
            Role::ActiveModel {
                id: Set(role_id),
                name: Set("granted".into()),
                description: Set(String::new()),
                is_default: Set(false),
                provider: Set(None),
                any_command: Set(false),
                secrets_unmasked: Set(false),
                marked_heavy: Set(false),
            }
            .insert(&db)
            .await
            .unwrap();
            // One clock read for both times
            let now = OffsetDateTime::now_utc();
            let request_id = Uuid::new_v4();
            TicketRequest::ActiveModel {
                id: Set(request_id),
                user_id: Set(user_id),
                target_id: Set(None),
                role_id: Set(Some(role_id)),
                requested_duration_seconds: Set(Some(3 * 86400)),
                permanent: Set(false),
                description: Set(String::new()),
                status: Set(TicketRequestStatus::Approved),
                resolved_by_user_id: Set(None),
                ticket_id: Set(None),
                created: Set(now - time::Duration::days(2)),
                resolved_at: Set(Some(now - time::Duration::days(2))),
                deny_reason: Set(None),
                denied_via: Set(None),
            }
            .insert(&db)
            .await
            .unwrap();
            RoleRequestGrant::ActiveModel {
                request_id: Set(request_id),
                user_id: Set(user_id),
                role_id: Set(role_id),
                granted_at: Set(now - time::Duration::days(2)),
                ends_at: Set(now + time::Duration::days(1)),
                changed: Set(true),
                assigned_standing: Set(false),
                assigned_until: Set(None),
                cancelled_at: Set(None),
                cancelled_by_user_id: Set(None),
                role_kept: Set(None),
            }
            .insert(&db)
            .await
            .unwrap();
            (db, request_id)
        }

        fn file(audit_retention_days: u64) -> WarpgateConfigStore {
            let mut file = WarpgateConfigStore::default();
            file.log.audit_retention = Duration::from_secs(audit_retention_days * DAY);
            file
        }

        async fn stored(db: &DatabaseConnection) -> SettingOverrides {
            warpgate_core::setting_overrides::load(db).await.unwrap()
        }

        async fn refused(
            db: &DatabaseConnection,
            file: &WarpgateConfigStore,
            body: &OperationalSettingsUpdate,
        ) -> String {
            let before = stored(db).await;
            let Err(refusal) = save(db, file, body).await.unwrap() else {
                panic!("saved");
            };
            assert_eq!(stored(db).await, before, "a refusal saved something");
            let view = RefusalView::from(refusal);
            assert_eq!(view.reason, RefusalReason::AuditRetentionBelowApprovals);
            assert_eq!(view.key, "log.audit_retention");
            view.message
        }

        async fn accepted(
            db: &DatabaseConnection,
            file: &WarpgateConfigStore,
            body: &OperationalSettingsUpdate,
        ) {
            if let Err(message) = save(db, file, body).await.unwrap() {
                panic!("refused: {message}");
            }
        }

        async fn end_grant(db: &DatabaseConnection, request_id: Uuid, cancel: bool) {
            let grant = RoleRequestGrant::Entity::find_by_id(request_id)
                .one(db)
                .await
                .unwrap()
                .unwrap();
            let mut grant: RoleRequestGrant::ActiveModel = grant.into();
            let past = OffsetDateTime::now_utc() - time::Duration::minutes(1);
            if cancel {
                grant.cancelled_at = Set(Some(past));
            } else {
                grant.ends_at = Set(past);
            }
            grant.update(db).await.unwrap();
        }

        #[tokio::test]
        async fn a_shorter_value_below_the_needed_retention_is_refused() {
            let (db, _) = setup().await;
            let file = file(365);
            let message = refused(
                &db,
                &file,
                &update(json!({"log.audit_retention": "2d"}), &[]),
            )
            .await;
            assert_eq!(
                message,
                "log.audit_retention must be at least 3d while ticket request approvals are in force"
            );
        }

        #[tokio::test]
        async fn a_reset_to_a_shorter_file_value_is_refused() {
            let (db, _) = setup().await;
            let file = file(1);
            accepted(
                &db,
                &file,
                &update(json!({"log.audit_retention": "10d"}), &[]),
            )
            .await;
            let message = refused(&db, &file, &update(json!({}), &["log.audit_retention"])).await;
            assert_eq!(
                message,
                "log.audit_retention must be at least 3d while ticket request approvals are in force"
            );
            assert_eq!(stored(&db).await.log_audit_retention, Some(10 * DAY));
        }

        #[tokio::test]
        async fn exactly_the_needed_retention_is_accepted() {
            let (db, _) = setup().await;
            let file = file(365);
            accepted(
                &db,
                &file,
                &update(json!({"log.audit_retention": "3d"}), &[]),
            )
            .await;
            assert_eq!(stored(&db).await.log_audit_retention, Some(3 * DAY));
        }

        /// The file's one day is in force, below the three days needed: a
        /// longer value is accepted even though it is still below
        #[tokio::test]
        async fn lengthening_is_accepted_even_below_the_needed_retention() {
            let (db, _) = setup().await;
            let file = file(1);
            accepted(
                &db,
                &file,
                &update(json!({"log.audit_retention": "2d"}), &[]),
            )
            .await;
            assert_eq!(stored(&db).await.log_audit_retention, Some(2 * DAY));
        }

        #[tokio::test]
        async fn a_grant_that_ended_or_was_cancelled_needs_nothing() {
            for cancel in [false, true] {
                let (db, request_id) = setup().await;
                let file = file(365);
                end_grant(&db, request_id, cancel).await;
                accepted(
                    &db,
                    &file,
                    &update(json!({"log.audit_retention": "1d"}), &[]),
                )
                .await;
                assert_eq!(stored(&db).await.log_audit_retention, Some(DAY));
            }
        }

        /// With the retention in force already below the needed one (the
        /// file's), saving or resetting another setting is not refused
        #[tokio::test]
        async fn other_settings_are_saved_as_before() {
            let (db, _) = setup().await;
            let file = file(1);
            accepted(&db, &file, &update(json!({"log.retention": "2d"}), &[])).await;
            accepted(&db, &file, &update(json!({}), &["log.retention"])).await;
            let saved = stored(&db).await;
            assert_eq!(saved.log_retention, None);
            assert_eq!(saved.log_audit_retention, None);
        }
    }
}
