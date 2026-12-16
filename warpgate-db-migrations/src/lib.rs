use std::fmt::Display;

use sea_orm::{DatabaseBackend, DatabaseConnection};
use sea_orm_migration::MigrationTrait;
use sea_orm_migration::prelude::*;
use warpgate_db_entities::begin_write;

mod m00001_create_ticket;
mod m00002_create_session;
mod m00003_create_recording;
mod m00004_create_known_host;
mod m00005_create_log_entry;
mod m00006_add_session_protocol;
mod m00007_targets_and_roles;
mod m00008_users;
mod m00009_credential_models;
mod m00010_parameters;
mod m00011_rsa_key_algos;
mod m00012_add_openssh_public_key_label;
mod m00013_add_openssh_public_key_dates;
mod m00014_api_tokens;
mod m00015_fix_public_key_dates;
mod m00016_fix_public_key_length;
mod m00017_descriptions;
mod m00018_ticket_description;
mod m00019_rate_limits;
mod m00020_ldap_server;
mod m00020_target_groups;
mod m00021_user_ldap_link;
mod m00023_ldap_username_attribute;
mod m00024_ssh_key_attribute;
mod m00025_ldap_uuid_attribute;
mod m00025_ssh_client_auth;
mod m00027_ca;
mod m00028_certificate_credentials;
mod m00029_certificate_revocation;
mod m00030_add_recording_metadata;
mod m00031_minimize_password_login;
mod m00032_admin_roles;
mod m00033_add_log_target;
mod m00034_add_log_related_fields;
mod m00035_ticket_user_target_id;
mod m00036_user_role_expiry_history;
mod m00037_allowed_ip_range;
mod m00037_database_target_auth;
mod m00037_show_session_menu;
mod m00038_fix_target_auth_tags;
mod m00041_fix_user_role_assignment_dates;
mod m00042_database_target_auth_again;
mod m00043_unique_usernames;
mod m00044_ticket_requests;
mod m00045_role_default_flag;
mod m00046_max_api_token_duration;
mod m00047_record_scp;
mod m00048_target_click_action;
mod m00049_text_columns;
mod m00050_password_policy;
mod m00051_tutorial_dismissed;
mod m00052_log_text_column;
mod m00053_login_protection;
mod m00054_login_protection_params;
mod m00055_ssh_banner;
mod m00056_web_ssh_enabled;
mod m00057_password_login_mode;
mod m00058_analytics;
mod m00059_web_auth_max_age;
mod m00060_recording_generation;
mod m00061_rename_web_ssh_enabled;
mod m00062_web_approval_grace_period;
mod m00063_recordings_storage;
mod m00064_cluster;
mod m00065_authorization_indexes;
mod m00066_cluster_token;
mod m00067_node_tls_pin;
mod m00068_rename_ssh_banner;
mod m00069_ssh_client_keys;
mod m00070_http_sessions;
mod m00071_ssh_host_key_verification;
mod m00072_session_node_id_not_null;
mod m00073_redact_session_target_snapshots;
mod m00074_encryption_key_rotation;
mod m00075_hash_ticket_and_api_token_secrets;
mod m00076_open_targets_in_new_tab;
mod m00077_session_user_target_id;
mod m00078_assignment_composite_pks;
mod m00079_unique_target_and_group_names;
mod m00080_user_and_target_sessions;
mod m00081_http_session_user_session_id;
mod m00082_target_session_columns;
mod m00083_record_desktop_keyboard_input;
mod m00084_mfa_enforcement;
mod m00085_default_credential_policy;
mod m00086_jit_session_approval;
mod m00087_drop_null_target_options;
mod m00088_ssh_host_keys;
mod m00089_secret_backends;
mod m00090_logo;
mod m00091_drop_cluster_token;
mod m00092_http_session_sso_identity;
mod m00093_log_session_id_nullable;
mod m00094_unique_role_names;
mod m00095_kubernetes_sessions;
mod m00096_resource_provider;
mod m00097_ssh_client_key_provider;
mod m00098_gitops_sync;
mod m00099_unique_admin_role_names;
mod m00100_admin_role_builtin;
mod m00101_s3_blank_prefix_keys;
mod m00102_recording_node_id;
mod m00103_ldap_object_uuid_type;
// Fork migrations. Upstream reused the numbers 00101-00102 for its own
// migrations; SeaORM tracks applied migrations by full name, so both sets
// keep their names and databases migrated by either side stay valid.
mod m00101_ticket_notification_outbox;
mod m00102_permanent_access_requests;
// Later fork migrations use the `mfork` prefix so their names cannot collide
// with upstream's `mNNNNN_` series.
mod mfork00001_ticket_requests_role_holders_only;
mod mfork00002_agent_accounts;
mod mfork00003_agent_reports;
mod mfork00004_discord;
mod mfork00005_appearance_marks;
mod mfork00006_ui_languages;
mod mfork00007_ticket_default_duration;
// Upstream migrations merged after the `mfork` series above. They come last,
// so a fresh database applies them in the same order as one the fork had
// already migrated.
mod m00104_ticket_origin;
mod m00105_sso_credential_subject;
// Fork migrations added after the upstream ones above. A database migrated
// by the fork at v0.31.1 already has m00104/m00105, so these come after them.
mod mfork00008_slack;
mod mfork00009_chat_integration_settings;
mod mfork00010_slack_outbox;
mod mfork00011_ticket_request_denied_via;
mod mfork00012_agent_credential_optional_expiry;
mod mfork00013_role_command_permission;
mod mfork00014_registered_commands;
mod mfork00015_masked_secrets;
mod mfork00017_role_requests;
mod mfork00018_requestable_roles;
mod mfork00019_role_heavy;
mod mfork00020_recording_keys;
mod mfork00021_recording_encryption;
mod mfork00024_slack_replies;
mod mfork00025_masked_secret_replacement;
mod mfork00026_masked_secret_values;
mod mfork00027_web_approval_login_max_age;
mod mfork00028_slack_login_approvals;
mod mfork00029_account_disabled;
mod mfork00030_approval_cancel;
mod mfork00031_discord_login_approvals;
mod mfork00032_discord_approval_cancel;
mod mfork00033_chat_delivery_gave_up;
mod mfork00034_ticket_request_expiry;
mod mfork00035_drop_ticket_request_notifications;
mod mfork00036_setting_overrides;
mod mfork00037_log_stored_at;
mod mfork00038_outbox_event_at;
mod mfork00039_mysql_time_columns;
#[cfg(test)]
mod mysql_schema;
// Upstream migrations merged with v0.32.0. A database migrated by a fork
// release before this merge already has every `mfork` migration above, so
// these run after them there; they come last so that a fresh database applies
// them in the same order.
mod m00106_gitops_and_ssh_key_permissions;
mod m00107_preauth_limits;
mod m00108_ssh_post_quantum_host_key;
mod m00109_post_quantum_policy;
mod m00110_ssh_post_quantum_client_key;
mod m00111_post_quantum_services;
// Fork migrations added after the upstream v0.32.0 ones above. A database
// migrated by the fork's v0.32.0 releases already has m00106-m00111, so these
// come after them.
mod mfork00040_command_targets;

pub(crate) mod helpers;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m00001_create_ticket::Migration),
            Box::new(m00002_create_session::Migration),
            Box::new(m00003_create_recording::Migration),
            Box::new(m00004_create_known_host::Migration),
            Box::new(m00005_create_log_entry::Migration),
            Box::new(m00006_add_session_protocol::Migration),
            Box::new(m00007_targets_and_roles::Migration),
            Box::new(m00008_users::Migration),
            Box::new(m00009_credential_models::Migration),
            Box::new(m00010_parameters::Migration),
            Box::new(m00011_rsa_key_algos::Migration),
            Box::new(m00012_add_openssh_public_key_label::Migration),
            Box::new(m00013_add_openssh_public_key_dates::Migration),
            Box::new(m00014_api_tokens::Migration),
            Box::new(m00015_fix_public_key_dates::Migration),
            Box::new(m00016_fix_public_key_length::Migration),
            Box::new(m00017_descriptions::Migration),
            Box::new(m00018_ticket_description::Migration),
            Box::new(m00019_rate_limits::Migration),
            Box::new(m00020_target_groups::Migration),
            Box::new(m00020_ldap_server::Migration),
            Box::new(m00021_user_ldap_link::Migration),
            Box::new(m00023_ldap_username_attribute::Migration),
            Box::new(m00024_ssh_key_attribute::Migration),
            Box::new(m00025_ldap_uuid_attribute::Migration),
            Box::new(m00025_ssh_client_auth::Migration),
            Box::new(m00027_ca::Migration),
            Box::new(m00028_certificate_credentials::Migration),
            Box::new(m00029_certificate_revocation::Migration),
            Box::new(m00030_add_recording_metadata::Migration),
            Box::new(m00031_minimize_password_login::Migration),
            Box::new(m00032_admin_roles::Migration),
            Box::new(m00033_add_log_target::Migration),
            Box::new(m00034_add_log_related_fields::Migration),
            Box::new(m00035_ticket_user_target_id::Migration),
            Box::new(m00036_user_role_expiry_history::Migration),
            Box::new(m00037_database_target_auth::Migration),
            Box::new(m00038_fix_target_auth_tags::Migration),
            Box::new(m00037_show_session_menu::Migration),
            Box::new(m00037_allowed_ip_range::Migration),
            Box::new(m00041_fix_user_role_assignment_dates::Migration),
            Box::new(m00042_database_target_auth_again::Migration),
            Box::new(m00043_unique_usernames::Migration),
            Box::new(m00044_ticket_requests::Migration),
            Box::new(m00045_role_default_flag::Migration),
            Box::new(m00046_max_api_token_duration::Migration),
            Box::new(m00047_record_scp::Migration),
            Box::new(m00048_target_click_action::Migration),
            Box::new(m00049_text_columns::Migration),
            Box::new(m00050_password_policy::Migration),
            Box::new(m00051_tutorial_dismissed::Migration),
            Box::new(m00052_log_text_column::Migration),
            Box::new(m00053_login_protection::Migration),
            Box::new(m00054_login_protection_params::Migration),
            Box::new(m00055_ssh_banner::Migration),
            Box::new(m00056_web_ssh_enabled::Migration),
            Box::new(m00057_password_login_mode::Migration),
            Box::new(m00058_analytics::Migration),
            Box::new(m00059_web_auth_max_age::Migration),
            Box::new(m00060_recording_generation::Migration),
            Box::new(m00061_rename_web_ssh_enabled::Migration),
            Box::new(m00062_web_approval_grace_period::Migration),
            Box::new(m00063_recordings_storage::Migration),
            Box::new(m00064_cluster::Migration),
            Box::new(m00065_authorization_indexes::Migration),
            Box::new(m00066_cluster_token::Migration),
            Box::new(m00067_node_tls_pin::Migration),
            Box::new(m00068_rename_ssh_banner::Migration),
            Box::new(m00069_ssh_client_keys::Migration),
            Box::new(m00070_http_sessions::Migration),
            Box::new(m00071_ssh_host_key_verification::Migration),
            Box::new(m00072_session_node_id_not_null::Migration),
            Box::new(m00073_redact_session_target_snapshots::Migration),
            Box::new(m00074_encryption_key_rotation::Migration),
            Box::new(m00075_hash_ticket_and_api_token_secrets::Migration),
            Box::new(m00076_open_targets_in_new_tab::Migration),
            Box::new(m00077_session_user_target_id::Migration),
            Box::new(m00078_assignment_composite_pks::Migration),
            Box::new(m00079_unique_target_and_group_names::Migration),
            Box::new(m00080_user_and_target_sessions::Migration),
            Box::new(m00081_http_session_user_session_id::Migration),
            Box::new(m00082_target_session_columns::Migration),
            Box::new(m00083_record_desktop_keyboard_input::Migration),
            Box::new(m00084_mfa_enforcement::Migration),
            Box::new(m00085_default_credential_policy::Migration),
            Box::new(m00086_jit_session_approval::Migration),
            Box::new(m00087_drop_null_target_options::Migration),
            Box::new(m00088_ssh_host_keys::Migration),
            Box::new(m00089_secret_backends::Migration),
            Box::new(m00090_logo::Migration),
            Box::new(m00091_drop_cluster_token::Migration),
            Box::new(m00092_http_session_sso_identity::Migration),
            Box::new(m00093_log_session_id_nullable::Migration),
            Box::new(m00094_unique_role_names::Migration),
            Box::new(m00095_kubernetes_sessions::Migration),
            Box::new(m00096_resource_provider::Migration),
            Box::new(m00097_ssh_client_key_provider::Migration),
            Box::new(m00098_gitops_sync::Migration),
            Box::new(m00099_unique_admin_role_names::Migration),
            Box::new(m00100_admin_role_builtin::Migration),
            Box::new(m00101_s3_blank_prefix_keys::Migration),
            Box::new(m00102_recording_node_id::Migration),
            Box::new(m00103_ldap_object_uuid_type::Migration),
            // Fork migrations (see the module list above)
            Box::new(m00101_ticket_notification_outbox::Migration),
            Box::new(m00102_permanent_access_requests::Migration),
            Box::new(mfork00001_ticket_requests_role_holders_only::Migration),
            Box::new(mfork00002_agent_accounts::Migration),
            Box::new(mfork00003_agent_reports::Migration),
            Box::new(mfork00004_discord::Migration),
            Box::new(mfork00005_appearance_marks::Migration),
            Box::new(mfork00006_ui_languages::Migration),
            Box::new(mfork00007_ticket_default_duration::Migration),
            // Upstream migrations merged after the fork's (see above)
            Box::new(m00104_ticket_origin::Migration),
            Box::new(m00105_sso_credential_subject::Migration),
            // Fork migrations after the upstream ones (see above)
            Box::new(mfork00008_slack::Migration),
            Box::new(mfork00009_chat_integration_settings::Migration),
            Box::new(mfork00010_slack_outbox::Migration),
            Box::new(mfork00011_ticket_request_denied_via::Migration),
            Box::new(mfork00012_agent_credential_optional_expiry::Migration),
            Box::new(mfork00013_role_command_permission::Migration),
            Box::new(mfork00014_registered_commands::Migration),
            Box::new(mfork00015_masked_secrets::Migration),
            Box::new(mfork00017_role_requests::Migration),
            Box::new(mfork00018_requestable_roles::Migration),
            Box::new(mfork00019_role_heavy::Migration),
            Box::new(mfork00020_recording_keys::Migration),
            Box::new(mfork00021_recording_encryption::Migration),
            Box::new(mfork00024_slack_replies::Migration),
            Box::new(mfork00025_masked_secret_replacement::Migration),
            Box::new(mfork00026_masked_secret_values::Migration),
            Box::new(mfork00027_web_approval_login_max_age::Migration),
            Box::new(mfork00028_slack_login_approvals::Migration),
            Box::new(mfork00029_account_disabled::Migration),
            Box::new(mfork00030_approval_cancel::Migration),
            Box::new(mfork00031_discord_login_approvals::Migration),
            Box::new(mfork00032_discord_approval_cancel::Migration),
            Box::new(mfork00033_chat_delivery_gave_up::Migration),
            Box::new(mfork00034_ticket_request_expiry::Migration),
            Box::new(mfork00035_drop_ticket_request_notifications::Migration),
            Box::new(mfork00036_setting_overrides::Migration),
            Box::new(mfork00037_log_stored_at::Migration),
            Box::new(mfork00038_outbox_event_at::Migration),
            Box::new(mfork00039_mysql_time_columns::Migration),
            // Upstream v0.32.0 migrations after the fork ones (see above)
            Box::new(m00106_gitops_and_ssh_key_permissions::Migration),
            Box::new(m00107_preauth_limits::Migration),
            Box::new(m00108_ssh_post_quantum_host_key::Migration),
            Box::new(m00109_post_quantum_policy::Migration),
            Box::new(m00110_ssh_post_quantum_client_key::Migration),
            Box::new(m00111_post_quantum_services::Migration),
            // Fork migrations after the upstream v0.32.0 ones (see above)
            Box::new(mfork00040_command_targets::Migration),
        ]
    }
}

const MIGRATION_LOCK_KEY: i64 = 0x1337_1337_1337_1337;

async fn run_locked<
    RF: Future<Output = Result<R, DbErr>> + Send,
    F: FnOnce() -> RF + Send,
    R: Send,
>(
    connection: &DatabaseConnection,
    key: impl Display,
    f: F,
) -> Result<R, DbErr> {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    match connection.get_database_backend() {
        DatabaseBackend::Postgres => {
            let lock = begin_write(connection).await?;
            // lock is tx scoped
            lock.execute_raw(Statement::from_string(
                DatabaseBackend::Postgres,
                format!("SELECT pg_advisory_xact_lock({key})"),
            ))
            .await?;
            let result = f().await;
            lock.commit().await?;
            result
        }
        DatabaseBackend::MySql => {
            let lock = begin_write(connection).await?;
            // lock is session scoped
            lock.execute_raw(Statement::from_string(
                DatabaseBackend::MySql,
                format!("SELECT GET_LOCK('warpgate_migration_{key}', -1)"),
            ))
            .await?;
            let result = f().await;
            let release = lock
                .execute_raw(Statement::from_string(
                    DatabaseBackend::MySql,
                    format!("SELECT RELEASE_LOCK('warpgate_migration_{key}')"),
                ))
                .await;
            lock.commit().await?;
            release?;
            result
        }
        DatabaseBackend::Sqlite => f().await,
        backend => Err(DbErr::Migration(format!(
            "unsupported database backend: {backend:?}"
        ))),
    }
}

/// Migrations need an explicit TX on SQLite, otherwise pooled connections
/// might see different DB state
pub async fn migrate_database(connection: &DatabaseConnection) -> Result<(), DbErr> {
    run_locked(connection, MIGRATION_LOCK_KEY, async move || {
        run_maybe_in_tx(connection, Direction::Up, None).await
    })
    .await?;

    Ok(())
}

pub async fn has_pending_migrations(connection: &DatabaseConnection) -> Result<bool, DbErr> {
    Ok(!Migrator::get_pending_migrations(connection)
        .await?
        .is_empty())
}

/// Apply `steps` pending migrations.
pub async fn migrate_database_up(connection: &DatabaseConnection, steps: u32) -> Result<(), DbErr> {
    run_maybe_in_tx(connection, Direction::Up, Some(steps)).await
}

/// Revert `steps` applied migrations.
pub async fn migrate_database_down(
    connection: &DatabaseConnection,
    steps: u32,
) -> Result<(), DbErr> {
    run_maybe_in_tx(connection, Direction::Down, Some(steps)).await
}

enum Direction {
    Up,
    Down,
}

/// Migrations need an explicit TX on SQLite (only), otherwise pooled connections
/// might see different DB state
async fn run_maybe_in_tx(
    connection: &DatabaseConnection,
    direction: Direction,
    steps: Option<u32>,
) -> Result<(), DbErr> {
    if connection.get_database_backend() == DatabaseBackend::Sqlite {
        let tx = begin_write(connection).await?;
        run(&tx, direction, steps).await?;
        tx.commit().await
    } else {
        run(connection, direction, steps).await
    }
}

async fn run<'c, C: IntoSchemaManagerConnection<'c>>(
    db: C,
    direction: Direction,
    steps: Option<u32>,
) -> Result<(), DbErr> {
    match direction {
        Direction::Up => Migrator::up(db, steps).await,
        Direction::Down => Migrator::down(db, steps).await,
    }
}

/// Applies every migration that runs before `name`, so a test can seed the
/// schema that migration starts from
#[cfg(all(test, feature = "sqlite"))]
pub(crate) async fn migrate_up_to(db: &DatabaseConnection, name: &str) {
    let steps = Migrator::migrations()
        .iter()
        .position(|migration| migration.name() == name)
        .unwrap();
    Migrator::up(db, Some(steps.try_into().unwrap()))
        .await
        .unwrap();
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sea_orm::{SqlxSqliteConnector, TransactionTrait};
    use sea_orm_migration::{MigrationTrait, MigratorTrait};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use super::{Migrator, migrate_database, migrate_database_down, migrate_database_up};

    /// The full chain, and a step back and forth, through a pooled file-backed
    /// SQLite connection - the shape a real install uses.
    #[tokio::test]
    async fn sqlite_migrations_run_through_a_pool() {
        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let options = SqliteConnectOptions::new()
            .filename(dir.path().join("migration #1.sqlite3"))
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(100)
            .connect_with(options)
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);

        migrate_database(&db).await.unwrap();
        migrate_database_down(&db, 1).await.unwrap();
        migrate_database_up(&db, 1).await.unwrap();

        db.close().await.unwrap();
    }

    /// Upstream migrations that share their numbers with fork migrations
    const UPSTREAM_AFTER_FORK: [&str; 3] = [
        "m00101_s3_blank_prefix_keys",
        "m00102_recording_node_id",
        "m00103_ldap_object_uuid_type",
    ];

    /// Upstream migrations merged with v0.31.1, after the fork's `mfork*` ones
    const UPSTREAM_V0311: [&str; 2] = ["m00104_ticket_origin", "m00105_sso_credential_subject"];

    /// Upstream migrations merged with v0.32.0, after every `mfork*` one
    const UPSTREAM_V0320: [&str; 6] = [
        "m00106_gitops_and_ssh_key_permissions",
        "m00107_preauth_limits",
        "m00108_ssh_post_quantum_host_key",
        "m00109_post_quantum_policy",
        "m00110_ssh_post_quantum_client_key",
        "m00111_post_quantum_services",
    ];

    /// Fork migrations added after the fork merged upstream v0.32.0
    const FORK_AFTER_V0320: [&str; 1] = ["mfork00040_command_targets"];

    /// The migration list the fork shipped before it merged upstream v0.31.0
    /// (no `mfork*` migration existed then)
    struct ForkBeforeV0310;

    impl MigratorTrait for ForkBeforeV0310 {
        fn migrations() -> Vec<Box<dyn MigrationTrait>> {
            Migrator::migrations()
                .into_iter()
                .filter(|m| {
                    !UPSTREAM_AFTER_FORK.contains(&m.name())
                        && !UPSTREAM_V0311.contains(&m.name())
                        && !UPSTREAM_V0320.contains(&m.name())
                        && !m.name().starts_with("mfork")
                })
                .collect()
        }
    }

    /// A database the fork already migrated (with its own m00101/m00102) picks
    /// up upstream's m00101-m00103 and ends with every migration applied.
    #[tokio::test]
    async fn fork_migrated_database_takes_upstream_migrations() {
        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("fork.sqlite3"))
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);

        // Inside a transaction, as `migrate_database` runs on SQLite
        let tx = db.begin().await.unwrap();
        ForkBeforeV0310::up(&tx, None).await.unwrap();
        tx.commit().await.unwrap();
        let pending: Vec<String> = Migrator::get_pending_migrations(&db)
            .await
            .unwrap()
            .iter()
            .map(|m| m.name().to_owned())
            .collect();
        let expected: Vec<String> = Migrator::migrations()
            .iter()
            .map(|m| m.name().to_owned())
            .filter(|name| {
                UPSTREAM_AFTER_FORK.contains(&name.as_str())
                    || UPSTREAM_V0311.contains(&name.as_str())
                    || UPSTREAM_V0320.contains(&name.as_str())
                    || name.starts_with("mfork")
            })
            .collect();
        assert_eq!(pending, expected);

        migrate_database(&db).await.unwrap();
        assert!(
            Migrator::get_pending_migrations(&db)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            Migrator::get_applied_migrations(&db).await.unwrap().len(),
            Migrator::migrations().len()
        );
    }

    /// Fork migrations added after the fork merged upstream v0.31.1
    const FORK_AFTER_V0311: [&str; 29] = [
        "mfork00008_slack",
        "mfork00009_chat_integration_settings",
        "mfork00010_slack_outbox",
        "mfork00011_ticket_request_denied_via",
        "mfork00012_agent_credential_optional_expiry",
        "mfork00013_role_command_permission",
        "mfork00014_registered_commands",
        "mfork00015_masked_secrets",
        "mfork00017_role_requests",
        "mfork00018_requestable_roles",
        "mfork00019_role_heavy",
        "mfork00020_recording_keys",
        "mfork00021_recording_encryption",
        "mfork00024_slack_replies",
        "mfork00025_masked_secret_replacement",
        "mfork00026_masked_secret_values",
        "mfork00027_web_approval_login_max_age",
        "mfork00028_slack_login_approvals",
        "mfork00029_account_disabled",
        "mfork00030_approval_cancel",
        "mfork00031_discord_login_approvals",
        "mfork00032_discord_approval_cancel",
        "mfork00033_chat_delivery_gave_up",
        "mfork00034_ticket_request_expiry",
        "mfork00035_drop_ticket_request_notifications",
        "mfork00036_setting_overrides",
        "mfork00037_log_stored_at",
        "mfork00038_outbox_event_at",
        "mfork00039_mysql_time_columns",
    ];

    /// The migration list the fork shipped before it merged upstream v0.31.1:
    /// `mfork00001`-`mfork00007` applied, upstream's m00104/m00105 not yet
    struct ForkBeforeV0311;

    impl MigratorTrait for ForkBeforeV0311 {
        fn migrations() -> Vec<Box<dyn MigrationTrait>> {
            Migrator::migrations()
                .into_iter()
                .filter(|m| {
                    !UPSTREAM_V0311.contains(&m.name())
                        && !FORK_AFTER_V0311.contains(&m.name())
                        && !UPSTREAM_V0320.contains(&m.name())
                        && !FORK_AFTER_V0320.contains(&m.name())
                })
                .collect()
        }
    }

    /// The migration list of the fork's v0.31.1 release: everything up to
    /// upstream's m00105, without the later fork and upstream ones
    struct ForkV0311;

    impl MigratorTrait for ForkV0311 {
        fn migrations() -> Vec<Box<dyn MigrationTrait>> {
            Migrator::migrations()
                .into_iter()
                .filter(|m| {
                    !FORK_AFTER_V0311.contains(&m.name())
                        && !UPSTREAM_V0320.contains(&m.name())
                        && !FORK_AFTER_V0320.contains(&m.name())
                })
                .collect()
        }
    }

    /// A database migrated by the fork's v0.31.1 release takes exactly the
    /// fork migrations added since, then upstream's v0.32.0 ones, and ends
    /// with every migration applied.
    #[tokio::test]
    async fn fork_v0311_database_takes_the_later_fork_migrations() {
        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("fork.sqlite3"))
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);

        let tx = db.begin().await.unwrap();
        ForkV0311::up(&tx, None).await.unwrap();
        tx.commit().await.unwrap();
        let pending: Vec<String> = Migrator::get_pending_migrations(&db)
            .await
            .unwrap()
            .iter()
            .map(|m| m.name().to_owned())
            .collect();
        let expected: Vec<String> = FORK_AFTER_V0311
            .iter()
            .chain(UPSTREAM_V0320.iter())
            .chain(FORK_AFTER_V0320.iter())
            .map(|s| (*s).to_string())
            .collect();
        assert_eq!(pending, expected);

        migrate_database(&db).await.unwrap();
        assert_eq!(
            Migrator::get_applied_migrations(&db).await.unwrap().len(),
            Migrator::migrations().len()
        );
    }

    /// Roles that exist when command permissions arrive keep today's
    /// behaviour (any command, secrets masked); a role added later starts
    /// with no commands.
    #[tokio::test]
    async fn existing_roles_keep_any_command() {
        use sea_orm::{ConnectionTrait, Statement};

        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("roles.sqlite3"))
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);
        let tx = db.begin().await.unwrap();
        ForkV0311::up(&tx, None).await.unwrap();
        tx.commit().await.unwrap();
        let insert = |id: &str, name: &str| {
            Statement::from_string(
                db.get_database_backend(),
                format!(
                    "INSERT INTO roles (id, name, description, is_default) \
                     VALUES (X'{id}', '{name}', '', false)"
                ),
            )
        };
        db.execute_raw(insert("00000000000000000000000000000001", "before"))
            .await
            .unwrap();
        // A role on a target that had named operations gets no commands
        db.execute_raw(insert("00000000000000000000000000000003", "operations"))
            .await
            .unwrap();
        db.execute_unprepared(
            "INSERT INTO targets (id, name, kind, options) VALUES \
             (X'0000000000000000000000000000000a', 'ops', 'Ssh', \
             '{\"ssh\": {\"host\": \"h\", \"named_operations\": {\"catalog\": \"\"}}}'); \
             INSERT INTO target_roles (target_id, role_id) VALUES \
             (X'0000000000000000000000000000000a', X'00000000000000000000000000000003')",
        )
        .await
        .unwrap();
        migrate_database(&db).await.unwrap();
        let options = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT options FROM targets WHERE name = 'ops'",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<serde_json::Value>("", "options")
            .unwrap();
        assert_eq!(options, serde_json::json!({"ssh": {"host": "h"}}));
        db.execute_raw(insert("00000000000000000000000000000002", "after"))
            .await
            .unwrap();
        let rows = db
            .query_all_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT name, any_command, secrets_unmasked FROM roles \
                 WHERE name IN ('before', 'after', 'operations') ORDER BY name",
            ))
            .await
            .unwrap();
        let read = |row: &sea_orm::QueryResult| {
            (
                row.try_get::<String>("", "name").unwrap(),
                row.try_get::<bool>("", "any_command").unwrap(),
                row.try_get::<bool>("", "secrets_unmasked").unwrap(),
            )
        };
        assert_eq!(
            rows.iter().map(read).collect::<Vec<_>>(),
            [
                ("after".to_owned(), false, false),
                ("before".to_owned(), true, false),
                ("operations".to_owned(), false, false),
            ]
        );
    }

    /// A database migrated by the fork before v0.31.1 picks up exactly
    /// upstream's m00104/m00105 and ends with every migration applied.
    #[tokio::test]
    async fn fork_database_before_v0311_takes_the_new_upstream_migrations() {
        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("fork.sqlite3"))
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);

        let tx = db.begin().await.unwrap();
        ForkBeforeV0311::up(&tx, None).await.unwrap();
        tx.commit().await.unwrap();
        let pending: Vec<String> = Migrator::get_pending_migrations(&db)
            .await
            .unwrap()
            .iter()
            .map(|m| m.name().to_owned())
            .collect();
        let expected: Vec<String> = UPSTREAM_V0311
            .iter()
            .chain(FORK_AFTER_V0311.iter())
            .chain(UPSTREAM_V0320.iter())
            .chain(FORK_AFTER_V0320.iter())
            .map(|s| (*s).to_string())
            .collect();
        assert_eq!(pending, expected);

        migrate_database(&db).await.unwrap();
        assert!(
            Migrator::get_pending_migrations(&db)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            Migrator::get_applied_migrations(&db).await.unwrap().len(),
            Migrator::migrations().len()
        );
    }

    /// The migration list of the fork before it merged upstream v0.32.0:
    /// everything but upstream's m00106-m00111 and the fork's later ones
    struct ForkBeforeV0320;

    impl MigratorTrait for ForkBeforeV0320 {
        fn migrations() -> Vec<Box<dyn MigrationTrait>> {
            Migrator::migrations()
                .into_iter()
                .filter(|m| {
                    !UPSTREAM_V0320.contains(&m.name()) && !FORK_AFTER_V0320.contains(&m.name())
                })
                .collect()
        }
    }

    /// The migration list of the fork's v0.32.0 releases: everything but the
    /// fork migrations added since
    struct ForkV0320;

    impl MigratorTrait for ForkV0320 {
        fn migrations() -> Vec<Box<dyn MigrationTrait>> {
            Migrator::migrations()
                .into_iter()
                .filter(|m| !FORK_AFTER_V0320.contains(&m.name()))
                .collect()
        }
    }

    /// A database migrated by the fork's v0.32.0 releases takes exactly the
    /// fork migrations added since. Commands that exist then run on all
    /// targets, as before; a target restriction goes with its command and
    /// with its target.
    #[tokio::test]
    async fn existing_commands_run_on_all_targets() {
        use sea_orm::{ConnectionTrait, Statement};

        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("commands.sqlite3"))
                    .foreign_keys(true)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);
        let tx = db.begin().await.unwrap();
        ForkV0320::up(&tx, None).await.unwrap();
        tx.commit().await.unwrap();
        db.execute_unprepared(
            "INSERT INTO commands (id, name, description, program, args, params) VALUES \
             (X'000000000000000000000000000000d1', 'uptime', '', '/usr/bin/uptime', '', '')",
        )
        .await
        .unwrap();
        let pending: Vec<String> = Migrator::get_pending_migrations(&db)
            .await
            .unwrap()
            .iter()
            .map(|m| m.name().to_owned())
            .collect();
        assert_eq!(pending, FORK_AFTER_V0320.map(String::from).to_vec());

        migrate_database(&db).await.unwrap();
        let all_targets = |name: &'static str| {
            let db = &db;
            async move {
                db.query_one_raw(Statement::from_string(
                    db.get_database_backend(),
                    format!("SELECT all_targets FROM commands WHERE name = '{name}'"),
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get::<bool>("", "all_targets")
                .unwrap()
            }
        };
        assert!(all_targets("uptime").await);
        // A command added later without the column runs on all targets too
        db.execute_unprepared(
            "INSERT INTO commands (id, name, description, program, args, params) VALUES \
             (X'000000000000000000000000000000d2', 'df', '', '/usr/bin/df', '', '')",
        )
        .await
        .unwrap();
        assert!(all_targets("df").await);

        let rows = |db: &sea_orm::DatabaseConnection| {
            let db = db.clone();
            async move {
                db.query_one_raw(Statement::from_string(
                    db.get_database_backend(),
                    "SELECT COUNT(*) AS n FROM command_targets",
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get::<i64>("", "n")
                .unwrap()
            }
        };
        db.execute_unprepared(
            "INSERT INTO targets (id, name, kind, options) VALUES \
             (X'000000000000000000000000000000e1', 'a', 'Ssh', '{}'), \
             (X'000000000000000000000000000000e2', 'b', 'Ssh', '{}'); \
             INSERT INTO command_targets (command_id, target_id) VALUES \
             (X'000000000000000000000000000000d1', X'000000000000000000000000000000e1'), \
             (X'000000000000000000000000000000d2', X'000000000000000000000000000000e2')",
        )
        .await
        .unwrap();
        assert_eq!(rows(&db).await, 2);
        db.execute_unprepared("DELETE FROM targets WHERE name = 'a'")
            .await
            .unwrap();
        assert_eq!(rows(&db).await, 1);
        db.execute_unprepared("DELETE FROM commands WHERE name = 'df'")
            .await
            .unwrap();
        assert_eq!(rows(&db).await, 0);
    }

    /// The boolean permission columns of `admin_roles` (`builtin` is not a
    /// permission)
    async fn admin_permission_columns(db: &sea_orm::DatabaseConnection) -> Vec<String> {
        use sea_orm::{ConnectionTrait, Statement};

        db.query_all_raw(Statement::from_string(
            db.get_database_backend(),
            "SELECT name, type FROM pragma_table_info('admin_roles')",
        ))
        .await
        .unwrap()
        .iter()
        .filter(|row| {
            row.try_get::<String>("", "type")
                .unwrap()
                .eq_ignore_ascii_case("boolean")
        })
        .map(|row| row.try_get::<String>("", "name").unwrap())
        .filter(|name| name != "builtin")
        .collect()
    }

    /// Names of the admin roles that hold every permission column, and the
    /// other roles with what they hold
    async fn admin_roles_by_fullness(
        db: &sea_orm::DatabaseConnection,
    ) -> (Vec<String>, Vec<(String, Vec<(String, bool)>)>) {
        use sea_orm::{ConnectionTrait, Statement};

        let backend = db.get_database_backend();
        let columns = admin_permission_columns(db).await;
        let rows = db
            .query_all_raw(Statement::from_string(
                backend,
                format!(
                    "SELECT name, {} FROM admin_roles ORDER BY name",
                    columns.join(", ")
                ),
            ))
            .await
            .unwrap();
        let mut full = Vec::new();
        let mut others = Vec::new();
        for row in &rows {
            let name = row.try_get::<String>("", "name").unwrap();
            let held: Vec<(String, bool)> = columns
                .iter()
                .map(|column| (column.clone(), row.try_get::<bool>("", column).unwrap()))
                .collect();
            if held.iter().all(|(_, value)| *value) {
                full.push(name);
            } else {
                others.push((name, held));
            }
        }
        (full, others)
    }

    /// A database migrated by the fork before it merged upstream v0.32.0
    /// takes exactly upstream's m00106-m00111. A role that held every
    /// permission still does (it gains the four new ones through
    /// `config_edit`), so the full administrators stay the same; a role
    /// without `config_edit` gains none of them.
    #[tokio::test]
    async fn fork_database_before_v0320_takes_the_new_upstream_migrations() {
        use sea_orm::ConnectionTrait;

        set_config_migration_values(ConfigMigrationValues::default());
        let dir = tempfile::tempdir().unwrap();
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.path().join("fork.sqlite3"))
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);

        let tx = db.begin().await.unwrap();
        ForkBeforeV0320::up(&tx, None).await.unwrap();
        tx.commit().await.unwrap();
        let columns = admin_permission_columns(&db).await;
        let values = |held: &[&str]| {
            columns
                .iter()
                .map(|column| held.contains(&column.as_str()).to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        db.execute_unprepared(&format!(
            "INSERT INTO admin_roles (id, name, description, builtin, {}) VALUES \
             (X'000000000000000000000000000000c1', 'config', '', false, {}), \
             (X'000000000000000000000000000000c2', 'plain', '', false, {}), \
             (X'000000000000000000000000000000c3', 'target keys', '', false, {})",
            columns.join(", "),
            values(&["config_edit"]),
            values(&[]),
            // What the fork's target key endpoints needed before the merge
            values(&["config_edit", "targets_create", "targets_edit"]),
        ))
        .await
        .unwrap();
        let (full_before, _) = admin_roles_by_fullness(&db).await;
        assert!(!full_before.is_empty());

        let pending: Vec<String> = Migrator::get_pending_migrations(&db)
            .await
            .unwrap()
            .iter()
            .map(|m| m.name().to_owned())
            .collect();
        let expected: Vec<String> = UPSTREAM_V0320
            .iter()
            .chain(FORK_AFTER_V0320.iter())
            .map(|s| (*s).to_string())
            .collect();
        assert_eq!(pending, expected);

        migrate_database(&db).await.unwrap();
        assert!(
            Migrator::get_pending_migrations(&db)
                .await
                .unwrap()
                .is_empty()
        );
        let (full_after, others) = admin_roles_by_fullness(&db).await;
        assert_eq!(full_after, full_before);
        let new_permissions = |name: &str| -> Vec<bool> {
            let (_, held) = others.iter().find(|(role, _)| role == name).unwrap();
            [
                "gitops_manage",
                "ssh_keys_create",
                "ssh_keys_edit",
                "ssh_keys_delete",
            ]
            .iter()
            .map(|column| held.iter().find(|(c, _)| c == column).unwrap().1)
            .collect()
        };
        assert_eq!(new_permissions("config"), [true; 4]);
        assert_eq!(new_permissions("plain"), [false; 4]);
        // The fork's target key endpoints now need the SSH key permissions:
        // a role that could use them before still can
        assert_eq!(new_permissions("target keys"), [true; 4]);
    }
}
