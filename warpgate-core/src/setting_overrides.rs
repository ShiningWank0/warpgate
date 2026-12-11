//! The value in force of each configuration-file setting that an
//! administrator can also save in the admin interface
//! (`warpgate_common::setting_overrides`): the saved value when there is
//! one, the file's otherwise. Every reader of these settings goes through
//! here, so a change applies on the reader's next use without a restart.

use sea_orm::{ConnectionTrait, DatabaseConnection, EntityTrait, QuerySelect};
use tokio::sync::Mutex;
use warpgate_common::setting_overrides::SettingOverrides;
use warpgate_common::{AgentsConfig, LogConfig, SshConfig, WarpgateConfig, WarpgateError};
use warpgate_db_entities::Parameters;

use crate::Services;

/// The saved values. An unreadable row is an error, not "nothing saved":
/// falling back to the file could, for example, delete logs an
/// administrator chose to keep longer.
pub async fn load<C: ConnectionTrait>(db: &C) -> Result<SettingOverrides, WarpgateError> {
    saved(&parameters(Parameters::Entity::find(), db).await?)
}

/// The parameters row, locked until the write transaction `txn` ends:
/// `SELECT … FOR UPDATE` on PostgreSQL and MySQL. SQLite has no row locks
/// and no lock clause is sent; `begin_write` (`BEGIN IMMEDIATE`) already
/// holds its write lock.
///
/// The save of the settings and a ticket request's approval both take this
/// lock first in their transaction, so one waits for the other's commit: a
/// shorter audit log retention either sees the approval's grant or applies
/// to it. Take it before any other lock, so that it is never part of a
/// lock cycle.
pub async fn parameters_for_update<C: ConnectionTrait>(
    txn: &C,
) -> Result<Parameters::Model, WarpgateError> {
    parameters(for_update(), txn).await
}

fn for_update() -> sea_orm::Select<Parameters::Entity> {
    Parameters::Entity::find().lock_exclusive()
}

async fn parameters<C: ConnectionTrait>(
    query: sea_orm::Select<Parameters::Entity>,
    db: &C,
) -> Result<Parameters::Model, WarpgateError> {
    query
        .one(db)
        .await?
        .ok_or_else(|| WarpgateError::InconsistentState("the parameters row is missing".into()))
}

/// The values saved in the parameters row
pub fn saved(parameters: &Parameters::Model) -> Result<SettingOverrides, WarpgateError> {
    parameters
        .setting_overrides()
        .map_err(|e| WarpgateError::InconsistentState(format!("saved settings: {e}")))
}

/// `ssh.session_open_timeout`, `ssh.session_max_age` and
/// `ssh.shell_command_detection` in force; the rest as in the file
pub async fn ssh(services: &Services) -> Result<SshConfig, WarpgateError> {
    ssh_from(&services.config, &services.db).await
}

/// `log.retention` and `log.audit_retention` in force; the rest as in the
/// file
pub async fn log(services: &Services) -> Result<LogConfig, WarpgateError> {
    log_from(&services.config, &services.db).await
}

/// `agents.credential_max_lifetime` and `agents.reports.*` in force; the
/// rest as in the file
pub async fn agents(services: &Services) -> Result<AgentsConfig, WarpgateError> {
    agents_from(&services.config, &services.db).await
}

async fn ssh_from(
    config: &Mutex<WarpgateConfig>,
    db: &DatabaseConnection,
) -> Result<SshConfig, WarpgateError> {
    let mut ssh = config.lock().await.store.ssh.clone();
    load(db).await?.apply_ssh(&mut ssh);
    Ok(ssh)
}

pub(crate) async fn log_from(
    config: &Mutex<WarpgateConfig>,
    db: &DatabaseConnection,
) -> Result<LogConfig, WarpgateError> {
    let file = config.lock().await.store.log.clone();
    log_over(file, db).await
}

/// The values saved in `db` applied over `file` (the configuration file's
/// `log` section)
pub(crate) async fn log_over<C: ConnectionTrait>(
    file: LogConfig,
    db: &C,
) -> Result<LogConfig, WarpgateError> {
    Ok(log_with(file, &load(db).await?))
}

/// The same with the parameters row locked ([`parameters_for_update`]), for
/// a write transaction. Read the file part before the transaction begins,
/// so that the configuration mutex is never awaited inside it
pub(crate) async fn log_over_for_update<C: ConnectionTrait>(
    file: LogConfig,
    txn: &C,
) -> Result<LogConfig, WarpgateError> {
    Ok(log_with(file, &saved(&parameters_for_update(txn).await?)?))
}

const fn log_with(mut file: LogConfig, saved: &SettingOverrides) -> LogConfig {
    saved.apply_log(&mut file);
    file
}

async fn agents_from(
    config: &Mutex<WarpgateConfig>,
    db: &DatabaseConnection,
) -> Result<AgentsConfig, WarpgateError> {
    let mut agents = config.lock().await.store.agents.clone();
    load(db).await?.apply_agents(&mut agents);
    Ok(agents)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::time::Duration;

    use sea_orm::sea_query::Expr;
    use serde_json::json;
    use warpgate_common::WarpgateConfigStore;
    use warpgate_common::setting_overrides::Setting;

    use super::*;
    use crate::resources::tests::db;

    async fn save(db: &DatabaseConnection, stored: &str) {
        Parameters::Entity::update_many()
            .col_expr(Parameters::Column::SettingOverrides, Expr::value(stored))
            .exec(db)
            .await
            .unwrap();
    }

    fn file() -> Mutex<WarpgateConfig> {
        let mut store = WarpgateConfigStore::default();
        store.ssh.session_max_age = Some(Duration::from_secs(3600));
        store.log.retention = Duration::from_secs(10 * 86400);
        store.agents.reports.max_per_agent = 50;
        Mutex::new(WarpgateConfig { store })
    }

    /// A migrated database has nothing saved: every reader sees the file
    #[tokio::test]
    async fn readers_see_the_file_until_a_value_is_saved() {
        let db = db().await;
        let config = file();
        assert_eq!(load(&db).await.unwrap(), SettingOverrides::default());
        let ssh = ssh_from(&config, &db).await.unwrap();
        assert_eq!(ssh.session_max_age, Some(Duration::from_secs(3600)));
        assert!(!ssh.shell_command_detection);
        let log = log_from(&config, &db).await.unwrap();
        assert_eq!(log.retention, Duration::from_secs(10 * 86400));
        let agents = agents_from(&config, &db).await.unwrap();
        assert_eq!(agents.reports.max_per_agent, 50);
        assert_eq!(agents.credential_max_lifetime, None);
    }

    /// What is saved in the parameters row is what every reader sees next,
    /// without a restart; removing it brings the file back
    #[tokio::test]
    async fn readers_see_saved_values_on_their_next_use() {
        let db = db().await;
        let config = file();
        let mut saved = SettingOverrides::default();
        for (setting, value) in [
            (Setting::SshSessionMaxAge, json!(null)),
            (Setting::SshSessionOpenTimeout, json!("2m")),
            (Setting::SshShellCommandDetection, json!(true)),
            (Setting::LogRetention, json!("2d")),
            (Setting::LogAuditRetention, json!("30d")),
            (Setting::AgentCredentialMaxLifetime, json!("1d")),
            (Setting::AgentReportRetention, json!("5d")),
            (Setting::AgentReportMaxPerAgent, json!(3)),
        ] {
            saved.set(setting, &value).unwrap();
        }
        save(&db, &serde_json::to_string(&saved).unwrap()).await;

        let ssh = ssh_from(&config, &db).await.unwrap();
        assert_eq!(ssh.session_max_age, None);
        assert_eq!(ssh.session_open_timeout, Some(Duration::from_secs(120)));
        assert!(ssh.shell_command_detection);
        let log = log_from(&config, &db).await.unwrap();
        assert_eq!(log.retention, Duration::from_secs(2 * 86400));
        assert_eq!(log.audit_retention, Duration::from_secs(30 * 86400));
        let agents = agents_from(&config, &db).await.unwrap();
        assert_eq!(
            agents.credential_max_lifetime,
            Some(Duration::from_secs(86400))
        );
        assert_eq!(agents.reports.retention, Duration::from_secs(5 * 86400));
        assert_eq!(agents.reports.max_per_agent, 3);

        save(&db, "{}").await;
        let ssh = ssh_from(&config, &db).await.unwrap();
        assert_eq!(ssh.session_max_age, Some(Duration::from_secs(3600)));
        let agents = agents_from(&config, &db).await.unwrap();
        assert_eq!(agents.reports.max_per_agent, 50);
    }

    /// An unreadable row stops the reader rather than falling back to the
    /// file
    #[tokio::test]
    async fn an_unreadable_row_is_an_error() {
        let db = db().await;
        let config = file();
        save(&db, "not json").await;
        assert!(log_from(&config, &db).await.is_err());
        assert!(ssh_from(&config, &db).await.is_err());
        assert!(agents_from(&config, &db).await.is_err());
    }

    /// The lock clause on each backend: `FOR UPDATE` where rows can be
    /// locked, nothing on SQLite (which would reject it)
    #[test]
    fn the_parameters_row_is_locked_for_update() {
        use sea_orm::{DbBackend, QueryTrait};
        for (backend, ends_with) in [
            (DbBackend::Postgres, Some(" FOR UPDATE")),
            (DbBackend::MySql, Some(" FOR UPDATE")),
            (DbBackend::Sqlite, None),
        ] {
            let sql = for_update().build(backend).to_string();
            match ends_with {
                Some(clause) => assert!(sql.ends_with(clause), "{backend:?}: {sql}"),
                None => assert!(!sql.contains("FOR "), "{backend:?}: {sql}"),
            }
            assert!(sql.starts_with("SELECT "), "{backend:?}: {sql}");
        }
    }

    /// The locked read works on SQLite inside `begin_write`
    #[tokio::test]
    async fn the_locked_read_runs_on_sqlite() {
        let db = db().await;
        let txn = warpgate_db_entities::begin_write(&db).await.unwrap();
        let row = parameters_for_update(&txn).await.unwrap();
        assert_eq!(saved(&row).unwrap(), SettingOverrides::default());
        let log = log_over_for_update(LogConfig::default(), &txn)
            .await
            .unwrap();
        assert_eq!(log.audit_retention, LogConfig::default().audit_retention);
        txn.commit().await.unwrap();
    }
}
