//! The value in force of each configuration-file setting that an
//! administrator can also save in the admin interface
//! (`warpgate_common::setting_overrides`): the saved value when there is
//! one, the file's otherwise. Every reader of these settings goes through
//! here, so a change applies on the reader's next use without a restart.

use sea_orm::{ConnectionTrait, DatabaseConnection, EntityTrait};
use tokio::sync::Mutex;
use warpgate_common::setting_overrides::SettingOverrides;
use warpgate_common::{AgentsConfig, LogConfig, SshConfig, WarpgateConfig, WarpgateError};
use warpgate_db_entities::Parameters;

use crate::Services;

/// The saved values. An unreadable row is an error, not "nothing saved":
/// falling back to the file could, for example, delete logs an
/// administrator chose to keep longer.
pub async fn load<C: ConnectionTrait>(db: &C) -> Result<SettingOverrides, WarpgateError> {
    let parameters = Parameters::Entity::find()
        .one(db)
        .await?
        .ok_or_else(|| WarpgateError::InconsistentState("the parameters row is missing".into()))?;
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
/// `log` section). For a write transaction: read the file part before it
/// begins, so that the configuration mutex is never awaited inside it
pub(crate) async fn log_over<C: ConnectionTrait>(
    mut file: LogConfig,
    db: &C,
) -> Result<LogConfig, WarpgateError> {
    load(db).await?.apply_log(&mut file);
    Ok(file)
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
}
