use std::sync::Arc;

use anyhow::{Context, Result};
use notify::{RecursiveMode, Watcher, recommended_watcher};
use tokio::sync::{Mutex, mpsc, watch};
use tracing::{error, info};
use warpgate_common::helpers::fs::secure_file;
use warpgate_common::{
    GlobalParams, WarpgateConfig, WarpgateConfigStore, clear_config_warnings, emit_config_warning,
};
use warpgate_core::background_tasks::End;

pub fn load_config(params: &GlobalParams, secure: bool) -> Result<WarpgateConfig> {
    clear_config_warnings();

    let text = std::fs::read_to_string(params.config_path()).context("Could not load config")?;
    let mut store: yaml_serde::Value =
        match yaml_serde::from_str(&text).context("Could not parse YAML")? {
            // An empty file loads as an empty config, not as null.
            yaml_serde::Value::Null => yaml_serde::Value::Mapping(yaml_serde::Mapping::default()),
            value => value,
        };

    if secure && params.should_secure_files() {
        secure_file(params.config_path()).context("Could not secure config")?;
    }

    check_and_migrate_config(&mut store);

    // Deserialize via serde_ignored so that unknown / misplaced keys are
    // surfaced instead of silently dropped. Warpgate's config structs do not
    // use `deny_unknown_fields`, so a typo'd or wrongly-nested key (e.g.
    // `role_mappings` placed on the sso_providers entry instead of under
    // `provider`, or `log.retention_days` instead of `log.retention`) would
    // otherwise parse green and have no effect — and `warpgate check` could not
    // catch it. We keep loading (non-breaking) but warn with the full path of
    // each ignored key.
    let (store, ignored_keys) =
        deserialize_store_collecting_ignored(store).context("Could not load config")?;
    for path in ignored_keys {
        emit_config_warning(format!(
            "Ignoring unknown config key `{path}` — likely a typo or a misplaced key; it has NO effect"
        ));
    }

    let config = WarpgateConfig { store };

    info!("Using config: {:?}", params.config_path());
    config.validate();
    Ok(config)
}

/// Deserialize the merged config value into the typed store, collecting the
/// dotted paths of any keys Warpgate does not recognise. Because the config
/// structs have no `deny_unknown_fields`, such keys are otherwise silently
/// dropped; we record them so the caller can warn instead.
fn deserialize_store_collecting_ignored(
    value: yaml_serde::Value,
) -> Result<(WarpgateConfigStore, Vec<String>), yaml_serde::Error> {
    use serde::de::IntoDeserializer;
    let mut ignored = vec![];
    let store = serde_ignored::deserialize(
        IntoDeserializer::<yaml_serde::Error>::into_deserializer(value),
        |path| ignored.push(path.to_string()),
    )?;
    Ok((store, ignored))
}

fn check_and_migrate_config(store: &mut yaml_serde::Value) {
    use yaml_serde::Value;
    if let Some(map) = store.as_mapping_mut() {
        if let Some(web_admin) = map.remove(Value::String("web_admin".into())) {
            emit_config_warning(
                "The `web_admin` config section is deprecated. Rename it to `http`.".to_owned(),
            );
            map.insert(Value::String("http".into()), web_admin);
        }

        if let Some(Value::Sequence(users)) = map.get_mut(Value::String("users".into())) {
            for user in users {
                if let Value::Mapping(user) = user
                    && let Some(new_require) = match user.get(Value::String("require".into())) {
                        Some(Value::Sequence(old_requires)) => Some(Value::Mapping(
                            vec![
                                (
                                    Value::String("ssh".into()),
                                    Value::Sequence(old_requires.clone()),
                                ),
                                (
                                    Value::String("http".into()),
                                    Value::Sequence(old_requires.clone()),
                                ),
                            ]
                            .into_iter()
                            .collect(),
                        )),
                        x => x.cloned(),
                    }
                {
                    user.insert(Value::String("require".into()), new_require);
                }
            }
        }

        // `ssh.keepalive_interval` used to be read as a raw `Duration`, so old
        // configs carry the `{secs, nanos}` shape where a humantime string is
        // now expected.
        if let Some(Value::Mapping(ssh)) = map.get_mut(Value::String("ssh".into())) {
            let key = Value::String("keepalive_interval".into());
            if let Some(Value::Mapping(legacy)) = ssh.get(&key) {
                let duration = std::time::Duration::new(
                    legacy.get("secs").and_then(Value::as_u64).unwrap_or(0),
                    legacy
                        .get("nanos")
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                        .unwrap_or(0),
                );
                let humantime = humantime::format_duration(duration).to_string();
                emit_config_warning(format!(
                    "Deprecated duration format for `ssh.keepalive_interval` — replace it with `{humantime}`"
                ));
                ssh.insert(key, Value::String(humantime));
            }
        }

        if store.get("recordings").is_some() {
            emit_config_warning(
                "The `recordings` config section is deprecated. Its values have been imported into the database, you can remove this section from the file.".to_owned()
            );
        }
    }
}

type ConfigEvents = mpsc::Receiver<notify::Result<notify::Event>>;

/// Starts watching the config file. Its events arrive on the returned
/// receiver while the returned watcher is kept.
fn watch_file(params: &GlobalParams) -> Result<(notify::RecommendedWatcher, ConfigEvents)> {
    let (tx, rx) = mpsc::channel(16);
    let mut watcher = recommended_watcher(move |res| {
        let _ = tx.blocking_send(res);
    })?;
    watcher.watch(params.config_path().as_ref(), RecursiveMode::NonRecursive)?;
    Ok((watcher, rx))
}

/// Watch the config file and push each successfully reloaded [`WarpgateConfig`]
/// onto a [`watch`] channel. The `config` mutex remains the canonical store that
/// existing readers lock; the returned receiver is the change stream that drives
/// realtime consumers such as the port-listener supervisors.
///
/// Fails when the file cannot be watched at startup. If the watch stops
/// later, that is recorded as a stopped background task, and an
/// administrator starts it again.
pub async fn watch_config(
    params: &GlobalParams,
    config: Arc<Mutex<WarpgateConfig>>,
) -> Result<watch::Receiver<WarpgateConfig>> {
    let params = params.clone();

    // The first run uses the watch started here, so a file that cannot be
    // watched still fails startup; a run started again watches anew
    let first = std::sync::Mutex::new(Some(watch_file(&params)?));

    let (tx2, rx2) = watch::channel(config.lock().await.clone());
    let tx2 = Arc::new(tx2);
    tokio::spawn(async move {
        warpgate_core::background_tasks::keep(
            warpgate_core::background_tasks::CONFIG_WATCH,
            "config file watch",
            || {
                let first = first.lock().ok().and_then(|mut first| first.take());
                let params = params.clone();
                let config = config.clone();
                let tx2 = tx2.clone();
                async move { follow_config(first, params, config, tx2).await }
            },
        )
        .await;
    });

    Ok(rx2)
}

async fn follow_config(
    first: Option<(notify::RecommendedWatcher, ConfigEvents)>,
    params: GlobalParams,
    config: Arc<Mutex<WarpgateConfig>>,
    tx2: Arc<watch::Sender<WarpgateConfig>>,
) -> End {
    let (watcher, mut rx) = match first {
        Some(first) => first,
        None => match watch_file(&params) {
            Ok(started) => started,
            Err(error) => return End::Failed(format!("could not watch the config file: {error}")),
        },
    };
    let _watcher = watcher; // avoid dropping the watcher
    loop {
        // Block until a modify event, then debounce: editors emit several
        // events per save, so wait for 500ms of quiet before reloading once.
        match rx.recv().await {
            Some(Ok(event)) if event.kind.is_modify() => {}
            Some(Ok(_)) => continue,
            Some(Err(error)) => {
                error!(?error, "Failed to watch config");
                continue;
            }
            None => {
                error!("Config watch failed");
                return End::Failed(WATCH_ENDED.into());
            }
        }
        while let Ok(pending) =
            tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await
        {
            match pending {
                Some(Err(error)) => error!(?error, "Failed to watch config"),
                None => return End::Failed(WATCH_ENDED.into()),
                Some(Ok(_)) => {} // more activity, keep debouncing
            }
        }

        match load_config(&params, true) {
            Ok(new_config) => {
                *(config.lock().await) = new_config.clone();
                let _ = tx2.send(new_config);
                info!("Reloaded config");
            }
            Err(error) => error!(?error, "Failed to reload config"),
        }
    }
}

const WATCH_ENDED: &str = "the config file watch ended";

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn parse(yaml: &str) -> (WarpgateConfigStore, Vec<String>) {
        let value: yaml_serde::Value = yaml_serde::from_str(yaml).unwrap();
        deserialize_store_collecting_ignored(value).unwrap()
    }

    #[test]
    fn migrates_legacy_keepalive_interval() {
        let mut value: yaml_serde::Value = yaml_serde::from_str(
            "ssh:\n  keepalive_interval:\n    secs: 90\n    nanos: 0\n  inactivity_timeout: 5m\n",
        )
        .unwrap();
        check_and_migrate_config(&mut value);

        let (store, ignored) = deserialize_store_collecting_ignored(value).unwrap();
        assert!(ignored.is_empty(), "unexpected ignored keys: {ignored:?}");
        assert_eq!(store.ssh.keepalive_interval, Some(Duration::from_secs(90)));
        assert_eq!(store.ssh.inactivity_timeout, Duration::from_secs(300));
    }

    #[test]
    fn keeps_humantime_keepalive_interval() {
        let mut value: yaml_serde::Value =
            yaml_serde::from_str("ssh:\n  keepalive_interval: 1m\n").unwrap();
        check_and_migrate_config(&mut value);

        let (store, _) = deserialize_store_collecting_ignored(value).unwrap();
        assert_eq!(store.ssh.keepalive_interval, Some(Duration::from_secs(60)));
    }

    #[test]
    fn known_keys_produce_no_ignored_paths() {
        let (_store, ignored) =
            parse("external_host: bastion.example\nhttp:\n  listen: \"0.0.0.0:8888\"\n");
        assert!(ignored.is_empty(), "unexpected ignored keys: {ignored:?}");
    }

    #[test]
    fn reports_unknown_top_level_key() {
        let (_store, ignored) = parse("external_host: x\nbogus_key: 1\n");
        assert_eq!(ignored, vec!["bogus_key".to_string()]);
    }

    #[test]
    fn a_config_with_the_removed_agents_auto_approve_still_loads() {
        // `agents.auto_approve` was a setting no code read; it was removed.
        // A file that still has it loads, keeps its other agent settings,
        // and only gets the warning for an unknown key.
        let mut value: yaml_serde::Value = yaml_serde::from_str(
            "agents:\n  auto_approve: true\n  reports:\n    max_per_agent: 5\n",
        )
        .unwrap();
        check_and_migrate_config(&mut value);

        let (store, ignored) = deserialize_store_collecting_ignored(value).unwrap();
        assert_eq!(ignored, vec!["agents.auto_approve".to_string()]);
        assert_eq!(store.agents.reports.max_per_agent, 5);
    }

    #[test]
    fn reports_misplaced_nested_key_with_full_path() {
        // role_mappings belongs UNDER `provider:`, not on the sso_providers entry.
        // Misplaced here it is silently ignored, so SSO users get no roles.
        let yaml = "
sso_providers:
  - name: keycloak
    provider:
      type: custom
      client_id: warpgate
      client_secret: secret
      issuer_url: https://id.example/realms/x
      scopes: [openid]
    role_mappings:
      admins: warpgate:admin
";
        let (_store, ignored) = parse(yaml);
        assert!(
            ignored.iter().any(|p| p.contains("role_mappings")),
            "expected the misplaced role_mappings to be reported, got {ignored:?}"
        );
    }
}
