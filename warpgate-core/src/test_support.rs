//! For tests in other crates (feature `test-support`): [`Services`] on an
//! in-memory SQLite database, and users to log in as.
//!
//! The store records approval requests as in production. Nothing here starts
//! the background tasks.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use argon2::Argon2;
use argon2::password_hash::PasswordHasher;
use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, Database};
use tokio::sync::Mutex;
use uuid::Uuid;
use warpgate_common::{GlobalParams, UserId, WarpgateConfig, WarpgateConfigStore};
use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
use warpgate_db_entities::{Parameters, PasswordCredential, User};
use warpgate_db_migrations::migrate_database;

use crate::auth_state_store::ApprovalRequestSink;
use crate::cluster::Cluster;
use crate::login_protection::LoginProtectionService;
use crate::rate_limiting::RateLimiterRegistry;
use crate::recordings::SessionRecordings;
use crate::{
    AuthStateStore, CachedParameter, DatabaseConfigProvider, SecretBackendRegistry, Services, State,
};

pub async fn sqlite_services() -> Result<Services> {
    set_config_migration_values(ConfigMigrationValues::default());
    let db = Database::connect("sqlite::memory:").await?;
    migrate_database(&db).await?;
    let params = GlobalParams::new(PathBuf::from("/warpgate.yaml"), false)?;
    let rate_limiter_registry = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
    let cluster = Arc::new(Cluster::new(db.clone(), 0).await?);
    let post_quantum_policy = Arc::new(CachedParameter::new(db.clone(), |db| {
        Box::pin(Parameters::Entity::post_quantum_policy(db))
    }));
    Ok(Services {
        db: db.clone(),
        recordings: Arc::new(SessionRecordings::new(db.clone(), &params, cluster.node_id)),
        config: Arc::new(Mutex::new(WarpgateConfig {
            store: WarpgateConfigStore::default(),
        })),
        state: State::new(
            &db,
            &rate_limiter_registry,
            cluster.node_id,
            post_quantum_policy.clone(),
        ),
        auth_state_store: Arc::new(Mutex::new(AuthStateStore::new(ApprovalRequestSink {
            db: db.clone(),
            cluster: cluster.clone(),
        }))),
        cluster,
        rate_limiter_registry,
        config_provider: Arc::new(
            DatabaseConfigProvider::new(&db, post_quantum_policy.clone()).into(),
        ),
        admin_token: Arc::new(None),
        login_protection: Arc::new(LoginProtectionService::new(db.clone()).await?),
        global_params: Arc::new(params),
        listener_status: Arc::default(),
        secret_backends: Arc::new(SecretBackendRegistry::new(db.clone())),
        post_quantum_policy,
    })
}

/// Adds a user with a new random password (hashed with small parameters, so
/// checking it takes no noticeable time) and the given credential policy, e.g.
/// `json!({"rdp": ["password", "otp"]})`. Returns the user's id and password.
pub async fn user_with_password(
    services: &Services,
    username: &str,
    policy: serde_json::Value,
) -> Result<(UserId, String)> {
    let password = Uuid::new_v4().to_string();
    let user = User::ActiveModel {
        id: Set(UserId(Uuid::new_v4())),
        username: Set(username.to_owned()),
        description: Set(String::new()),
        credential_policy: Set(policy),
        ..Default::default()
    }
    .insert(&services.db)
    .await?;

    let hasher = Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(1000, 1, 1, None).map_err(|e| anyhow::anyhow!(e))?,
    );
    let hash = hasher
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!(e))?
        .to_string();
    PasswordCredential::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(user.id),
        argon_hash: Set(hash),
    }
    .insert(&services.db)
    .await?;
    Ok((user.id, password))
}
