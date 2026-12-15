//! The registry of secret values to mask, and the decision whether a
//! session's output is masked.
//!
//! The values are kept in `masked_secret_values` (one to five for each
//! secret in `masked_secrets`), stored like other credentials
//! (`StoredSecret`, encrypted at rest when `WARPGATE_ENCRYPTION_KEY` is set).
//! Each node keeps the patterns built from them in memory ([`current`]). It
//! loads them at start, again right after a change made through its admin
//! API, and every [`RELOAD_INTERVAL`] to pick up changes made on other
//! nodes.
//!
//! The matcher itself is `warpgate_common::secret_mask`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use sea_orm::{ConnectionTrait, EntityTrait, QueryOrder, QuerySelect};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tracing::{error, warn};
use uuid::Uuid;
use warpgate_common::secret_mask::{Masker, Patterns, Replacement, patterns_of};
use warpgate_common::{Secret, StoredSecret, TargetId, UserId, WarpgateError};
use warpgate_db_entities::{MaskedSecret, MaskedSecretValue};

/// How often each node reads the registry again, to pick up changes made on
/// other nodes
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(10);

/// The patterns in force, and a number that changes whenever they do
pub struct Snapshot {
    pub generation: u64,
    pub patterns: Patterns,
}

struct Registry {
    snapshot: RwLock<Arc<Snapshot>>,
    generation: AtomicU64,
    /// The rows the snapshot was built from: each secret (id, last change),
    /// then each value (id, creation)
    built_from: Mutex<Option<Vec<(Uuid, OffsetDateTime)>>>,
}

fn registry() -> &'static Registry {
    static REGISTRY: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| Registry {
        snapshot: RwLock::new(Arc::new(Snapshot {
            generation: 0,
            patterns: Patterns::default(),
        })),
        generation: AtomicU64::new(0),
        built_from: Mutex::new(None),
    })
}

/// The patterns in force
pub fn current() -> Arc<Snapshot> {
    registry()
        .snapshot
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// The generation of the patterns in force; cheaper than [`current`] for a
/// check on every chunk of output
pub fn generation() -> u64 {
    registry().generation.load(Ordering::Acquire)
}

fn install(patterns: Patterns) {
    let registry = registry();
    let mut slot = registry
        .snapshot
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let generation = slot.generation + 1;
    *slot = Arc::new(Snapshot {
        generation,
        patterns,
    });
    registry.generation.store(generation, Ordering::Release);
}

/// `text` with every registered value masked. For log lines and audit
/// fields: always applied, whatever the session's roles say.
pub fn mask_str(text: &str) -> Cow<'_, str> {
    let snapshot = current();
    if snapshot.patterns.is_empty() {
        return text.into();
    }
    match snapshot.patterns.mask_str(text) {
        Cow::Borrowed(_) => text.into(),
        Cow::Owned(masked) => masked.into(),
    }
}

/// [`mask_str`] for an owned string
pub fn mask_string(text: String) -> String {
    match mask_str(&text) {
        Cow::Borrowed(_) => text,
        Cow::Owned(masked) => masked,
    }
}

/// [`mask_str`] for bytes
pub fn mask_bytes(bytes: &[u8]) -> Cow<'_, [u8]> {
    let snapshot = current();
    match snapshot.patterns.mask(bytes) {
        Cow::Borrowed(_) => bytes.into(),
        Cow::Owned(masked) => masked.into(),
    }
}

/// [`mask_bytes`] for the start of a longer stream whose rest is cut off:
/// what may be the start of a value at its end is left out
/// ([`Patterns::mask_start`])
pub fn mask_start_bytes(bytes: &[u8]) -> Vec<u8> {
    current().patterns.mask_start(bytes)
}

/// The masking state of one stream (one direction of one channel). It
/// follows the registry: when the patterns change, what it holds is matched
/// again against the new ones.
pub struct StreamMask {
    masker: Masker,
    snapshot: Arc<Snapshot>,
}

impl Default for StreamMask {
    fn default() -> Self {
        Self {
            masker: Masker::new(),
            snapshot: current(),
        }
    }
}

impl StreamMask {
    fn follow_registry(&mut self, out: &mut Vec<u8>) {
        if generation() != self.snapshot.generation {
            let snapshot = current();
            self.masker
                .rebase(&self.snapshot.patterns, &snapshot.patterns, out);
            self.snapshot = snapshot;
        }
    }

    /// What can be released of `data` (and of what was held before it)
    pub fn push(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        self.follow_registry(&mut out);
        self.masker.push(&self.snapshot.patterns, data, &mut out);
        out
    }

    /// The end of the stream: what is still held
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = vec![];
        self.follow_registry(&mut out);
        self.masker.finish(&self.snapshot.patterns, &mut out);
        out
    }
}

/// Reads the registry again and puts it in force if it changed. A value
/// that cannot be decrypted (a missing key) is left out, and named in the
/// log; the rest stay in force.
///
/// Every value of a secret is replaced by its replacement text, or by the
/// secret's name in capitals in square brackets when it has none. A
/// replacement text that fails the check of the admin API is not used, and
/// neither is a name whose text would contain a registered value: the value
/// is still masked, as `[MASKED]`.
pub async fn reload<C: ConnectionTrait>(db: &C) -> Result<(), WarpgateError> {
    let registry = registry();
    let mut built_from = registry.built_from.lock().await;
    let mut rows: Vec<(Uuid, OffsetDateTime)> = MaskedSecret::Entity::find()
        .select_only()
        .column(MaskedSecret::Column::Id)
        .column(MaskedSecret::Column::Updated)
        .order_by_asc(MaskedSecret::Column::Id)
        .into_tuple()
        .all(db)
        .await?;
    rows.extend(
        MaskedSecretValue::Entity::find()
            .select_only()
            .column(MaskedSecretValue::Column::Id)
            .column(MaskedSecretValue::Column::Created)
            .order_by_asc(MaskedSecretValue::Column::Id)
            .into_tuple::<(Uuid, OffsetDateTime)>()
            .all(db)
            .await?,
    );
    if built_from.as_ref() == Some(&rows) {
        return Ok(());
    }

    let secrets: HashMap<Uuid, MaskedSecret::Model> = MaskedSecret::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .map(|secret| (secret.id, secret))
        .collect();
    let stored = MaskedSecretValue::Entity::find()
        .order_by_asc(MaskedSecretValue::Column::Id)
        .all(db)
        .await?;
    let mut values = vec![];
    for row in &stored {
        let Some(secret) = secrets.get(&row.secret_id) else {
            continue;
        };
        let Ok(value) = StoredSecret::new(Secret::new(row.value.clone())).reveal() else {
            error!(
                name = %secret.name,
                "A value of a masked secret could not be decrypted and is not masked"
            );
            continue;
        };
        values.push((secret, patterns_of(value.expose_secret().as_bytes())));
    }
    // Every registered value, to keep them out of the texts made from names
    let all = Patterns::new(
        values
            .iter()
            .flat_map(|(_, patterns)| patterns.iter().map(Vec::as_slice)),
    );
    // Each secret's text, decided once for all its values
    let mut replacements: HashMap<Uuid, Option<String>> = HashMap::new();
    let mut patterns: Vec<(&[u8], Option<String>)> = vec![];
    for (secret, of_value) in &values {
        let replacement = replacements
            .entry(secret.id)
            .or_insert_with(|| {
                match Replacement::of(&secret.name, secret.replacement.as_deref()) {
                    Replacement::Set(text) => Some(text),
                    Replacement::Name(text) if all.mask(text.as_bytes()) == text.as_bytes() => {
                        Some(text)
                    }
                    Replacement::Name(_) => {
                        error!(
                            name = %secret.name,
                            "A masked secret's name holds a registered value; it is masked as [MASKED]"
                        );
                        None
                    }
                    Replacement::Marker => {
                        error!(
                            name = %secret.name,
                            "A masked secret's replacement text or name cannot be used; it is masked as [MASKED]"
                        );
                        None
                    }
                }
            })
            .clone();
        patterns.extend(
            of_value
                .iter()
                .map(|pattern| (pattern.as_slice(), replacement.clone())),
        );
    }
    install(Patterns::with_replacements(patterns.iter().map(
        |(pattern, replacement)| (*pattern, replacement.as_deref().map(str::as_bytes)),
    )));
    *built_from = Some(rows);
    Ok(())
}

/// How many stored values of existing secrets cannot be decrypted (a key
/// that is not in force): [`reload`] leaves them out, so they are not
/// masked. Neither a value nor a secret's name is returned or logged here.
pub async fn undecryptable_values<C: ConnectionTrait>(db: &C) -> Result<u64, WarpgateError> {
    let secrets: std::collections::HashSet<Uuid> = MaskedSecret::Entity::find()
        .select_only()
        .column(MaskedSecret::Column::Id)
        .into_tuple()
        .all(db)
        .await?
        .into_iter()
        .collect();
    let stored: Vec<(Uuid, String)> = MaskedSecretValue::Entity::find()
        .select_only()
        .column(MaskedSecretValue::Column::SecretId)
        .column(MaskedSecretValue::Column::Value)
        .into_tuple()
        .all(db)
        .await?;
    Ok(stored
        .into_iter()
        .filter(|(secret_id, _)| secrets.contains(secret_id))
        .filter(|(_, value)| {
            StoredSecret::new(Secret::new(value.clone()))
                .reveal()
                .is_err()
        })
        .count() as u64)
}

/// Reloads the registry every [`RELOAD_INTERVAL`]
pub fn spawn_reloader(db: sea_orm::DatabaseConnection) {
    tokio::spawn(async move {
        crate::background_tasks::keep(
            crate::background_tasks::MASKING_RELOAD,
            "masked secrets reload",
            || {
                let db = db.clone();
                async move {
                    let mut interval = tokio::time::interval(RELOAD_INTERVAL);
                    loop {
                        interval.tick().await;
                        if let Err(error) = reload(&db).await {
                            warn!("Failed to reload the masked secrets: {error}");
                        }
                    }
                }
            },
        )
        .await;
    });
}

/// Whether the output of `user`'s session on `target` is masked on its way
/// to the client. The one place that decides it: masked unless the user's
/// effective access to the target turns masking off (a role with
/// `secrets_unmasked`). Masked when the access cannot be read.
///
/// Recordings, logs and audit fields are masked whatever this says.
pub async fn output_masked<C: ConnectionTrait>(
    db: &C,
    user_id: Option<UserId>,
    target_id: TargetId,
) -> bool {
    let Some(user_id) = user_id else {
        return true;
    };
    match crate::command_access::effective_access(db, user_id, target_id).await {
        Ok(Some(access)) => access.secrets_masked,
        Ok(None) => true,
        Err(error) => {
            warn!("Could not read the access that decides masking; masking: {error}");
            true
        }
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database, DatabaseConnection};
    use warpgate_common::RoleId;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::{Role, Target, TargetRoleAssignment, User, UserRoleAssignment};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    const VALUE: &str = "registry-test-value-0123";
    const OTHER: &str = "registry-other-value-4567";

    async fn db() -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        db
    }

    async fn register(db: &DatabaseConnection, name: &str, value: &str) -> MaskedSecret::Model {
        register_as(db, name, value, None).await
    }

    async fn register_as(
        db: &DatabaseConnection,
        name: &str,
        value: &str,
        replacement: Option<&str>,
    ) -> MaskedSecret::Model {
        let now = OffsetDateTime::now_utc();
        let secret = MaskedSecret::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(name.into()),
            replacement: Set(replacement.map(Into::into)),
            created: Set(now),
            updated: Set(now),
        }
        .insert(db)
        .await
        .unwrap();
        add_value(db, &secret, value).await;
        secret
    }

    /// Stores another value of `secret`, encrypted
    async fn add_value(db: &DatabaseConnection, secret: &MaskedSecret::Model, value: &str) {
        add_stored(
            db,
            secret,
            StoredSecret::encrypted(value.into())
                .unwrap()
                .stored_value()
                .to_string(),
        )
        .await;
    }

    async fn add_stored(db: &DatabaseConnection, secret: &MaskedSecret::Model, stored: String) {
        MaskedSecretValue::ActiveModel {
            id: Set(Uuid::new_v4()),
            secret_id: Set(secret.id),
            value: Set(stored),
            created: Set(OffsetDateTime::now_utc()),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn user_and_target(db: &DatabaseConnection) -> (UserId, TargetId) {
        let user = UserId(Uuid::new_v4());
        User::ActiveModel {
            id: Set(user),
            username: Set("someone".into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        let target = TargetId(Uuid::new_v4());
        Target::ActiveModel {
            id: Set(target),
            name: Set("db".into()),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::Ssh),
            options: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_requests_role_holders_only: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        (user, target)
    }

    async fn role(db: &DatabaseConnection, user: UserId, target: TargetId, unmasked: bool) {
        let id = RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(id),
            name: Set(format!("role-{id}")),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
            any_command: Set(true),
            secrets_unmasked: Set(unmasked),
            marked_heavy: Set(false),
        }
        .insert(db)
        .await
        .unwrap();
        TargetRoleAssignment::ActiveModel {
            target_id: Set(target),
            role_id: Set(id),
        }
        .insert(db)
        .await
        .unwrap();
        UserRoleAssignment::ActiveModel {
            user_id: Set(user),
            role_id: Set(id),
            granted_at: Set(None),
            expires_at: Set(None),
            revoked_at: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
    }

    /// Values that cannot be decrypted are counted; readable ones are not
    #[tokio::test]
    async fn undecryptable_values_are_counted() {
        let db = db().await;
        assert_eq!(undecryptable_values(&db).await.unwrap(), 0);
        let secret = register(&db, "counted", "counted-value-01").await;
        assert_eq!(undecryptable_values(&db).await.unwrap(), 0);
        add_stored(
            &db,
            &secret,
            "wgenc:v1:abcdef12:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        )
        .await;
        add_stored(
            &db,
            &secret,
            "wgenc:v1:abcdef12:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into(),
        )
        .await;
        assert_eq!(undecryptable_values(&db).await.unwrap(), 2);
        MaskedSecret::Entity::delete_by_id(secret.id)
            .exec(&db)
            .await
            .unwrap();
        assert_eq!(undecryptable_values(&db).await.unwrap(), 0);
    }

    // One test: the registry is global to the process
    #[tokio::test]
    async fn the_registry_follows_the_table_and_streams_follow_the_registry() {
        let db = db().await;
        reload(&db).await.unwrap();
        assert!(current().patterns.is_empty());
        let mut stream = StreamMask::default();
        assert_eq!(stream.push(b"before"), b"before");

        // A value registered while a stream is open is masked from then on
        let row = register(&db, "first", VALUE).await;
        reload(&db).await.unwrap();
        // What the admin interface shows of a stopped background task too
        assert!(
            !crate::background_tasks::shown_text(format!("panicked with {VALUE}")).contains(VALUE)
        );
        let before = generation();
        assert_eq!(
            mask_str(&format!("x {VALUE} y")),
            "x [FIRST] y",
            "log text is masked, by the name when there is no replacement text"
        );
        assert_eq!(
            mask_string(format!("{VALUE}{VALUE}")),
            "[FIRST]",
            "adjacent occurrences make one run"
        );
        let mut out = stream.push(&VALUE.as_bytes()[..10]);
        assert!(out.is_empty(), "a possible start of a value is held");
        out.extend(stream.push(&VALUE.as_bytes()[10..]));
        out.extend(stream.push(b" after"));
        out.extend(stream.finish());
        assert_eq!(out, b"[FIRST] after");

        // Nothing changed: nothing is rebuilt
        reload(&db).await.unwrap();
        assert_eq!(generation(), before);

        // A changed value replaces the old one, also for what a stream holds
        let mut stream = StreamMask::default();
        let mut out = stream.push(&VALUE.as_bytes()[..10]);
        MaskedSecretValue::Entity::delete_many()
            .exec(&db)
            .await
            .unwrap();
        add_value(&db, &row, OTHER).await;
        register(&db, "second", "second-value-89").await;
        reload(&db).await.unwrap();
        assert!(generation() > before);
        out.extend(stream.push(&VALUE.as_bytes()[10..]));
        out.extend(stream.push(OTHER.as_bytes()));
        out.extend(stream.finish());
        assert_eq!(out, format!("{VALUE}[FIRST]").as_bytes());
        assert_eq!(mask_str("second-value-89"), "[SECOND]");

        // A value that cannot be decrypted is left out; the rest stay, also
        // the other values of the same secret
        let broken = register(&db, "broken", "broken-value-01").await;
        add_stored(
            &db,
            &broken,
            "wgenc:v1:abcdef12:AAAAAAAAAAAAAAAAAAAA".into(),
        )
        .await;
        reload(&db).await.unwrap();
        assert_eq!(mask_str(OTHER), "[FIRST]");
        assert_eq!(mask_str("broken-value-01"), "[BROKEN]");

        // Every value of a secret has its text, and a run of them is one
        // run of that text
        add_value(&db, &row, "first-second-value").await;
        reload(&db).await.unwrap();
        assert_eq!(mask_str("a first-second-value b"), "a [FIRST] b");
        assert_eq!(mask_str(&format!("{OTHER}first-second-value")), "[FIRST]");

        // A replacement text; one the check refuses (written to the table
        // directly) is masked as [MASKED]; a run of both is [MASKED]
        register_as(&db, "tagged", "tagged-value-0001", Some("<tag>")).await;
        register_as(&db, "bad", "refused-value-0002", Some("\x1b[2J")).await;
        register_as(&db, "long", "too-long-value-0003", Some(&"x".repeat(33))).await;
        reload(&db).await.unwrap();
        assert_eq!(mask_str("a tagged-value-0001 b"), "a <tag> b");
        assert_eq!(mask_str("tagged-value-0001tagged-value-0001"), "<tag>");
        assert_eq!(mask_str("a refused-value-0002 b"), "a [MASKED] b");
        assert_eq!(mask_str("too-long-value-0003"), "[MASKED]");
        assert_eq!(mask_str("tagged-value-0001refused-value-0002"), "[MASKED]");
        assert_eq!(mask_str("tagged-value-0001second-value-89"), "[MASKED]");
        assert_eq!(mask_str("x second-value-89second-value-89"), "x [SECOND]");

        // A text made from a name that would hold a registered value is not
        // used: [MASKED]
        register(&db, "upper", "HOLD-VAL-12345").await;
        register(&db, "hold-val-12345", "another-v-0004").await;
        reload(&db).await.unwrap();
        assert_eq!(mask_str("HOLD-VAL-12345"), "[UPPER]");
        assert_eq!(mask_str("another-v-0004"), "[MASKED]");
        let mut stream = StreamMask::default();
        let mut out = stream.push(b"x tagged-val");
        out.extend(stream.push(b"ue-0001"));
        out.extend(stream.finish());
        assert_eq!(out, b"x <tag>");

        // Removing every value stops masking
        MaskedSecretValue::Entity::delete_many()
            .exec(&db)
            .await
            .unwrap();
        MaskedSecret::Entity::delete_many().exec(&db).await.unwrap();
        reload(&db).await.unwrap();
        assert!(current().patterns.is_empty());
        assert_eq!(mask_str(OTHER), OTHER);

        // The decision: masked unless a role on the target turns it off
        let (user, target) = user_and_target(&db).await;
        assert!(output_masked(&db, None, target).await);
        assert!(output_masked(&db, Some(user), target).await);
        role(&db, user, target, false).await;
        assert!(output_masked(&db, Some(user), target).await);
        role(&db, user, target, true).await;
        assert!(!output_masked(&db, Some(user), target).await);
    }
}
