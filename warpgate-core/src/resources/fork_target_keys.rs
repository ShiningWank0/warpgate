//! Fork: SSH client keys that belong to one target. A target's own key is an
//! ordinary stored key that the target selects with `auth.keyId`; these writes
//! generate one and select it in the same transaction, so a failure leaves
//! neither the key nor the change to the target behind.

use russh::keys::{Algorithm, PrivateKey};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set,
    TransactionSession, TransactionTrait,
};
use warpgate_common::helpers::rng::get_crypto_rng;
use warpgate_common::{
    SSHTargetAuth, SshClientKeyId, TargetDataRequest, TargetId, TargetOptions, WarpgateError,
};
use warpgate_db_entities::{SshClientKey, Target, begin_write};

use super::audit::Unaudited;
use super::ssh_client_keys::{self, KeyMaterial, SshClientKeyDataRequest};
use super::targets::serialize_options_for_storage;
use super::{Actor, ResourceError, check_name, targets};

/// A key generated for a target, and the target that now uses it
#[derive(Debug)]
pub struct TargetKey {
    pub key: Unaudited<SshClientKey::Model>,
    pub target: Unaudited<Target::Model>,
}

/// How many numbered labels to try before giving up
const LABEL_ATTEMPTS: u32 = 100;

/// A label no stored key has: `base`, else `base (2)`, `base (3)`, ...
pub async fn free_label<C: ConnectionTrait>(db: &C, base: &str) -> Result<String, ResourceError> {
    for n in 1..=LABEL_ATTEMPTS {
        let label = if n == 1 {
            base.to_owned()
        } else {
            format!("{base} ({n})")
        };
        let taken = SshClientKey::Entity::find()
            .filter(SshClientKey::Column::Label.eq(&label))
            .one(db)
            .await?
            .is_some();
        if !taken {
            return Ok(label);
        }
    }
    Err(ResourceError::NameTaken)
}

/// A new Ed25519 key, not offered to other targets by default
async fn generate<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    label: &str,
) -> Result<Unaudited<SshClientKey::Model>, ResourceError> {
    let key = PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519)
        .map_err(|e| WarpgateError::from(russh::keys::Error::from(e)))?;
    let data = SshClientKeyDataRequest {
        label: free_label(db, label).await?,
        is_default: false,
    };
    ssh_client_keys::create(db, actor, &data, KeyMaterial::inline(&key)?).await
}

/// Generates a key named after the target and selects it. The target must be
/// an SSH target that authenticates with Warpgate's own keys and has no key of
/// its own yet (a selected key that was deleted counts as none, as it does
/// when connecting).
pub async fn create_for_target<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    actor: Actor,
    id: TargetId,
) -> Result<TargetKey, ResourceError> {
    let txn = begin_write(db).await?;
    let before = Target::Entity::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(ResourceError::NotFound)?;
    actor.may_write(before.provider)?;

    let mut options = serde_json::from_value::<TargetOptions>(before.options.clone())
        .map_err(WarpgateError::from)?;
    let auth = public_key_auth(&mut options)?;
    if let Some(current) = auth.key_id
        && SshClientKey::Entity::find_by_id(current)
            .one(&txn)
            .await?
            .is_some()
    {
        return Err(ResourceError::TargetKey(
            "the target already uses a key of its own",
        ));
    }

    let key = generate(&txn, actor, &before.name).await?;
    auth.key_id = Some(key.row().id);

    let mut model: Target::ActiveModel = before.clone().into();
    model.options = Set(serialize_options_for_storage(options)?);
    let after = model.update(&txn).await?;
    txn.commit().await?;
    Ok(TargetKey {
        key,
        target: Unaudited::updated(before, after),
    })
}

/// Creates an SSH target together with a key of its own, named after it. The
/// key selected in `data` is replaced by the new one.
pub async fn create_target_with_key<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    actor: Actor,
    mut data: TargetDataRequest,
) -> Result<TargetKey, ResourceError> {
    check_name(&data.name)?;
    public_key_auth(&mut data.options)?;

    let txn = begin_write(db).await?;
    let key = generate(&txn, actor, &data.name).await?;
    public_key_auth(&mut data.options)?.key_id = Some(key.row().id);
    let target = targets::create(&txn, actor, &data).await?;
    txn.commit().await?;
    Ok(TargetKey { key, target })
}

/// Generates the key that is to replace a target's key. The target does not
/// use it yet; see [`switch_key`].
pub async fn create_replacement<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    actor: Actor,
    id: TargetId,
) -> Result<Unaudited<SshClientKey::Model>, ResourceError> {
    let txn = begin_write(db).await?;
    let target = Target::Entity::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(ResourceError::NotFound)?;
    actor.may_write(target.provider)?;
    let mut options = serde_json::from_value::<TargetOptions>(target.options.clone())
        .map_err(WarpgateError::from)?;
    public_key_auth(&mut options)?;
    let key = generate(&txn, actor, &format!("{} (new)", target.name)).await?;
    txn.commit().await?;
    Ok(key)
}

/// Why the key a target used before a switch was not deleted
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OldKeyKept {
    /// Offered to every target without a key of its own
    Shared,
    /// Other targets still select it
    UsedBy(Vec<String>),
    /// A provider (GitOps) owns it
    Managed,
}

/// What happened to the key a target used before a switch
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum OldKey {
    /// The target used the shared keys, or a key that no longer exists
    None,
    Deleted {
        key: Unaudited<SshClientKey::Model>,
        /// The new key takes over the old key's label
        renamed: Option<Unaudited<SshClientKey::Model>>,
    },
    Kept(SshClientKey::Model, OldKeyKept),
}

#[derive(Debug)]
pub struct Switched {
    pub target: Unaudited<Target::Model>,
    pub old_key: OldKey,
}

/// Makes the target use `new_key` instead of `previous`, which must be the
/// key it uses now (`None`: the shared keys); otherwise someone changed the
/// target meanwhile and nothing is done. The previous key is deleted unless
/// it is shared, another target still uses it, or a provider owns it.
pub async fn switch_key<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    actor: Actor,
    id: TargetId,
    new_key: SshClientKeyId,
    previous: Option<SshClientKeyId>,
) -> Result<Switched, ResourceError> {
    let txn = begin_write(db).await?;
    let before = Target::Entity::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(ResourceError::NotFound)?;
    actor.may_write(before.provider)?;
    let mut options = serde_json::from_value::<TargetOptions>(before.options.clone())
        .map_err(WarpgateError::from)?;
    let auth = public_key_auth(&mut options)?;
    if auth.key_id != previous {
        return Err(ResourceError::TargetKey(
            "the target's key was changed meanwhile; reload and try again",
        ));
    }
    if previous == Some(new_key) {
        return Err(ResourceError::TargetKey("the target already uses this key"));
    }
    let new = SshClientKey::Entity::find_by_id(new_key)
        .one(&txn)
        .await?
        .ok_or(ResourceError::NotFound)?;
    auth.key_id = Some(new.id);

    let mut model: Target::ActiveModel = before.clone().into();
    model.options = Set(serialize_options_for_storage(options)?);
    let after = model.update(&txn).await?;

    let old = match previous {
        Some(old_id) => SshClientKey::Entity::find_by_id(old_id).one(&txn).await?,
        None => None,
    };
    let old_key = match old {
        None => OldKey::None,
        Some(old) if old.is_default => OldKey::Kept(old, OldKeyKept::Shared),
        Some(old) => {
            let users = targets_using(&txn, old.id).await?;
            if !users.is_empty() {
                OldKey::Kept(old, OldKeyKept::UsedBy(users))
            } else if old.provider.is_some() {
                OldKey::Kept(old, OldKeyKept::Managed)
            } else {
                let key = ssh_client_keys::delete(&txn, actor, old.id).await?;
                let renamed = if new.provider.is_none() {
                    let data = SshClientKeyDataRequest {
                        label: old.label.clone(),
                        is_default: new.is_default,
                    };
                    Some(ssh_client_keys::update(&txn, actor, new.id, &data, None).await?)
                } else {
                    None
                };
                OldKey::Deleted { key, renamed }
            }
        }
    };
    txn.commit().await?;
    Ok(Switched {
        target: Unaudited::updated(before, after),
        old_key,
    })
}

/// Names of the targets that select the key
async fn targets_using<C: ConnectionTrait>(
    db: &C,
    key: SshClientKeyId,
) -> Result<Vec<String>, ResourceError> {
    let mut names = vec![];
    for target in Target::Entity::find().all(db).await? {
        let Ok(mut options) = serde_json::from_value::<TargetOptions>(target.options) else {
            continue;
        };
        if let Ok(auth) = public_key_auth(&mut options)
            && auth.key_id == Some(key)
        {
            names.push(target.name);
        }
    }
    names.sort();
    Ok(names)
}

const fn public_key_auth(
    options: &mut TargetOptions,
) -> Result<&mut warpgate_common::SshTargetPublicKeyAuth, ResourceError> {
    let TargetOptions::Ssh(ssh) = options else {
        return Err(ResourceError::TargetKey("not an SSH target"));
    };
    let SSHTargetAuth::PublicKey(auth) = &mut ssh.auth else {
        return Err(ResourceError::TargetKey(
            "the target does not authenticate with Warpgate's own keys",
        ));
    };
    Ok(auth)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use serde_json::json;
    use warpgate_common::ProviderId;

    use super::*;
    use crate::resources::tests::{db, target};

    fn key_of(target: &Target::Model) -> Option<SshClientKeyId> {
        match serde_json::from_value::<TargetOptions>(target.options.clone()).unwrap() {
            TargetOptions::Ssh(ssh) => match ssh.auth {
                SSHTargetAuth::PublicKey(auth) => auth.key_id,
                _ => None,
            },
            _ => None,
        }
    }

    async fn keys<C: ConnectionTrait>(db: &C) -> Vec<SshClientKey::Model> {
        SshClientKey::Entity::find().all(db).await.unwrap()
    }

    #[tokio::test]
    async fn a_target_on_the_shared_keys_gets_its_own() {
        let db = db().await;
        let web = targets::create(
            &db,
            Actor::Admin,
            &target("web", json!({"ssh": {"host": "h"}})),
        )
        .await
        .unwrap()
        .skip_audit();
        assert_eq!(key_of(&web), None);

        let made = create_for_target(&db, Actor::Admin, web.id).await.unwrap();
        let key = made.key.skip_audit();
        let web = made.target.skip_audit();
        assert_eq!(key_of(&web), Some(key.id));
        assert_eq!(key.label, "web");
        assert!(!key.is_default);
        assert!(key.public_key.starts_with("ssh-ed25519 "));

        // Only once
        let result = create_for_target(&db, Actor::Admin, web.id).await;
        assert!(
            matches!(result, Err(ResourceError::TargetKey(_))),
            "{result:?}"
        );
        assert_eq!(keys(&db).await.len(), 1);

        // A deleted key counts as none, and the label is still free of clashes
        ssh_client_keys::create(
            &db,
            Actor::Admin,
            &SshClientKeyDataRequest {
                label: "spare".into(),
                is_default: true,
            },
            KeyMaterial::inline(
                &PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap(),
            )
            .unwrap(),
        )
        .await
        .unwrap()
        .skip_audit();
        ssh_client_keys::delete(&db, Actor::Admin, key.id)
            .await
            .unwrap()
            .skip_audit();
        ssh_client_keys::create(
            &db,
            Actor::Admin,
            &SshClientKeyDataRequest {
                label: "web".into(),
                is_default: false,
            },
            KeyMaterial::inline(
                &PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap(),
            )
            .unwrap(),
        )
        .await
        .unwrap()
        .skip_audit();
        let again = create_for_target(&db, Actor::Admin, web.id).await.unwrap();
        let key = again.key.skip_audit();
        assert_eq!(key.label, "web (2)");
        assert_eq!(key_of(&again.target.skip_audit()), Some(key.id));
    }

    #[tokio::test]
    async fn only_targets_that_use_warpgate_keys_get_one() {
        let db = db().await;
        let password = targets::create(
            &db,
            Actor::Admin,
            &target(
                "pw",
                json!({"ssh": {"host": "h", "auth": {"kind": "password", "password": "x"}}}),
            ),
        )
        .await
        .unwrap()
        .skip_audit();
        let result = create_for_target(&db, Actor::Admin, password.id).await;
        assert!(
            matches!(result, Err(ResourceError::TargetKey(_))),
            "{result:?}"
        );

        let managed = targets::create(
            &db,
            Actor::Provider(ProviderId::GITOPS),
            &target("managed", json!({"ssh": {"host": "h"}})),
        )
        .await
        .unwrap()
        .skip_audit();
        let result = create_for_target(&db, Actor::Admin, managed.id).await;
        assert!(
            matches!(result, Err(ResourceError::OwnedBy(_))),
            "{result:?}"
        );

        let result = create_for_target(&db, Actor::Admin, TargetId(uuid::Uuid::new_v4())).await;
        assert!(matches!(result, Err(ResourceError::NotFound)), "{result:?}");
        assert!(keys(&db).await.is_empty());
    }

    #[tokio::test]
    async fn a_target_is_created_with_its_key_or_not_at_all() {
        let db = db().await;
        let made = create_target_with_key(
            &db,
            Actor::Admin,
            target("db", json!({"ssh": {"host": "h"}})),
        )
        .await
        .unwrap();
        let key = made.key.skip_audit();
        let db_target = made.target.skip_audit();
        assert_eq!(key_of(&db_target), Some(key.id));
        assert_eq!(key.label, "db");

        // The second target's name is taken: neither it nor its key is stored
        let result = create_target_with_key(
            &db,
            Actor::Admin,
            target("db", json!({"ssh": {"host": "h"}})),
        )
        .await;
        assert!(
            matches!(result, Err(ResourceError::NameTaken)),
            "{result:?}"
        );
        assert_eq!(keys(&db).await.len(), 1);
        assert_eq!(Target::Entity::find().all(&db).await.unwrap().len(), 1);

        let result = create_target_with_key(
            &db,
            Actor::Admin,
            target("web", json!({"http": {"url": "http://h"}})),
        )
        .await;
        assert!(
            matches!(result, Err(ResourceError::TargetKey(_))),
            "{result:?}"
        );
        let result =
            create_target_with_key(&db, Actor::Admin, target("", json!({"ssh": {"host": "h"}})))
                .await;
        assert!(
            matches!(result, Err(ResourceError::EmptyName)),
            "{result:?}"
        );
        assert_eq!(keys(&db).await.len(), 1);
    }

    async fn ssh_target<C: ConnectionTrait>(
        db: &C,
        name: &str,
        key: Option<SshClientKeyId>,
    ) -> Target::Model {
        let options = match key {
            Some(key) => {
                json!({"ssh": {"host": "h", "auth": {"kind": "publickey", "key_id": key}}})
            }
            None => json!({"ssh": {"host": "h"}}),
        };
        targets::create(db, Actor::Admin, &target(name, options))
            .await
            .unwrap()
            .skip_audit()
    }

    async fn stored_key<C: ConnectionTrait>(
        db: &C,
        label: &str,
        is_default: bool,
    ) -> SshClientKey::Model {
        ssh_client_keys::create(
            db,
            Actor::Admin,
            &SshClientKeyDataRequest {
                label: label.into(),
                is_default,
            },
            KeyMaterial::inline(
                &PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap(),
            )
            .unwrap(),
        )
        .await
        .unwrap()
        .skip_audit()
    }

    #[tokio::test]
    async fn a_replaced_key_is_deleted_only_when_nothing_else_needs_it() {
        let db = db().await;
        let shared = stored_key(&db, "client-ed25519", true).await;
        let own = stored_key(&db, "web", false).await;
        let web = ssh_target(&db, "web", Some(own.id)).await;

        let new = create_replacement(&db, Actor::Admin, web.id)
            .await
            .unwrap()
            .skip_audit();
        assert_eq!(new.label, "web (new)");
        assert!(!new.is_default);
        // Not used yet
        let web_now = Target::Entity::find_by_id(web.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(key_of(&web_now), Some(own.id));

        // Someone else changed the target meanwhile: nothing happens
        let result = switch_key(&db, Actor::Admin, web.id, new.id, None).await;
        assert!(
            matches!(result, Err(ResourceError::TargetKey(_))),
            "{result:?}"
        );

        let switched = switch_key(&db, Actor::Admin, web.id, new.id, Some(own.id))
            .await
            .unwrap();
        assert_eq!(key_of(&switched.target.skip_audit()), Some(new.id));
        let OldKey::Deleted { renamed, .. } = switched.old_key else {
            panic!("{:?}", switched.old_key);
        };
        assert_eq!(renamed.unwrap().skip_audit().label, "web");
        assert!(
            SshClientKey::Entity::find_by_id(own.id)
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );

        // A key two targets use is kept
        let both = stored_key(&db, "both", false).await;
        let a = ssh_target(&db, "a", Some(both.id)).await;
        ssh_target(&db, "b", Some(both.id)).await;
        let new = create_replacement(&db, Actor::Admin, a.id)
            .await
            .unwrap()
            .skip_audit();
        let switched = switch_key(&db, Actor::Admin, a.id, new.id, Some(both.id))
            .await
            .unwrap();
        assert!(
            matches!(&switched.old_key, OldKey::Kept(key, OldKeyKept::UsedBy(names)) if key.id == both.id && names == &vec!["b".to_owned()]),
            "{:?}",
            switched.old_key
        );
        assert!(
            SshClientKey::Entity::find_by_id(both.id)
                .one(&db)
                .await
                .unwrap()
                .is_some()
        );

        // A shared key is kept, also when a target selected it by ID
        let c = ssh_target(&db, "c", Some(shared.id)).await;
        let new = create_replacement(&db, Actor::Admin, c.id)
            .await
            .unwrap()
            .skip_audit();
        let switched = switch_key(&db, Actor::Admin, c.id, new.id, Some(shared.id))
            .await
            .unwrap();
        assert!(
            matches!(&switched.old_key, OldKey::Kept(_, OldKeyKept::Shared)),
            "{:?}",
            switched.old_key
        );

        // A target on the shared keys keeps them all
        let d = ssh_target(&db, "d", None).await;
        let new = create_replacement(&db, Actor::Admin, d.id)
            .await
            .unwrap()
            .skip_audit();
        let switched = switch_key(&db, Actor::Admin, d.id, new.id, None)
            .await
            .unwrap();
        assert!(
            matches!(switched.old_key, OldKey::None),
            "{:?}",
            switched.old_key
        );
        assert!(
            SshClientKey::Entity::find_by_id(shared.id)
                .one(&db)
                .await
                .unwrap()
                .is_some()
        );

        // A key that does not exist is refused, and the target keeps its key
        let result = switch_key(
            &db,
            Actor::Admin,
            d.id,
            SshClientKeyId(uuid::Uuid::new_v4()),
            Some(new.id),
        )
        .await;
        assert!(matches!(result, Err(ResourceError::NotFound)), "{result:?}");
        let d_now = Target::Entity::find_by_id(d.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(key_of(&d_now), Some(new.id));
    }

    #[tokio::test]
    async fn the_key_location_survives_a_switch() {
        let db = db().await;
        let own = stored_key(&db, "web", false).await;
        let web = targets::create(
            &db,
            Actor::Admin,
            &target(
                "web",
                json!({"ssh": {"host": "h", "auth": {"kind": "publickey", "key_id": own.id, "key_location": "~/.ssh/authorized_keys"}}}),
            ),
        )
        .await
        .unwrap()
        .skip_audit();
        let new = create_replacement(&db, Actor::Admin, web.id)
            .await
            .unwrap()
            .skip_audit();
        let switched = switch_key(&db, Actor::Admin, web.id, new.id, Some(own.id))
            .await
            .unwrap()
            .target
            .skip_audit();
        let TargetOptions::Ssh(ssh) =
            serde_json::from_value::<TargetOptions>(switched.options).unwrap()
        else {
            panic!()
        };
        let SSHTargetAuth::PublicKey(auth) = ssh.auth else {
            panic!()
        };
        assert_eq!(auth.key_location.as_deref(), Some("~/.ssh/authorized_keys"));
    }
}
