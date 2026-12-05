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
use warpgate_common::{SSHTargetAuth, TargetDataRequest, TargetId, TargetOptions, WarpgateError};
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

fn public_key_auth(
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
    use warpgate_common::{ProviderId, SshClientKeyId};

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
}
