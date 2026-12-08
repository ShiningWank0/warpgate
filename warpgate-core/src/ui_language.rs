//! The web UI language each user chose for themselves (fork addition).
//!
//! Stored in its own table (`ui_languages`), never in upstream's rows. Values
//! come only from [`UiLanguage`]. Who may set or read a choice is decided by
//! the API layer; this module only stores it.

use sea_orm::sea_query::OnConflict;
use sea_orm::{ConnectionTrait, EntityTrait, Set, TransactionSession, TransactionTrait};
use warpgate_common::UserId;
use warpgate_db_entities::UserUiLanguage::{self, UiLanguage};
use warpgate_db_entities::{User, begin_write};

#[derive(thiserror::Error, Debug)]
pub enum SetUiLanguageError {
    #[error("no such user")]
    NotFound,
    #[error(transparent)]
    Db(#[from] sea_orm::DbErr),
}

/// The user's choice. `None` when they have not made one, or when the stored
/// value is not one this build knows.
pub async fn ui_language_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: UserId,
) -> Result<Option<UiLanguage>, sea_orm::DbErr> {
    Ok(UserUiLanguage::Entity::find_by_id(user_id)
        .one(db)
        .await?
        .and_then(|row| UiLanguage::parse(&row.language)))
}

/// Stores the choice of an existing user, replacing any earlier one.
pub async fn set_ui_language<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    user_id: UserId,
    language: UiLanguage,
) -> Result<(), SetUiLanguageError> {
    let txn = begin_write(db).await?;
    if User::Entity::find_by_id(user_id).one(&txn).await?.is_none() {
        return Err(SetUiLanguageError::NotFound);
    }
    UserUiLanguage::Entity::insert(UserUiLanguage::ActiveModel {
        user_id: Set(user_id),
        language: Set(language.as_str().to_owned()),
    })
    .on_conflict(
        OnConflict::column(UserUiLanguage::Column::UserId)
            .update_column(UserUiLanguage::Column::Language)
            .to_owned(),
    )
    .exec(&txn)
    .await?;
    txn.commit().await?;
    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
mod db_tests {
    use sea_orm::{ActiveModelTrait, DatabaseConnection, ModelTrait};
    use uuid::Uuid;

    use super::*;
    use crate::resources::tests::db;

    async fn user(db: &DatabaseConnection, username: &str) -> UserId {
        let id = UserId(Uuid::new_v4());
        User::ActiveModel {
            id: Set(id),
            username: Set(username.into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::Value::Null),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            provider: Set(None),
            is_agent: Set(false),
            disabled: Set(false),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn rows(db: &DatabaseConnection) -> usize {
        UserUiLanguage::Entity::find().all(db).await.unwrap().len()
    }

    #[tokio::test]
    async fn each_user_has_their_own_choice() {
        let db = db().await;
        let alice = user(&db, "alice").await;
        let bob = user(&db, "bob").await;

        // No choice yet
        assert_eq!(ui_language_for_user(&db, alice).await.unwrap(), None);

        set_ui_language(&db, alice, UiLanguage::Ja).await.unwrap();
        assert_eq!(
            ui_language_for_user(&db, alice).await.unwrap(),
            Some(UiLanguage::Ja)
        );
        assert_eq!(ui_language_for_user(&db, bob).await.unwrap(), None);

        // Replacing keeps one row per user
        set_ui_language(&db, alice, UiLanguage::En).await.unwrap();
        set_ui_language(&db, bob, UiLanguage::Ja).await.unwrap();
        assert_eq!(
            ui_language_for_user(&db, alice).await.unwrap(),
            Some(UiLanguage::En)
        );
        assert_eq!(
            ui_language_for_user(&db, bob).await.unwrap(),
            Some(UiLanguage::Ja)
        );
        assert_eq!(rows(&db).await, 2);
    }

    #[tokio::test]
    async fn refuses_unknown_users() {
        let db = db().await;
        assert!(matches!(
            set_ui_language(&db, UserId(Uuid::new_v4()), UiLanguage::Ja).await,
            Err(SetUiLanguageError::NotFound)
        ));
        assert_eq!(rows(&db).await, 0);
    }

    #[tokio::test]
    async fn deleting_a_user_deletes_their_choice() {
        let db = db().await;
        let alice = user(&db, "alice").await;
        let bob = user(&db, "bob").await;
        set_ui_language(&db, alice, UiLanguage::Ja).await.unwrap();
        set_ui_language(&db, bob, UiLanguage::Ja).await.unwrap();

        User::Entity::find_by_id(alice)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .delete(&db)
            .await
            .unwrap();

        assert_eq!(rows(&db).await, 1);
        assert_eq!(
            ui_language_for_user(&db, bob).await.unwrap(),
            Some(UiLanguage::Ja)
        );
    }

    #[tokio::test]
    async fn stored_values_outside_the_list_read_as_no_choice() {
        let db = db().await;
        let alice = user(&db, "alice").await;
        UserUiLanguage::ActiveModel {
            user_id: Set(alice),
            language: Set("fr".into()),
        }
        .insert(&db)
        .await
        .unwrap();
        assert_eq!(ui_language_for_user(&db, alice).await.unwrap(), None);
    }
}
