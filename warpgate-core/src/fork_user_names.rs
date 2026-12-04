//! The name rule of [`warpgate_common::fork_names`] for users created from an
//! outside source (SSO, LDAP, the command line), where nobody is there to
//! correct the name: a refused name fails that one user, is never stored and
//! is never changed into something else.

use sea_orm::{ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QuerySelect};
use warpgate_common::fork_names::{self, NameKind, Refusal};
use warpgate_common::{UserId, WarpgateError};
use warpgate_db_entities::User;

pub enum NewUsername {
    /// Accepted; the form to store (NFC)
    Accepted(String),
    /// Refused by the rule; the reason, worded for a log line
    Refused(String),
    /// Reads the same as an existing user's name
    Taken,
}

pub async fn admit_new_username<C: ConnectionTrait>(
    db: &C,
    username: &str,
) -> Result<NewUsername, WarpgateError> {
    let others: Vec<String> = User::Entity::find()
        .select_only()
        .column(User::Column::Username)
        .into_tuple()
        .all(db)
        .await?;
    Ok(
        match fork_names::admit(
            NameKind::User,
            username,
            None,
            None,
            others.iter().map(String::as_str),
        ) {
            Ok(admitted) => NewUsername::Accepted(admitted.name),
            Err(Refusal::Invalid(reason)) => NewUsername::Refused(reason),
            Err(Refusal::Taken) => NewUsername::Taken,
        },
    )
}

/// Finds a user by a name: the exact name first, then the one user whose
/// name matches ignoring case and normalisation form. Two older users whose
/// names differ only in a way the second step ignores are each found by their
/// own exact name; another spelling of both finds neither.
pub async fn find_user<C: ConnectionTrait>(
    db: &C,
    username: &str,
) -> Result<Option<User::Model>, DbErr> {
    if let Some(user) = User::Entity::find()
        .filter(User::Column::Username.eq(username))
        .one(db)
        .await?
    {
        return Ok(Some(user));
    }
    // Compared here rather than with SQL lower(), which folds ASCII only on
    // SQLite, so that every backend and the login path agree
    let names: Vec<(UserId, String)> = User::Entity::find()
        .select_only()
        .column(User::Column::Id)
        .column(User::Column::Username)
        .into_tuple()
        .all(db)
        .await?;
    let mut matching = names
        .into_iter()
        .filter(|(_, name)| fork_names::same_login_name(name, username));
    match (matching.next(), matching.next()) {
        (Some((id, _)), None) => User::Entity::find_by_id(id).one(db).await,
        _ => Ok(None),
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{ActiveModelTrait, Set};
    use uuid::Uuid;

    use super::*;
    use crate::resources::tests::db;

    async fn insert(db: &sea_orm::DatabaseConnection, username: &str) {
        User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(username.into()),
            credential_policy: Set(serde_json::Value::Null),
            description: Set(String::new()),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn found(db: &sea_orm::DatabaseConnection, typed: &str) -> Option<String> {
        find_user(db, typed)
            .await
            .unwrap()
            .map(|user| user.username)
    }

    #[tokio::test]
    async fn exact_name_first_and_no_guessing() {
        let db = db().await;
        // Older rows: SQLite's lower() folds ASCII only, so both could exist
        insert(&db, "ＴＡＲＯ").await;
        insert(&db, "ｔａｒｏ").await;
        insert(&db, "Alice").await;
        // が stored as か + combining voiced sound mark
        insert(&db, "\u{304B}\u{3099}く").await;

        assert_eq!(found(&db, "ＴＡＲＯ").await.as_deref(), Some("ＴＡＲＯ"));
        assert_eq!(found(&db, "ｔａｒｏ").await.as_deref(), Some("ｔａｒｏ"));
        // Matches both ignoring case: neither
        assert_eq!(found(&db, "Ｔａｒｏ").await, None);
        assert_eq!(found(&db, "alice").await.as_deref(), Some("Alice"));
        assert_eq!(
            found(&db, "\u{304C}く").await.as_deref(),
            Some("\u{304B}\u{3099}く")
        );
        assert_eq!(found(&db, "bob").await, None);
    }
}
