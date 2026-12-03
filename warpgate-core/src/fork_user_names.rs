//! The name rule of [`warpgate_common::fork_names`] for users created from an
//! outside source (SSO, LDAP, the command line), where nobody is there to
//! correct the name: a refused name fails that one user, is never stored and
//! is never changed into something else.

use sea_orm::{ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QuerySelect};
use warpgate_common::WarpgateError;
use warpgate_common::fork_names::{self, NameKind, Refusal};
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

/// Finds a user by a name: the exact name first, then ignoring case and
/// normalisation form. Two older users whose names differ only in a way the
/// second step ignores are each found by their own exact name.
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
    User::Entity::find()
        .filter(User::Entity::username_eq_ci(username))
        .one(db)
        .await
}
