//! The name rule of [`warpgate_common::fork_names`] for the objects the admin
//! API writes directly (users and admin roles); roles, targets and target
//! groups go through `warpgate_core::resources`, which applies the same rule.

use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QuerySelect};
use tracing::warn;
use uuid::Uuid;
use warpgate_common::WarpgateError;
use warpgate_common::fork_names::{self, Admitted, NameKind, Refusal};
use warpgate_core::fork_user_names::{NewUsername, admit_new_username};
use warpgate_db_entities::{AdminRole, User};

/// `Ok(None)`: the name reads the same as another user's.
/// A refused name or description is a 400 with the reason.
pub(crate) async fn admit_user(
    db: &DatabaseConnection,
    username: &str,
    description: Option<&str>,
    before: Option<&User::Model>,
) -> Result<Option<Admitted>, WarpgateError> {
    let mut others = User::Entity::find()
        .select_only()
        .column(User::Column::Username);
    if let Some(user) = before {
        others = others.filter(User::Column::Id.ne(user.id));
    }
    let others: Vec<String> = others.into_tuple().all(db).await?;
    decide(fork_names::admit(
        NameKind::User,
        username,
        description,
        before.map(|u| (u.username.as_str(), u.description.as_str())),
        others.iter().map(String::as_str),
    ))
}

/// `Ok(None)`: the name reads the same as another admin role's.
pub(crate) async fn admit_admin_role(
    db: &DatabaseConnection,
    name: &str,
    description: Option<&str>,
    before: Option<&AdminRole::Model>,
) -> Result<Option<Admitted>, WarpgateError> {
    let mut others = AdminRole::Entity::find()
        .select_only()
        .column(AdminRole::Column::Name);
    if let Some(role) = before {
        others = others.filter(AdminRole::Column::Id.ne::<Uuid>(role.id));
    }
    let others: Vec<String> = others.into_tuple().all(db).await?;
    decide(fork_names::admit(
        NameKind::AdminRole,
        name,
        description,
        before.map(|r| (r.name.as_str(), r.description.as_str())),
        others.iter().map(String::as_str),
    ))
}

/// A user found in LDAP, checked before import. `None`: refused (logged with
/// the reason) and not imported; the other selected users still are.
pub(crate) async fn admit_ldap_user(
    db: &DatabaseConnection,
    user: &warpgate_ldap::LdapUser,
) -> Result<Option<(String, String)>, WarpgateError> {
    let name = match admit_new_username(db, &user.username).await? {
        NewUsername::Accepted(name) => name,
        NewUsername::Refused(reason) => {
            warn!("Not importing LDAP user {:?}: {reason}", user.username);
            return Ok(None);
        }
        NewUsername::Taken => {
            warn!(
                "Not importing LDAP user {:?}: another user has a name that reads the same",
                user.username
            );
            return Ok(None);
        }
    };
    let description = user.display_name.as_deref().unwrap_or_default();
    match fork_names::check_description(description) {
        Ok(description) => Ok(Some((name, description))),
        Err(reason) => {
            warn!(
                "Not importing LDAP user {:?}: display name as {reason}",
                user.username
            );
            Ok(None)
        }
    }
}

fn decide(result: Result<Admitted, Refusal>) -> Result<Option<Admitted>, WarpgateError> {
    match result {
        Ok(admitted) => Ok(Some(admitted)),
        Err(Refusal::Taken) => Ok(None),
        Err(Refusal::Invalid(message)) => Err(WarpgateError::InvalidRequest(message)),
    }
}
