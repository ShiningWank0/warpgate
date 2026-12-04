//! Applies the name rule of [`warpgate_common::fork_names`] to the resources
//! that the admin API and GitOps sync write: the stored form, the refused
//! characters, and uniqueness on the folded key.

use sea_orm::{ActiveValue, ColumnTrait, ConnectionTrait, QueryFilter, QuerySelect, Set};
use warpgate_common::fork_names::{self, NameKind, Refusal};

use super::{OwnedEntity, ResourceError};

/// A name (and description, if it changed) that passed the rule.
pub(super) struct Admitted(fork_names::Admitted);

impl Admitted {
    /// Puts the stored forms into the model about to be written.
    pub(super) fn apply(
        self,
        name: &mut ActiveValue<String>,
        description: &mut ActiveValue<String>,
    ) {
        *name = Set(self.0.name);
        if let Some(text) = self.0.description {
            *description = Set(text);
        }
    }
}

/// Checks a name and description being written. `before` is the stored
/// `(id, name, description)` when updating.
pub(super) async fn admit<E: OwnedEntity, C: ConnectionTrait>(
    db: &C,
    kind: NameKind,
    name: &str,
    description: Option<&str>,
    before: Option<(E::Id, &str, &str)>,
) -> Result<Admitted, ResourceError> {
    let mut others = E::find().select_only().column(E::NAME);
    if let Some((id, _, _)) = before {
        others = others.filter(E::ID.ne(id));
    }
    let others: Vec<String> = others.into_tuple().all(db).await?;
    fork_names::admit(
        kind,
        name,
        description,
        before.map(|(_, name, description)| (name, description)),
        others.iter().map(String::as_str),
    )
    .map(Admitted)
    .map_err(|refusal| match refusal {
        Refusal::Invalid(message) => ResourceError::InvalidName(message),
        Refusal::Taken => ResourceError::NameTaken,
    })
}
