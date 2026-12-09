//! Appearance marks (fork addition): a colour per user, role and target and an
//! icon per user and target, shown next to names in the web UI.
//!
//! Stored in their own table (`appearance_marks`), never in upstream's rows.
//! Values come only from the closed lists in
//! [`warpgate_db_entities::AppearanceMark`]. Who may set or read a mark is
//! decided by the API layers; this module only stores and validates.

use std::collections::{HashMap, HashSet};

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set,
    TransactionSession, TransactionTrait,
};
use uuid::Uuid;
use warpgate_common::{RoleId, TargetId, UserId};
use warpgate_db_entities::AppearanceMark::{self, MarkColor, MarkIcon};
use warpgate_db_entities::{Role, Target, User, begin_write};

/// The object a mark belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkSubject {
    User(UserId),
    Role(RoleId),
    Target(TargetId),
}

/// A validated mark. Both parts may be absent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mark {
    pub color: Option<MarkColor>,
    pub icon: Option<MarkIcon>,
}

impl Mark {
    pub const fn is_empty(self) -> bool {
        self.color.is_none() && self.icon.is_none()
    }

    fn from_row(row: &AppearanceMark::Model) -> Self {
        Self {
            color: row.mark_color(),
            icon: row.mark_icon(),
        }
    }
}

#[derive(thiserror::Error, Debug)]
pub enum SetMarkError {
    #[error("no such object")]
    NotFound,
    #[error("roles take a colour only, not an icon")]
    IconNotAllowed,
    #[error(transparent)]
    Db(#[from] sea_orm::DbErr),
}

/// Every stored mark, by object. Rows whose values this build does not know
/// are left out.
#[derive(Debug, Default)]
pub struct AllMarks {
    pub users: HashMap<UserId, Mark>,
    pub roles: HashMap<RoleId, Mark>,
    pub targets: HashMap<TargetId, Mark>,
}

pub async fn all_marks<C: ConnectionTrait>(db: &C) -> Result<AllMarks, sea_orm::DbErr> {
    let mut all = AllMarks::default();
    for row in AppearanceMark::Entity::find().all(db).await? {
        let mark = Mark::from_row(&row);
        if mark.is_empty() {
            continue;
        }
        if let Some(id) = row.user_id {
            all.users.insert(id, mark);
        } else if let Some(id) = row.role_id {
            all.roles.insert(id, mark);
        } else if let Some(id) = row.target_id {
            all.targets.insert(id, mark);
        }
    }
    Ok(all)
}

/// The marks of exactly the given targets (those that have one).
pub async fn marks_for_targets<C: ConnectionTrait>(
    db: &C,
    target_ids: &HashSet<TargetId>,
) -> Result<HashMap<TargetId, Mark>, sea_orm::DbErr> {
    if target_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = AppearanceMark::Entity::find()
        .filter(AppearanceMark::Column::TargetId.is_in(target_ids.iter().copied()))
        .all(db)
        .await?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            let id = row.target_id.filter(|id| target_ids.contains(id))?;
            let mark = Mark::from_row(row);
            (!mark.is_empty()).then_some((id, mark))
        })
        .collect())
}

pub async fn mark_for_user<C: ConnectionTrait>(
    db: &C,
    user_id: UserId,
) -> Result<Option<Mark>, sea_orm::DbErr> {
    let row = AppearanceMark::Entity::find()
        .filter(AppearanceMark::Column::UserId.eq(user_id))
        .one(db)
        .await?;
    Ok(row
        .as_ref()
        .map(Mark::from_row)
        .filter(|mark| !mark.is_empty()))
}

/// Sets (or, when `mark` is empty, removes) the mark of an existing object.
pub async fn set_mark<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    subject: MarkSubject,
    mark: Mark,
) -> Result<(), SetMarkError> {
    if matches!(subject, MarkSubject::Role(_)) && mark.icon.is_some() {
        return Err(SetMarkError::IconNotAllowed);
    }

    let txn = begin_write(db).await?;
    let (exists, existing) = match subject {
        MarkSubject::User(id) => (
            User::Entity::find_by_id(id).one(&txn).await?.is_some(),
            AppearanceMark::Column::UserId.eq(id),
        ),
        MarkSubject::Role(id) => (
            Role::Entity::find_by_id(id).one(&txn).await?.is_some(),
            AppearanceMark::Column::RoleId.eq(id),
        ),
        MarkSubject::Target(id) => (
            Target::Entity::find_by_id(id).one(&txn).await?.is_some(),
            AppearanceMark::Column::TargetId.eq(id),
        ),
    };
    if !exists {
        return Err(SetMarkError::NotFound);
    }

    AppearanceMark::Entity::delete_many()
        .filter(existing)
        .exec(&txn)
        .await?;

    if !mark.is_empty() {
        let (user_id, role_id, target_id) = match subject {
            MarkSubject::User(id) => (Some(id), None, None),
            MarkSubject::Role(id) => (None, Some(id), None),
            MarkSubject::Target(id) => (None, None, Some(id)),
        };
        AppearanceMark::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user_id),
            role_id: Set(role_id),
            target_id: Set(target_id),
            color: Set(mark.color.map(|c| c.as_str().to_owned())),
            icon: Set(mark.icon.map(|i| i.as_str().to_owned())),
        }
        .insert(&txn)
        .await?;
    }

    txn.commit().await?;
    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
mod db_tests {
    use sea_orm::{DatabaseConnection, EntityTrait, ModelTrait, Set};
    use serde_json::json;

    use super::*;
    use crate::resources::roles::{self, RoleDataRequest};
    use crate::resources::tests::{db, target};
    use crate::resources::{Actor, targets};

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

    async fn role(db: &DatabaseConnection, name: &str) -> RoleId {
        let data = RoleDataRequest {
            name: name.into(),
            description: None,
            is_default: None,
        };
        roles::create(db, Actor::Admin, &data)
            .await
            .unwrap()
            .skip_audit()
            .id
    }

    async fn ssh_target(db: &DatabaseConnection, name: &str) -> TargetId {
        targets::create(
            db,
            Actor::Admin,
            &target(name, json!({"ssh": {"host": "h"}})),
        )
        .await
        .unwrap()
        .skip_audit()
        .id
    }

    const BLUE_SERVER: Mark = Mark {
        color: Some(MarkColor::Blue),
        icon: Some(MarkIcon::Server),
    };

    #[tokio::test]
    async fn set_read_replace_and_clear() {
        let db = db().await;
        let u = user(&db, "alice").await;
        let r = role(&db, "ops").await;
        let t = ssh_target(&db, "web").await;

        set_mark(&db, MarkSubject::User(u), BLUE_SERVER)
            .await
            .unwrap();
        let red = Mark {
            color: Some(MarkColor::Red),
            icon: None,
        };
        set_mark(&db, MarkSubject::Role(r), red).await.unwrap();
        set_mark(&db, MarkSubject::Target(t), BLUE_SERVER)
            .await
            .unwrap();

        let all = all_marks(&db).await.unwrap();
        assert_eq!(all.users.get(&u), Some(&BLUE_SERVER));
        assert_eq!(all.roles.get(&r), Some(&red));
        assert_eq!(all.targets.get(&t), Some(&BLUE_SERVER));
        assert_eq!(mark_for_user(&db, u).await.unwrap(), Some(BLUE_SERVER));

        // Replacing keeps one row per object
        let green_only = Mark {
            color: Some(MarkColor::Green),
            icon: None,
        };
        set_mark(&db, MarkSubject::Target(t), green_only)
            .await
            .unwrap();
        assert_eq!(
            AppearanceMark::Entity::find().all(&db).await.unwrap().len(),
            3
        );
        assert_eq!(
            marks_for_targets(&db, &HashSet::from([t])).await.unwrap(),
            HashMap::from([(t, green_only)])
        );

        // An empty mark removes the row: today's look again
        set_mark(&db, MarkSubject::Target(t), Mark::default())
            .await
            .unwrap();
        set_mark(&db, MarkSubject::User(u), Mark::default())
            .await
            .unwrap();
        assert!(
            marks_for_targets(&db, &HashSet::from([t]))
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(mark_for_user(&db, u).await.unwrap(), None);
        assert_eq!(
            AppearanceMark::Entity::find().all(&db).await.unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn refuses_unknown_objects_and_role_icons() {
        let db = db().await;
        let r = role(&db, "ops").await;
        // Kinds are not interchangeable: a role id is not a user or a target
        assert!(matches!(
            set_mark(&db, MarkSubject::User(UserId(r.0)), BLUE_SERVER).await,
            Err(SetMarkError::NotFound)
        ));
        assert!(matches!(
            set_mark(&db, MarkSubject::Target(TargetId(r.0)), BLUE_SERVER).await,
            Err(SetMarkError::NotFound)
        ));
        assert!(matches!(
            set_mark(&db, MarkSubject::Role(r), BLUE_SERVER).await,
            Err(SetMarkError::IconNotAllowed)
        ));
        assert!(
            AppearanceMark::Entity::find()
                .all(&db)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn only_the_asked_targets_are_returned() {
        let db = db().await;
        let a = ssh_target(&db, "a").await;
        let b = ssh_target(&db, "b").await;
        set_mark(&db, MarkSubject::Target(a), BLUE_SERVER)
            .await
            .unwrap();
        set_mark(&db, MarkSubject::Target(b), BLUE_SERVER)
            .await
            .unwrap();
        let only_a = marks_for_targets(&db, &HashSet::from([a])).await.unwrap();
        assert_eq!(only_a.keys().collect::<Vec<_>>(), vec![&a]);
        assert!(
            marks_for_targets(&db, &HashSet::new())
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn deleting_an_object_deletes_its_mark() {
        let db = db().await;
        let u = user(&db, "alice").await;
        let r = role(&db, "ops").await;
        let t = ssh_target(&db, "web").await;
        for subject in [
            MarkSubject::User(u),
            MarkSubject::Role(r),
            MarkSubject::Target(t),
        ] {
            let mark = Mark {
                color: Some(MarkColor::Pink),
                icon: None,
            };
            set_mark(&db, subject, mark).await.unwrap();
        }

        // Through the same paths the admin API uses
        let _ = roles::delete(&db, Actor::Admin, r)
            .await
            .unwrap()
            .skip_audit();
        let _ = targets::delete(&db, Actor::Admin, t).await.unwrap();
        User::Entity::find_by_id(u)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .delete(&db)
            .await
            .unwrap();

        assert!(
            AppearanceMark::Entity::find()
                .all(&db)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn stored_values_outside_the_lists_read_as_no_mark() {
        let db = db().await;
        let t = ssh_target(&db, "web").await;
        AppearanceMark::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(None),
            role_id: Set(None),
            target_id: Set(Some(t)),
            color: Set(Some("#ff0000".into())),
            icon: Set(Some("<svg>".into())),
        }
        .insert(&db)
        .await
        .unwrap();
        assert!(
            marks_for_targets(&db, &HashSet::from([t]))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(all_marks(&db).await.unwrap().targets.is_empty());
    }

    #[tokio::test]
    async fn a_mark_cannot_point_at_a_missing_object() {
        // The foreign keys hold on SQLite too (sqlx enables them)
        let db = db().await;
        let orphan = AppearanceMark::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(Some(UserId(Uuid::new_v4()))),
            role_id: Set(None),
            target_id: Set(None),
            color: Set(Some("red".into())),
            icon: Set(None),
        }
        .insert(&db)
        .await;
        assert!(orphan.is_err());
    }
}
