use sea_orm::entity::prelude::*;
use sea_orm::sea_query::ForeignKeyAction;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::UserId;

/// An API credential of an agent account. Only the SHA-256 of the secret is
/// stored; the secret itself is shown once when the credential is created.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "agent_credentials")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub user_id: UserId,
    pub label: String,
    #[sea_orm(unique)]
    pub secret_hash: String,
    pub created: OffsetDateTime,
    /// `None`: the credential does not expire and stays usable until it is
    /// revoked (deleted). Required when `agents.credential_max_lifetime` is set.
    pub expiry: Option<OffsetDateTime>,
    /// The administrator who created it.
    pub created_by_user_id: Option<UserId>,
    /// JSON array of CIDR strings, or null for no restriction beyond the
    /// agent's own `allowed_ip_ranges`.
    #[sea_orm(column_type = "Text", nullable)]
    pub allowed_source_ranges: Option<String>,
    pub last_used_at: Option<OffsetDateTime>,
    pub last_used_ip: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    User,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::User => Entity::belongs_to(super::User::Entity)
                .from(Column::UserId)
                .to(super::User::Column::Id)
                .on_delete(ForeignKeyAction::Cascade)
                .into(),
        }
    }
}

impl Related<super::User::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::User.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    /// Whether the credential may be used at `now`: it has no expiry, or its
    /// expiry is later.
    pub fn is_current(&self, now: OffsetDateTime) -> bool {
        warpgate_common::agent_policy::credential_is_current(
            self.expiry.map(OffsetDateTime::unix_timestamp_nanos),
            now.unix_timestamp_nanos(),
        )
    }
}
