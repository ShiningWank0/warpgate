use sea_orm::ActiveValue::Set;
use sea_orm::entity::prelude::*;
use sea_orm::query::JsonValue;
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize)]
#[sea_orm(table_name = "log")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub text: String,
    pub target: String,
    pub values: JsonValue,
    /// When the event was logged
    pub timestamp: OffsetDateTime,
    /// When the entry was stored, set on every insert (see
    /// [`ActiveModelBehavior`] below); can be well after `timestamp` when
    /// entries waited in the queue to the database. Internal: not in the
    /// admin API.
    #[serde(skip)]
    pub stored_at: OffsetDateTime,
    pub session_id: Option<Uuid>,
    pub username: Option<String>,
    pub related_users: Option<String>,
    pub related_access_roles: Option<String>,
    pub related_admin_roles: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {
    /// The one place `stored_at` is set: every insert of a log entry goes
    /// through `ActiveModel::insert`, which calls this
    async fn before_save<C>(mut self, _db: &C, insert: bool) -> Result<Self, DbErr>
    where
        C: ConnectionTrait,
    {
        if insert {
            self.stored_at = Set(OffsetDateTime::now_utc());
        }
        Ok(self)
    }
}
