use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{RoleId, UserId};

/// What an approved role request did to the requester's role assignment,
/// so that cancelling it takes back only that: one row per approval made
/// since approvals are recorded (`mfork00030`).
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "role_request_grants")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub request_id: Uuid,
    pub user_id: UserId,
    pub role_id: RoleId,
    /// When it was approved
    pub granted_at: OffsetDateTime,
    /// When its grant ends
    pub ends_at: OffsetDateTime,
    /// The approval set the assignment's end to `ends_at` (it was not held,
    /// or held for a shorter time), or a cancel of another approval moved the
    /// end back to `ends_at`. The `assigned_*` fields then hold what was held
    /// outside requests.
    pub changed: bool,
    /// When it was approved, the requester held the role outside requests
    /// with no end
    pub assigned_standing: bool,
    /// When it was approved, the requester held the role outside requests
    /// until this time
    pub assigned_until: Option<OffsetDateTime>,
    pub cancelled_at: Option<OffsetDateTime>,
    /// `None` for the admin token
    pub cancelled_by_user_id: Option<UserId>,
    /// Set on cancelling: the role stayed in force another way
    pub role_kept: Option<bool>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
