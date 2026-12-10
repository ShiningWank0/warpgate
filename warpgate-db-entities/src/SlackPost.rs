use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use uuid::Uuid;

/// The Slack message for one ticket request. The row is created (and
/// claimed) before the message is posted, so a request is posted once; a
/// button press is accepted only on the message recorded here.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "slack_posts")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(unique)]
    pub request_id: Uuid,
    pub team_id: String,
    pub channel_id: String,
    /// The message's `ts`, once posted.
    pub message_ts: Option<String>,
    pub created: OffsetDateTime,
    pub next_attempt_at: OffsetDateTime,
    /// Posting attempts so far; also the row's version when claiming it.
    pub attempts: i32,
    /// When the message was updated to show the decision (or the request
    /// was found decided or gone): nothing more is done with it.
    pub finished_at: Option<OffsetDateTime>,
    /// When posting or updating the message was given up (a permanent
    /// error, or too many attempts); `finished_at` is set then too.
    pub gave_up_at: Option<OffsetDateTime>,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    /// For joins only; there is no foreign key in the database.
    TicketRequest,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::TicketRequest => Entity::belongs_to(super::TicketRequest::Entity)
                .from(Column::RequestId)
                .to(super::TicketRequest::Column::Id)
                .into(),
        }
    }
}

impl Related<super::TicketRequest::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::TicketRequest.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
