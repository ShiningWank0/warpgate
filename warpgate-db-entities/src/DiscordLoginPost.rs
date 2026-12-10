use sea_orm::entity::prelude::*;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::UserSessionId;

/// The Discord message for one login's browser approval: the approval a
/// session asked for a target at `started` (one `session_approval_requests`
/// row as it stood then; a reopened row is a new approval). The row is
/// created (and claimed) before the message is posted, so an approval is
/// posted once; a button press is accepted only on the message recorded
/// here, in the channel recorded here.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "discord_login_posts")]
pub struct Model {
    /// Also what the message's buttons name
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub session_id: UserSessionId,
    pub target: String,
    pub started: OffsetDateTime,
    pub channel_id: String,
    /// The message's id, once posted.
    pub message_id: Option<String>,
    pub created: OffsetDateTime,
    pub next_attempt_at: OffsetDateTime,
    /// Posting attempts so far; also the row's version when claiming it.
    pub attempts: i32,
    /// When the message was updated to show how the approval ended (or it
    /// was found ended before it was posted): nothing more is done with it.
    pub finished_at: Option<OffsetDateTime>,
    /// When posting or updating the message was given up (a permanent
    /// error, or too many attempts); `finished_at` is set then too.
    pub gave_up_at: Option<OffsetDateTime>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
