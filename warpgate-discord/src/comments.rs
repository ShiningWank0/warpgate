//! Records what people write in the threads the bot opened under request and
//! report messages, so the discussion is kept in Warpgate. Messages anywhere
//! else, and the bot's own, are ignored.

use sea_orm::sea_query::OnConflict;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, Set};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;
use warpgate_db_entities::{DiscordComment, DiscordPost, DiscordUserLink};

use crate::Bot;
use crate::http::is_snowflake;

/// Longest comment kept, in characters. Discord itself allows 2000 (4000
/// with Nitro); anything beyond is cut.
pub const MAX_COMMENT_CHARS: usize = 4000;

/// The comment text as stored: NUL removed (databases cannot store it as
/// text) and bounded. Kept otherwise as written; it is shown as plain text.
pub fn stored_text(content: &str) -> String {
    content
        .chars()
        .filter(|c| *c != '\0')
        .take(MAX_COMMENT_CHARS)
        .collect()
}

/// Handles one MESSAGE_CREATE.
pub async fn record(bot: &Bot, data: &Value) -> Result<(), sea_orm::DbErr> {
    let (Some(message_id), Some(channel_id), Some(author_id)) = (
        crate::at(data, "/id").as_str(),
        crate::at(data, "/channel_id").as_str(),
        crate::at(data, "/author/id").as_str(),
    ) else {
        return Ok(());
    };
    if !is_snowflake(message_id) || !is_snowflake(channel_id) || !is_snowflake(author_id) {
        return Ok(());
    }
    if crate::at(data, "/author/bot").as_bool() == Some(true)
        || crate::at(data, "/webhook_id").is_string()
        || bot.bot_user_id.read().await.as_deref() == Some(author_id)
    {
        return Ok(());
    }
    let Some(post) = DiscordPost::Entity::find()
        .filter(DiscordPost::Column::ThreadId.eq(channel_id))
        .one(&bot.db)
        .await?
    else {
        return Ok(());
    };
    let author_user_id = DiscordUserLink::Entity::find()
        .filter(DiscordUserLink::Column::DiscordUserId.eq(author_id))
        .one(&bot.db)
        .await?
        .map(|l| l.user_id);
    let created = crate::at(data, "/timestamp")
        .as_str()
        .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
        .unwrap_or_else(OffsetDateTime::now_utc);
    DiscordComment::Entity::insert(DiscordComment::ActiveModel {
        id: Set(Uuid::new_v4()),
        discord_message_id: Set(message_id.into()),
        thread_id: Set(channel_id.into()),
        kind: Set(post.kind),
        ref_id: Set(post.ref_id),
        author_discord_id: Set(author_id.into()),
        author_user_id: Set(author_user_id),
        content: Set(stored_text(
            crate::at(data, "/content").as_str().unwrap_or_default(),
        )),
        created: Set(created),
    })
    .on_conflict(
        OnConflict::column(DiscordComment::Column::DiscordMessageId)
            .do_nothing()
            .to_owned(),
    )
    .exec_without_returning(&bot.db)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_text_is_bounded_and_storable() {
        assert_eq!(stored_text("a\0b"), "ab");
        assert_eq!(
            stored_text(&"x".repeat(5000)).chars().count(),
            MAX_COMMENT_CHARS
        );
        assert_eq!(stored_text("line 1\nline 2"), "line 1\nline 2");
    }
}
