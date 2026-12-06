//! The session's side of secret masking: which channels mask, whether the
//! client gets the masked output, and releasing what masking holds at the
//! end of a channel's output. See `crate::output_mask`.

use anyhow::Result;
use bytes::Bytes;
use sea_orm::EntityTrait;
use uuid::Uuid;
use warpgate_core::secret_masking::output_masked;
use warpgate_db_entities::TargetSession;

use super::{ServerSession, TargetSessionState};
use crate::output_mask::{ChannelMask, OutputStream};

impl ServerSession {
    /// Masking for a shell or exec channel. SCP, SFTP and port forwards are
    /// not masked.
    pub(super) fn start_output_masking(&mut self, channel: Uuid) {
        if let Some(state) = self.channels.get_mut(&channel)
            && state.mask.is_none()
        {
            state.mask = Some(ChannelMask::default());
        }
    }

    /// Whether the client gets the channel's output masked: decided once per
    /// channel, at its first output
    async fn client_output_masked(&mut self, channel: Uuid) -> bool {
        let decided = match self
            .channels
            .get_mut(&channel)
            .and_then(|state| state.mask.as_mut())
        {
            None => return false,
            Some(mask) => mask.client_masked,
        };
        if let Some(decided) = decided {
            return decided;
        }
        let decided = self.decide_client_masking().await;
        if let Some(mask) = self
            .channels
            .get_mut(&channel)
            .and_then(|state| state.mask.as_mut())
        {
            mask.client_masked = Some(decided);
        }
        decided
    }

    /// Masked unless the user's access to this session's target turns it off
    async fn decide_client_masking(&self) -> bool {
        let TargetSessionState::Stamped(stamped) = &self.target_session else {
            return true;
        };
        let db = &self.services.db;
        match TargetSession::Entity::find_by_id(stamped.id).one(db).await {
            Ok(Some(row)) => {
                output_masked(db, self.user_info.as_ref().map(|u| u.id), row.target_id).await
            }
            _ => true,
        }
    }

    /// The target's output on its way to the client: recorded (masked when
    /// the channel masks), and returned as the client gets it
    pub(super) async fn pass_output(
        &mut self,
        channel: Uuid,
        stream: OutputStream,
        data: Bytes,
    ) -> Result<Bytes> {
        let client_masked = self.client_output_masked(channel).await;
        match self.channels.get_mut(&channel) {
            Some(state) => state.record_output(stream, data, client_masked).await,
            None => Ok(data),
        }
    }

    /// The end of the target's output (EOF or close): sends and records what
    /// masking still holds. With `closing`, also records what it holds of
    /// the client's input.
    pub(super) async fn flush_masked(&mut self, channel: Uuid, closing: bool) -> Result<()> {
        let Some(state) = self.channels.get_mut(&channel) else {
            return Ok(());
        };
        let finished = match state.finish_output().await {
            Ok(tails) if closing => state.finish_input().await.map(|()| tails),
            result => result,
        };
        let tails = match finished {
            Ok(tails) => tails,
            Err(error) => return self.fail_on_recording_error(error).await,
        };
        for (stream, tail) in tails {
            let Some((handle, id)) = self.client_channel(&channel)? else {
                break;
            };
            let written = match stream {
                OutputStream::Standard => self.channel_writer.write(handle, id, tail, None),
                OutputStream::Extended(ext) => self
                    .channel_writer
                    .write_extended(handle, id, ext, tail, None),
            };
            if let Err(error) = written {
                return self.fail_on_channel_writer_error(error).await;
            }
        }
        Ok(())
    }
}
