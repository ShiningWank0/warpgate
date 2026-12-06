use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use sea_orm::{ActiveModelTrait, DatabaseConnection, DbErr, EntityTrait};
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::{Mutex, broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::error;
use uuid::Uuid;
use warpgate_common::try_block;
use warpgate_db_entities::Recording;

use super::encryption::Protection;
use super::segments::SegmentedArchive;
use super::storage::RecordingSink;
use super::{Error, LiveMap, Result};

/// Capacity of both the disk-write queue and the live broadcast ring. They must
/// stay equal: the live-stream lag heal relies on any item dropped from the
/// broadcast ring already having left the disk queue (so it is on disk, or at
/// most one item is mid-write). That holds only because a producer blocks on the
/// full disk queue before it can broadcast, so the ring cannot outrun the queue
/// by more than its own capacity. Raising the ring above the queue breaks it.
const RECORDING_QUEUE_CAPACITY: usize = 1024;

/// One item of a recording's primary data stream, broadcast to live viewers.
/// `offset` is the total bytes written through this item (its end position in
/// `data.ndjson`), so a viewer that loaded a snapshot covering the first `N`
/// bytes keeps only chunks with `offset > N` — splicing the live tail onto the
/// snapshot with neither a gap nor a duplicate. Both players use this: the
/// snapshot boundary is the `Content-Length` of the raw file they fetched.
#[derive(Clone, Debug)]
pub struct LiveChunk {
    pub offset: u64,
    pub data: Bytes,
}

#[derive(Clone)]
pub struct RawRecordingWriter {
    sender: mpsc::Sender<Bytes>,
    live_sender: broadcast::Sender<LiveChunk>,
    /// Running byte offset to hand out. Live viewers rely on this matching the
    /// on-disk byte order, which holds because every write to a recording is
    /// serialized by `NDJsonRecordingWriter`'s `write_order` lock: that writer is not
    /// `Clone`, so tasks share the one instance (through an `Arc`) and its single
    /// lock, and the counter can't diverge from disk order.
    offset: Arc<AtomicU64>,
    drop_signal: mpsc::Sender<()>,
}

impl RawRecordingWriter {
    /// With an encrypted `protection`, the archive's first entry is written
    /// before this returns, so a key the library refuses or a sink that
    /// cannot be written fails the recording's start
    pub(crate) async fn new(
        mut sink: RecordingSink,
        file_name: &'static str,
        live: Option<LiveMap>,
        shutdown: WriterShutdown,
        ticket: WriterTicket,
        protection: &Protection,
    ) -> Result<Self> {
        let recording_id = ticket.recording_id();
        let mut output = match protection.keys() {
            None => Output::Plain,
            Some(keys) => {
                let (archive, first) = SegmentedArchive::start(keys.clone(), file_name)?;
                sink.write_all(&Bytes::from(first)).await?;
                sink.flush().await?;
                Output::Encrypted(archive)
            }
        };
        let (sender, mut receiver) = mpsc::channel::<Bytes>(RECORDING_QUEUE_CAPACITY);
        let (drop_signal, mut drop_receiver) = mpsc::channel(1);
        let WriterShutdown { token, tracker } = shutdown;

        // Register in the live-subscription map only when this file is the live stream
        // (see `RecordingWriterOpener::open`). Sidecars pass `None` so they don't clobber
        // the data writer's entry, which shares the same recording id.
        let live_sender = broadcast::channel(RECORDING_QUEUE_CAPACITY).0;
        if let Some(live) = live {
            {
                let mut live = live.lock().await;
                live.insert(recording_id, live_sender.clone());
            }
            tokio::spawn({
                let id = recording_id;
                async move {
                    let _ = drop_receiver.recv().await;
                    let mut live = live.lock().await;
                    live.remove(&id);
                }
            });
        }

        tracker.spawn(async move {
            let mut written = true;
            try_block!(async {
                let mut last_flush = Instant::now();
                loop {
                    output.tick(&mut sink).await?;
                    if last_flush.elapsed() > Duration::from_secs(5) {
                        last_flush = Instant::now();
                        sink.flush().await?;
                    }
                    tokio::select! {
                        data = receiver.recv() => match data {
                            Some(bytes) => {
                                output.write(&mut sink, bytes).await?;
                            }
                            None => break,
                        },
                        () = token.cancelled() => break,
                        () = tokio::time::sleep(Duration::from_millis(5000)) => ()
                    }
                }

                // Drain receiver in case writer was shut down
                while let Ok(bytes) = receiver.try_recv() {
                    output.write(&mut sink, bytes).await?;
                }
                // Only a file written in full is closed: after a failed write
                // an encrypted file stays without its open segment and the
                // archive's end, and reads as truncated rather than complete
                output.finish(&mut sink).await?;
                Ok::<(), anyhow::Error>(())
            } catch (error: anyhow::Error) {
                written = false;
                error!(%error, "Failed to write recording");
            });

            // Crashed writer leaves the recording scratch as-is
            try_block!(async {
                let scratch = sink.finalize().await?;
                if written {
                    ticket.finished(scratch).await?;
                }
                Ok::<(), Error>(())
            } catch (error: Error) {
                error!(%error, "Failed to finalize recording");
            });
        });

        Ok(Self {
            sender,
            live_sender,
            offset: Arc::new(AtomicU64::new(0)),
            drop_signal,
        })
    }

    pub async fn write(&self, data: &[u8]) -> Result<()> {
        let data = Bytes::from(data.to_vec());
        self.sender
            .send(data.clone())
            .await
            .map_err(|_| Error::Closed)?;
        // Tag with the end byte offset (bytes written through this item) after it
        // is durably queued, so a live viewer's offset matches the on-disk order.
        let offset = self.offset.fetch_add(data.len() as u64, Ordering::SeqCst) + data.len() as u64;
        let _ = self.live_sender.send(LiveChunk { offset, data });
        Ok(())
    }
}

impl Drop for RawRecordingWriter {
    fn drop(&mut self) {
        let signal = std::mem::replace(&mut self.drop_signal, mpsc::channel(1).0);
        tokio::spawn(async move { signal.send(()).await });
    }
}

/// What the writer task puts in the sink: the items as they are, or an
/// archive of encrypted segments of them ([`SegmentedArchive`]). Items are
/// handled whole, one at a time, so segments end at item boundaries.
/// After [`Self::finish`] it is `Closed` and writes nothing more, so nothing
/// can follow an encrypted archive's end, plain or otherwise.
enum Output {
    Plain,
    Encrypted(SegmentedArchive),
    Closed,
}

impl Output {
    async fn write(&mut self, sink: &mut RecordingSink, item: Bytes) -> Result<()> {
        match self {
            Self::Plain => sink.write_all(&item).await,
            Self::Encrypted(archive) => {
                let entry = archive.write_item(&item, Instant::now())?;
                Self::put(sink, entry).await
            }
            Self::Closed => Err(Error::Closed),
        }
    }

    /// Closes a segment whose time is up
    async fn tick(&mut self, sink: &mut RecordingSink) -> Result<()> {
        match self {
            Self::Plain => Ok(()),
            Self::Encrypted(archive) => {
                let entry = archive.tick(Instant::now())?;
                Self::put(sink, entry).await
            }
            Self::Closed => Err(Error::Closed),
        }
    }

    async fn finish(&mut self, sink: &mut RecordingSink) -> Result<()> {
        match std::mem::replace(self, Self::Closed) {
            Self::Plain | Self::Closed => Ok(()),
            Self::Encrypted(archive) => Self::put(sink, archive.finish()?).await,
        }
    }

    /// A closed segment's entry, flushed at once so that an abrupt stop
    /// leaves it whole
    async fn put(sink: &mut RecordingSink, entry: Vec<u8>) -> Result<()> {
        if entry.is_empty() {
            return Ok(());
        }
        sink.write_all(&Bytes::from(entry)).await?;
        sink.flush().await
    }
}

pub struct NDJsonRecordingWriter {
    pub(crate) inner: RawRecordingWriter,
    write_order: Mutex<()>,
}

impl NDJsonRecordingWriter {
    pub(crate) fn new(inner: RawRecordingWriter) -> Self {
        Self {
            inner,
            write_order: Mutex::new(()),
        }
    }

    pub async fn write_json_line<I: Serialize>(&self, value: I) -> Result<usize> {
        // A fresh buffer per line: one kept across lines would stay as large
        // as the largest line for as long as the writer lives
        let mut line = serde_json::to_vec(&value).map_err(Error::Serialization)?;
        line.push(b'\n');
        let _order = self.write_order.lock().await;
        self.inner.write(&line).await?;
        Ok(line.len())
    }
}

mod completion {
    use super::*;

    pub struct WriterShutdown {
        pub token: CancellationToken,
        pub tracker: TaskTracker,
    }

    /// One completion struct shared by multiple writers (index, data) of one recording
    /// Writers get completion tickets via register_writer and the last ticket to close finalizes the DB entry
    pub struct RecordingCompletion {
        db: DatabaseConnection,
        recording_id: Uuid,
        state: Mutex<CompletionState>,
    }

    #[derive(Default)]
    struct CompletionState {
        open_writers: usize,
        /// Scratch files of the finished writers to be removed on completion
        scratch_paths: Vec<PathBuf>,
    }

    impl RecordingCompletion {
        pub fn new(db: DatabaseConnection, recording_id: Uuid) -> Arc<Self> {
            Arc::new(Self {
                db,
                recording_id,
                state: Mutex::default(),
            })
        }

        pub async fn register_writer(self: &Arc<Self>) -> WriterTicket {
            self.state.lock().await.open_writers += 1;
            WriterTicket {
                completion: self.clone(),
            }
        }
    }

    /// A ticket dropped without [`Self::finished`] keeps its recording from ever ending.
    #[must_use]
    pub struct WriterTicket {
        completion: Arc<RecordingCompletion>,
    }

    impl WriterTicket {
        pub fn recording_id(&self) -> Uuid {
            self.completion.recording_id
        }

        /// Hands over the writer's scratch path. The last ticket to finish marks the
        /// recording ended and only then removes every scratch, so a failure before
        /// that point leaves them all in place.
        pub async fn finished(self, scratch: Option<PathBuf>) -> Result<()> {
            use sea_orm::ActiveValue::Set;

            let completion = &self.completion;
            {
                let mut state = completion.state.lock().await;
                state.scratch_paths.extend(scratch);
                state.open_writers = state.open_writers.saturating_sub(1);
                if state.open_writers > 0 {
                    return Ok(());
                }
            }

            let recording = Recording::Entity::find_by_id(completion.recording_id)
                .one(&completion.db)
                .await?
                .ok_or_else(|| {
                    DbErr::RecordNotFound(format!("recording {}", completion.recording_id))
                })?;
            let mut model: Recording::ActiveModel = recording.into();
            model.ended = Set(Some(OffsetDateTime::now_utc()));
            model.update(&completion.db).await?;

            let scratch_paths = std::mem::take(&mut completion.state.lock().await.scratch_paths);
            for path in scratch_paths {
                if let Err(error) = tokio::fs::remove_file(&path).await {
                    error!(%error, ?path, "Failed to remove local recording scratch");
                }
            }
            Ok(())
        }
    }
}

pub use completion::{RecordingCompletion, WriterShutdown, WriterTicket};

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::recordings::encryption::test_keys::{identity, stored};

    /// Once finished, an output writes nothing more: no plaintext after an
    /// encrypted archive's end, and nothing after a plain file's end
    #[tokio::test]
    async fn a_finished_output_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let protection = Protection::resolve(true, &[stored(&identity(), "one")]).unwrap();
        let (archive, first) =
            SegmentedArchive::start(protection.keys().unwrap().clone(), "data.ndjson").unwrap();
        for (name, mut output, start) in [
            ("encrypted", Output::Encrypted(archive), first),
            ("plain", Output::Plain, vec![]),
        ] {
            let path = dir.path().join(name);
            let mut sink = RecordingSink::Disk(
                tokio::fs::File::options()
                    .append(true)
                    .create(true)
                    .open(&path)
                    .await
                    .unwrap(),
            );
            sink.write_all(&Bytes::from(start)).await.unwrap();
            output
                .write(&mut sink, Bytes::from_static(b"before\n"))
                .await
                .unwrap();
            output.finish(&mut sink).await.unwrap();
            sink.flush().await.unwrap();
            let finished = std::fs::read(&path).unwrap();

            assert!(matches!(
                output
                    .write(&mut sink, Bytes::from_static(b"after\n"))
                    .await,
                Err(Error::Closed)
            ));
            assert!(matches!(output.tick(&mut sink).await, Err(Error::Closed)));
            output.finish(&mut sink).await.unwrap();
            sink.flush().await.unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), finished, "{name}");
        }
    }
}
