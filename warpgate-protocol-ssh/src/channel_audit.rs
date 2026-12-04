use std::panic::{AssertUnwindSafe, catch_unwind};

use tracing::{info, warn};
use uuid::Uuid;
use warpgate_common::UserSessionId;
use warpgate_core::recordings::{self, TerminalRecorder, TerminalRecordingStreamId};

use crate::command_detector::CommandDetector;
use crate::common::PtyRequest;
use crate::sftp_audit::SftpAudit;

/// Encapsulates channel recording and command detection
pub struct ChannelAudit {
    session_id: UserSessionId,
    channel_id: Uuid,
    recording: Recording,
    detection: Detection,
    sftp: Option<Box<SftpAudit>>,
    sftp_requested: bool,
}

/// Command detection runs a terminal emulator over bytes the target and the
/// client control. Every call into it is isolated: a panic inside ends
/// detection for this channel only, and the traffic, the recording and the
/// SFTP audit go on
enum Detection {
    /// Not started, or switched off in the configuration. No emulator exists
    Off,
    On(Box<CommandDetector>),
    /// Detection failed on this channel. It never restarts here
    Failed,
}

#[derive(Clone, Copy)]
enum DetectionStage {
    Start,
    Input,
    Output,
    Resize,
}

impl DetectionStage {
    const fn reason(self) -> &'static str {
        match self {
            Self::Start => "command detection failed while starting",
            Self::Input => "command detection failed on client input",
            Self::Output => "command detection failed on target output",
            Self::Resize => "command detection failed on a terminal resize",
        }
    }
}

enum Recording {
    Off,
    /// The recording starts later. Input received until then still reaches
    /// the target, so it is written to the recording when it starts
    Pending(Vec<u8>),
    On(TerminalRecorder),
}

impl ChannelAudit {
    pub const fn new(session_id: UserSessionId, channel_id: Uuid) -> Self {
        Self {
            session_id,
            channel_id,
            recording: Recording::Off,
            detection: Detection::Off,
            sftp: None,
            sftp_requested: false,
        }
    }

    pub fn await_recorder(&mut self) {
        if matches!(self.recording, Recording::Off) {
            self.recording = Recording::Pending(vec![]);
        }
    }

    /// `None` when recording is disabled
    pub async fn set_recorder(
        &mut self,
        recorder: Option<TerminalRecorder>,
    ) -> recordings::Result<()> {
        let Some(recorder) = recorder else {
            self.recording = Recording::Off;
            return Ok(());
        };
        if let Recording::Pending(input) = &self.recording
            && !input.is_empty()
        {
            recorder
                .write(TerminalRecordingStreamId::Input, input)
                .await?;
        }
        self.recording = Recording::On(recorder);
        Ok(())
    }

    /// `enabled` is the `ssh.shell_command_detection` setting. When it is
    /// off, no emulator is created. A channel whose detection failed keeps it
    /// stopped
    pub fn start_command_detection(&mut self, enabled: bool, cols: u16, rows: u16) {
        if !enabled || matches!(self.detection, Detection::Failed) {
            return;
        }
        match catch_unwind(|| CommandDetector::new(cols, rows)) {
            Ok(detector) => self.detection = Detection::On(Box::new(detector)),
            Err(_) => self.detection_failed(DetectionStage::Start),
        }
    }

    /// Run `step` on the detector. A panic inside it is caught here: the
    /// detector is dropped and one `SshShellCommandAuditGap1` event is logged
    fn detect<T>(
        &mut self,
        stage: DetectionStage,
        step: impl FnOnce(&mut CommandDetector) -> T,
    ) -> Option<T> {
        let Detection::On(detector) = &mut self.detection else {
            return None;
        };
        // The detector is never touched again after a panic, so its state
        // being inconsistent does not matter
        if let Ok(value) = catch_unwind(AssertUnwindSafe(|| step(detector))) {
            return Some(value);
        }
        self.detection_failed(stage);
        None
    }

    fn detection_failed(&mut self, stage: DetectionStage) {
        self.detection = Detection::Failed;
        warn!(
            target: "audit",
            _type = "SshShellCommandAuditGap1",
            session = %self.session_id,
            channel_id = %self.channel_id,
            reason = stage.reason(),
            "Stopped detecting shell commands on this channel"
        );
    }

    pub fn start_sftp_audit(&mut self) {
        if !self.sftp_requested {
            self.sftp_requested = true;
            self.sftp = Some(Box::default());
        }
    }

    fn observe_sftp(&mut self, data: &[u8], from_client: bool) {
        if let Some(sftp) = &mut self.sftp
            && let Err(error) = sftp.observe(self.session_id, self.channel_id, data, from_client)
        {
            warn!(
                target: "audit",
                _type = "SshSftpAuditGap1",
                session = %self.session_id,
                channel_id = %self.channel_id,
                reason = %error,
                "Could not continue parsing SFTP metadata"
            );
            self.sftp = None;
        }
    }

    pub async fn on_input(&mut self, data: &[u8]) -> recordings::Result<()> {
        self.observe_sftp(data, true);
        self.record(TerminalRecordingStreamId::Input, data).await?;
        self.detect(DetectionStage::Input, |detector| detector.on_input(data));
        Ok(())
    }

    pub async fn on_output(&mut self, data: &[u8]) -> recordings::Result<()> {
        self.observe_sftp(data, false);
        self.record(TerminalRecordingStreamId::Output, data).await?;
        if let Some(command) = self
            .detect(DetectionStage::Output, |detector| detector.on_output(data))
            .flatten()
        {
            info!(
                target: "audit",
                _type = "SshShellCommandObserved1",
                session = %self.session_id,
                channel_id = %self.channel_id,
                %command,
                "Observed SSH shell command"
            );
        }
        Ok(())
    }

    pub async fn on_error_output(&mut self, data: &[u8]) -> recordings::Result<()> {
        self.record(TerminalRecordingStreamId::Error, data).await
    }

    pub async fn on_resize(&mut self, pty: &PtyRequest) -> recordings::Result<()> {
        if let Recording::On(recorder) = &self.recording {
            recorder
                .write_pty_resize(pty.col_width, pty.row_height)
                .await?;
        }
        let (cols, rows) = pty.screen_size();
        self.detect(DetectionStage::Resize, |detector| {
            detector.on_resize(cols, rows);
        });
        Ok(())
    }

    async fn record(
        &mut self,
        stream: TerminalRecordingStreamId,
        data: &[u8],
    ) -> recordings::Result<()> {
        match (&mut self.recording, stream) {
            (Recording::On(recorder), stream) => recorder.write(stream, data).await,
            (Recording::Pending(input), TerminalRecordingStreamId::Input) => {
                input.extend_from_slice(data);
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

impl Drop for ChannelAudit {
    fn drop(&mut self) {
        if let Some(sftp) = &self.sftp {
            sftp.report_unanswered(self.session_id, self.channel_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;

    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, EntityTrait, IntoActiveModel};
    use time::OffsetDateTime;
    use tracing::field::{Field, Visit};
    use tracing::{Event, Subscriber};
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::{Context, SubscriberExt};
    use warpgate_common::{GlobalParams, NodeId, TargetId, TargetSessionId};
    use warpgate_core::recordings::{SessionRecordings, TerminalRecordingItem};
    use warpgate_db_entities::Parameters::{
        self, ConfigMigrationValues, set_config_migration_values,
    };
    use warpgate_db_entities::Recording;
    use warpgate_db_migrations::migrate_database;

    use super::*;

    // -- audit events -------------------------------------------------------

    type Fields = HashMap<String, String>;

    struct Capture;

    struct Visitor<'a>(&'a mut Fields);

    impl Visit for Visitor<'_> {
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.insert(field.name().to_owned(), value.to_owned());
        }

        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name().to_owned(), format!("{value:?}"));
        }
    }

    impl<S: Subscriber> Layer<S> for Capture {
        fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
            if event.metadata().target() != "audit" {
                return;
            }
            let mut fields = Fields::new();
            event.record(&mut Visitor(&mut fields));
            if let Ok(mut events) = events().lock() {
                events.push(fields);
            }
        }
    }

    /// Every audit event this test binary emits. Installed once and globally:
    /// a callsite first reached with no subscriber is cached as uninteresting
    /// for the whole process, so a per-test subscriber would miss events
    fn events() -> &'static Mutex<Vec<Fields>> {
        static EVENTS: OnceLock<Mutex<Vec<Fields>>> = OnceLock::new();
        EVENTS.get_or_init(|| Mutex::new(Vec::new()))
    }

    fn capture_audit_events() {
        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| {
            let _ = tracing::subscriber::set_global_default(
                tracing_subscriber::registry().with(Capture),
            );
        });
    }

    /// The audit events of one `_type` logged for one channel
    fn audited(channel_id: Uuid, event_type: &str) -> Vec<Fields> {
        let channel = channel_id.to_string();
        events()
            .lock()
            .unwrap()
            .iter()
            .filter(|fields| {
                fields.get("channel_id") == Some(&channel)
                    && fields.get("_type").map(String::as_str) == Some(event_type)
            })
            .cloned()
            .collect()
    }

    // -- recordings ---------------------------------------------------------

    struct Recordings {
        db: DatabaseConnection,
        recordings: SessionRecordings,
        root: PathBuf,
        target_session_id: TargetSessionId,
    }

    impl Recordings {
        async fn new() -> Self {
            set_config_migration_values(ConfigMigrationValues::default());
            let db = Database::connect("sqlite::memory:").await.unwrap();
            migrate_database(&db).await.unwrap();
            let root = std::env::temp_dir().join(format!("wg-channel-audit-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();

            let mut parameters = Parameters::Entity::get(&db)
                .await
                .unwrap()
                .into_active_model();
            parameters.recordings_enable = Set(true);
            parameters.update(&db).await.unwrap();

            let params = GlobalParams::new(root.join("warpgate.yaml"), false).unwrap();
            let recordings =
                SessionRecordings::new(db.clone(), &params, NodeId(Uuid::from_u128(1)));

            let target_session_id = TargetSessionId(Uuid::new_v4());
            warpgate_db_entities::TargetSession::ActiveModel {
                id: Set(target_session_id),
                user_session_id: Set(UserSessionId(Uuid::new_v4())),
                target_snapshot: Set("{}".into()),
                target_id: Set(TargetId(Uuid::new_v4())),
                started: Set(OffsetDateTime::now_utc()),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();

            Self {
                db,
                recordings,
                root,
                target_session_id,
            }
        }

        async fn recorder(&self) -> TerminalRecorder {
            self.recordings
                .start(&self.target_session_id, ())
                .await
                .unwrap()
                .unwrap()
        }

        /// The items of the one recording, once its writers have finished
        async fn items(&self) -> Vec<TerminalRecordingItem> {
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let ended = Recording::Entity::find()
                        .one(&self.db)
                        .await
                        .unwrap()
                        .and_then(|recording| recording.ended);
                    if ended.is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            let path = find(&self.root, "data.ndjson").unwrap();
            std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    impl Drop for Recordings {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn find(dir: &Path, name: &str) -> Option<PathBuf> {
        for entry in std::fs::read_dir(dir).ok()? {
            let path = entry.ok()?.path();
            if path.is_dir() {
                if let Some(found) = find(&path, name) {
                    return Some(found);
                }
            } else if path.file_name().is_some_and(|n| n == name) {
                return Some(path);
            }
        }
        None
    }

    /// The bytes of one stream, in order
    fn stream(items: &[TerminalRecordingItem], wanted: &TerminalRecordingStreamId) -> Vec<u8> {
        items
            .iter()
            .filter_map(|item| match item {
                TerminalRecordingItem::Data { stream, data, .. } if stream == wanted => {
                    Some(data.to_vec())
                }
                _ => None,
            })
            .flatten()
            .collect()
    }

    fn pty(cols: u32, rows: u32) -> PtyRequest {
        PtyRequest {
            term: "xterm".into(),
            col_width: cols,
            row_height: rows,
            pix_width: 0,
            pix_height: 0,
            modes: vec![],
        }
    }

    // -- helpers ------------------------------------------------------------

    /// A prompt, a typed command echoed back, and Enter
    async fn exchange(audit: &mut ChannelAudit, command: &str, sent: &mut Sent) {
        sent.output(audit, b"\r\nuser@host:~$ ").await;
        sent.input(audit, command.as_bytes()).await;
        sent.output(audit, command.as_bytes()).await;
        sent.input(audit, b"\r").await;
        sent.output(audit, b"\r\n").await;
    }

    /// What reached the audit, to compare with the recording. Every call must
    /// succeed: an error is what would stop the session's traffic
    #[derive(Default)]
    struct Sent {
        input: Vec<u8>,
        output: Vec<u8>,
    }

    impl Sent {
        async fn input(&mut self, audit: &mut ChannelAudit, data: &[u8]) {
            audit.on_input(data).await.unwrap();
            self.input.extend_from_slice(data);
        }

        async fn output(&mut self, audit: &mut ChannelAudit, data: &[u8]) {
            audit.on_output(data).await.unwrap();
            self.output.extend_from_slice(data);
        }
    }

    fn fail_next_detection_call(audit: &mut ChannelAudit) {
        let Detection::On(detector) = &mut audit.detection else {
            panic!("detection is not running");
        };
        detector.fail_next_call();
    }

    fn commands(channel_id: Uuid) -> Vec<String> {
        audited(channel_id, "SshShellCommandObserved1")
            .into_iter()
            .filter_map(|fields| fields.get("command").cloned())
            .collect()
    }

    #[derive(Clone, Copy, Debug)]
    enum Failure {
        Input,
        Output,
        Resize,
    }

    // -- tests --------------------------------------------------------------

    /// A failure inside detection, at any of its entry points, ends detection
    /// for that channel with one gap event. Every call still succeeds, so the
    /// session forwards the traffic, and the recording holds every byte.
    #[tokio::test]
    async fn a_detection_failure_stops_detection_and_nothing_else() {
        capture_audit_events();
        for failure in [Failure::Input, Failure::Output, Failure::Resize] {
            let recordings = Recordings::new().await;
            let session_id = UserSessionId(Uuid::new_v4());
            let channel_id = Uuid::new_v4();
            let mut audit = ChannelAudit::new(session_id, channel_id);
            audit
                .set_recorder(Some(recordings.recorder().await))
                .await
                .unwrap();
            audit.on_resize(&pty(80, 24)).await.unwrap();
            audit.start_command_detection(true, 80, 24);
            let mut sent = Sent::default();

            exchange(&mut audit, "echo before", &mut sent).await;
            assert_eq!(commands(channel_id), ["echo before"], "{failure:?}");

            fail_next_detection_call(&mut audit);
            match failure {
                Failure::Input => sent.input(&mut audit, b"x").await,
                Failure::Output => sent.output(&mut audit, b"x").await,
                Failure::Resize => audit.on_resize(&pty(100, 30)).await.unwrap(),
            }
            assert!(matches!(audit.detection, Detection::Failed), "{failure:?}");
            let gaps = audited(channel_id, "SshShellCommandAuditGap1");
            assert_eq!(gaps.len(), 1, "{failure:?}");
            assert_eq!(gaps[0].get("session"), Some(&session_id.to_string()));
            assert!(gaps[0].get("reason").is_some_and(|r| !r.is_empty()));

            // Traffic goes on. Detection stays off and logs nothing more,
            // even when the session asks to start it again
            exchange(&mut audit, "echo after", &mut sent).await;
            audit.on_resize(&pty(120, 40)).await.unwrap();
            audit.start_command_detection(true, 120, 40);
            assert!(matches!(audit.detection, Detection::Failed), "{failure:?}");
            exchange(&mut audit, "echo restarted", &mut sent).await;
            assert_eq!(commands(channel_id), ["echo before"], "{failure:?}");
            assert_eq!(audited(channel_id, "SshShellCommandAuditGap1").len(), 1);

            drop(audit);
            let items = recordings.items().await;
            assert_eq!(
                stream(&items, &TerminalRecordingStreamId::Input),
                sent.input,
                "{failure:?}"
            );
            assert_eq!(
                stream(&items, &TerminalRecordingStreamId::Output),
                sent.output,
                "{failure:?}"
            );
            let resizes = items
                .iter()
                .filter(|item| matches!(item, TerminalRecordingItem::PtyResize { .. }))
                .count();
            let expected = if matches!(failure, Failure::Resize) {
                3
            } else {
                2
            };
            assert_eq!(resizes, expected, "{failure:?}");
        }
    }

    /// One channel's failure leaves another channel's detection and the
    /// failed channel's own SFTP audit running
    #[tokio::test]
    async fn a_detection_failure_leaves_other_channels_and_the_sftp_audit_alone() {
        capture_audit_events();
        let session_id = UserSessionId(Uuid::new_v4());

        let failing_id = Uuid::new_v4();
        let mut failing = ChannelAudit::new(session_id, failing_id);
        failing.start_command_detection(true, 80, 24);
        failing.start_sftp_audit();
        let other_id = Uuid::new_v4();
        let mut other = ChannelAudit::new(session_id, other_id);
        other.start_command_detection(true, 80, 24);
        let mut sent = Sent::default();

        fail_next_detection_call(&mut failing);
        // SFTP open of "/a", then the server's version and handle replies
        let open = b"\x00\x00\x00\x13\x03\x00\x00\x00\x01\x00\x00\x00\x02/a\x00\x00\x00\x02\x00\x00\x00\x00";
        sent.input(&mut failing, open).await;
        sent.output(&mut failing, b"\x00\x00\x00\x05\x02\x00\x00\x00\x03")
            .await;
        sent.output(
            &mut failing,
            b"\x00\x00\x00\x0a\x66\x00\x00\x00\x01\x00\x00\x00\x01h",
        )
        .await;

        assert!(matches!(failing.detection, Detection::Failed));
        assert_eq!(audited(failing_id, "SshShellCommandAuditGap1").len(), 1);
        let operations = audited(failing_id, "SshSftpOperation1");
        assert_eq!(operations.len(), 1);
        assert_eq!(
            operations[0].get("operation").map(String::as_str),
            Some("open")
        );
        assert!(audited(failing_id, "SshSftpAuditGap1").is_empty());

        exchange(&mut other, "uname -a", &mut sent).await;
        assert_eq!(commands(other_id), ["uname -a"]);
        assert!(audited(other_id, "SshShellCommandAuditGap1").is_empty());
    }

    /// The default configuration runs no command detection
    #[test]
    fn the_default_configuration_creates_no_emulator() {
        let mut audit = ChannelAudit::new(UserSessionId(Uuid::new_v4()), Uuid::new_v4());
        let enabled = warpgate_common::SshConfig::default().shell_command_detection;
        audit.start_command_detection(enabled, 80, 24);
        assert!(matches!(audit.detection, Detection::Off));
    }

    /// With `ssh.shell_command_detection` off, no emulator is created and no
    /// command is logged, while the recording is unchanged
    #[tokio::test]
    async fn detection_switched_off_creates_no_emulator() {
        capture_audit_events();
        let recordings = Recordings::new().await;
        let channel_id = Uuid::new_v4();
        let mut audit = ChannelAudit::new(UserSessionId(Uuid::new_v4()), channel_id);
        audit
            .set_recorder(Some(recordings.recorder().await))
            .await
            .unwrap();
        audit.start_command_detection(false, 80, 24);
        assert!(matches!(audit.detection, Detection::Off));

        let mut sent = Sent::default();
        exchange(&mut audit, "id", &mut sent).await;
        audit.on_resize(&pty(100, 30)).await.unwrap();
        assert!(matches!(audit.detection, Detection::Off));
        assert!(commands(channel_id).is_empty());
        assert!(audited(channel_id, "SshShellCommandAuditGap1").is_empty());

        drop(audit);
        let items = recordings.items().await;
        assert_eq!(
            stream(&items, &TerminalRecordingStreamId::Output),
            sent.output
        );
        assert_eq!(
            stream(&items, &TerminalRecordingStreamId::Input),
            sent.input
        );
    }
}

#[cfg(test)]
#[path = "channel_audit_sftp_tests.rs"]
mod sftp_tests;
