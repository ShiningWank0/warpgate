//! Accepted registered commands ("operations" here), from acceptance until
//! their one finished record

use std::collections::HashMap;

use uuid::Uuid;

/// How an accepted operation ended, as far as the gateway can tell
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ending {
    /// The target reported an exit status
    ExitStatus(u32),
    /// The target reported that the program was killed by a signal
    ExitSignal(String),
    /// The channel closed without an exit status or signal
    ClosedWithoutStatus,
    /// The session ended while the operation was still running
    SessionEnded,
    /// Another accepted request on the same channel replaced it (the target
    /// refuses a second exec on a channel, so this should not happen)
    Replaced,
}

impl Ending {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::ExitStatus(_) => "exit_status",
            Self::ExitSignal(_) => "exit_signal",
            Self::ClosedWithoutStatus => "closed_without_status",
            Self::SessionEnded => "session_ended",
            Self::Replaced => "replaced",
        }
    }
}

/// Each accepted operation is in here until it is finished, so it is
/// finished exactly once
#[derive(Debug, Default)]
pub struct NamedRunning {
    running: HashMap<Uuid, String>,
}

impl NamedRunning {
    /// Starts tracking an accepted operation. Returns an operation that was
    /// still tracked on the same channel, which the caller finishes as
    /// [`Ending::Replaced`]
    pub fn start(&mut self, channel: Uuid, operation: String) -> Option<String> {
        self.running.insert(channel, operation)
    }

    /// The operation on this channel, if one is still unfinished. It is
    /// removed, so it is never finished twice
    pub fn finish(&mut self, channel: &Uuid) -> Option<String> {
        self.running.remove(channel)
    }

    /// Every unfinished operation, for the end of the session
    pub fn drain(&mut self) -> Vec<(Uuid, String)> {
        self.running.drain().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exit_signal_finishes_the_operation_once() {
        let mut running = NamedRunning::default();
        let channel = Uuid::new_v4();
        assert_eq!(running.start(channel, "slow".into()), None);
        assert_eq!(running.finish(&channel), Some("slow".into()));
        // The close that follows the signal finds nothing left to finish
        assert_eq!(running.finish(&channel), None);
    }

    #[test]
    fn a_close_without_status_finishes_the_operation() {
        let mut running = NamedRunning::default();
        let channel = Uuid::new_v4();
        running.start(channel, "uptime".into());
        assert_eq!(running.finish(&channel), Some("uptime".into()));
        assert!(running.drain().is_empty());
    }

    #[test]
    fn the_end_of_the_session_finishes_what_is_left() {
        let mut running = NamedRunning::default();
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        running.start(a, "slow".into());
        running.start(b, "uptime".into());
        running.finish(&b);
        assert_eq!(running.drain(), vec![(a, "slow".to_owned())]);
        assert!(running.drain().is_empty());
    }

    #[test]
    fn a_second_start_on_a_channel_hands_back_the_first() {
        let mut running = NamedRunning::default();
        let channel = Uuid::new_v4();
        running.start(channel, "a".into());
        assert_eq!(running.start(channel, "b".into()), Some("a".into()));
        assert_eq!(running.finish(&channel), Some("b".into()));
    }

    #[test]
    fn endings_have_stable_names() {
        assert_eq!(Ending::ExitStatus(0).kind(), "exit_status");
        assert_eq!(Ending::ExitSignal("KILL".into()).kind(), "exit_signal");
        assert_eq!(Ending::ClosedWithoutStatus.kind(), "closed_without_status");
        assert_eq!(Ending::SessionEnded.kind(), "session_ended");
    }
}
