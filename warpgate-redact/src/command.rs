//! Command snapshots: a fixed argv run without a shell, with an empty
//! environment except a fixed `PATH`, no standard input, standard error
//! discarded (it may contain secrets), a timeout and an output limit. The
//! command runs in its own process group, which is killed on timeout.

use std::io::Read;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process_group};

/// Why a command snapshot failed. Never contains its output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandError {
    /// It could not be started.
    Spawn,
    /// It ran longer than the timeout.
    Timeout,
    /// It wrote more than the limit.
    TooLarge,
    /// It exited unsuccessfully (exit code, or 128 + signal).
    Failed(i32),
    /// Reading its output failed.
    Io,
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn => write!(f, "command could not be started"),
            Self::Timeout => write!(f, "command timed out"),
            Self::TooLarge => write!(f, "command output exceeded the limit"),
            Self::Failed(code) => write!(f, "command failed with status {code}"),
            Self::Io => write!(f, "reading command output failed"),
        }
    }
}

fn kill_group(pid: u32) {
    if let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) {
        let _ = kill_process_group(pid, Signal::KILL);
    }
}

/// Runs `argv` and returns its standard output.
pub fn run(argv: &[String], timeout: Duration, max_output: usize) -> Result<Vec<u8>, CommandError> {
    let Some((program, args)) = argv.split_first() else {
        return Err(CommandError::Spawn);
    };
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|_| CommandError::Spawn)?;
    let pid = child.id();
    let Some(stdout) = child.stdout.take() else {
        kill_group(pid);
        let _ = child.wait();
        return Err(CommandError::Io);
    };
    let (sender, receiver) = mpsc::channel();
    let limit = u64::try_from(max_output)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    std::thread::spawn(move || {
        let mut output = Vec::new();
        let result = stdout.take(limit).read_to_end(&mut output).map(|_| output);
        let _ = sender.send(result);
    });

    let deadline = Instant::now() + timeout;
    let output = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(remaining.min(Duration::from_millis(50))) {
            Ok(result) => break result.map_err(|_| CommandError::Io),
            Err(mpsc::RecvTimeoutError::Timeout) if remaining.is_zero() => {
                kill_group(pid);
                let _ = child.wait();
                return Err(CommandError::Timeout);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break Err(CommandError::Io),
        }
    };
    if output
        .as_ref()
        .is_ok_and(|output| output.len() > max_output)
    {
        kill_group(pid);
        let _ = child.wait();
        return Err(CommandError::TooLarge);
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                kill_group(pid);
                let _ = child.wait();
                return Err(CommandError::Timeout);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                kill_group(pid);
                return Err(CommandError::Io);
            }
        }
    };
    // Anything the command left behind in its group goes too.
    kill_group(pid);
    let output = output?;
    if !status.success() {
        let code = status
            .code()
            .or_else(|| status.signal().map(|signal| 128 + signal))
            .unwrap_or(-1);
        return Err(CommandError::Failed(code));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn output_timeout_limit_and_status() {
        let ok = run(
            &argv(&["/bin/sh", "-c", "echo '[1]'"]),
            Duration::from_secs(5),
            100,
        );
        assert_eq!(ok, Ok(b"[1]\n".to_vec()));
        let slow = run(
            &argv(&["/bin/sh", "-c", "sleep 5"]),
            Duration::from_millis(200),
            100,
        );
        assert_eq!(slow, Err(CommandError::Timeout));
        let big = run(
            &argv(&["/bin/sh", "-c", "yes"]),
            Duration::from_secs(5),
            1000,
        );
        assert_eq!(big, Err(CommandError::TooLarge));
        let failed = run(
            &argv(&["/bin/sh", "-c", "exit 3"]),
            Duration::from_secs(5),
            100,
        );
        assert_eq!(failed, Err(CommandError::Failed(3)));
        let env = run(&argv(&["/usr/bin/env"]), Duration::from_secs(5), 1000).unwrap();
        let mut lines: Vec<&[u8]> = env
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .collect();
        lines.sort_unstable();
        assert_eq!(
            lines,
            vec![&b"LC_ALL=C"[..], &b"PATH=/usr/sbin:/usr/bin:/sbin:/bin"[..]]
        );
    }
}
