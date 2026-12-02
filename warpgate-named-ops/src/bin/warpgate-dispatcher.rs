//! Target-side gate for named operations.
//!
//! sshd runs this for the agent account through `ForceCommand`. It reads the
//! request from `SSH_ORIGINAL_COMMAND`, checks it against the root-owned
//! catalog with the same code as the gateway, and starts the program
//! directly, without a shell, with a fixed environment, a time limit and an
//! output limit.
//!
//! An operation that runs as another account goes through a second stage:
//! the dispatcher re-executes itself with `sudo -n -u ACCOUNT -- SELF
//! --stage2 -- TOKENS...`, allowed by a fixed sudoers rule. The second stage
//! checks the request again as that account before starting the program, so
//! calling the sudo rule directly gains nothing either.
//!
//! Exit codes: the program's own, or 124 time limit, 125 output limit,
//! 126 refused, 70 internal error.

use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use warpgate_named_ops::types::ParamType;
use warpgate_named_ops::{Allowed, Catalog, Invocation, decide};

const CATALOG_PATH: &str = "/etc/warpgate-dispatcher/catalog";
const ALLOW_CHANGE_PATH: &str = "/etc/warpgate-dispatcher/allow-change";
const SELF_PATH: &str = "/usr/local/libexec/warpgate-dispatcher";
const SUDO_PATH: &str = "/usr/bin/sudo";
const PASSWD_PATH: &str = "/etc/passwd";

const EXIT_TIMEOUT: u8 = 124;
const EXIT_OUTPUT_LIMIT: u8 = 125;
const EXIT_REFUSED: u8 = 126;
const EXIT_INTERNAL: u8 = 70;

/// The only environment a program sees
const ENVIRONMENT: [(&str, &str); 8] = [
    ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
    ("LANG", "C.UTF-8"),
    ("LC_ALL", "C.UTF-8"),
    ("HOME", "/"),
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("SYSTEMD_PAGER", ""),
    ("SYSTEMD_COLORS", "0"),
    ("NO_COLOR", "1"),
];

enum Stage {
    /// From `ForceCommand`: the request is in `SSH_ORIGINAL_COMMAND`
    First,
    /// From the sudo rule: the request tokens follow `--`
    Second(Vec<String>),
}

fn main() -> ExitCode {
    let stage = match parse_command_line(std::env::args().skip(1)) {
        Ok(stage) => stage,
        Err(message) => return refuse(&message),
    };
    match run(stage) {
        Ok(code) => code,
        Err(Failure::Refused(message)) => refuse(&message),
        Err(Failure::Internal(message)) => {
            let _ = writeln!(io::stderr(), "warpgate-dispatcher: {message}");
            log(&format!("error: {message}"));
            ExitCode::from(EXIT_INTERNAL)
        }
    }
}

fn parse_command_line(mut args: impl Iterator<Item = String>) -> Result<Stage, String> {
    match args.next().as_deref() {
        None => Ok(Stage::First),
        Some("--stage2") => match args.next().as_deref() {
            Some("--") => Ok(Stage::Second(args.collect())),
            _ => Err("usage: warpgate-dispatcher --stage2 -- TOKENS...".into()),
        },
        Some(_) => Err("this program takes no options".into()),
    }
}

enum Failure {
    Refused(String),
    Internal(String),
}

fn run(stage: Stage) -> Result<ExitCode, Failure> {
    let catalog_text = read_trusted(Path::new(CATALOG_PATH)).map_err(Failure::Internal)?;
    let catalog = Catalog::parse(&catalog_text).map_err(|e| Failure::Internal(e.to_string()))?;
    let granted = match read_trusted(Path::new(ALLOW_CHANGE_PATH)) {
        Ok(text) => parse_allow_change(&text),
        Err(_) if !Path::new(ALLOW_CHANGE_PATH).exists() => vec![],
        Err(message) => return Err(Failure::Internal(message)),
    };
    let allowed = Allowed {
        read: true,
        granted: &granted,
    };

    let request = match &stage {
        Stage::First => std::env::var_os("SSH_ORIGINAL_COMMAND")
            .ok_or_else(|| Failure::Refused("interactive sessions are not allowed".into()))?
            .into_encoded_bytes(),
        Stage::Second(tokens) => tokens.join(" ").into_bytes(),
    };
    let invocation = decide(&catalog, &request, &allowed)
        .map_err(|refusal| Failure::Refused(refusal.to_string()))?;
    check_paths(&invocation)?;

    let passwd = std::fs::read_to_string(PASSWD_PATH)
        .map_err(|e| Failure::Internal(format!("cannot read {PASSWD_PATH}: {e}")))?;
    let current_uid = std::fs::metadata("/proc/self")
        .map_err(|e| Failure::Internal(format!("cannot read /proc/self: {e}")))?
        .uid();
    let run_as_uid = uid_of(&passwd, &invocation.operation.run_as).ok_or_else(|| {
        Failure::Internal(format!(
            "account {} does not exist",
            invocation.operation.run_as
        ))
    })?;

    if current_uid == run_as_uid {
        log(&format!("start: {}", invocation.canonical()));
        return execute(&invocation);
    }
    if matches!(stage, Stage::Second(_)) {
        // The sudo rule switched to some other account than the operation's
        return Err(Failure::Refused("wrong account for this operation".into()));
    }
    let canonical = invocation.canonical();
    let error = Command::new(SUDO_PATH)
        .arg("-n")
        .arg("-u")
        .arg(&invocation.operation.run_as)
        .arg("--")
        .arg(SELF_PATH)
        .arg("--stage2")
        .arg("--")
        .args(canonical.split(' '))
        .env_clear()
        .stdin(Stdio::null())
        .exec();
    Err(Failure::Internal(format!(
        "cannot run {SUDO_PATH}: {error}"
    )))
}

/// A file only root can have written: owned by root, not writable by group
/// or others, and the same for every directory above it. Not a symlink.
fn read_trusted(path: &Path) -> Result<String, String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    for checked in path.ancestors() {
        if checked.as_os_str().is_empty() {
            continue;
        }
        let metadata = std::fs::symlink_metadata(checked)
            .map_err(|e| format!("cannot read {}: {e}", checked.display()))?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(format!(
                "{} must be owned by root and not writable by others",
                checked.display()
            ));
        }
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(warpgate_named_ops::catalog::MAX_CATALOG_LEN as u64 + 1)
                .read_to_string(&mut text)
        })
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(text)
}

/// One operation name per line; `#` starts a comment
fn parse_allow_change(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A path argument must name an existing file without any symbolic link
/// on the way, so it cannot lead outside its allowed prefix
fn check_paths(invocation: &Invocation<'_>) -> Result<(), Failure> {
    for (param, (_, value)) in invocation
        .operation
        .params
        .iter()
        .zip(&invocation.arguments)
    {
        if matches!(param.kind, ParamType::Path(_)) {
            let resolved = std::fs::canonicalize(value).map_err(|_| {
                Failure::Refused(format!("refused: invalid_value ({})", param.name))
            })?;
            if resolved.as_os_str() != value.as_str() {
                return Err(Failure::Refused(format!(
                    "refused: invalid_value ({})",
                    param.name
                )));
            }
        }
    }
    Ok(())
}

fn uid_of(passwd: &str, account: &str) -> Option<u32> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let uid = fields.nth(1)?;
        (name == account).then(|| uid.parse().ok()).flatten()
    })
}

fn execute(invocation: &Invocation<'_>) -> Result<ExitCode, Failure> {
    let operation = invocation.operation;
    let program = Path::new(&operation.program);
    let metadata = std::fs::metadata(program)
        .map_err(|e| Failure::Internal(format!("cannot run {}: {e}", operation.program)))?;
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(Failure::Internal(format!(
            "{} must be owned by root and not writable by others",
            operation.program
        )));
    }

    let mut child = Command::new(program)
        .args(&invocation.argv)
        .env_clear()
        .envs(ENVIRONMENT)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Failure::Internal(format!("cannot run {}: {e}", operation.program)))?;

    let budget = Arc::new(AtomicU64::new(operation.max_output_bytes));
    let exceeded = Arc::new(AtomicBool::new(false));
    let copiers = [
        child.stdout.take().map(|out| {
            let (budget, exceeded) = (budget.clone(), exceeded.clone());
            std::thread::spawn(move || copy_limited(out, io::stdout(), &budget, &exceeded))
        }),
        child.stderr.take().map(|err| {
            let (budget, exceeded) = (budget.clone(), exceeded.clone());
            std::thread::spawn(move || copy_limited(err, io::stderr(), &budget, &exceeded))
        }),
    ];

    let deadline = Instant::now() + Duration::from_secs(operation.timeout_seconds);
    let mut stopped = None;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(e) => return Err(Failure::Internal(format!("cannot wait: {e}"))),
        }
        if stopped.is_none() {
            if exceeded.load(Ordering::SeqCst) {
                stopped = Some(EXIT_OUTPUT_LIMIT);
            } else if Instant::now() >= deadline {
                stopped = Some(EXIT_TIMEOUT);
            }
            if stopped.is_some() {
                let _ = child.kill();
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    for copier in copiers.into_iter().flatten() {
        let _ = copier.join();
    }
    // The program may end on its own once its output is cut (SIGPIPE) before
    // the loop above notices; the limit is still the reason it stopped
    if stopped.is_none() && exceeded.load(Ordering::SeqCst) {
        stopped = Some(EXIT_OUTPUT_LIMIT);
    }

    let code = match stopped {
        Some(code) => {
            let reason = if code == EXIT_TIMEOUT {
                "time limit reached"
            } else {
                "output limit reached"
            };
            let _ = writeln!(io::stderr(), "\nwarpgate-dispatcher: {reason}");
            code
        }
        None => match (status.code(), status.signal()) {
            (Some(code), _) => u8::try_from(code).unwrap_or(EXIT_INTERNAL),
            (None, Some(signal)) => u8::try_from(128 + signal).unwrap_or(EXIT_INTERNAL),
            (None, None) => EXIT_INTERNAL,
        },
    };
    log(&format!("exit {code}: {}", invocation.canonical()));
    Ok(ExitCode::from(code))
}

fn copy_limited(
    mut from: impl Read,
    mut to: impl Write,
    budget: &AtomicU64,
    exceeded: &AtomicBool,
) {
    let mut buffer = [0; 8192];
    loop {
        let read = match from.read(&mut buffer) {
            Ok(0) | Err(_) => return,
            Ok(read) => read,
        };
        let wanted = read as u64;
        let granted = take_budget(budget, wanted);
        let chunk = buffer.get(..granted as usize).unwrap_or_default();
        if to.write_all(chunk).and_then(|()| to.flush()).is_err() {
            return;
        }
        if granted < wanted {
            exceeded.store(true, Ordering::SeqCst);
            return;
        }
    }
}

/// Takes up to `wanted` bytes from the shared budget; returns how many.
/// A plain compare-and-swap loop, so it builds on any stable toolchain
fn take_budget(budget: &AtomicU64, wanted: u64) -> u64 {
    let mut left = budget.load(Ordering::SeqCst);
    loop {
        let granted = left.min(wanted);
        match budget.compare_exchange(left, left - granted, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return granted,
            Err(current) => left = current,
        }
    }
}

fn refuse(message: &str) -> ExitCode {
    let _ = writeln!(io::stderr(), "warpgate-dispatcher: {message}");
    log(&format!("refused: {message}"));
    ExitCode::from(EXIT_REFUSED)
}

/// Best effort: one line to the local syslog socket. The text is either
/// fixed or a canonical request, which is printable ASCII only.
fn log(message: &str) {
    if let Ok(socket) = UnixDatagram::unbound() {
        // facility auth (4), severity notice (5)
        let line = format!("<37>warpgate-dispatcher[{}]: {message}", std::process::id());
        let _ = socket.send_to(line.as_bytes(), "/dev/log");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line() {
        assert!(matches!(
            parse_command_line(std::iter::empty()),
            Ok(Stage::First)
        ));
        let args = ["--stage2", "--", "uptime"].map(String::from);
        assert!(
            matches!(parse_command_line(args.into_iter()), Ok(Stage::Second(t)) if t == ["uptime"])
        );
        for bad in [
            &["--catalog", "/tmp/x"][..],
            &["--stage2", "--catalog", "/tmp/x"],
            &["--stage2"],
            &["uptime"],
        ] {
            assert!(parse_command_line(bad.iter().map(|s| (*s).to_owned())).is_err());
        }
    }

    #[test]
    fn passwd_lookup() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nobserve:x:998:998::/:/usr/sbin/nologin\n";
        assert_eq!(uid_of(passwd, "root"), Some(0));
        assert_eq!(uid_of(passwd, "observe"), Some(998));
        assert_eq!(uid_of(passwd, "observ"), None);
    }

    #[test]
    fn allow_change_file() {
        assert_eq!(
            parse_allow_change("# comment\nrestart-unit\n\n  upgrade-package # why\n"),
            ["restart-unit", "upgrade-package"]
        );
    }

    #[test]
    fn output_is_cut_at_the_limit() {
        let budget = AtomicU64::new(10);
        let exceeded = AtomicBool::new(false);
        let mut out = vec![];
        copy_limited(&[b'x'; 100][..], &mut out, &budget, &exceeded);
        assert_eq!(out.len(), 10);
        assert!(exceeded.load(Ordering::SeqCst));

        let budget = AtomicU64::new(100);
        let exceeded = AtomicBool::new(false);
        let mut out = vec![];
        copy_limited(&[b'x'; 100][..], &mut out, &budget, &exceeded);
        assert_eq!(out.len(), 100);
        assert!(!exceeded.load(Ordering::SeqCst));
    }
}
