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
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use warpgate_named_ops::types::ParamType;
use warpgate_named_ops::{Allowed, Catalog, Invocation, Refusal, decide};

const CATALOG_PATH: &str = "/etc/warpgate-dispatcher/catalog";
const ALLOW_CHANGE_PATH: &str = "/etc/warpgate-dispatcher/allow-change";
const SELF_PATH: &str = "/usr/local/libexec/warpgate-dispatcher";
const SUDO_PATH: &str = "/usr/bin/sudo";
const PASSWD_PATH: &str = "/etc/passwd";
const DPKG_STATUS_PATH: &str = "/var/lib/dpkg/status";
/// Used to stop the program's whole process group; the first that exists
const KILL_PATHS: [&str; 2] = ["/bin/kill", "/usr/bin/kill"];

const EXIT_TIMEOUT: u8 = 124;
const EXIT_OUTPUT_LIMIT: u8 = 125;
const EXIT_REFUSED: u8 = 126;
const EXIT_INTERNAL: u8 = 70;

/// How long the output pipes may stay open after the program ended or was
/// stopped. Processes it left behind can hold them; the dispatcher does not
/// wait for those
const PIPE_GRACE: Duration = Duration::from_secs(2);
/// Longest request text written to the log
const LOGGED_REQUEST_LEN: usize = 512;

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

/// What every log line of one run carries, so a direct attempt against the
/// target can be investigated from the target's log alone
struct Context {
    stage: &'static str,
    /// `SSH_CONNECTION` as sshd sets it; absent in the second stage, which
    /// sudo starts with a clean environment
    source: String,
    /// The operation name, once the request parsed far enough to have one
    operation: Option<String>,
    /// The request, bounded and with every byte outside printable ASCII
    /// escaped
    request: String,
}

impl Context {
    fn line(&self, outcome: &str) -> String {
        format!(
            "stage={} source={:?} operation={} request={:?} {outcome}",
            self.stage,
            self.source,
            self.operation.as_deref().unwrap_or("-"),
            self.request,
        )
    }
}

/// A bounded, printable form of untrusted bytes
fn sanitized(bytes: &[u8]) -> String {
    let shown = bytes.get(..LOGGED_REQUEST_LEN).unwrap_or(bytes);
    let mut text = shown.escape_ascii().to_string();
    if bytes.len() > LOGGED_REQUEST_LEN {
        text.push_str("...");
    }
    text
}

fn main() -> ExitCode {
    let stage = parse_command_line(std::env::args().skip(1));
    let mut context = Context {
        stage: match stage {
            Ok(Stage::Second(_)) => "2",
            _ => "1",
        },
        source: sanitized(
            std::env::var_os("SSH_CONNECTION")
                .unwrap_or_default()
                .as_encoded_bytes(),
        ),
        operation: None,
        request: String::new(),
    };
    let outcome = match stage {
        Ok(stage) => run(stage, &mut context),
        Err(message) => Err(Failure::Refused(message)),
    };
    match outcome {
        Ok(code) => code,
        Err(Failure::Refused(reason)) => {
            let _ = writeln!(io::stderr(), "warpgate-dispatcher: refused: {reason}");
            log(&context.line(&format!("refused: {reason}")));
            ExitCode::from(EXIT_REFUSED)
        }
        Err(Failure::Internal(message)) => {
            let _ = writeln!(io::stderr(), "warpgate-dispatcher: error: {message}");
            log(&context.line(&format!("error: {message}")));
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
    /// The reason, without a "refused" prefix
    Refused(String),
    Internal(String),
}

fn refusal_reason(refusal: &Refusal) -> String {
    match refusal {
        Refusal::InvalidValue(param) => format!("invalid_value ({param})"),
        _ => refusal.reason().to_owned(),
    }
}

fn run(stage: Stage, context: &mut Context) -> Result<ExitCode, Failure> {
    let request = match &stage {
        Stage::First => std::env::var_os("SSH_ORIGINAL_COMMAND")
            .ok_or_else(|| Failure::Refused("interactive sessions are not allowed".into()))?
            .into_encoded_bytes(),
        Stage::Second(tokens) => tokens.join(" ").into_bytes(),
    };
    context.request = sanitized(&request);
    context.operation = warpgate_named_ops::request::parse(&request)
        .ok()
        .map(|parsed| parsed.operation.to_owned());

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
        ticket: None,
    };

    let invocation = decide(&catalog, &request, &allowed)
        .map_err(|refusal| Failure::Refused(refusal_reason(&refusal)))?;
    check_paths(&invocation)?;
    check_packages(&invocation)?;

    let passwd = std::fs::read_to_string(PASSWD_PATH)
        .map_err(|e| Failure::Internal(format!("cannot read {PASSWD_PATH}: {e}")))?;
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| Failure::Internal(format!("cannot read /proc/self/status: {e}")))?;
    let current_uid = effective_uid(&status).ok_or_else(|| {
        Failure::Internal("cannot find the effective user id in /proc/self/status".into())
    })?;
    let run_as_uid = uid_of(&passwd, &invocation.operation.run_as).ok_or_else(|| {
        Failure::Internal(format!(
            "account {} does not exist",
            invocation.operation.run_as
        ))
    })?;

    if current_uid == run_as_uid {
        log(&context.line(&format!("start: {}", invocation.canonical())));
        return execute(&invocation, context);
    }
    if matches!(stage, Stage::Second(_)) {
        // The sudo rule switched to some other account than the operation's
        return Err(Failure::Refused("wrong account for this operation".into()));
    }
    let canonical = invocation.canonical();
    log(&context.line(&format!(
        "switch to {}: {canonical}",
        invocation.operation.run_as
    )));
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

/// The effective user id: the second field of the `Uid:` line in
/// `/proc/self/status` (real, effective, saved, filesystem)
fn effective_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().nth(1))
        .and_then(|id| id.parse().ok())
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
            let resolved = std::fs::canonicalize(value)
                .map_err(|_| Failure::Refused(format!("invalid_value ({})", param.name)))?;
            if resolved.as_os_str() != value.as_str() {
                return Err(Failure::Refused(format!("invalid_value ({})", param.name)));
            }
        }
    }
    Ok(())
}

/// A package argument must name a package installed on this host, exactly.
/// apt reads a name it cannot find as a pattern when it contains `.`, so a
/// name that exists is what keeps it to one package
fn check_packages(invocation: &Invocation<'_>) -> Result<(), Failure> {
    let packages: Vec<(&str, &str)> = invocation
        .operation
        .params
        .iter()
        .zip(&invocation.arguments)
        .filter(|(param, _)| matches!(param.kind, ParamType::Package))
        .map(|(param, (_, value))| (param.name.as_str(), value.as_str()))
        .collect();
    if packages.is_empty() {
        return Ok(());
    }
    let status = std::fs::read_to_string(DPKG_STATUS_PATH)
        .map_err(|e| Failure::Internal(format!("cannot read {DPKG_STATUS_PATH}: {e}")))?;
    for (param, value) in packages {
        if !is_installed(&status, value) {
            return Err(Failure::Refused(format!(
                "invalid_value ({param}): not an installed package"
            )));
        }
    }
    Ok(())
}

/// Whether the dpkg status database has a stanza for exactly this package
/// with the state "installed"
fn is_installed(status: &str, package: &str) -> bool {
    status.split("\n\n").any(|stanza| {
        let mut name = None;
        let mut state = None;
        for line in stanza.lines() {
            if let Some(value) = line.strip_prefix("Package: ") {
                name = Some(value);
            } else if let Some(value) = line.strip_prefix("Status: ") {
                state = Some(value);
            }
        }
        name == Some(package) && state.is_some_and(|s| s.ends_with(" installed"))
    })
}

fn uid_of(passwd: &str, account: &str) -> Option<u32> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let uid = fields.nth(1)?;
        (name == account).then(|| uid.parse().ok()).flatten()
    })
}

fn execute(invocation: &Invocation<'_>, context: &Context) -> Result<ExitCode, Failure> {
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

    // Its own process group, so everything it starts can be stopped with it
    let mut child = Command::new(program)
        .args(&invocation.argv)
        .env_clear()
        .envs(ENVIRONMENT)
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Failure::Internal(format!("cannot run {}: {e}", operation.program)))?;

    let budget = Arc::new(AtomicU64::new(operation.max_output_bytes));
    let exceeded = Arc::new(AtomicBool::new(false));
    let copiers: Vec<JoinHandle<()>> = [
        child.stdout.take().map(|out| {
            let (budget, exceeded) = (budget.clone(), exceeded.clone());
            std::thread::spawn(move || copy_limited(out, io::stdout(), &budget, &exceeded))
        }),
        child.stderr.take().map(|err| {
            let (budget, exceeded) = (budget.clone(), exceeded.clone());
            std::thread::spawn(move || copy_limited(err, io::stderr(), &budget, &exceeded))
        }),
    ]
    .into_iter()
    .flatten()
    .collect();

    let deadline = Instant::now() + Duration::from_secs(operation.timeout_seconds);
    let outcome = supervise(&mut child, &copiers, &exceeded, deadline)?;
    let code = match outcome {
        Outcome::Exited(status) => match (status.code(), status.signal()) {
            (Some(code), _) => u8::try_from(code).unwrap_or(EXIT_INTERNAL),
            (None, Some(signal)) => u8::try_from(128 + signal).unwrap_or(EXIT_INTERNAL),
            (None, None) => EXIT_INTERNAL,
        },
        Outcome::Stopped(code) => {
            let reason = if code == EXIT_TIMEOUT {
                "time limit reached"
            } else {
                "output limit reached"
            };
            let _ = writeln!(io::stderr(), "\nwarpgate-dispatcher: {reason}");
            code
        }
    };
    log(&context.line(&format!("exit {code}: {}", invocation.canonical())));
    Ok(ExitCode::from(code))
}

enum Outcome {
    Exited(std::process::ExitStatus),
    Stopped(u8),
}

/// Waits for the program and its output. While the program runs, the time
/// limit and the output limit apply: past either, the whole process group is
/// killed and the pipes get at most `PIPE_GRACE`. Once the program itself has
/// exited, the pipes get at most `PIPE_GRACE` too (something it started may
/// still hold them), then the group is killed and the program's own status
/// is returned. Either way the dispatcher returns within the time limit plus
/// a few seconds
fn supervise(
    child: &mut Child,
    copiers: &[JoinHandle<()>],
    exceeded: &AtomicBool,
    deadline: Instant,
) -> Result<Outcome, Failure> {
    let group = child.id();
    let mut exited: Option<(std::process::ExitStatus, Instant)> = None;
    loop {
        if exited.is_none() {
            exited = child
                .try_wait()
                .map_err(|e| Failure::Internal(format!("cannot wait: {e}")))?
                .map(|status| (status, Instant::now()));
        }
        if exceeded.load(Ordering::SeqCst) {
            return Ok(stop(child, group, copiers, EXIT_OUTPUT_LIMIT));
        }
        match exited {
            Some((status, at)) => {
                if copiers.iter().all(JoinHandle::is_finished) || at.elapsed() >= PIPE_GRACE {
                    // Whatever the program left in its group is stopped
                    kill_group(group);
                    return Ok(Outcome::Exited(status));
                }
            }
            None if Instant::now() >= deadline => {
                return Ok(stop(child, group, copiers, EXIT_TIMEOUT));
            }
            None => {}
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Kills the running program's group and waits for the pipes at most
/// `PIPE_GRACE`
fn stop(child: &mut Child, group: u32, copiers: &[JoinHandle<()>], code: u8) -> Outcome {
    kill_group(group);
    let _ = child.kill();
    let _ = child.wait();
    let grace = Instant::now() + PIPE_GRACE;
    while !copiers.iter().all(JoinHandle::is_finished) && Instant::now() < grace {
        std::thread::sleep(Duration::from_millis(20));
    }
    Outcome::Stopped(code)
}

/// SIGKILL to the process group, through the system's `kill` program: the
/// standard library cannot signal a group, and this crate has no unsafe code
fn kill_group(group: u32) {
    if let Some(kill) = KILL_PATHS.iter().find(|path| Path::new(path).exists()) {
        let _ = Command::new(kill)
            .arg("-KILL")
            .arg("--")
            .arg(format!("-{group}"))
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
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

/// Best effort: one line to the local syslog socket. When the socket is
/// missing or full, the line is lost and the operation still runs. Every
/// field of the line is fixed text, a canonical request (printable ASCII)
/// or a sanitized string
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
    fn the_effective_uid_is_the_second_field() {
        let status =
            "Name:\tx\nUmask:\t0022\nUid:\t1000\t998\t998\t998\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(effective_uid(status), Some(998));
        assert_eq!(effective_uid("Name:\tx\n"), None);
        assert_eq!(effective_uid("Uid:\t1000\n"), None);
    }

    #[test]
    fn installed_packages() {
        let status = "Package: openssh-server\nStatus: install ok installed\nVersion: 1\n\n\
                      Package: removed-one\nStatus: deinstall ok config-files\n\n\
                      Package: python3.11\nStatus: install ok installed\n";
        assert!(is_installed(status, "openssh-server"));
        assert!(is_installed(status, "python3.11"));
        assert!(!is_installed(status, "removed-one"));
        assert!(!is_installed(status, "openssh"));
        assert!(!is_installed(status, "python3"));
    }

    #[test]
    fn log_fields_are_bounded_and_printable() {
        assert_eq!(sanitized(b"a b\n\0\x1b[31m"), "a b\\n\\x00\\x1b[31m");
        let long = sanitized(&[b'x'; 2000]);
        assert_eq!(long.len(), LOGGED_REQUEST_LEN + 3);
        let context = Context {
            stage: "1",
            source: sanitized(b"192.0.2.1 50000 192.0.2.2 22"),
            operation: Some("unit-status".into()),
            request: sanitized(b"unit-status unit=x;id"),
        };
        let line = context.line("refused: invalid_value (unit)");
        assert!(line.contains("operation=unit-status"));
        assert!(line.contains("source=\"192.0.2.1 50000 192.0.2.2 22\""));
        assert_eq!(line.matches("refused").count(), 1);
        assert!(line.bytes().all(|b| b.is_ascii_graphic() || b == b' '));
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

    /// Runs `script` under `supervise` with its output collected
    fn supervised(
        script: &str,
        limit: u64,
        timeout: Duration,
    ) -> (Result<Outcome, Failure>, Vec<u8>, Duration) {
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let budget = Arc::new(AtomicU64::new(limit));
        let exceeded = Arc::new(AtomicBool::new(false));
        let out = child.stdout.take().unwrap();
        let copier = {
            let (budget, exceeded, output) = (budget.clone(), exceeded.clone(), output.clone());
            std::thread::spawn(move || {
                copy_limited(out, Collect(output), &budget, &exceeded);
            })
        };
        let started = Instant::now();
        let outcome = supervise(&mut child, &[copier], &exceeded, started + timeout);
        let elapsed = started.elapsed();
        let collected = output.lock().unwrap().clone();
        (outcome, collected, elapsed)
    }

    struct Collect(Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for Collect {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A program that ends while something it started still holds its
    /// output keeps its own exit status, and the dispatcher returns about
    /// `PIPE_GRACE` after the program ended, not at the time limit
    #[test]
    fn a_left_behind_process_does_not_change_the_outcome() {
        let (outcome, output, elapsed) =
            supervised("sleep 30 & echo $!", 1024, Duration::from_secs(30));
        let Ok(Outcome::Exited(status)) = outcome else {
            panic!("expected the program's own exit status");
        };
        assert_eq!(status.code(), Some(0));
        assert!(elapsed < PIPE_GRACE + Duration::from_secs(2), "{elapsed:?}");

        // The left-behind process is stopped with the group
        #[cfg(target_os = "linux")]
        {
            let pid = String::from_utf8(output).unwrap().trim().to_owned();
            let gone = || {
                std::fs::read_to_string(format!("/proc/{pid}/stat"))
                    .map_or(true, |stat| stat.contains(") Z "))
            };
            let deadline = Instant::now() + Duration::from_secs(5);
            while !gone() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(gone(), "process {pid} is still running");
        }
        #[cfg(not(target_os = "linux"))]
        let _ = output;
    }

    #[test]
    fn the_time_limit_still_applies_while_the_program_runs() {
        let (outcome, _, elapsed) = supervised("sleep 30", 1024, Duration::from_secs(1));
        assert!(matches!(outcome, Ok(Outcome::Stopped(EXIT_TIMEOUT))));
        assert!(elapsed < Duration::from_secs(1) + PIPE_GRACE + Duration::from_secs(2));
    }

    #[test]
    fn the_output_limit_still_applies_while_the_program_runs() {
        let (outcome, output, _) = supervised("yes", 100, Duration::from_secs(30));
        assert!(matches!(outcome, Ok(Outcome::Stopped(EXIT_OUTPUT_LIMIT))));
        assert_eq!(output.len(), 100);
    }
}
