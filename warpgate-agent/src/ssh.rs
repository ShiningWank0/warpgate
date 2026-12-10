//! Running the system `ssh` as the agent, with its own SSH key.
//!
//! The agent logs in as `<agent>:<target>` with a private key its operator
//! made with the standard OpenSSH tools; only the path to that file is passed
//! to `ssh`, which reads it itself. This program creates no keys and talks to
//! no SSH agent or keychain.
//!
//! One connection per target: the first command opens a background "master"
//! connection (`ControlMaster`, `ControlPersist`, see ssh_config(5)) and every
//! command runs as a new session over it, until the master is closed or has
//! been idle for the chosen time. Warpgate thus sees one SSH session from this
//! client and keeps one connection to the target for it.
//!
//! Each invocation writes its own ssh_config (passed with `-F`, so the user's
//! and the system's files are not read) and pins the gateway host key in a
//! dedicated known-hosts file: no trust on first use, no SSH agent, no
//! forwarding. The control sockets live in a private directory (mode 0700).

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind as IoErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use data_encoding::{BASE64, BASE64_NOPAD};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::{AgentError, ErrorKind, Result};
/// The name ssh sees for the gateway, used for the pinned host key.
pub const HOST_ALIAS: &str = "warpgate-gateway";

const ALLOWED_ALGORITHMS: [&str; 6] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "ssh-rsa",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HostKey {
    pub algorithm: String,
    #[serde(skip)]
    blob: Vec<u8>,
}

impl HostKey {
    pub fn known_hosts_line(&self) -> String {
        format!(
            "{HOST_ALIAS} {} {}",
            self.algorithm,
            BASE64.encode(&self.blob)
        )
    }

    /// `SHA256:…`, as shown by `ssh-keygen -lf` and the Warpgate admin UI.
    pub fn fingerprint(&self) -> String {
        format!(
            "SHA256:{}",
            BASE64_NOPAD.encode(&Sha256::digest(&self.blob))
        )
    }
}

/// Parses OpenSSH public key lines (`<algorithm> <base64> [comment]`),
/// separated by newlines or `;`.
pub fn parse_host_keys(text: &str) -> Result<Vec<HostKey>> {
    let mut keys = Vec::new();
    for entry in text
        .split(['\n', ';'])
        .map(str::trim)
        .filter(|e| !e.is_empty())
    {
        let mut parts = entry.split_ascii_whitespace();
        let (Some(algorithm), Some(encoded)) = (parts.next(), parts.next()) else {
            return Err(AgentError::config(format!(
                "SSH host key {entry:?} is not \"<algorithm> <base64>\""
            )));
        };
        if !ALLOWED_ALGORITHMS.contains(&algorithm) {
            return Err(AgentError::config(format!(
                "unsupported SSH host key algorithm {algorithm:?}"
            )));
        }
        let blob = BASE64.decode(encoded.as_bytes()).map_err(|_| {
            AgentError::config(format!("SSH host key for {algorithm} is not valid base64"))
        })?;
        // The blob starts with the length-prefixed key type.
        let declared = blob
            .get(..4)
            .and_then(|len| <[u8; 4]>::try_from(len).ok())
            .map(u32::from_be_bytes)
            .and_then(|len| usize::try_from(len).ok())
            .and_then(|len| blob.get(4..4 + len));
        let expected_type = if algorithm == "rsa-sha2-512" {
            "ssh-rsa"
        } else {
            algorithm
        };
        if declared != Some(expected_type.as_bytes()) {
            return Err(AgentError::config(format!(
                "SSH host key data does not match its algorithm {algorithm:?}"
            )));
        }
        keys.push(HostKey {
            algorithm: expected_type.to_string(),
            blob,
        });
    }
    if keys.is_empty() {
        return Err(AgentError::config("no SSH host key given"));
    }
    Ok(keys)
}

/// Where the agent logs in: its own name and the target, as Warpgate's
/// `<user>:<target>` selector. ssh_config expands `%` tokens and `${…}` in
/// `User`, so names that could carry either, or break the line, are refused.
#[derive(Clone, Debug)]
pub struct Login {
    pub agent: String,
    pub target: String,
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| !c.is_control() && !c.is_whitespace() && !"%$\"'\\#".contains(c))
}

impl Login {
    pub fn new(agent: &str, target: &str) -> Result<Self> {
        if !safe_name(agent) || agent.contains(':') {
            return Err(AgentError::config(format!(
                "agent name {agent:?} cannot be used as an SSH user name"
            )));
        }
        if !safe_name(target) {
            return Err(AgentError::new(
                ErrorKind::NotAllowed,
                format!("target name {target:?} cannot be used in an SSH user name"),
            ));
        }
        Ok(Self {
            agent: agent.into(),
            target: target.into(),
        })
    }

    fn user(&self) -> String {
        format!("{}:{}", self.agent, self.target)
    }
}

/// A path that ssh_config takes literally inside double quotes.
fn config_path(path: &Path, what: &str) -> Result<String> {
    path.to_str()
        .filter(|p| !p.is_empty() && !p.contains(['"', '\n', '%', '$']))
        .map(str::to_string)
        .ok_or_else(|| AgentError::config(format!("the {what} path cannot be used in ssh_config")))
}

/// What one ssh invocation is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Opens the shared connection and keeps it for `idle` after its last use.
    /// The only role that reads the private key.
    Master { idle: Duration },
    /// Runs one command over the shared connection, or controls it (`-O`).
    /// It carries no key: should the shared connection be gone, ssh's
    /// fallback to a new connection fails to log in instead of opening a
    /// second one.
    Client,
}

pub struct Settings<'a> {
    pub host: &'a str,
    pub port: u16,
    pub login: &'a Login,
    pub key_file: &'a Path,
    pub control_dir: &'a Path,
}

pub fn render_config(settings: &Settings<'_>, role: Role, known_hosts: &Path) -> Result<String> {
    let known_hosts = config_path(known_hosts, "temporary directory")?;
    let control_dir = config_path(settings.control_dir, "state directory")?;
    let (identity, control) = match role {
        Role::Master { idle } => (
            format!("\"{}\"", config_path(settings.key_file, "SSH key file")?),
            format!(
                "ControlMaster yes\n  ControlPersist {}",
                idle.as_secs().max(1)
            ),
        ),
        Role::Client => ("none".to_string(), "ControlMaster no".to_string()),
    };
    Ok(format!(
        "Host {HOST_ALIAS}
  HostName {host}
  Port {port}
  User {user}
  HostKeyAlias {HOST_ALIAS}
  UserKnownHostsFile \"{known_hosts}\"
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  CheckHostIP no
  UpdateHostKeys no
  VerifyHostKeyDNS no
  PreferredAuthentications publickey
  PubkeyAuthentication yes
  IdentityFile {identity}
  IdentitiesOnly yes
  IdentityAgent none
  HostbasedAuthentication no
  GSSAPIAuthentication no
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  BatchMode yes
  ForwardAgent no
  ForwardX11 no
  ForwardX11Trusted no
  ClearAllForwardings yes
  ExitOnForwardFailure yes
  Tunnel no
  PermitLocalCommand no
  ProxyCommand none
  ProxyJump none
  {control}
  ControlPath \"{control_dir}/%C\"
  RequestTTY no
  ConnectTimeout 20
  ServerAliveInterval 15
  ServerAliveCountMax 4
  LogLevel ERROR
",
        host = settings.host,
        port = settings.port,
        user = settings.login.user(),
    ))
}

fn write_private(path: &Path, contents: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| AgentError::config(format!("cannot create {}: {e}", path.display())))?;
    file.write_all(contents.as_bytes())
        .map_err(|e| AgentError::config(format!("cannot write {}: {e}", path.display())))
}

/// Room ssh needs in a Unix socket path (104 bytes on macOS, 108 on Linux)
/// after the directory: `/`, the 40 hex digits of `%C`, and the temporary
/// suffix it adds while binding (inferred from OpenSSH's behaviour, not from
/// its manual).
const SOCKET_PATH_MAX: usize = 104;
const SOCKET_NAME_ROOM: usize = 1 + 40 + 17;

/// Creates or checks the directory for the control sockets: owned by this
/// user and closed to everyone else, since whoever can reach a socket can run
/// commands as the agent.
pub fn prepare_control_dir(dir: &Path, uid: u32) -> Result<()> {
    if dir.as_os_str().len() + SOCKET_NAME_ROOM > SOCKET_PATH_MAX {
        return Err(AgentError::config(format!(
            "{} is too long for SSH control sockets",
            dir.display()
        ))
        .hint("set WARPGATE_AGENT_STATE_DIR to a shorter path"));
    }
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| AgentError::config(format!("cannot create {}: {e}", dir.display())))?;
        }
        Err(e) => {
            return Err(AgentError::config(format!(
                "cannot inspect {}: {e}",
                dir.display()
            )));
        }
        Ok(_) => {}
    }
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| AgentError::config(format!("cannot inspect {}: {e}", dir.display())))?;
    if !meta.is_dir() {
        return Err(AgentError::config(format!(
            "{} is not a directory",
            dir.display()
        )));
    }
    if meta.uid() != uid {
        return Err(AgentError::config(format!(
            "{} is not owned by the current user",
            dir.display()
        )));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(
            AgentError::config(format!("{} is open to other users", dir.display()))
                .hint(format!("chmod 700 {}", dir.display())),
        );
    }
    Ok(())
}

/// Files for one ssh invocation. Removed when dropped.
pub struct Invocation {
    /// Held so the directory is removed on drop.
    #[cfg_attr(not(test), allow(dead_code))]
    dir: tempfile::TempDir,
    pub config: PathBuf,
}

impl Invocation {
    pub fn prepare(settings: &Settings<'_>, keys: &[HostKey], role: Role) -> Result<Self> {
        if keys.is_empty() {
            return Err(AgentError::config("the gateway SSH host key is not configured").hint(
                "set WARPGATE_AGENT_SSH_HOST_KEY to the gateway's public host key (Warpgate admin UI → SSH keys)",
            ));
        }
        let dir = tempfile::Builder::new()
            .prefix("warpgate-agent-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .map_err(|e| AgentError::config(format!("cannot create a private directory: {e}")))?;
        let known_hosts = dir.path().join("known_hosts");
        let mut lines: String = keys
            .iter()
            .map(HostKey::known_hosts_line)
            .collect::<Vec<_>>()
            .join("\n");
        lines.push('\n');
        write_private(&known_hosts, &lines)?;
        let config = dir.path().join("ssh_config");
        write_private(&config, &render_config(settings, role, &known_hosts)?)?;
        Ok(Self { dir, config })
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    fn base(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .arg("-F")
            .arg(&self.config)
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("SSH_ASKPASS")
            .stdin(Stdio::null());
        command
    }

    /// `ssh -M -N -f`: logs in, then goes to the background as the master.
    pub fn open_command(&self, program: &Path, log: &Path) -> Result<Command> {
        // stderr goes to a file: a pipe would stay open in the background
        // master, so reading it would not end
        let log = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(log)
            .map_err(|e| AgentError::config(format!("cannot create {}: {e}", log.display())))?;
        let mut command = self.base(program);
        command
            .args(["-M", "-N", "-f", "--", HOST_ALIAS])
            .stdout(Stdio::null())
            .stderr(log);
        Ok(command)
    }

    /// `ssh -O <check|exit>` on the master.
    pub fn control_command(&self, program: &Path, operation: &str) -> Command {
        let mut command = self.base(program);
        command
            .args(["-O", operation, "--", HOST_ALIAS])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }

    /// One remote command over the master. stdin, stdout and stderr are the
    /// remote command's.
    pub fn exec_command(&self, program: &Path, remote_command: &[String]) -> Command {
        let mut command = self.base(program);
        command
            .arg("-T")
            .arg("--")
            .arg(HOST_ALIAS)
            .args(remote_command)
            .stdin(Stdio::inherit());
        command
    }
}

fn spawn_error(e: std::io::Error) -> AgentError {
    AgentError::new(ErrorKind::Ssh, format!("cannot run ssh: {e}"))
        .hint("install the OpenSSH client or set WARPGATE_AGENT_SSH_PROGRAM")
}

/// Whether a master is running for this login.
pub fn is_open(program: &Path, invocation: &Invocation) -> Result<bool> {
    let status = invocation
        .control_command(program, "check")
        .status()
        .map_err(spawn_error)?;
    Ok(status.success())
}

/// Opens the master. `log` receives ssh's messages, shown if it fails.
pub fn open(program: &Path, invocation: &Invocation, log: &Path) -> Result<()> {
    let status = invocation
        .open_command(program, log)?
        .status()
        .map_err(spawn_error)?;
    if status.success() {
        return Ok(());
    }
    let detail = fs::read_to_string(log).unwrap_or_default();
    let detail = detail.trim();
    Err(AgentError::new(
        ErrorKind::Ssh,
        if detail.is_empty() {
            "ssh could not connect to or log in to the gateway".to_string()
        } else {
            format!("ssh could not connect to or log in to the gateway: {detail}")
        },
    )
    .hint(
        "check WARPGATE_AGENT_SSH_HOST/PORT, the pinned host key, WARPGATE_AGENT_SSH_KEY_FILE, that its public key is registered for this agent, and that a role grants the target",
    ))
}

/// Asks the master to exit. `false` if none was running.
pub fn close(program: &Path, invocation: &Invocation) -> Result<bool> {
    Ok(invocation
        .control_command(program, "exit")
        .status()
        .map_err(spawn_error)?
        .success())
}

/// Runs one command and returns its exit status.
pub fn exec(program: &Path, invocation: &Invocation, remote_command: &[String]) -> Result<u8> {
    let mut command = invocation.exec_command(program, remote_command);
    command.stderr(Stdio::piped());
    let mut child = command.spawn().map_err(spawn_error)?;
    // ssh's standard error is passed on unchanged as it arrives; only the
    // gateway's refusal line is looked for in it
    let relay = child
        .stderr
        .take()
        .map(|stderr| std::thread::spawn(move || relay_stderr(stderr, std::io::stderr())));
    let status = child
        .wait()
        .map_err(|e| AgentError::new(ErrorKind::Ssh, format!("cannot wait for ssh: {e}")))?;
    let refusal = relay.and_then(|relay| relay.join().ok()).flatten();
    outcome(status.code(), refusal)
}

/// The result of an ssh run from its exit code and the gateway's refusal
/// code, if its standard error had one
fn outcome(code: Option<i32>, refusal: Option<String>) -> Result<u8> {
    match (code, refusal) {
        // The gateway ends a refused command with exit status 255. A
        // refusal line alone is not trusted: the remote command's own output
        // could contain one
        (Some(255), Some(reason)) => Err(AgentError::new(
            ErrorKind::NotAllowed,
            format!("the gateway refused the command: {reason}"),
        )
        .hint(refusal_hint(&reason))
        .reason(reason)),
        (Some(255), None) => Err(AgentError::new(
            ErrorKind::Ssh,
            "ssh could not run the command over the gateway connection",
        )
        .hint("run `warpgate-agent session close <target>` and try again")),
        (Some(code), _) => Ok(u8::try_from(code).unwrap_or(1)),
        (None, _) => Err(AgentError::new(
            ErrorKind::Ssh,
            "ssh was terminated by a signal",
        )),
    }
}

/// What the gateway's refusal lines start with (one line on the channel's
/// stderr, after which the channel ends with exit status 255):
/// `warpgate: refused: <code>: <sentence>`
const REFUSAL_PREFIX: &[u8] = b"warpgate: refused: ";
/// Longer lines are passed on but not looked at
const MAX_SCANNED_LINE: usize = 256;
const MAX_REASON_LEN: usize = 64;

/// Copies `from` to `to` unchanged and returns the code of the first
/// refusal line in it. Only a code of `[a-z_]` is taken; the rest of the
/// line is not used
fn relay_stderr(mut from: impl Read, mut to: impl Write) -> Option<String> {
    let mut buffer = [0u8; 8192];
    let mut line: Vec<u8> = Vec::with_capacity(MAX_SCANNED_LINE);
    let mut too_long = false;
    let mut found = None;
    loop {
        let read = match from.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let chunk = buffer.get(..read).unwrap_or_default();
        let _ = to.write_all(chunk);
        let _ = to.flush();
        for &byte in chunk {
            if byte == b'\n' {
                if !too_long && found.is_none() {
                    found = refusal_code(&line);
                }
                line.clear();
                too_long = false;
            } else if line.len() < MAX_SCANNED_LINE {
                line.push(byte);
            } else {
                too_long = true;
            }
        }
    }
    if !too_long && found.is_none() {
        found = refusal_code(&line);
    }
    found
}

fn refusal_code(line: &[u8]) -> Option<String> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let rest = line.strip_prefix(REFUSAL_PREFIX)?;
    let end = rest.iter().position(|&byte| byte == b':')?;
    let (code, after) = rest.split_at(end);
    let valid = !code.is_empty()
        && code.len() <= MAX_REASON_LEN
        && code
            .iter()
            .all(|&byte| byte.is_ascii_lowercase() || byte == b'_')
        && after.starts_with(b": ");
    valid.then(|| String::from_utf8_lossy(code).into_owned())
}

/// The reasons the gateway gives (warpgate-protocol-ssh's refusal_notice.rs)
#[cfg(test)]
pub const GATEWAY_REASONS: [&str; 11] = [
    "channel_not_allowed",
    "registered_commands_only",
    "no_access",
    "check_failed",
    "malformed_request",
    "request_too_long",
    "command_not_available",
    "unknown_argument",
    "duplicate_argument",
    "missing_argument",
    "invalid_value",
];

/// What the agent can do about a refusal
const fn refusal_hint(reason: &str) -> &'static str {
    match reason.as_bytes() {
        b"channel_not_allowed" => {
            "this target does not allow this kind of SSH request; do not retry it, ask an administrator or use another target"
        }
        b"registered_commands_only" => {
            "on this target you may only run registered commands: send `-- <command> key=value ...`, with no terminal, subsystem or forwarding"
        }
        b"no_access" => {
            "you no longer hold a role for this target; do not retry, ask an administrator"
        }
        b"check_failed" => {
            "the gateway could not check the request; retry later, and tell an administrator (warpgate-agent report) if it persists"
        }
        b"malformed_request" | b"request_too_long" => {
            "send `-- <command> key=value ...` with single spaces, using a registered command"
        }
        b"command_not_available" => {
            "use only the registered commands your roles assign for this target"
        }
        b"unknown_argument" | b"duplicate_argument" | b"missing_argument" | b"invalid_value" => {
            "give each of the command's arguments exactly once, as key=value with a value of its type"
        }
        _ => "the gateway refused the command; see the line above",
    }
}

#[cfg(test)]
fn exists(path: &Path) -> bool {
    fs::metadata(path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusal_line_is_found_and_everything_is_passed_on() {
        let input = b"remote noise\nwarpgate: refused: channel_not_allowed: This target's channel policy does not allow this kind of request.\nmore remote noise\r\n";
        let mut copied = Vec::new();
        let found = relay_stderr(&input[..], &mut copied);
        assert_eq!(found.as_deref(), Some("channel_not_allowed"));
        assert_eq!(copied, input);
        // The first refusal wins; a last line without a newline counts
        let mut copied = Vec::new();
        let found = relay_stderr(
            &b"warpgate: refused: invalid_value: x.\nwarpgate: refused: missing_argument: y."[..],
            &mut copied,
        );
        assert_eq!(found.as_deref(), Some("invalid_value"));
    }

    #[test]
    fn a_notice_is_passed_on_and_is_no_refusal() {
        let input = b"warpgate: notice: access_ends: Access to this target ends at 2026-12-06T12:00:00Z unless changed.\nwarpgate: notice: access_expired: Session closed: access to this target expired.\n";
        let mut copied = Vec::new();
        let found = relay_stderr(&input[..], &mut copied);
        assert_eq!(found, None);
        assert_eq!(copied, input);
        // The exit code is the remote command's, or the plain ssh failure
        assert_eq!(outcome(Some(0), found.clone()).unwrap(), 0);
        assert_eq!(outcome(Some(3), found.clone()).unwrap(), 3);
        assert_eq!(outcome(Some(255), found).unwrap_err().kind, ErrorKind::Ssh);
    }

    #[test]
    fn only_a_well_formed_code_is_taken() {
        for line in [
            &b"warpgate: refused: "[..],
            b"warpgate: refused: Channel_Not_Allowed: x.",
            b"warpgate: refused: channel-not-allowed: x.",
            b"warpgate: refused: channel_not_allowed x.",
            b"warpgate: refused: channel_not_allowed:x.",
            b"warpgate: refused: \x1b[31m: x.",
            b" warpgate: refused: channel_not_allowed: x.",
            b"warpgate: refused: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa: x.",
        ] {
            assert_eq!(refusal_code(line), None, "{}", line.escape_ascii());
        }
        let mut long = b"warpgate: refused: channel_not_allowed: ".to_vec();
        long.extend([b'x'; MAX_SCANNED_LINE]);
        long.push(b'\n');
        assert_eq!(relay_stderr(&long[..], std::io::sink()), None);
    }

    #[test]
    fn a_refusal_counts_only_when_ssh_failed() {
        let refused = outcome(Some(255), Some("command_not_available".into())).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::NotAllowed);
        assert_eq!(refused.exit_code, 5);
        assert_eq!(refused.reason.as_deref(), Some("command_not_available"));
        assert!(refused.hint.is_some());
        let unreachable = outcome(Some(255), None).unwrap_err();
        assert_eq!(unreachable.kind, ErrorKind::Ssh);
        assert!(unreachable.reason.is_none());
        // The remote command printed something that looks like a refusal
        assert_eq!(outcome(Some(3), Some("invalid_value".into())).unwrap(), 3);
        assert_eq!(outcome(Some(0), None).unwrap(), 0);
    }

    #[test]
    fn every_gateway_reason_has_its_own_hint() {
        let fallback = refusal_hint("something_new");
        for reason in GATEWAY_REASONS {
            assert_ne!(refusal_hint(reason), fallback, "{reason}");
        }
    }

    const ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBUZoVIBr4mI4/W2WHLWW+UdB89RtMqfMq9KB/Ag6FHi comment";

    fn login() -> Login {
        Login::new("agent-ci", "web-1").unwrap()
    }

    fn settings<'a>(login: &'a Login, dir: &'a Path) -> Settings<'a> {
        Settings {
            host: "gw.example.net",
            port: 2222,
            login,
            key_file: Path::new("/keys/id_ed25519"),
            control_dir: dir,
        }
    }

    #[test]
    fn host_keys() {
        let keys = parse_host_keys(&format!("{ED25519};\n{ED25519}")).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].algorithm, "ssh-ed25519");
        assert!(keys[0].fingerprint().starts_with("SHA256:"));
        assert!(!keys[0].fingerprint().ends_with('='));
        assert!(
            keys[0]
                .known_hosts_line()
                .starts_with("warpgate-gateway ssh-ed25519 AAAA")
        );

        for bad in [
            "",
            "ssh-ed25519",
            "ssh-dss AAAAB3NzaC1kc3MAAACBAP",
            "ssh-ed25519 not-base64!",
            // An RSA blob labelled as ed25519
            "ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQABAAABAQ==",
            "ssh-ed25519 AAAA",
        ] {
            assert!(parse_host_keys(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn config_pins_the_host_and_disables_everything_else() {
        let login = login();
        let dir = Path::new("/run/wga");
        let master = render_config(
            &settings(&login, dir),
            Role::Master {
                idle: Duration::from_secs(600),
            },
            Path::new("/p/kh"),
        )
        .unwrap();
        let client =
            render_config(&settings(&login, dir), Role::Client, Path::new("/p/kh")).unwrap();
        for rendered in [&master, &client] {
            for line in [
                "HostName gw.example.net",
                "Port 2222",
                "User agent-ci:web-1",
                "UserKnownHostsFile \"/p/kh\"",
                "GlobalKnownHostsFile /dev/null",
                "StrictHostKeyChecking yes",
                "PreferredAuthentications publickey",
                "IdentitiesOnly yes",
                "IdentityAgent none",
                "PasswordAuthentication no",
                "KbdInteractiveAuthentication no",
                "BatchMode yes",
                "ForwardAgent no",
                "ClearAllForwardings yes",
                "ProxyCommand none",
                "PermitLocalCommand no",
                "RequestTTY no",
                "ControlPath \"/run/wga/%C\"",
            ] {
                assert!(rendered.contains(line), "{line}");
            }
        }
        assert!(master.contains("IdentityFile \"/keys/id_ed25519\""));
        assert!(master.contains("ControlMaster yes"));
        assert!(master.contains("ControlPersist 600"));
        // Only the master reads the key; a client cannot log in on its own
        assert!(client.contains("IdentityFile none"));
        assert!(client.contains("ControlMaster no"));
        assert!(!client.contains("ControlPersist"));
        assert!(!client.contains("/keys/"));
    }

    #[test]
    fn names_that_could_inject_config_are_refused() {
        for bad in [
            "",
            "a b",
            "a\nProxyCommand x",
            "a%h",
            "a${HOME}",
            "a\"",
            "-oProxyCommand",
            "a#b",
        ] {
            assert!(Login::new("agent-ci", bad).is_err(), "{bad:?}");
            assert!(Login::new(bad, "web").is_err(), "{bad:?}");
        }
        assert!(Login::new("agent:x", "web").is_err());
        assert!(Login::new("agent-ci", "web.prod_1").is_ok());
        let login = login();
        for bad_path in ["/a\"b", "/a%d", "/a$HOME", "/a\nb"] {
            let mut s = settings(&login, Path::new("/run/wga"));
            s.key_file = Path::new(bad_path);
            assert!(
                render_config(
                    &s,
                    Role::Master {
                        idle: Duration::from_secs(1)
                    },
                    Path::new("/p")
                )
                .is_err(),
                "{bad_path:?}"
            );
        }
    }

    #[test]
    fn commands_carry_no_agent_socket_and_one_session_each() {
        let keys = parse_host_keys(ED25519).unwrap();
        let login = login();
        let control = tempfile::tempdir().unwrap();
        let invocation =
            Invocation::prepare(&settings(&login, control.path()), &keys, Role::Client).unwrap();
        let cmd =
            invocation.exec_command(Path::new("ssh"), &["uptime".to_string(), "-p".to_string()]);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args[0], "-F");
        let host = args.iter().position(|a| a == HOST_ALIAS).unwrap();
        assert_eq!(args[host - 1], "--");
        assert_eq!(&args[host + 1..], ["uptime", "-p"]);
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs.contains(&("SSH_AUTH_SOCK".into(), None)));

        let open = invocation
            .open_command(Path::new("ssh"), &control.path().join("log"))
            .unwrap();
        let args: Vec<String> = open
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(&args[2..], ["-M", "-N", "-f", "--", HOST_ALIAS]);

        // Private files, removed afterwards
        let dir_mode = fs::metadata(invocation.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let file_mode = fs::metadata(&invocation.config)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
        let dir = invocation.path().to_path_buf();
        drop(invocation);
        assert!(!exists(&dir));
    }

    #[test]
    fn the_control_directory_is_private() {
        // The system temporary directory can be too long for sockets (macOS).
        let base = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
        let me = fs::metadata(base.path()).unwrap().uid();
        let dir = base.path().join("s");
        prepare_control_dir(&dir, me).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Again: already there
        prepare_control_dir(&dir, me).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepare_control_dir(&dir, me).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(prepare_control_dir(&dir, me + 1).is_err());
        let long = base.path().join("x".repeat(80));
        assert!(prepare_control_dir(&long, me).is_err());
    }

    /// The installed OpenSSH client reads both configurations as meant
    /// (`ssh -G` prints the result and connects nowhere). Skipped without ssh.
    #[test]
    fn openssh_reads_the_configuration() {
        let ssh = Path::new("/usr/bin/ssh");
        if !ssh.exists() {
            return;
        }
        let login = login();
        let keys = parse_host_keys(ED25519).unwrap();
        for role in [
            Role::Master {
                idle: Duration::from_secs(600),
            },
            Role::Client,
        ] {
            let invocation =
                Invocation::prepare(&settings(&login, Path::new("/run/wga")), &keys, role).unwrap();
            let output = Command::new(ssh)
                .arg("-G")
                .arg("-F")
                .arg(&invocation.config)
                .arg(HOST_ALIAS)
                .env_remove("SSH_AUTH_SOCK")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout).to_lowercase();
            assert!(
                output.status.success(),
                "{role:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            for line in [
                "user agent-ci:web-1",
                "hostname gw.example.net",
                "port 2222",
                "batchmode yes",
                "identitiesonly yes",
                "identityagent none",
                "forwardagent no",
                "clearallforwardings yes",
                "stricthostkeychecking true",
                "permitlocalcommand no",
                "requesttty false",
                "passwordauthentication no",
                "kbdinteractiveauthentication no",
            ] {
                assert!(
                    text.lines().any(|l| l == line),
                    "{role:?}: {line:?} missing:\n{text}"
                );
            }
            let master = matches!(role, Role::Master { .. });
            assert_eq!(
                text.lines().any(|l| l == "identityfile /keys/id_ed25519"),
                master,
                "{text}"
            );
            assert!(
                text.lines().any(|l| l
                    == if master {
                        "controlmaster true"
                    } else {
                        "controlmaster false"
                    }),
                "{text}"
            );
            assert!(
                text.lines().any(|l| l.starts_with("controlpath /run/wga/")),
                "{text}"
            );
        }
    }

    #[test]
    fn no_host_key_no_connection() {
        let login = login();
        assert_eq!(
            Invocation::prepare(&settings(&login, Path::new("/run/wga")), &[], Role::Client)
                .err()
                .map(|e| e.kind),
            Some(ErrorKind::Config)
        );
    }
}
