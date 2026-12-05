//! Running the system `ssh` with a ticket.
//!
//! Warpgate takes an SSH ticket as the user name `ticket-<secret>`. To keep the
//! secret out of the process list, the user name goes into a private ssh_config
//! file (mode 0600 in a mode-0700 directory, removed afterwards) passed with
//! `-F`; nothing secret is on the command line. `-F` also makes ssh ignore the
//! user's and the system's ssh_config, and the file pins the gateway host key in
//! a dedicated known-hosts file: no trust on first use, no agent, no forwarding.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind as IoErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use data_encoding::{BASE64, BASE64_NOPAD};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::{AgentError, ErrorKind, Result};
use crate::secret::Secret;

/// When set, the binary acts as `SSH_ASKPASS` and answers every prompt with an
/// empty line. A ticket needs no password; this only keeps ssh from opening the
/// terminal.
pub const ASKPASS_ENV: &str = "WARPGATE_AGENT_ASKPASS";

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

/// The secret goes into ssh_config verbatim, so only the characters Warpgate
/// generates are accepted.
fn check_ticket_secret(secret: &Secret) -> Result<()> {
    let s = secret.expose();
    if s.is_empty() || s.len() > 256 || !s.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(AgentError::new(
            ErrorKind::Server,
            "the gateway returned a ticket in an unexpected format",
        ));
    }
    Ok(())
}

pub fn render_config(host: &str, port: u16, ticket: &Secret, known_hosts: &Path) -> Result<String> {
    check_ticket_secret(ticket)?;
    let known_hosts = known_hosts
        .to_str()
        .filter(|p| !p.contains(['"', '\n', '%']))
        .ok_or_else(|| {
            AgentError::config("the temporary directory path cannot be used in ssh_config")
        })?;
    Ok(format!(
        "Host {HOST_ALIAS}
  HostName {host}
  Port {port}
  User ticket-{ticket}
  HostKeyAlias {HOST_ALIAS}
  UserKnownHostsFile \"{known_hosts}\"
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  CheckHostIP no
  UpdateHostKeys no
  VerifyHostKeyDNS no
  PreferredAuthentications keyboard-interactive,password
  PubkeyAuthentication no
  HostbasedAuthentication no
  GSSAPIAuthentication no
  PasswordAuthentication yes
  NumberOfPasswordPrompts 1
  IdentitiesOnly yes
  IdentityAgent none
  ForwardAgent no
  ForwardX11 no
  ForwardX11Trusted no
  ClearAllForwardings yes
  ExitOnForwardFailure yes
  Tunnel no
  PermitLocalCommand no
  ProxyCommand none
  ProxyJump none
  ControlMaster no
  ControlPath none
  RequestTTY no
  BatchMode no
  ConnectTimeout 20
  ServerAliveInterval 15
  ServerAliveCountMax 4
  LogLevel ERROR
",
        ticket = ticket.expose()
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

/// Files for one ssh invocation. Removed when dropped.
pub struct Session {
    /// Held so the directory is removed on drop.
    #[cfg_attr(not(test), allow(dead_code))]
    dir: tempfile::TempDir,
    pub config: PathBuf,
}

impl Session {
    pub fn prepare(host: &str, port: u16, keys: &[HostKey], ticket: &Secret) -> Result<Self> {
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
        write_private(&config, &render_config(host, port, ticket, &known_hosts)?)?;
        Ok(Self { dir, config })
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        self.dir.path()
    }
}

/// The ssh command line. It holds no secret: see the module comment.
pub fn command(program: &Path, session: &Session, remote_command: &[String]) -> Result<Command> {
    let askpass = std::env::current_exe()
        .map_err(|e| AgentError::config(format!("cannot locate this executable: {e}")))?;
    let mut command = Command::new(program);
    command
        .arg("-F")
        .arg(&session.config)
        .arg("-T")
        .arg("--")
        .arg(HOST_ALIAS)
        .args(remote_command)
        .env_remove("SSH_AUTH_SOCK")
        .env("SSH_ASKPASS", askpass)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env(ASKPASS_ENV, "1");
    Ok(command)
}

/// Runs ssh and returns the remote command's exit status.
pub fn run(mut command: Command) -> Result<u8> {
    command.stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|e| {
        AgentError::new(ErrorKind::Ssh, format!("cannot run ssh: {e}"))
            .hint("install the OpenSSH client or set WARPGATE_AGENT_SSH_PROGRAM")
    })?;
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
            "ssh could not connect to or authenticate with the gateway",
        )
        .hint(
            "check WARPGATE_AGENT_SSH_HOST/PORT and the pinned host key; a ticket is spent on the first attempt, so file a new request",
        )),
        (Some(code), _) => Ok(u8::try_from(code).unwrap_or(1)),
        (None, _) => Err(AgentError::new(ErrorKind::Ssh, "ssh was terminated by a signal")),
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

/// What the agent can do about a refusal. Every refusal spends the ticket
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
            "send `-- <command> key=value ...` with single spaces, using a registered command; a retry needs a new request"
        }
        b"command_not_available" => {
            "use only the registered commands your roles assign for this target; a retry needs a new request"
        }
        b"unknown_argument" | b"duplicate_argument" | b"missing_argument" | b"invalid_value" => {
            "give each of the command's arguments exactly once, as key=value with a value of its type; a retry needs a new request"
        }
        _ => "the gateway refused the command; see the line above; a retry needs a new request",
    }
}

pub fn askpass_main() -> ExitCode {
    println!();
    ExitCode::SUCCESS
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

    fn ticket() -> Secret {
        Secret::new("0123456789abcdef0123456789abcdef".into())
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
        let rendered =
            render_config("gw.example.net", 2222, &ticket(), Path::new("/p/kh")).unwrap();
        for line in [
            "HostName gw.example.net",
            "Port 2222",
            "User ticket-0123456789abcdef0123456789abcdef",
            "UserKnownHostsFile \"/p/kh\"",
            "GlobalKnownHostsFile /dev/null",
            "StrictHostKeyChecking yes",
            "ForwardAgent no",
            "ClearAllForwardings yes",
            "IdentityAgent none",
            "PubkeyAuthentication no",
            "ProxyCommand none",
            "PermitLocalCommand no",
            "RequestTTY no",
            "ControlMaster no",
        ] {
            assert!(rendered.contains(line), "{line}");
        }
    }

    #[test]
    fn a_ticket_that_could_inject_config_is_refused() {
        for bad in ["", "abc\nProxyCommand x", "abc def", "abc%h", "abc\"", "ä"] {
            assert!(
                render_config("h", 22, &Secret::new(bad.into()), Path::new("/p")).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_secret_is_never_on_the_command_line() {
        let keys = parse_host_keys(ED25519).unwrap();
        let secret = ticket();
        let session = Session::prepare("gw.example.net", 2222, &keys, &secret).unwrap();
        let cmd = command(
            Path::new("ssh"),
            &session,
            &["uptime".to_string(), "-p".to_string()],
        )
        .unwrap();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.iter().all(|a| !a.contains(secret.expose())),
            "{args:?}"
        );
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
        assert!(
            envs.iter()
                .all(|(_, v)| v.as_deref().is_none_or(|v| !v.contains(secret.expose())))
        );

        // Private files, removed afterwards
        let dir_mode = fs::metadata(session.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let file_mode = fs::metadata(&session.config).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
        let known = fs::read_to_string(session.path().join("known_hosts")).unwrap();
        assert!(known.starts_with("warpgate-gateway ssh-ed25519 "));
        let dir = session.path().to_path_buf();
        drop(session);
        assert!(!exists(&dir));
    }

    #[test]
    fn no_host_key_no_connection() {
        assert_eq!(
            Session::prepare("h", 22, &[], &ticket())
                .err()
                .map(|e| e.kind),
            Some(ErrorKind::Config)
        );
    }
}
