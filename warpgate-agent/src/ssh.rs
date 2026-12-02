//! Running the system `ssh` with a ticket.
//!
//! Warpgate takes an SSH ticket as the user name `ticket-<secret>`. To keep the
//! secret out of the process list, the user name goes into a private ssh_config
//! file (mode 0600 in a mode-0700 directory, removed afterwards) passed with
//! `-F`; nothing secret is on the command line. `-F` also makes ssh ignore the
//! user's and the system's ssh_config, and the file pins the gateway host key in
//! a dedicated known-hosts file: no trust on first use, no agent, no forwarding.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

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
    let status = command.status().map_err(|e| {
        AgentError::new(ErrorKind::Ssh, format!("cannot run ssh: {e}"))
            .hint("install the OpenSSH client or set WARPGATE_AGENT_SSH_PROGRAM")
    })?;
    match status.code() {
        Some(255) => Err(AgentError::new(
            ErrorKind::Ssh,
            "ssh could not connect to or authenticate with the gateway",
        )
        .hint(
            "check WARPGATE_AGENT_SSH_HOST/PORT and the pinned host key; a ticket is spent on the first attempt, so file a new request",
        )),
        Some(code) => Ok(u8::try_from(code).unwrap_or(1)),
        None => Err(AgentError::new(ErrorKind::Ssh, "ssh was terminated by a signal")),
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
