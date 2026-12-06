//! Configuration from `KEY=VALUE` files and the environment. The API credential
//! is read only from `WARPGATE_AGENT_TOKEN` or from a file named by
//! `WARPGATE_AGENT_TOKEN_FILE`, never from the command line. The SSH key is
//! only ever named by its path (`WARPGATE_AGENT_SSH_KEY_FILE`): `ssh` reads it,
//! this program does not.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use reqwest::Url;

use crate::error::{AgentError, Result};
use crate::secret::Secret;
use crate::ssh::{HostKey, parse_host_keys};

pub const TOKEN_PREFIX: &str = "wgagent_";
const DEFAULT_SSH_PORT: u16 = 2222;

pub const ENV_CONFIG: &str = "WARPGATE_AGENT_CONFIG";
pub const ENV_URL: &str = "WARPGATE_AGENT_URL";
pub const ENV_TOKEN: &str = "WARPGATE_AGENT_TOKEN";
pub const ENV_TOKEN_FILE: &str = "WARPGATE_AGENT_TOKEN_FILE";
pub const ENV_CA_FILE: &str = "WARPGATE_AGENT_CA_FILE";
pub const ENV_SSH_HOST: &str = "WARPGATE_AGENT_SSH_HOST";
pub const ENV_SSH_PORT: &str = "WARPGATE_AGENT_SSH_PORT";
pub const ENV_SSH_HOST_KEY: &str = "WARPGATE_AGENT_SSH_HOST_KEY";
pub const ENV_SSH_PROGRAM: &str = "WARPGATE_AGENT_SSH_PROGRAM";
pub const ENV_SSH_KEY_FILE: &str = "WARPGATE_AGENT_SSH_KEY_FILE";
pub const ENV_NAME: &str = "WARPGATE_AGENT_NAME";
pub const ENV_STATE_DIR: &str = "WARPGATE_AGENT_STATE_DIR";

/// Keys a config file may set. The credential itself is not one of them.
const FILE_KEYS: [&str; 10] = [
    ENV_URL,
    ENV_TOKEN_FILE,
    ENV_CA_FILE,
    ENV_SSH_HOST,
    ENV_SSH_PORT,
    ENV_SSH_HOST_KEY,
    ENV_SSH_PROGRAM,
    ENV_SSH_KEY_FILE,
    ENV_NAME,
    ENV_STATE_DIR,
];

#[derive(Debug)]
pub struct Config {
    /// `https://host[:port][/prefix]` without a trailing slash
    pub base_url: Url,
    /// For the agent API (requests, reports, `whoami`). SSH does not use it.
    pub token: Option<Secret>,
    pub ca_file: Option<PathBuf>,
    pub ssh_host: String,
    pub ssh_port: u16,
    /// Empty when not configured; only `ssh` needs it.
    pub ssh_host_keys: Vec<HostKey>,
    pub ssh_program: PathBuf,
    /// The private key `ssh` logs in with. Checked when SSH is used.
    pub ssh_key_file: Option<PathBuf>,
    /// The agent's user name; asked from the gateway (`whoami`) when unset.
    pub name: Option<String>,
    /// Where the SSH control sockets live.
    pub state_dir: PathBuf,
    pub uid: u32,
}

impl Config {
    pub fn token(&self) -> Result<&Secret> {
        self.token.as_ref().ok_or_else(|| {
            AgentError::config("no agent credential configured").hint(format!(
                "set {ENV_TOKEN_FILE} to a file (mode 0600) holding the credential an administrator issued"
            ))
        })
    }

    /// The private key file: owned by this user and closed to others, as
    /// `ssh` itself expects. Only its metadata is read here.
    pub fn ssh_key_file(&self) -> Result<&Path> {
        let path = self.ssh_key_file.as_deref().ok_or_else(|| {
            AgentError::config(format!("{ENV_SSH_KEY_FILE} is not set")).hint(
                "make a key on this machine with ssh-keygen, have an administrator register its .pub file for this agent, and set WARPGATE_AGENT_SSH_KEY_FILE to the private key's path",
            )
        })?;
        check_file_permissions(path, Sensitivity::Secret, self.uid)?;
        Ok(path)
    }
}

/// The raw settings, file values overridden by the environment.
pub type Settings = BTreeMap<String, String>;

pub fn parse_config_file(text: &str) -> Result<Settings> {
    let mut settings = Settings::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(AgentError::config(format!(
                "config line {}: expected KEY=VALUE",
                index + 1
            )));
        };
        let key = key.trim();
        let value = unquote(value.trim());
        if key == ENV_TOKEN {
            return Err(AgentError::config(format!(
                "config line {}: {ENV_TOKEN} is not accepted in a config file",
                index + 1
            ))
            .hint(format!(
                "put the credential in its own file (mode 0600) and set {ENV_TOKEN_FILE}"
            )));
        }
        if !FILE_KEYS.contains(&key) {
            return Err(AgentError::config(format!(
                "config line {}: unknown key {key:?}",
                index + 1
            )));
        }
        if key == ENV_SSH_HOST_KEY {
            // Several keys may be given on separate lines.
            settings
                .entry(key.to_string())
                .and_modify(|existing| {
                    existing.push('\n');
                    existing.push_str(value);
                })
                .or_insert_with(|| value.to_string());
        } else {
            settings.insert(key.to_string(), value.to_string());
        }
    }
    Ok(settings)
}

fn unquote(value: &str) -> &str {
    for quote in ['"', '\''] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|v| v.strip_suffix(quote))
        {
            return inner;
        }
    }
    value
}

/// The uid this process runs as, without `unsafe`: the owner of a file it creates.
fn current_uid() -> Result<u32> {
    let file = tempfile::tempfile()
        .map_err(|e| AgentError::config(format!("cannot create a temporary file: {e}")))?;
    file.metadata()
        .map(|m| m.uid())
        .map_err(|e| AgentError::config(format!("cannot inspect a temporary file: {e}")))
}

#[derive(Clone, Copy)]
pub enum Sensitivity {
    /// Must not be readable by others (credentials).
    Secret,
    /// Must not be writable by others (settings that steer where we connect).
    Trusted,
}

/// Owner must be the current user; secrets must not be readable by group or
/// others, trusted files not writable by them.
pub fn check_file_permissions(path: &Path, sensitivity: Sensitivity, uid: u32) -> Result<()> {
    let meta = fs::metadata(path)
        .map_err(|e| AgentError::config(format!("cannot read {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(AgentError::config(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.uid() != uid {
        return Err(AgentError::config(format!(
            "{} is owned by uid {}, not by the current user (uid {uid})",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    let (forbidden, fix) = match sensitivity {
        Sensitivity::Secret => (0o077, "600"),
        Sensitivity::Trusted => (0o022, "644"),
    };
    if mode & forbidden != 0 {
        return Err(AgentError::config(format!(
            "{} has mode {mode:03o}, which is too open",
            path.display()
        ))
        .hint(format!("chmod {fix} {}", path.display())));
    }
    Ok(())
}

fn default_config_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
    Some(base.join("warpgate-agent").join("config"))
}

/// Reads the config file (explicit path, `WARPGATE_AGENT_CONFIG`, or the
/// default location if it exists) and overlays the environment.
pub fn load_settings(explicit: Option<&Path>, env: &Settings) -> Result<Settings> {
    let uid = current_uid()?;
    let path = explicit
        .map(Path::to_path_buf)
        .or_else(|| env.get(ENV_CONFIG).map(PathBuf::from));
    let required = path.is_some();
    let path = path.or_else(default_config_path);
    let mut settings = Settings::new();
    if let Some(path) = path
        && (required || path.exists())
    {
        check_file_permissions(&path, Sensitivity::Trusted, uid)?;
        let text = fs::read_to_string(&path)
            .map_err(|e| AgentError::config(format!("cannot read {}: {e}", path.display())))?;
        settings = parse_config_file(&text)?;
    }
    for key in FILE_KEYS.iter().chain([ENV_TOKEN].iter()) {
        if let Some(value) = env.get(*key) {
            settings.insert((*key).to_string(), value.clone());
        }
    }
    Ok(settings)
}

pub fn parse_base_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw.trim())
        .map_err(|e| AgentError::config(format!("{ENV_URL} is not a valid URL: {e}")))?;
    if url.scheme() != "https" {
        return Err(AgentError::config(format!(
            "{ENV_URL} must use https:// (TLS verification is always on)"
        )));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(AgentError::config(format!("{ENV_URL} has no host")));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AgentError::config(format!(
            "{ENV_URL} must not contain credentials"
        )));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AgentError::config(format!(
            "{ENV_URL} must not have a query or fragment"
        )));
    }
    Ok(url)
}

pub fn read_token(settings: &Settings, uid: u32) -> Result<Option<Secret>> {
    let token = match (settings.get(ENV_TOKEN), settings.get(ENV_TOKEN_FILE)) {
        (Some(_), Some(_)) => {
            return Err(AgentError::config(format!(
                "both {ENV_TOKEN} and {ENV_TOKEN_FILE} are set; use one"
            )));
        }
        (Some(token), None) => Secret::new(token.trim().to_string()),
        (None, Some(path)) => {
            let path = Path::new(path);
            check_file_permissions(path, Sensitivity::Secret, uid)?;
            let text = fs::read_to_string(path)
                .map_err(|e| AgentError::config(format!("cannot read {}: {e}", path.display())))?;
            Secret::new(text.trim().to_string())
        }
        (None, None) => return Ok(None),
    };
    if !token.expose().starts_with(TOKEN_PREFIX)
        || token.expose().len() <= TOKEN_PREFIX.len()
        || !token
            .expose()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(AgentError::config(format!(
            "the configured credential is not an agent credential (expected {TOKEN_PREFIX}…)"
        )));
    }
    Ok(Some(token))
}

fn default_state_dir() -> Result<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|dir| !dir.is_empty())
        .map(|dir| PathBuf::from(dir).join("warpgate-agent"))
        .or_else(|| {
            std::env::var_os("HOME")
                .map(|home| PathBuf::from(home).join(".cache").join("warpgate-agent"))
        })
        .ok_or_else(|| {
            AgentError::config("no place for SSH control sockets")
                .hint(format!("set {ENV_STATE_DIR} to a private directory"))
        })
}

/// Host names and addresses only: no whitespace, no ssh_config `%` tokens.
fn valid_ssh_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

pub fn build(settings: &Settings) -> Result<Config> {
    let uid = current_uid()?;
    let base_url = parse_base_url(settings.get(ENV_URL).ok_or_else(|| {
        AgentError::config(format!("{ENV_URL} is not set")).hint(format!(
            "set {ENV_URL}=https://<gateway> in the environment or the config file"
        ))
    })?)?;
    let token = read_token(settings, uid)?;
    let ca_file = settings.get(ENV_CA_FILE).map(PathBuf::from);
    if let Some(ca) = &ca_file {
        check_file_permissions(ca, Sensitivity::Trusted, uid)?;
    }
    let ssh_host = match settings.get(ENV_SSH_HOST) {
        Some(host) => host.trim().to_string(),
        None => base_url.host_str().unwrap_or_default().to_string(),
    };
    if !valid_ssh_host(&ssh_host) {
        return Err(AgentError::config(format!(
            "{ENV_SSH_HOST} {ssh_host:?} is not a host name or address"
        )));
    }
    let ssh_port =
        match settings.get(ENV_SSH_PORT) {
            Some(port) => port.trim().parse().ok().filter(|p| *p > 0).ok_or_else(|| {
                AgentError::config(format!("{ENV_SSH_PORT} must be a port number"))
            })?,
            None => DEFAULT_SSH_PORT,
        };
    let ssh_host_keys = match settings.get(ENV_SSH_HOST_KEY) {
        Some(keys) => parse_host_keys(keys)?,
        None => Vec::new(),
    };
    let ssh_program = settings
        .get(ENV_SSH_PROGRAM)
        .map_or_else(|| PathBuf::from("ssh"), PathBuf::from);
    let state_dir = match settings.get(ENV_STATE_DIR) {
        Some(dir) => PathBuf::from(dir),
        None => default_state_dir()?,
    };
    if !state_dir.is_absolute() {
        return Err(AgentError::config(format!(
            "{ENV_STATE_DIR} must be an absolute path"
        )));
    }
    Ok(Config {
        base_url,
        token,
        ca_file,
        ssh_host,
        ssh_port,
        ssh_host_keys,
        ssh_program,
        ssh_key_file: settings.get(ENV_SSH_KEY_FILE).map(PathBuf::from),
        name: settings
            .get(ENV_NAME)
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty()),
        state_dir,
        uid,
    })
}

pub fn environment() -> Settings {
    std::env::vars()
        .filter(|(key, _)| key.starts_with("WARPGATE_AGENT_"))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBUZoVIBr4mI4/W2WHLWW+UdB89RtMqfMq9KB/Ag6FHi";

    fn write(dir: &Path, name: &str, text: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(text.as_bytes()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn settings(pairs: &[(&str, &str)]) -> Settings {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn config_file_format() {
        let parsed = parse_config_file(&format!(
            "# comment\n\n{ENV_URL}=\"https://gw.example.net\"\n{ENV_SSH_PORT} = 2222\n{ENV_SSH_HOST_KEY}={KEY}\n{ENV_SSH_HOST_KEY}='{KEY}'\n"
        ))
        .unwrap();
        assert_eq!(parsed[ENV_URL], "https://gw.example.net");
        assert_eq!(parsed[ENV_SSH_PORT], "2222");
        assert_eq!(parsed[ENV_SSH_HOST_KEY].lines().count(), 2);

        assert!(parse_config_file("nonsense").is_err());
        assert!(parse_config_file("WARPGATE_AGENT_SOMETHING=1").is_err());
        let error = parse_config_file(&format!("{ENV_TOKEN}=wgagent_x")).unwrap_err();
        assert!(error.message.contains("not accepted"));
    }

    #[test]
    fn only_https() {
        assert!(parse_base_url("https://gw.example.net").is_ok());
        assert!(parse_base_url("https://gw.example.net:8888/prefix").is_ok());
        for bad in [
            "http://gw.example.net",
            "ftp://gw.example.net",
            "https://user:pw@gw.example.net",
            "https://gw.example.net/?x=1",
            "https://gw.example.net/#x",
            "gw.example.net",
        ] {
            assert!(parse_base_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn credential_sources_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let uid = current_uid().unwrap();
        let good = write(dir.path(), "good", "wgagent_0123abcd\n", 0o600);
        let open = write(dir.path(), "open", "wgagent_0123abcd\n", 0o644);
        let wrong = write(dir.path(), "wrong", "0123abcd\n", 0o600);

        let token =
            read_token(&settings(&[(ENV_TOKEN_FILE, good.to_str().unwrap())]), uid).unwrap();
        assert_eq!(token.unwrap().expose(), "wgagent_0123abcd");
        let error =
            read_token(&settings(&[(ENV_TOKEN_FILE, open.to_str().unwrap())]), uid).unwrap_err();
        assert!(error.message.contains("too open"));
        assert_eq!(
            error.hint.as_deref(),
            Some(&*format!("chmod 600 {}", open.display()))
        );
        assert!(read_token(&settings(&[(ENV_TOKEN_FILE, wrong.to_str().unwrap())]), uid).is_err());
        // Owned by someone else
        assert!(
            read_token(
                &settings(&[(ENV_TOKEN_FILE, good.to_str().unwrap())]),
                uid + 1
            )
            .is_err()
        );

        assert!(read_token(&settings(&[(ENV_TOKEN, "wgagent_x1")]), uid).is_ok());
        assert!(read_token(&settings(&[(ENV_TOKEN, "wgagent_x1\nProxyCommand")]), uid).is_err());
        assert!(
            read_token(
                &settings(&[(ENV_TOKEN, "wgagent_x1"), (ENV_TOKEN_FILE, "/x")]),
                uid
            )
            .is_err()
        );
        // No API credential: fine until the agent API is used
        assert!(read_token(&settings(&[]), uid).unwrap().is_none());
    }

    #[test]
    fn config_file_must_not_be_writable_by_others() {
        let dir = tempfile::tempdir().unwrap();
        let text = format!("{ENV_URL}=https://gw.example.net\n");
        let ok = write(dir.path(), "ok", &text, 0o644);
        let bad = write(dir.path(), "bad", &text, 0o666);
        let env = settings(&[(ENV_URL, "https://override.example.net")]);
        let loaded = load_settings(Some(&ok), &env).unwrap();
        assert_eq!(loaded[ENV_URL], "https://override.example.net");
        assert!(load_settings(Some(&bad), &env).is_err());
        // An explicitly named file must exist
        assert!(load_settings(Some(&dir.path().join("missing")), &env).is_err());
    }

    #[test]
    fn full_build() {
        let dir = tempfile::tempdir().unwrap();
        let token = write(dir.path(), "token", "wgagent_0123abcd", 0o600);
        let config = build(&settings(&[
            (ENV_URL, "https://gw.example.net"),
            (ENV_TOKEN_FILE, token.to_str().unwrap()),
            (ENV_SSH_HOST_KEY, KEY),
        ]))
        .unwrap();
        assert_eq!(config.ssh_host, "gw.example.net");
        assert_eq!(config.ssh_port, 2222);
        assert_eq!(config.ssh_host_keys.len(), 1);
        assert!(!format!("{config:?}").contains("0123abcd"));

        for (key, value) in [
            (ENV_SSH_HOST, "gw.example.net\nProxyCommand x"),
            (ENV_SSH_HOST, "%h"),
            (ENV_SSH_HOST, "-oProxyCommand=x"),
            (ENV_SSH_PORT, "0"),
            (ENV_SSH_PORT, "70000"),
        ] {
            assert!(
                build(&settings(&[
                    (ENV_URL, "https://gw.example.net"),
                    (ENV_TOKEN_FILE, token.to_str().unwrap()),
                    (key, value),
                ]))
                .is_err(),
                "{key}={value:?}"
            );
        }
    }
}
