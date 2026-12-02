//! The self-check: a child process drops to the reader account and tries to
//! open every source and secret file and to create a file in the output
//! directory. If any attempt succeeds, nothing is published.
//!
//! The account is looked up in `/etc/passwd` and `/etc/group` only (other NSS
//! sources are not consulted).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::fsx::read_file;

/// Name of the hidden sub-command run by the child.
pub const PROBE_COMMAND: &str = "__probe";

/// Exit status of the child when nothing was accessible.
const CLEAN: i32 = 0;
/// Exit status when a listed file could be opened.
const READABLE: i32 = 10;
/// Exit status when a file could be created in the output directory.
const WRITABLE: i32 = 11;
/// Exit statuses when dropping to the reader account failed, by step.
const SETGROUPS_REFUSED: i32 = 20;
const SETGID_REFUSED: i32 = 21;
const SETUID_REFUSED: i32 = 22;
/// Exit status when root could be regained after the drop.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const REGAINED_ROOT: i32 = 23;

/// A reader account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// User id.
    pub uid: u32,
    /// Primary group id.
    pub gid: u32,
    /// Supplementary group ids.
    pub groups: Vec<u32>,
}

/// The result of the self-check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// The account was not found or is root.
    Account,
    /// The reader could open a listed file.
    Readable,
    /// The reader could create a file in the output directory.
    Writable,
    /// The probe could not run or drop privileges.
    Failed,
    /// Dropping to the reader account was refused at this step; under
    /// systemd this means the capability is missing (see `docs/redact.md`).
    DropRefused(&'static str),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Account => write!(f, "reader account not found in /etc/passwd, or it is root"),
            Self::Readable => write!(
                f,
                "the reader account can open a source or secret file directly"
            ),
            Self::Writable => write!(
                f,
                "the reader account can create files in the output directory"
            ),
            Self::Failed => write!(f, "the self-check could not run as the reader account"),
            Self::DropRefused(step) => write!(
                f,
                "the self-check could not drop to the reader account: {step} was refused \
                 (a missing capability; under systemd do not set User=root together with \
                 NoNewPrivileges=yes and a system call filter, see docs/redact.md)"
            ),
        }
    }
}

fn field(line: &str, index: usize) -> Option<&str> {
    line.split(':').nth(index)
}

/// Looks `name` up in `passwd` and `group` file contents.
pub fn lookup_in(name: &str, passwd: &str, group: &str) -> Result<Account, ProbeError> {
    let entry = passwd
        .lines()
        .find(|line| field(line, 0) == Some(name))
        .ok_or(ProbeError::Account)?;
    let uid: u32 = field(entry, 2)
        .and_then(|uid| uid.parse().ok())
        .ok_or(ProbeError::Account)?;
    let gid: u32 = field(entry, 3)
        .and_then(|gid| gid.parse().ok())
        .ok_or(ProbeError::Account)?;
    if uid == 0 || gid == 0 {
        return Err(ProbeError::Account);
    }
    let mut groups = vec![gid];
    for line in group.lines() {
        let members = field(line, 3).unwrap_or("");
        if members.split(',').any(|member| member == name)
            && let Some(id) = field(line, 2).and_then(|id| id.parse().ok())
            && !groups.contains(&id)
        {
            groups.push(id);
        }
    }
    Ok(Account { uid, gid, groups })
}

/// Looks `name` up in the system account files.
pub fn lookup(name: &str) -> Result<Account, ProbeError> {
    let read = |path: &str| {
        read_file(Path::new(path), 16 << 20, None)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or(ProbeError::Account)
    };
    lookup_in(name, &read("/etc/passwd")?, &read("/etc/group")?)
}

/// Runs the self-check child for `account` against `files` and `output_dir`.
pub fn run(
    program: Option<&str>,
    account: &Account,
    files: &[PathBuf],
    output_dir: &Path,
) -> Result<(), ProbeError> {
    let exe = match program {
        Some(program) => PathBuf::from(program),
        None => std::env::current_exe().map_err(|_| ProbeError::Failed)?,
    };
    let groups = account
        .groups
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let status = Command::new(exe)
        .arg(PROBE_COMMAND)
        .arg(account.uid.to_string())
        .arg(account.gid.to_string())
        .arg(groups)
        .arg(output_dir)
        .args(files)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| ProbeError::Failed)?;
    match status.code() {
        Some(CLEAN) => Ok(()),
        Some(READABLE) => Err(ProbeError::Readable),
        Some(WRITABLE) => Err(ProbeError::Writable),
        Some(SETGROUPS_REFUSED) => Err(ProbeError::DropRefused("setgroups (CAP_SETGID)")),
        Some(SETGID_REFUSED) => Err(ProbeError::DropRefused("setresgid (CAP_SETGID)")),
        Some(SETUID_REFUSED) => Err(ProbeError::DropRefused("setresuid (CAP_SETUID)")),
        _ => Err(ProbeError::Failed),
    }
}

/// The child side. Returns the exit status.
#[cfg(target_os = "linux")]
pub fn child_main(args: &[std::ffi::OsString]) -> i32 {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    use rustix::process::{Gid, Uid, getegid, geteuid, getgid, getuid};
    use rustix::thread::{set_thread_groups, set_thread_res_gid, set_thread_res_uid};

    const FAILED: i32 = 2;
    let parse =
        |arg: Option<&std::ffi::OsString>| arg.and_then(|arg| arg.to_str()?.parse::<u32>().ok());
    let (Some(uid), Some(gid)) = (parse(args.first()), parse(args.get(1))) else {
        return FAILED;
    };
    let Some(groups) = args.get(2).and_then(|arg| arg.to_str()).map(|list| {
        list.split(',')
            .filter_map(|id| id.parse::<u32>().ok().map(Gid::from_raw))
            .collect::<Vec<_>>()
    }) else {
        return FAILED;
    };
    let Some(output_dir) = args.get(3) else {
        return FAILED;
    };
    if uid == 0 || gid == 0 {
        return FAILED;
    }
    // This process has a single thread, so the per-thread system calls drop
    // the credentials of the whole process.
    let (user, group) = (Uid::from_raw(uid), Gid::from_raw(gid));
    if set_thread_groups(&groups).is_err() {
        return SETGROUPS_REFUSED;
    }
    if set_thread_res_gid(group, group, group).is_err() {
        return SETGID_REFUSED;
    }
    if set_thread_res_uid(user, user, user).is_err() {
        return SETUID_REFUSED;
    }
    if getuid() != user || geteuid() != user || getgid() != group || getegid() != group {
        return FAILED;
    }
    if set_thread_res_uid(Uid::ROOT, Uid::ROOT, Uid::ROOT).is_ok() {
        return REGAINED_ROOT;
    }
    let nonblocking = i32::try_from(rustix::fs::OFlags::NONBLOCK.bits()).unwrap_or(0);
    for path in args.iter().skip(4) {
        if OpenOptions::new()
            .read(true)
            .custom_flags(nonblocking)
            .open(path)
            .is_ok()
        {
            return READABLE;
        }
    }
    let probe = Path::new(output_dir).join(format!(".probe-{}", std::process::id()));
    if OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
        .is_ok()
    {
        let _ = std::fs::remove_file(&probe);
        return WRITABLE;
    }
    CLEAN
}

/// The child side is only implemented for Linux.
#[cfg(not(target_os = "linux"))]
pub const fn child_main(_args: &[std::ffi::OsString]) -> i32 {
    2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_are_looked_up_with_their_groups() {
        let passwd = "root:x:0:0::/root:/bin/sh\nagent-view:x:2001:2001::/srv:/usr/sbin/nologin\n";
        let group = "agent-view:x:2001:\nadm:x:4:syslog,agent-view\nother:x:5:agent-viewer\n";
        assert_eq!(
            lookup_in("agent-view", passwd, group),
            Ok(Account {
                uid: 2001,
                gid: 2001,
                groups: vec![2001, 4],
            })
        );
        assert_eq!(lookup_in("root", passwd, group), Err(ProbeError::Account));
        assert_eq!(
            lookup_in("missing", passwd, group),
            Err(ProbeError::Account)
        );
    }
}
