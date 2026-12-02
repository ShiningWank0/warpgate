//! File access that never follows symbolic links and checks ownership.
//!
//! Every path is opened one component at a time from `/` with `O_NOFOLLOW`,
//! so a symbolic link anywhere on the path is an error rather than a
//! redirection.

use std::ffi::OsStr;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::{Component, Path};

use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
use rustix::io::Errno;

/// What a file is trusted for, which decides the permission check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sensitivity {
    /// The rules file and the output directory: must not be writable by
    /// anyone but the owner.
    Protected,
    /// The token key and the secret list: no access at all for group or
    /// others.
    Secret,
}

/// Who must own trusted files and directories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trust {
    /// The expected owner (`0` when running for real). Directories on the
    /// path may also be owned by root.
    pub owner: u32,
}

/// A file system error. Never contains file contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FsError {
    /// The path is not absolute and clean.
    BadPath,
    /// A component is a symbolic link.
    Symlink,
    /// The file does not exist.
    NotFound,
    /// Not a regular file (or not a directory where one was expected).
    WrongType,
    /// Ownership or permissions are unsafe; the text says which rule.
    Unsafe(&'static str),
    /// Larger than the limit.
    TooLarge,
    /// Another operating system error.
    Os(i32),
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadPath => write!(f, "path is not absolute and clean"),
            Self::Symlink => write!(f, "a path component is a symbolic link"),
            Self::NotFound => write!(f, "not found"),
            Self::WrongType => write!(f, "wrong file type"),
            Self::Unsafe(rule) => write!(f, "unsafe ownership or permissions: {rule}"),
            Self::TooLarge => write!(f, "larger than the configured limit"),
            Self::Os(code) => write!(f, "operating system error {code}"),
        }
    }
}

impl From<Errno> for FsError {
    fn from(errno: Errno) -> Self {
        match errno {
            Errno::LOOP | Errno::MLINK => Self::Symlink,
            Errno::NOENT => Self::NotFound,
            Errno::NOTDIR => Self::WrongType,
            other => Self::Os(other.raw_os_error()),
        }
    }
}

impl From<std::io::Error> for FsError {
    fn from(error: std::io::Error) -> Self {
        Self::Os(error.raw_os_error().unwrap_or(-1))
    }
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn check_dir(fd: &OwnedFd, trust: Option<Trust>) -> Result<(), FsError> {
    let Some(trust) = trust else {
        return Ok(());
    };
    let stat = fstat(fd)?;
    if stat.st_uid != 0 && stat.st_uid != trust.owner {
        return Err(FsError::Unsafe("a directory on the path has another owner"));
    }
    if u32::from(stat.st_mode) & 0o022 != 0 {
        return Err(FsError::Unsafe(
            "a directory on the path is writable by group or others",
        ));
    }
    Ok(())
}

/// Splits an absolute, clean path into its normal components.
fn components(path: &Path) -> Result<Vec<&OsStr>, FsError> {
    let mut parts = Vec::new();
    for (index, component) in path.components().enumerate() {
        match component {
            Component::RootDir if index == 0 => {}
            Component::Normal(part) => parts.push(part),
            _ => return Err(FsError::BadPath),
        }
    }
    if !path.is_absolute() {
        return Err(FsError::BadPath);
    }
    Ok(parts)
}

/// Opens every directory of `parts` from `/` without following links and
/// returns the last one.
fn open_dirs(parts: &[&OsStr], trust: Option<Trust>) -> Result<OwnedFd, FsError> {
    let mut dir = openat(CWD, "/", DIR_FLAGS, Mode::empty())?;
    check_dir(&dir, trust)?;
    for part in parts {
        dir = openat(&dir, *part, DIR_FLAGS, Mode::empty())?;
        check_dir(&dir, trust)?;
    }
    Ok(dir)
}

/// Opens a directory without following links. With `trust`, every directory
/// from `/` down to and including this one must be owned by root or the
/// trusted owner and not writable by group or others; the directory itself
/// must be owned by the trusted owner.
pub fn open_dir(path: &Path, trust: Option<Trust>) -> Result<OwnedFd, FsError> {
    let parts = components(path)?;
    let dir = open_dirs(&parts, trust)?;
    if let Some(trust) = trust
        && fstat(&dir)?.st_uid != trust.owner
    {
        return Err(FsError::Unsafe("the directory has another owner"));
    }
    Ok(dir)
}

/// Opens a regular file without following links, returning the parent
/// directory too.
fn open_file(
    path: &Path,
    trust: Option<(Trust, Sensitivity)>,
) -> Result<(OwnedFd, OwnedFd), FsError> {
    let parts = components(path)?;
    let Some((name, parents)) = parts.split_last() else {
        return Err(FsError::BadPath);
    };
    let dir = open_dirs(parents, trust.map(|(trust, _)| trust))?;
    let file = openat(
        &dir,
        *name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::empty(),
    )?;
    let stat = fstat(&file)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(FsError::WrongType);
    }
    if let Some((trust, sensitivity)) = trust {
        if stat.st_uid != trust.owner {
            return Err(FsError::Unsafe("the file has another owner"));
        }
        let mode = u32::from(stat.st_mode);
        match sensitivity {
            Sensitivity::Protected if mode & 0o022 != 0 => {
                return Err(FsError::Unsafe("the file is writable by group or others"));
            }
            Sensitivity::Secret if mode & 0o077 != 0 => {
                return Err(FsError::Unsafe("the file is accessible to group or others"));
            }
            _ => {}
        }
    }
    Ok((dir, file))
}

/// Checks that a regular file exists at `path` without reading it.
pub fn check_file(path: &Path, trust: Option<(Trust, Sensitivity)>) -> Result<(), FsError> {
    open_file(path, trust).map(|_| ())
}

/// Reads a regular file of at most `max_bytes` without following links.
pub fn read_file(
    path: &Path,
    max_bytes: usize,
    trust: Option<(Trust, Sensitivity)>,
) -> Result<Vec<u8>, FsError> {
    let (_, file) = open_file(path, trust)?;
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if fstat(&file)?.st_size > i64::try_from(limit).unwrap_or(i64::MAX) {
        return Err(FsError::TooLarge);
    }
    let mut contents = Vec::new();
    std::fs::File::from(file)
        .take(limit.saturating_add(1))
        .read_to_end(&mut contents)?;
    if contents.len() > max_bytes {
        return Err(FsError::TooLarge);
    }
    Ok(contents)
}
