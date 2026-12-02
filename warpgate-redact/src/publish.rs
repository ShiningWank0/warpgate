//! Writing to the output directory: atomic replacement, fixed ownership and
//! mode, markers for unavailable sources, and removal of everything else.

use std::collections::BTreeSet;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, Dir, FileType, Gid, Mode, OFlags, Uid, fchmod, fchown, fsync, openat, renameat,
    unlinkat,
};
use rustix::io::Errno;

use crate::core::matcher::Approved;
use crate::fsx::{FsError, Trust, open_dir};

/// Suffix of the marker left for a source that is unavailable.
pub const UNAVAILABLE_SUFFIX: &str = ".unavailable";
/// The contents of every marker.
pub const MARKER_CONTENTS: &[u8] = b"unavailable\n";

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// An open output directory.
pub struct OutputDir {
    fd: OwnedFd,
    uid: u32,
    gid: Option<u32>,
    mode: Mode,
}

/// The marker name for a source.
pub fn marker_name(name: &str) -> String {
    format!("{name}{UNAVAILABLE_SUFFIX}")
}

impl OutputDir {
    /// Opens the output directory and checks its ownership and permissions.
    /// Published files are owned by the trusted owner and `group`, with mode
    /// 0640 when a group is set and 0644 otherwise.
    pub fn open(path: &Path, trust: Trust, group: Option<u32>) -> Result<Self, FsError> {
        let fd = open_dir(path, Some(trust))?;
        let mode = if group.is_some() { 0o640 } else { 0o644 };
        Ok(Self {
            fd,
            uid: trust.owner,
            gid: group,
            mode: Mode::from_raw_mode(mode),
        })
    }

    /// Writes `contents` to `name` atomically: a new temporary file in the
    /// same directory, ownership and mode set, synced, then renamed over the
    /// old file. `rename` replaces a link rather than following it.
    fn write_atomic(&self, name: &str, contents: &[u8]) -> Result<(), FsError> {
        let temporary = format!(
            ".tmp-{}-{}",
            rustix::process::getpid().as_raw_nonzero(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let file = openat(
            &self.fd,
            temporary.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        let result = (|| -> Result<(), FsError> {
            fchown(
                &file,
                Some(Uid::from_raw(self.uid)),
                self.gid.map(Gid::from_raw),
            )?;
            fchmod(&file, self.mode)?;
            let mut writer = std::fs::File::from(file);
            writer.write_all(contents)?;
            fsync(&writer)?;
            renameat(&self.fd, temporary.as_str(), &self.fd, name)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = unlinkat(&self.fd, temporary.as_str(), AtFlags::empty());
        }
        result?;
        fsync(&self.fd)?;
        Ok(())
    }

    /// Publishes approved bytes under `name` and removes its marker.
    pub fn publish(&self, name: &str, approved: &Approved<'_>) -> Result<(), FsError> {
        self.write_atomic(name, approved.bytes())?;
        self.remove(&marker_name(name))
    }

    fn remove(&self, name: &str) -> Result<(), FsError> {
        match unlinkat(&self.fd, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(errno) => Err(errno.into()),
        }
    }

    /// Removes the published copy of `name` and, if `marker` is set, leaves
    /// a marker that only says the source is unavailable.
    pub fn withdraw(&self, name: &str, marker: bool) -> Result<(), FsError> {
        self.remove(name)?;
        if marker {
            self.write_atomic(&marker_name(name), MARKER_CONTENTS)
        } else {
            self.remove(&marker_name(name))
        }
    }

    /// Removes every directory entry not in `keep`. A subdirectory is an
    /// error, since nothing here ever creates one.
    pub fn reconcile(&self, keep: &BTreeSet<String>) -> Result<(), FsError> {
        let mut stale = Vec::new();
        let mut dir = Dir::read_from(&self.fd)?;
        while let Some(entry) = dir.read() {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            let name = String::from_utf8_lossy(name).into_owned();
            if keep.contains(&name) {
                continue;
            }
            if entry.file_type() == FileType::Directory {
                return Err(FsError::Unsafe("the output directory contains a directory"));
            }
            stale.push(entry.file_name().to_owned());
        }
        for name in stale {
            match unlinkat(&self.fd, name.as_c_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(errno) => return Err(errno.into()),
            }
        }
        fsync(&self.fd)?;
        Ok(())
    }

    /// The directory descriptor, for the self-check.
    pub const fn fd(&self) -> &OwnedFd {
        &self.fd
    }
}
