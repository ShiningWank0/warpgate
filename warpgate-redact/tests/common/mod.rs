//! Shared helpers for the integration tests: a scratch "host" whose trusted
//! files are owned by the current user (standing in for root), with the
//! reader self-check off (it needs root; see the container test in docs).
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use warpgate_redact::config::Config;
use warpgate_redact::fsx::Trust;
use warpgate_redact::pipeline::{self, Report, RunOptions};

static NEXT: AtomicUsize = AtomicUsize::new(0);

pub struct Site {
    pub dir: PathBuf,
}

pub fn options() -> RunOptions {
    RunOptions {
        trust: Trust {
            owner: rustix::process::getuid().as_raw(),
        },
        self_check: false,
        probe_program: None,
    }
}

fn mkdir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// 32 bytes from the operating system's random source, for key files.
pub fn random_key() -> Vec<u8> {
    use std::io::Read;
    let mut key = Vec::new();
    fs::File::open("/dev/urandom")
        .and_then(|source| source.take(32).read_to_end(&mut key))
        .unwrap();
    assert_eq!(key.len(), 32);
    key
}

pub fn write(path: &Path, contents: &[u8], mode: u32) {
    let _ = fs::remove_file(path);
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

impl Site {
    pub fn new(name: &str) -> Self {
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let dir = base.join(format!(
            "redact-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        mkdir(&base);
        mkdir(&dir);
        for sub in ["etc", "stack", "view"] {
            mkdir(&dir.join(sub));
        }
        write(&dir.join("etc/token.key"), &random_key(), 0o600);
        Self { dir }
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.dir.join(relative)
    }

    pub fn rules(&self, text: &str) -> PathBuf {
        let path = self.path("etc/rules.toml");
        write(
            &path,
            text.replace("@DIR@", self.dir.to_str().unwrap()).as_bytes(),
            0o644,
        );
        path
    }

    pub fn load(&self, text: &str) -> Result<Config, pipeline::Fatal> {
        let path = self.rules(text);
        pipeline::load_rules(&path, options())
    }

    pub fn generate(&self, text: &str) -> Report {
        let config = self.load(text).unwrap();
        pipeline::generate(&config, options())
    }

    pub fn output(&self, name: &str) -> Option<Vec<u8>> {
        fs::read(self.path("view").join(name)).ok()
    }

    pub fn listing(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.path("view"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    pub fn link(&self, target: &str, link: &str) {
        let _ = fs::remove_file(self.path(link));
        symlink(self.path(target), self.path(link)).unwrap();
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The documented matching: ASCII case-insensitive, `.`, `-`, `_` ignored,
/// and the reversed-label form of dotted entries. Written independently of
/// the crate.
pub fn leaks(haystack: &[u8], secret: &[u8]) -> bool {
    fn fold(text: &[u8]) -> Vec<u8> {
        text.iter()
            .filter(|byte| !matches!(byte, b'.' | b'-' | b'_'))
            .map(u8::to_ascii_lowercase)
            .collect()
    }
    let hay = fold(haystack);
    let mut forms = vec![fold(secret)];
    if secret.contains(&b'.') {
        let mut labels: Vec<&[u8]> = secret.split(|byte| *byte == b'.').collect();
        labels.reverse();
        forms.push(fold(&labels.join(&b'.')));
    }
    forms.iter().any(|form| {
        !form.is_empty()
            && hay
                .windows(form.len())
                .any(|window| window == form.as_slice())
    })
}
