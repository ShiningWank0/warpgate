//! The reader self-check, run for real. Needs Linux, root, and an existing
//! unprivileged account named in `REDACT_TEST_READER`; skipped otherwise.
//! CI runs it with `sudo` (see `.github/workflows/security-invariants.yml`).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use warpgate_redact::fsx::Trust;
use warpgate_redact::pipeline::{self, RunOptions};

fn write(path: &Path, contents: &[u8], mode: u32) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn the_reader_must_not_reach_sources_or_secrets() {
    let Ok(reader) = std::env::var("REDACT_TEST_READER") else {
        eprintln!("skipped: REDACT_TEST_READER is not set");
        return;
    };
    if !cfg!(target_os = "linux") || !rustix::process::geteuid().is_root() {
        eprintln!("skipped: needs Linux and root");
        return;
    }
    let dir = Path::new("/srv").join(format!("redact-selfcheck-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    for sub in ["", "etc", "stack", "view"] {
        fs::create_dir_all(dir.join(sub)).unwrap();
        fs::set_permissions(dir.join(sub), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut key = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(fs::File::open("/dev/urandom").unwrap(), 32),
        &mut key,
    )
    .unwrap();
    assert_eq!(key.len(), 32);
    write(&dir.join("etc/token.key"), &key, 0o600);
    write(
        &dir.join("stack/.env"),
        b"DOMAIN=example.invalid\nTZ=UTC\n",
        0o644,
    );
    let rules = format!(
        r#"version = 1
reader = "{reader}"
key_file = "{d}/etc/token.key"
[output]
dir = "{d}/view"
[[source]]
name = "app.env"
file = "{d}/stack/.env"
format = "env"
secret = [{{ path = ["DOMAIN"] }}]
allow = [{{ path = ["TZ"], type = "enum", values = ["UTC"] }}, {{ path = ["DOMAIN"] }}]
"#,
        d = dir.display()
    );
    write(&dir.join("etc/rules.toml"), rules.as_bytes(), 0o644);
    let options = RunOptions {
        trust: Trust { owner: 0 },
        self_check: true,
        probe_program: Some(env!("CARGO_BIN_EXE_warpgate-redact")),
    };
    let config = pipeline::load_rules(&dir.join("etc/rules.toml"), options).unwrap();

    // World-readable source: the reader could read it directly.
    let report = pipeline::generate(&config, options);
    assert_eq!(report.exit_code(), 2, "{report:?}");
    assert!(
        report.fatal.as_deref().unwrap().contains("can open"),
        "{report:?}"
    );
    assert!(!dir.join("view/app.env").exists());
    assert!(dir.join("view/app.env.unavailable").exists());

    // Source closed to others: published, owned by root, mode 0644.
    fs::set_permissions(dir.join("stack/.env"), fs::Permissions::from_mode(0o600)).unwrap();
    let report = pipeline::generate(&config, options);
    assert_eq!(report.exit_code(), 0, "{report:?}");
    let published = fs::read_to_string(dir.join("view/app.env")).unwrap();
    assert!(published.contains("TZ=UTC"));
    assert!(!published.contains("example"));
    let meta = fs::metadata(dir.join("view/app.env")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o644);
    assert_eq!(std::os::unix::fs::MetadataExt::uid(&meta), 0);
    assert!(pipeline::check(&config, options).is_ok());

    // An output directory the reader can write to is refused.
    fs::set_permissions(dir.join("view"), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(pipeline::check(&config, options).is_err());
    fs::remove_dir_all(&dir).unwrap();
}
