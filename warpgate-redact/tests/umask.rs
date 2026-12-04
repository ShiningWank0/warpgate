//! Published files and markers get their mode from the tool, not from the
//! process umask: 0644, or 0640 with `output.group`, whatever the umask of
//! the service. Its own test binary, because the umask is per process.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use common::{Site, write};
use rustix::fs::Mode;

const RULES: &str = include_str!("fixtures/example_stack/rules.toml");
const COMPOSE: &[u8] = include_bytes!("fixtures/example_stack/docker-compose.yml");
const ENV: &[u8] = include_bytes!("fixtures/example_stack/env");

fn modes(site: &Site) -> Vec<(String, u32)> {
    site.listing()
        .into_iter()
        .map(|name| {
            let mode = std::fs::metadata(site.path("view").join(&name))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            (name, mode)
        })
        .collect()
}

#[test]
fn published_modes_do_not_depend_on_the_umask() {
    let gid = rustix::process::getgid().as_raw();
    let with_group = RULES.replace(
        "dir = \"@DIR@/view\"",
        &format!("dir = \"@DIR@/view\"\ngroup = {gid}"),
    );
    assert_ne!(with_group, RULES);
    for umask in [0o077, 0o000] {
        let previous = rustix::process::umask(Mode::from_raw_mode(umask));
        for (rules, expected) in [(RULES, 0o644), (with_group.as_str(), 0o640)] {
            let site = Site::new("umask");
            write(&site.path("stack/docker-compose.yml"), COMPOSE, 0o644);
            write(&site.path("stack/.env"), ENV, 0o644);
            assert_eq!(site.generate(rules).exit_code(), 0);
            // A broken source leaves a marker, written the same way.
            write(&site.path("stack/docker-compose.yml"), b"a: [", 0o644);
            assert_eq!(site.generate(rules).exit_code(), 1);
            let found = modes(&site);
            assert!(found.iter().any(|(name, _)| name.ends_with(".unavailable")));
            for (name, mode) in &found {
                assert_eq!(*mode, expected, "{name} under umask {umask:o}");
                let meta = std::fs::metadata(site.path("view").join(name)).unwrap();
                assert_eq!(meta.gid(), gid);
            }
        }
        rustix::process::umask(previous);
    }
}
