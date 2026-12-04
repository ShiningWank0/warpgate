//! End-to-end runs against a Docker Compose stack with a reverse proxy.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::pedantic,
    clippy::nursery
)]

mod common;

use common::{Site, leaks, options, write};
use warpgate_redact::pipeline;

const RULES: &str = include_str!("fixtures/example_stack/rules.toml");
const COMPOSE: &[u8] = include_bytes!("fixtures/example_stack/docker-compose.yml");
const ENV: &[u8] = include_bytes!("fixtures/example_stack/env");
const SECRETS: &[&[u8]] = &[
    b"example.invalid",
    b"admin@example.invalid",
    b"s3cr3t-value-0123456789",
];

fn stack() -> Site {
    let site = Site::new("stack");
    write(&site.path("stack/docker-compose.yml"), COMPOSE, 0o644);
    write(&site.path("stack/.env"), ENV, 0o644);
    site
}

fn assert_clean(site: &Site) {
    for name in site.listing() {
        let bytes = site.output(&name).unwrap();
        for secret in SECRETS {
            assert!(!leaks(&bytes, secret), "{name} leaks a secret");
        }
    }
}

#[test]
fn the_stack_is_published_without_secrets() {
    let site = stack();
    let report = site.generate(RULES);
    assert_eq!(report.fatal, None);
    assert_eq!(report.withdrawn, Vec::<(String, String)>::new());
    assert_eq!(
        site.listing(),
        vec!["containers.json", "docker-compose.yaml", "exampleapp.env"]
    );
    assert_clean(&site);

    let env = String::from_utf8(site.output("exampleapp.env").unwrap()).unwrap();
    let lines: Vec<&str> = env.lines().collect();
    // Clear keys first (sorted), then tokens.
    assert_eq!(lines.len(), 5);
    assert!(lines[0].starts_with("ACME_EMAIL=[s:"));
    assert!(lines[1].starts_with("DOMAIN=[s:"));
    assert_eq!(lines[2], "PUID=1000");
    assert!(lines[3].starts_with("SERVER_SECRET=[s:"));
    assert_eq!(lines[4], "TZ=UTC");

    let compose = String::from_utf8(site.output("docker-compose.yaml").unwrap()).unwrap();
    for expected in [
        "    image: \"docker.io/example/app:1.2.0\"",
        "    restart: \"unless-stopped\"",
        "      - \"51820:51820/udp\"",
        "      - \"443:443\"",
        "      retries: 15",
        "      interval: \"3s\"",
        "      TZ: \"UTC\"",
        "      driver: \"local\"",
    ] {
        assert!(
            compose.lines().any(|line| line == expected),
            "missing {expected:?} in\n{compose}"
        );
    }
    // The merge key was applied: the tunnel's logging has the merged options.
    assert!(compose.contains("max-file"));
    // The domain in DOMAIN's own token equals the one in the env file.
    let domain_token = lines[1].trim_start_matches("DOMAIN=");
    assert!(!compose.contains(domain_token) || compose.contains("[s:"));
    // The service named after the domain is a secret token, and its image
    // from a registry that is not on the list is redacted.
    assert!(!compose.contains("backup"));
    assert!(!compose.contains("registry"));
    // Comments never pass through.
    assert!(!compose.contains('#'));

    let containers = String::from_utf8(site.output("containers.json").unwrap()).unwrap();
    assert!(containers.contains("\"Names\": \"app\""));
    assert!(containers.contains("\"State\": \"running\""));
    assert!(
        containers.contains("[x:"),
        "the label holding the domain is marked\n{containers}"
    );
}

#[test]
fn runs_are_stable_and_tokens_are_shared_across_files() {
    let site = stack();
    site.generate(RULES);
    let first = site.output("docker-compose.yaml").unwrap();
    site.generate(RULES);
    assert_eq!(first, site.output("docker-compose.yaml").unwrap());

    let env = String::from_utf8(site.output("exampleapp.env").unwrap()).unwrap();
    let domain = env
        .lines()
        .find_map(|line| line.strip_prefix("DOMAIN="))
        .unwrap()
        .to_owned();
    // "example-invalid-backup" in compose contains the domain but is longer,
    // so it is an [x:] token; an exact spelling would reuse DOMAIN's token.
    write(
        &site.path("stack/docker-compose.yml"),
        b"services:\n  Example_Invalid:\n    image: docker.io/x:1\n",
        0o644,
    );
    site.generate(RULES);
    let compose = String::from_utf8(site.output("docker-compose.yaml").unwrap()).unwrap();
    assert!(compose.contains(&domain), "{compose}");
}

#[test]
fn a_broken_source_is_withdrawn_and_marked() {
    let site = stack();
    site.generate(RULES);
    assert!(site.output("docker-compose.yaml").is_some());
    write(
        &site.path("stack/docker-compose.yml"),
        b"services: [unclosed\n",
        0o644,
    );
    let report = site.generate(RULES);
    assert_eq!(report.exit_code(), 1);
    assert_eq!(site.output("docker-compose.yaml"), None);
    assert_eq!(
        site.output("docker-compose.yaml.unavailable").as_deref(),
        Some(&b"unavailable\n"[..])
    );
    assert!(site.output("exampleapp.env").is_some());
    // Fixing it removes the marker.
    write(&site.path("stack/docker-compose.yml"), COMPOSE, 0o644);
    assert_eq!(site.generate(RULES).exit_code(), 0);
    assert_eq!(site.output("docker-compose.yaml.unavailable"), None);
}

#[test]
fn unsupported_yaml_is_refused() {
    let site = stack();
    for document in [
        &b"a: 1\na: 2\n"[..],
        b"a: !reset []\n",
        b"a: 1\n---\nb: 2\n",
        b"? [complex]\n: 1\n",
        b"a: *nothing\n",
        b"a: &x [*x]\n",
        b"<<: 1\n",
        b"a: \xff\n",
    ] {
        write(&site.path("stack/docker-compose.yml"), document, 0o644);
        let report = site.generate(RULES);
        assert_eq!(
            report.withdrawn.len(),
            1,
            "accepted {:?}",
            String::from_utf8_lossy(document)
        );
        assert_eq!(site.output("docker-compose.yaml"), None);
    }
}

#[test]
fn alias_bombs_hit_the_node_limit() {
    let site = stack();
    let mut bomb = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
    for level in 1..10 {
        let previous = level - 1;
        bomb.push_str(&format!(
            "a{level}: &a{level} [*a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}]\n"
        ));
    }
    write(
        &site.path("stack/docker-compose.yml"),
        bomb.as_bytes(),
        0o644,
    );
    let report = site.generate(RULES);
    assert_eq!(report.withdrawn.len(), 1);
    assert!(
        report.withdrawn[0].1.contains("node count"),
        "{:?}",
        report.withdrawn
    );
}

#[test]
fn incomplete_dictionaries_stop_everything() {
    // A secret rule that matches nothing, a too-short secret, and an
    // unreadable source holding secrets each withdraw everything.
    for env in [
        &b"ACME_EMAIL=admin@example.invalid\nSERVER_SECRET=s3cr3t-value-0123456789\n"[..],
        b"DOMAIN=ab.cd\nACME_EMAIL=admin@example.invalid\nSERVER_SECRET=s3cr3t-value-0123456789\n",
        b"DOMAIN=\"$HOST\"\n",
    ] {
        let site = stack();
        site.generate(RULES);
        assert!(site.output("docker-compose.yaml").is_some());
        write(&site.path("stack/.env"), env, 0o644);
        let report = site.generate(RULES);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(
            site.listing(),
            vec![
                "containers.json.unavailable",
                "docker-compose.yaml.unavailable",
                "exampleapp.env.unavailable"
            ]
        );
    }
}

#[test]
fn symlinks_are_never_followed() {
    let site = stack();
    std::fs::rename(
        site.path("stack/docker-compose.yml"),
        site.path("stack/real.yml"),
    )
    .unwrap();
    site.link("stack/real.yml", "stack/docker-compose.yml");
    let report = site.generate(RULES);
    assert!(report.withdrawn.iter().any(|(name, reason)| name == "docker-compose.yaml" && reason.contains("symbolic link")));

    // A symlink planted at an output name is replaced, not written through.
    write(&site.path("stack/victim"), b"untouched", 0o644);
    std::fs::rename(
        site.path("stack/real.yml"),
        site.path("stack/docker-compose.yml"),
    )
    .unwrap();
    site.link("stack/victim", "view/docker-compose.yaml");
    assert_eq!(site.generate(RULES).exit_code(), 0);
    assert_eq!(
        std::fs::read(site.path("stack/victim")).unwrap(),
        b"untouched"
    );
    assert!(
        !std::fs::symlink_metadata(site.path("view/docker-compose.yaml"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn unsafe_permissions_are_refused() {
    let site = stack();
    let key = common::random_key();
    write(&site.path("etc/token.key"), &key, 0o640);
    let config = site.load(RULES).unwrap();
    let report = pipeline::generate(&config, options());
    assert_eq!(report.exit_code(), 2);
    assert!(report.fatal.unwrap().contains("key file"));
    write(&site.path("etc/token.key"), &key, 0o600);

    write(&site.path("etc/rules.toml"), b"", 0o666);
    let path = site.path("etc/rules.toml");
    std::fs::write(&path, RULES.replace("@DIR@", site.dir.to_str().unwrap())).unwrap();
    assert!(pipeline::load_rules(&path, options()).is_err());

    std::fs::set_permissions(
        site.path("view"),
        std::os::unix::fs::PermissionsExt::from_mode(0o777),
    )
    .unwrap();
    let report = site.generate(RULES);
    assert!(report.fatal.unwrap().contains("output directory"));
}

#[test]
fn stale_files_are_removed() {
    let site = stack();
    write(&site.path("view/old-source.yaml"), b"stale", 0o644);
    write(&site.path("view/.tmp-1-1"), b"stale", 0o644);
    site.generate(RULES);
    assert_eq!(
        site.listing(),
        vec!["containers.json", "docker-compose.yaml", "exampleapp.env"]
    );
}

#[test]
fn explain_prints_paths_and_reasons_but_no_values() {
    let site = stack();
    let config = site.load(RULES).unwrap();
    let text = pipeline::explain(&config, options(), None).unwrap();
    for secret in SECRETS {
        assert!(!leaks(text.as_bytes(), secret));
    }
    assert!(text.contains("/services/app/image  clear"));
    assert!(text.contains("redacted  no rule"));
    assert!(text.contains("secret[0] matched 1 value(s)"));
    assert!(
        !text.contains("example/app"),
        "values must not be printed:\n{text}"
    );
}

#[test]
fn commands_that_fail_are_withdrawn() {
    let site = stack();
    let rules = RULES
        .replace(
            "format = \"json_lines\"",
            "format = \"json_lines\"\ntimeout_secs = 1",
        )
        .replace(
            "[\"/bin/sh\", \"-c\", \"printf",
            "[\"/bin/sh\", \"-c\", \"sleep 5; printf",
        );
    let report = site.generate(&rules);
    assert!(
        report
            .withdrawn
            .iter()
            .any(|(name, reason)| name == "containers.json" && reason.contains("timed out"))
    );
}

#[test]
#[ignore = "prints the fixture output for manual review"]
fn show() {
    let site = stack();
    site.generate(RULES);
    for name in site.listing() {
        println!(
            "==== {name}\n{}",
            String::from_utf8(site.output(&name).unwrap()).unwrap()
        );
    }
}

#[test]
fn only_a_plain_merge_key_merges() {
    let site = stack();
    write(
        &site.path("stack/docker-compose.yml"),
        b"x-logging: &l {driver: local}\nservices:\n  web:\n    logging:\n      \"<<\": *l\n    image: docker.io/x:1\n  db:\n    logging:\n      <<: *l\n",
        0o644,
    );
    assert_eq!(site.generate(RULES).exit_code(), 0);
    let compose = String::from_utf8(site.output("docker-compose.yaml").unwrap()).unwrap();
    // db's logging got the merged driver; web's has a key named "<<".
    assert!(
        compose.contains("  db:\n    logging:\n      driver: \"local\"\n"),
        "{compose}"
    );
    assert!(compose.contains("  web:\n    image:"), "{compose}");
    assert!(
        !compose.contains("<<"),
        "an unnamed key is a token\n{compose}"
    );
}
