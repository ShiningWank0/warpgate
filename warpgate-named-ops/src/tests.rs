use super::*;
use crate::decision::{is_safe_byte, quoted_words};
use crate::types::{ParamType, parse_type};

fn registered() -> Vec<Command> {
    vec![
        Command::parse("uptime", "/usr/bin/uptime", "", "").unwrap(),
        Command::parse(
            "unit-logs",
            "/usr/bin/journalctl",
            "--no-pager --output=short-iso --lines={lines} --since=-{since} --unit={unit}",
            "unit = unit\nlines = integer 1-500\nsince = duration 7d",
        )
        .unwrap(),
        Command::parse(
            "restart-unit",
            "/usr/bin/systemctl",
            "restart -- {unit}",
            "unit = service",
        )
        .unwrap(),
        Command::parse(
            "read-log",
            "/usr/bin/tail",
            "-n 100 -- {path}",
            "path = path /var/log",
        )
        .unwrap(),
    ]
}

const ALL: [&str; 4] = ["uptime", "unit-logs", "restart-unit", "read-log"];

fn refusal(request: &str) -> Refusal {
    decide(&registered(), &ALL, request.as_bytes()).unwrap_err()
}

#[test]
fn an_allowed_request_becomes_an_exact_command_line() {
    let registered = registered();
    let invocation = decide(
        &registered,
        &ALL,
        b"unit-logs since=2h lines=50 unit=nginx.service",
    )
    .unwrap();
    assert_eq!(
        invocation.argv,
        [
            "/usr/bin/journalctl",
            "--no-pager",
            "--output=short-iso",
            "--lines=50",
            "--since=-2h",
            "--unit=nginx.service"
        ]
    );
    assert_eq!(
        invocation.canonical(),
        "unit-logs unit=nginx.service lines=50 since=2h"
    );
    assert_eq!(
        invocation.command_line(),
        "'/usr/bin/journalctl' '--no-pager' '--output=short-iso' '--lines=50' \
         '--since=-2h' '--unit=nginx.service'"
    );
    let plain = decide(&registered, &ALL, b"uptime").unwrap();
    assert_eq!(plain.command_line(), "'/usr/bin/uptime'");
}

#[test]
fn a_command_the_roles_do_not_assign_looks_like_one_that_does_not_exist() {
    let registered = registered();
    assert_eq!(
        decide(&registered, &["uptime"], b"restart-unit unit=a.service"),
        Err(Refusal::NotPermitted)
    );
    // Wrong arguments to a command the user may not run: still only that
    assert_eq!(
        decide(&registered, &["uptime"], b"restart-unit nope=1"),
        Err(Refusal::NotPermitted)
    );
    assert_eq!(
        decide(&registered, &["uptime"], b"reboot"),
        Err(Refusal::UnknownCommand)
    );
    assert_eq!(
        decide(&registered, &[], b"uptime"),
        Err(Refusal::NotPermitted)
    );
}

#[test]
fn shell_syntax_and_option_injection_are_refused() {
    for request in [
        "restart-unit unit=nginx.service;id",
        "restart-unit unit=nginx.service|id",
        "restart-unit unit=nginx.service&&id",
        "restart-unit unit=$(id).service",
        "restart-unit unit=`id`.service",
        "restart-unit unit='nginx.service'",
        "restart-unit unit=-x.service",
        "read-log path=/var/log/../../etc/shadow",
        "read-log path=/etc/shadow",
        "read-log path=/var/log/a*",
        "unit-logs unit=a.service lines=50 since=2h;",
    ] {
        assert!(
            matches!(
                refusal(request),
                Refusal::InvalidValue(_) | Refusal::Format(_)
            ),
            "{request}"
        );
    }
    for request in [
        "uptime; id",
        "uptime\nid",
        "uptime\tx=1",
        "uptime  x=1",
        " uptime",
        "uptime ",
        "",
        "Uptime",
        "/usr/bin/uptime",
    ] {
        assert!(
            matches!(refusal(request), Refusal::Format(_)),
            "{request:?}"
        );
    }
}

#[test]
fn arguments_must_match_exactly() {
    assert_eq!(
        refusal("uptime x=1"),
        Refusal::Arguments(ArgumentError::Unknown(0))
    );
    assert_eq!(
        refusal("restart-unit"),
        Refusal::Arguments(ArgumentError::Missing(0))
    );
    assert_eq!(
        refusal("restart-unit unit=a.service unit=b.service"),
        Refusal::Arguments(ArgumentError::Duplicate(1))
    );
}

/// A small deterministic generator, so the test needs no dependency
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn value(&mut self, alphabet: &[u8]) -> String {
        let len = 1 + (self.next() % 12) as usize;
        (0..len)
            .map(|_| alphabet[(self.next() % alphabet.len() as u64) as usize] as char)
            .collect()
    }
}

/// Whatever a type accepts is made of safe bytes only, so no accepted value
/// can change how the target's shell splits the command line
#[test]
fn no_type_accepts_a_byte_the_shell_would_read() {
    let types: Vec<ParamType> = [
        "unit",
        "service",
        "package",
        "container",
        "integer 0-1000000000",
        "duration 366d",
        "path /var,/srv/a+b@c",
        "enum a,b.c,d-e,f_g",
    ]
    .iter()
    .map(|t| parse_type(t).unwrap())
    .collect();
    let printable: Vec<u8> = (0x20..0x7f).collect();
    // Mostly the characters the types use, so that accepted values occur
    let near: Vec<u8> = b"abcdz09AZ._-@:+/servicetimrvlog;|&$`'\"\\ *?~!#(){}<>".to_vec();
    let mut rng = Lcg(42);
    let mut accepted = 0;
    for round in 0..200_000 {
        let alphabet = if round % 2 == 0 { &printable } else { &near };
        let value = rng.value(alphabet);
        for kind in &types {
            if kind.accepts(&value) {
                accepted += 1;
                assert!(value.bytes().all(is_safe_byte), "{kind}: {value:?}");
            }
        }
    }
    assert!(accepted > 100, "only {accepted} values accepted");
}

/// What the target's shell reads back from the line is exactly the
/// argument vector that was checked
#[test]
fn the_command_line_reads_back_as_the_argv() {
    let registered = registered();
    let mut rng = Lcg(7);
    let units = b"abcxyz019-_.:@";
    let mut checked = 0;
    for _ in 0..20_000 {
        let unit = format!("{}.service", rng.value(units));
        let lines = 1 + rng.next() % 500;
        let request = format!("unit-logs unit={unit} lines={lines} since=3h");
        let Ok(invocation) = decide(&registered, &ALL, request.as_bytes()) else {
            continue;
        };
        let words = quoted_words(invocation.command_line().as_bytes()).unwrap();
        let argv: Vec<Vec<u8>> = invocation
            .argv
            .iter()
            .map(|a| a.as_bytes().to_vec())
            .collect();
        assert_eq!(words, argv);
        checked += 1;
    }
    assert!(checked > 1000);
}
