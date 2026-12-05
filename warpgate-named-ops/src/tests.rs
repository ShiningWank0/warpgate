use super::*;

const SAMPLE: &str = include_str!("../catalog/debian-ubuntu.catalog");

fn sample() -> Catalog {
    Catalog::parse(SAMPLE).unwrap()
}

fn refusal(request: &str) -> Refusal {
    decide(&sample(), request.as_bytes(), &Allowed::READ_ONLY).unwrap_err()
}

#[test]
fn the_sample_catalog_is_valid() {
    let catalog = sample();
    assert!(catalog.operations.len() >= 10);
    assert!(
        catalog
            .operations
            .iter()
            .any(|op| op.class == Class::Change)
    );
}

#[test]
fn an_allowed_request_becomes_an_exact_argv() {
    let catalog = sample();
    let invocation = decide(
        &catalog,
        b"unit-logs since=2h lines=50 unit=nginx.service",
        &Allowed::READ_ONLY,
    )
    .unwrap();
    assert_eq!(invocation.operation.program, "/usr/bin/journalctl");
    assert_eq!(
        invocation.argv,
        [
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
}

#[test]
fn shell_syntax_and_option_injection_are_refused() {
    let catalog = sample();
    for request in [
        "unit-status unit=nginx.service;id",
        "unit-status unit=nginx.service|id",
        "unit-status unit=nginx.service&&id",
        "unit-status unit=$(id).service",
        "unit-status unit=`id`.service",
        "unit-status unit='nginx.service'",
        "unit-status unit=\"nginx.service\"",
        "unit-status unit=--help",
        "unit-status unit=-x.service",
        "unit-status unit=../../etc.service",
        "unit-status unit=nginx.service id",
        "package-version package=--admindir=/tmp",
        "unit-logs unit=nginx.service lines=-5 since=1h",
        "unit-logs unit=nginx.service lines=5 since=-1h",
    ] {
        assert!(
            decide(&catalog, request.as_bytes(), &Allowed::READ_ONLY).is_err(),
            "{request}"
        );
    }
    for bytes in [
        &b"unit-status unit=nginx.service\nid"[..],
        b"unit-status unit=nginx.service\0",
        b"unit-status unit=nginx.service\r",
        b"unit-status\tunit=nginx.service",
        b"unit-status unit=nginx.service ",
    ] {
        assert!(matches!(
            decide(&catalog, bytes, &Allowed::READ_ONLY),
            Err(Refusal::Format(_))
        ));
    }
}

#[test]
fn names_arguments_and_lengths() {
    assert_eq!(refusal("no-such-operation"), Refusal::UnknownOperation);
    assert!(matches!(refusal("Uptime"), Refusal::Format(_)));
    assert!(matches!(
        refusal("unit-status unit=a.service unit=b.service"),
        Refusal::Arguments(ArgumentError::Duplicate(1))
    ));
    assert!(matches!(
        refusal("unit-status"),
        Refusal::Arguments(ArgumentError::Missing(0))
    ));
    assert!(matches!(
        refusal("uptime unit=a.service"),
        Refusal::Arguments(ArgumentError::Unknown(0))
    ));
    assert!(matches!(
        refusal("unit-status UNIT=a.service"),
        Refusal::Format(_)
    ));
    let long = format!("unit-status unit={}.service", "a".repeat(3000));
    assert_eq!(refusal(&long), Refusal::Format(FormatError::TooLong));
    let long = format!("unit-status unit={}.service", "a".repeat(300));
    assert_eq!(refusal(&long), Refusal::InvalidValue("unit".into()));
}

#[test]
fn change_operations_need_a_grant() {
    let catalog = sample();
    let request = b"restart-unit unit=nginx.service";
    assert_eq!(
        decide(&catalog, request, &Allowed::READ_ONLY),
        Err(Refusal::NotPermitted)
    );
    let granted = ["restart-unit".to_owned()];
    let allowed = Allowed {
        read: true,
        granted: &granted,
        ticket: None,
    };
    assert!(decide(&catalog, request, &allowed).is_ok());
    // A grant for one change operation does not open another
    assert_eq!(
        decide(&catalog, b"refresh-package-lists", &allowed),
        Err(Refusal::NotPermitted)
    );
    // Nothing runs when neither reads nor grants are allowed
    let none = Allowed {
        read: false,
        granted: &[],
        ticket: None,
    };
    assert_eq!(
        decide(&catalog, b"uptime", &none),
        Err(Refusal::NotPermitted)
    );
}

/// A deterministic generator, enough for property tests without a dependency
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn byte(&mut self) -> u8 {
        (self.next() & 0xff) as u8
    }
}

/// Every byte value in every position of an argument value: whatever is
/// accepted lands in exactly one argv element, unchanged, and the argv has
/// the same number of elements as the catalog declares.
#[test]
fn values_never_leave_their_element() {
    let catalog = sample();
    let template = catalog.operation("unit-logs").unwrap();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut accepted = 0;
    for round in 0..200_000 {
        let length = 1 + (rng.next() % 12) as usize;
        let mut unit: Vec<u8> = (0..length)
            .map(|_| {
                // Bias towards the interesting bytes
                match rng.next() % 4 {
                    0 => {
                        let hostile = b" ;|&$`'\"\\\n\r\t\0-./=@:{}";
                        *hostile
                            .get((rng.next() % hostile.len() as u64) as usize)
                            .unwrap()
                    }
                    1 => b'a' + (rng.next() % 26) as u8,
                    _ => rng.byte(),
                }
            })
            .collect();
        if round % 2 == 0 {
            unit.extend_from_slice(b".service");
        }
        let mut request = b"unit-logs lines=10 since=1h unit=".to_vec();
        request.extend_from_slice(&unit);
        if let Ok(invocation) = decide(&catalog, &request, &Allowed::READ_ONLY) {
            accepted += 1;
            assert_eq!(invocation.argv.len(), template.args.len());
            let element = format!("--unit={}", String::from_utf8(unit.clone()).unwrap());
            assert_eq!(invocation.argv.last(), Some(&element));
            assert!(
                unit.iter()
                    .all(|b| b.is_ascii_alphanumeric() || b":_.@-".contains(b))
            );
            assert_ne!(unit.first(), Some(&b'-'));
        }
    }
    assert!(accepted > 0, "the generator never produced a valid unit");
}

/// Random requests built from catalog-like tokens and hostile bytes either
/// are refused or decide to an invocation whose canonical form decides to
/// the same invocation again.
#[test]
fn accepted_requests_are_stable() {
    let catalog = sample();
    let words: [&[u8]; 14] = [
        b"unit-status",
        b"unit-logs",
        b"uptime",
        b"restart-unit",
        b"unit=nginx.service",
        b"unit=a;b",
        b"lines=10",
        b"lines=0",
        b"since=1h",
        b"since=8d",
        b"package=openssh-server",
        b"unit=--x",
        b"=",
        b"\x00",
    ];
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    for _ in 0..100_000 {
        let count = 1 + (rng.next() % 5) as usize;
        let mut request = vec![];
        for index in 0..count {
            if index > 0 {
                request.push(if rng.next() % 16 == 0 { b'\t' } else { b' ' });
            }
            request.extend_from_slice(
                words
                    .get((rng.next() % words.len() as u64) as usize)
                    .unwrap(),
            );
        }
        if let Ok(invocation) = decide(&catalog, &request, &Allowed::READ_ONLY) {
            assert_eq!(invocation.operation.class, Class::Read);
            let again = decide(
                &catalog,
                invocation.canonical().as_bytes(),
                &Allowed::READ_ONLY,
            )
            .unwrap();
            assert_eq!(again, invocation);
        }
    }
}

/// Every single byte appended to or inserted into a valid request is either
/// refused or harmless: no byte outside the request grammar is accepted.
#[test]
fn every_byte_value_is_classified() {
    let catalog = sample();
    let base = b"unit-status unit=nginx.service";
    for position in 0..=base.len() {
        for byte in 0..=255u8 {
            let mut request = base.to_vec();
            request.insert(position, byte);
            if let Ok(invocation) = decide(&catalog, &request, &Allowed::READ_ONLY) {
                assert!(byte.is_ascii_graphic(), "{byte:#x} at {position}");
                assert!(
                    invocation
                        .argv
                        .iter()
                        .all(|e| e.bytes().all(|b| b.is_ascii_graphic()))
                );
            }
        }
    }
}

/// The review's cases: with both change operations granted, nothing outside
/// "restart one service" and "upgrade one package" gets through
#[test]
fn granted_change_operations_stay_within_their_description() {
    let catalog = sample();
    let granted = ["restart-unit".to_owned(), "upgrade-package".to_owned()];
    let allowed = Allowed {
        read: true,
        granted: &granted,
        ticket: None,
    };
    for request in [
        "restart-unit unit=reboot.target",
        "restart-unit unit=poweroff.target",
        "restart-unit unit=rescue.target",
        "restart-unit unit=serial-getty@ttyS0.service",
        "restart-unit unit=getty@tty2.service",
        "upgrade-package package=openssh-server-",
        "upgrade-package package=sudo-",
        "upgrade-package package=sudo+",
        "upgrade-package package=openssh.",
    ] {
        assert!(
            matches!(
                decide(&catalog, request.as_bytes(), &allowed),
                Err(Refusal::InvalidValue(_))
            ),
            "{request}"
        );
    }
    let restart = decide(&catalog, b"restart-unit unit=nginx.service", &allowed).unwrap();
    assert_eq!(
        restart.argv,
        ["try-restart", "--no-block", "--", "nginx.service"]
    );
    assert!(
        decide(
            &catalog,
            b"upgrade-package package=openssh-server",
            &allowed
        )
        .is_ok()
    );
}

fn with_ticket<'a>(grant: &'a Grant, live: bool) -> Allowed<'a> {
    Allowed {
        read: true,
        granted: &[],
        ticket: Some(TicketGrant { grant, live }),
    }
}

/// docs/named-operations.md: a ticket's grant lets only its own operations
/// run, only with the listed values, and only while the ticket lives
#[test]
fn a_ticket_grant_permits_only_what_it_lists() {
    let catalog = sample();
    let grant =
        Grant::parse("refresh-package-lists\nupgrade-package package=nginx,nginx-common").unwrap();
    let live = with_ticket(&grant, true);
    for request in [
        "refresh-package-lists",
        "upgrade-package package=nginx",
        "upgrade-package package=nginx-common",
    ] {
        let invocation = decide(&catalog, request.as_bytes(), &live).unwrap();
        assert_eq!(invocation.via, Via::Ticket, "{request}");
    }
    // Reads stay standing
    assert_eq!(
        decide(&catalog, b"uptime", &live).unwrap().via,
        Via::Standing
    );
    for request in [
        "upgrade-package package=openssl",
        "restart-unit unit=nginx.service",
    ] {
        assert_eq!(
            decide(&catalog, request.as_bytes(), &live),
            Err(Refusal::NotPermitted),
            "{request}"
        );
    }
    let expired = with_ticket(&grant, false);
    for request in ["refresh-package-lists", "upgrade-package package=nginx"] {
        assert_eq!(
            decide(&catalog, request.as_bytes(), &expired),
            Err(Refusal::NotPermitted),
            "{request}"
        );
    }
}

/// A grant can never let through what the catalog refuses, whatever it lists
#[test]
fn a_ticket_grant_never_exceeds_the_catalog() {
    let catalog = sample();
    // None of these pass `check`; the gate refuses them anyway
    let grant =
        Grant::parse("upgrade-package package=nginx-,a;b\nno-such-operation\nunit-logs lines=501")
            .unwrap();
    assert!(grant.check(&catalog).is_err());
    let live = with_ticket(&grant, true);
    for request in [
        "upgrade-package package=nginx-",
        "upgrade-package package=a;b",
        "no-such-operation",
        "unit-logs unit=a.service lines=501 since=1h",
    ] {
        assert!(
            decide(&catalog, request.as_bytes(), &live).is_err(),
            "{request}"
        );
    }
}

/// Without a ticket grant, or with an expired one, every request is decided
/// exactly as before tickets could grant anything
#[test]
fn without_a_live_grant_the_decision_is_unchanged() {
    let catalog = sample();
    let granted = ["restart-unit".to_owned()];
    let grant = Grant::parse("upgrade-package\nrefresh-package-lists").unwrap();
    let requests = [
        "uptime",
        "restart-unit unit=nginx.service",
        "upgrade-package package=nginx",
        "refresh-package-lists",
        "unit-logs unit=a.service lines=5 since=1h",
        "nope",
    ];
    for read in [false, true] {
        for request in requests {
            let before = decide(
                &catalog,
                request.as_bytes(),
                &Allowed {
                    read,
                    granted: &granted,
                    ticket: None,
                },
            );
            let expired = decide(
                &catalog,
                request.as_bytes(),
                &Allowed {
                    read,
                    granted: &granted,
                    ticket: Some(TicketGrant {
                        grant: &grant,
                        live: false,
                    }),
                },
            );
            assert_eq!(before, expired, "{request}");
            if let Ok(invocation) = before {
                assert_eq!(invocation.via, Via::Standing);
            }
        }
    }
}
