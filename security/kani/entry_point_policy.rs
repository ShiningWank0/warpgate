#[path = "../../warpgate-common/src/auth/entry_point_policy.rs"]
mod entry_point_policy;

use entry_point_policy::{DisabledEntryPoints, EntryPoint, gate};

fn any_entry_point() -> EntryPoint {
    let index: usize = kani::any();
    kani::assume(index < EntryPoint::ALL.len());
    EntryPoint::ALL[index]
}

/// Every set of disabled entry points, as an administrator can choose it.
fn any_disabled() -> (DisabledEntryPoints, [bool; 7]) {
    let chosen: [bool; 7] = kani::any();
    let mut disabled = DisabledEntryPoints::NONE;
    let mut i = 0;
    while i < EntryPoint::ALL.len() {
        if chosen[i] {
            disabled = disabled.with(EntryPoint::ALL[i]);
        }
        i += 1;
    }
    (disabled, chosen)
}

/// What the policy behind the gate can answer: let in, ask for more, refuse.
/// It stands for every set of credentials, every MFA setting and every
/// account policy, since the gate is shown to hold whatever it answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    LetIn,
    AskForMore,
    Refuse,
}

/// For every set of disabled entry points, every entry point and every answer
/// of the policy behind the gate: a disabled entry point is refused without
/// the policy being asked; any other entry point gets exactly the policy's
/// answer, so nothing changes for a user without a disabled entry point.
#[kani::proof]
fn a_disabled_entry_point_is_refused_whatever_else_holds() {
    let (disabled, chosen) = any_disabled();
    let entry = any_entry_point();
    let inner = match kani::any::<u8>() % 3 {
        0 => Answer::LetIn,
        1 => Answer::AskForMore,
        _ => Answer::Refuse,
    };

    let mut asked = false;
    let answer = gate(
        disabled,
        entry,
        || {
            asked = true;
            inner
        },
        Answer::Refuse,
    );

    let is_disabled = chosen[entry as usize];
    assert_eq!(disabled.contains(entry), is_disabled);
    if is_disabled {
        assert!(answer == Answer::Refuse);
        assert!(!asked);
    } else {
        assert!(answer == inner);
        assert!(asked);
    }
    assert_eq!(disabled.is_empty(), !chosen.iter().any(|c| *c));

    kani::cover!(is_disabled && inner == Answer::LetIn, "valid credentials are refused");
    kani::cover!(!is_disabled && inner == Answer::LetIn, "another entry point still lets in");
    kani::cover!(
        !is_disabled && !disabled.is_empty(),
        "an entry point beside a disabled one"
    );
    kani::cover!(disabled.is_empty(), "nothing disabled");
}

/// The way a ticket or an API token is checked: refused exactly at the
/// disabled entry points.
#[kani::proof]
fn a_ticket_or_token_is_refused_exactly_where_disabled() {
    let (disabled, chosen) = any_disabled();
    let entry = any_entry_point();
    let refused = gate(disabled, entry, || false, true);
    assert_eq!(refused, chosen[entry as usize]);
    kani::cover!(refused, "refused");
    kani::cover!(!refused, "let through");
}
