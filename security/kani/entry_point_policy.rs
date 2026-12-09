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

/// For every set of per-entry settings, both states of the account, every
/// entry point and every answer of the policy behind the gate: a disabled
/// account is refused at every entry point without the policy being asked;
/// an enabled account is gated by exactly its per-entry settings, which a
/// disable leaves as they were.
#[kani::proof]
fn a_disabled_account_is_refused_at_every_entry_point() {
    let (per_entry, chosen) = any_disabled();
    let account_disabled: bool = kani::any();
    let entry = any_entry_point();
    let inner = match kani::any::<u8>() % 3 {
        0 => Answer::LetIn,
        1 => Answer::AskForMore,
        _ => Answer::Refuse,
    };

    let closed = DisabledEntryPoints::for_account(account_disabled, per_entry);
    let mut asked = false;
    let answer = gate(
        closed,
        entry,
        || {
            asked = true;
            inner
        },
        Answer::Refuse,
    );

    assert!(DisabledEntryPoints::ALL.contains(entry));
    if account_disabled {
        assert!(answer == Answer::Refuse);
        assert!(!asked);
    } else {
        assert_eq!(closed, per_entry);
        if chosen[entry as usize] {
            assert!(answer == Answer::Refuse);
            assert!(!asked);
        } else {
            assert!(answer == inner);
            assert!(asked);
        }
    }

    kani::cover!(
        account_disabled && per_entry.is_empty() && inner == Answer::LetIn,
        "a disabled account with nothing disabled per entry and valid credentials is refused"
    );
    kani::cover!(
        !account_disabled && inner == Answer::LetIn && !chosen[entry as usize],
        "an enabled account still lets in"
    );
    kani::cover!(
        !account_disabled && chosen[entry as usize],
        "an enabled account keeps its per-entry refusals"
    );
}
