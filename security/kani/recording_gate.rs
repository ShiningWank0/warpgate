#[path = "../../warpgate-common/src/recording_gate.rs"]
mod recording_gate;

use recording_gate::{Decision, MAX_RECORDING_KEYS, Refusal, decide};

/// Up to this many registered keys are tried: one more than the limit.
const MOST_KEYS: usize = MAX_RECORDING_KEYS + 2;

/// For the encryption switch, every number of registered keys up to
/// [`MOST_KEYS`] and every validity of each: with encryption on, a recording
/// is never plain; it is encrypted exactly when there is at least one key, at
/// most [`MAX_RECORDING_KEYS`] and every one of them is valid, and refused
/// otherwise, for the right reason. With encryption off it is plain.
#[kani::proof]
fn encryption_on_never_gives_a_plain_recording() {
    let encryption_on: bool = kani::any();
    let validity: [bool; MOST_KEYS] = kani::any();
    let count: usize = kani::any();
    kani::assume(count <= MOST_KEYS);
    let keys = &validity[..count];

    let decision = decide(encryption_on, keys, |valid| *valid);

    let all_valid = keys.iter().all(|valid| *valid);
    if !encryption_on {
        assert!(decision == Decision::Plain);
    } else {
        assert!(decision != Decision::Plain);
        let expected = if count == 0 {
            Decision::Refuse(Refusal::NoKey)
        } else if count > MAX_RECORDING_KEYS {
            Decision::Refuse(Refusal::TooManyKeys)
        } else if !all_valid {
            Decision::Refuse(Refusal::InvalidKey)
        } else {
            Decision::Encrypt
        };
        assert!(decision == expected);
    }
    assert_eq!(
        decision == Decision::Encrypt,
        encryption_on && count >= 1 && count <= MAX_RECORDING_KEYS && all_valid
    );

    kani::cover!(decision == Decision::Plain && count > 0, "off with keys");
    kani::cover!(decision == Decision::Encrypt && count == MAX_RECORDING_KEYS, "two keys");
    kani::cover!(decision == Decision::Refuse(Refusal::NoKey), "no key");
    kani::cover!(
        decision == Decision::Refuse(Refusal::InvalidKey) && count == MAX_RECORDING_KEYS,
        "the second key is invalid"
    );
    kani::cover!(decision == Decision::Refuse(Refusal::TooManyKeys), "too many keys");
}

/// The answer does not depend on the order of the keys: one invalid key
/// refuses wherever it is.
#[kani::proof]
fn one_invalid_key_refuses_wherever_it_is() {
    let count: usize = kani::any();
    kani::assume(count >= 1 && count <= MAX_RECORDING_KEYS);
    let invalid: usize = kani::any();
    kani::assume(invalid < count);
    let mut validity = [true; MAX_RECORDING_KEYS];
    validity[invalid] = false;

    let decision = decide(true, &validity[..count], |valid| *valid);

    assert!(decision == Decision::Refuse(Refusal::InvalidKey));
    kani::cover!(invalid == count - 1 && count > 1, "the last of several");
}
