//! Whether a new session recording is written plain, encrypted, or refused.
//!
//! With encryption off, recordings are plain as before. With it on, a
//! recording is encrypted to every registered key, and refused (with its
//! session) when there is no key, more than [`MAX_RECORDING_KEYS`], or any
//! key that does not parse. Encryption on never gives a plain recording.
//!
//! Only `core` is used here, so the Kani harnesses in
//! `security/kani/recording_gate.rs` include this file as it is.

/// Most keys a recording is encrypted to: one, and a spare
pub const MAX_RECORDING_KEYS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Encryption is on and no key is registered
    NoKey,
    /// A registered key does not parse as its kind
    InvalidKey,
    /// More keys are registered than [`MAX_RECORDING_KEYS`]
    TooManyKeys,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Written as before, unencrypted
    Plain,
    /// Encrypted to every one of the keys
    Encrypt,
    /// Not written, and its session refused
    Refuse(Refusal),
}

/// `valid` tells whether one registered key parses
pub fn decide<K>(encryption_on: bool, keys: &[K], valid: impl Fn(&K) -> bool) -> Decision {
    if !encryption_on {
        return Decision::Plain;
    }
    if keys.is_empty() {
        return Decision::Refuse(Refusal::NoKey);
    }
    if keys.len() > MAX_RECORDING_KEYS {
        return Decision::Refuse(Refusal::TooManyKeys);
    }
    for key in keys {
        if !valid(key) {
            return Decision::Refuse(Refusal::InvalidKey);
        }
    }
    Decision::Encrypt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_case() {
        let ok = |v: &bool| *v;
        assert_eq!(decide::<bool>(false, &[], ok), Decision::Plain);
        assert_eq!(decide(false, &[false], ok), Decision::Plain);
        assert_eq!(
            decide::<bool>(true, &[], ok),
            Decision::Refuse(Refusal::NoKey)
        );
        assert_eq!(decide(true, &[true], ok), Decision::Encrypt);
        assert_eq!(decide(true, &[true, true], ok), Decision::Encrypt);
        assert_eq!(
            decide(true, &[true, false], ok),
            Decision::Refuse(Refusal::InvalidKey)
        );
        assert_eq!(
            decide(true, &[true, true, true], ok),
            Decision::Refuse(Refusal::TooManyKeys)
        );
    }
}
