//! Opaque tokens: `[s:...]`, `[x:...]` and `[r:...]`, where `...` is the
//! first 80 bits of HMAC-SHA-256 under a key derived from the root-only token
//! key, in lowercase base32 (16 characters). Equal inputs of the same class
//! get equal tokens across files and runs while the key stays the same; the
//! token length never depends on the input.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::core::tree::{TokenClass, Tokenizer};

type HmacSha256 = Hmac<Sha256>;

/// The shortest accepted key file, in bytes.
pub const MIN_KEY_BYTES: usize = 32;
/// The longest accepted key file, in bytes.
pub const MAX_KEY_BYTES: usize = 1024;

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// The keyed tokenizer. It holds an HMAC already keyed with the derived
/// token key; each token clones it, so producing a token cannot fail.
pub struct MacTokenizer {
    keyed: HmacSha256,
}

/// Why a key was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadKey;

impl MacTokenizer {
    /// Derives the token key from the contents of the key file. Any failure
    /// is returned, and the caller then publishes nothing.
    pub fn new(key_file: &[u8]) -> Result<Self, BadKey> {
        if !(MIN_KEY_BYTES..=MAX_KEY_BYTES).contains(&key_file.len()) {
            return Err(BadKey);
        }
        let mut derive = HmacSha256::new_from_slice(key_file).map_err(|_| BadKey)?;
        derive.update(b"warpgate-redact token key v1");
        let derived = derive.finalize().into_bytes();
        Ok(Self {
            keyed: HmacSha256::new_from_slice(&derived).map_err(|_| BadKey)?,
        })
    }

    fn digest(&self, class: TokenClass, input: &[u8]) -> [u8; 32] {
        let label: &[u8] = match class {
            TokenClass::Secret => b"s",
            TokenClass::ContainsSecret => b"x",
            TokenClass::Redacted => b"r",
        };
        let mut mac = self.keyed.clone();
        mac.update(label);
        mac.update(b"\0");
        mac.update(input);
        mac.finalize().into_bytes().into()
    }
}

/// Lowercase base32 of the first ten bytes (80 bits, 16 characters).
fn base32_80(digest: &[u8; 32]) -> Vec<u8> {
    let mut bits: u128 = 0;
    for byte in digest.iter().take(10) {
        bits = (bits << 8) | u128::from(*byte);
    }
    (0..16)
        .rev()
        .map(|group| {
            let index = ((bits >> (group * 5)) & 0x1f) as usize;
            BASE32.get(index).copied().unwrap_or(b'a')
        })
        .collect()
}

impl Tokenizer for MacTokenizer {
    fn token(&self, class: TokenClass, input: &[u8]) -> Vec<u8> {
        let prefix: &[u8] = match class {
            TokenClass::Secret => b"[s:",
            TokenClass::ContainsSecret => b"[x:",
            TokenClass::Redacted => b"[r:",
        };
        let mut out = prefix.to_vec();
        out.extend(base32_80(&self.digest(class, input)));
        out.push(b']');
        out
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    /// A key of `len` bytes from the operating system's random source, so
    /// that no test depends on a particular key.
    fn random_key(len: usize) -> Vec<u8> {
        let mut key = Vec::new();
        std::fs::File::open("/dev/urandom")
            .and_then(|source| source.take(len as u64).read_to_end(&mut key))
            .unwrap();
        assert_eq!(key.len(), len);
        key
    }

    #[test]
    fn tokens_are_stable_fixed_length_and_keyed() {
        let first_key = random_key(MIN_KEY_BYTES);
        let second_key = random_key(MIN_KEY_BYTES);
        assert_ne!(first_key, second_key);
        let one = MacTokenizer::new(&first_key).unwrap();
        let same = MacTokenizer::new(&first_key).unwrap();
        let two = MacTokenizer::new(&second_key).unwrap();
        let a = one.token(TokenClass::Redacted, b"a");
        // Stable: the same key gives the same token, also from a new tokenizer.
        assert_eq!(a, one.token(TokenClass::Redacted, b"a"));
        assert_eq!(a, same.token(TokenClass::Redacted, b"a"));
        // Keyed and class-separated.
        assert_ne!(a, two.token(TokenClass::Redacted, b"a"));
        assert_ne!(a, one.token(TokenClass::Secret, b"a"));
        assert_ne!(a, one.token(TokenClass::Redacted, b"b"));
        // Fixed length, whatever the input.
        let long = one.token(TokenClass::Redacted, &[b'z'; 5000]);
        assert_eq!(a.len(), 20);
        assert_eq!(long.len(), 20);
        assert!(a.starts_with(b"[r:") && a.ends_with(b"]"));
    }

    #[test]
    fn keys_outside_the_allowed_length_are_refused() {
        assert!(MacTokenizer::new(&random_key(MIN_KEY_BYTES - 1)).is_err());
        assert!(MacTokenizer::new(&random_key(MAX_KEY_BYTES + 1)).is_err());
        assert!(MacTokenizer::new(&random_key(MAX_KEY_BYTES)).is_ok());
    }
}
