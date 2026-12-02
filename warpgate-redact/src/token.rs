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

/// The keyed tokenizer.
pub struct MacTokenizer {
    key: [u8; 32],
}

/// Why a key was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadKey;

fn mac(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], BadKey> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| BadKey)?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().into())
}

impl MacTokenizer {
    /// Derives the token key from the contents of the key file.
    pub fn new(key_file: &[u8]) -> Result<Self, BadKey> {
        if !(MIN_KEY_BYTES..=MAX_KEY_BYTES).contains(&key_file.len()) {
            return Err(BadKey);
        }
        Ok(Self {
            key: mac(key_file, &[b"warpgate-redact token key v1"])?,
        })
    }

    fn digest(&self, class: TokenClass, input: &[u8]) -> [u8; 32] {
        let label: &[u8] = match class {
            TokenClass::Secret => b"s",
            TokenClass::ContainsSecret => b"x",
            TokenClass::Redacted => b"r",
        };
        // A 32-byte key is always accepted by HMAC.
        mac(&self.key, &[label, b"\0", input]).unwrap_or([0; 32])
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
    use super::*;

    #[test]
    fn tokens_are_stable_fixed_length_and_keyed() {
        let one = MacTokenizer::new(&[1; 32]).unwrap();
        let two = MacTokenizer::new(&[2; 32]).unwrap();
        let a = one.token(TokenClass::Redacted, b"a");
        assert_eq!(a, one.token(TokenClass::Redacted, b"a"));
        assert_ne!(a, two.token(TokenClass::Redacted, b"a"));
        assert_ne!(a, one.token(TokenClass::Secret, b"a"));
        let long = one.token(TokenClass::Redacted, &[b'z'; 5000]);
        assert_eq!(a.len(), 20);
        assert_eq!(long.len(), 20);
        assert!(a.starts_with(b"[r:") && a.ends_with(b"]"));
    }

    #[test]
    fn short_keys_are_refused() {
        assert!(MacTokenizer::new(&[0; 31]).is_err());
    }
}
