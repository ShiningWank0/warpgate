//! Encryption of session recordings to public keys the owner keeps off the
//! gateway.
//!
//! When encryption is on, every file of a new recording is an age file
//! (<https://age-encryption.org/v1>) encrypted to each registered key; any
//! one of the matching private keys decrypts it. The gateway holds no private
//! key and cannot read a finished recording. What is encrypted is exactly
//! what would have been written without encryption: the masked stream.
//!
//! Only post-quantum keys are accepted ([`RecordingKeyKind`]). The library is
//! built without its default features, so classic X25519 and SSH recipients
//! are not compiled in; `security/recording_crypto_names.py` checks that
//! gateway code names none of the library's other recipient types.
//!
//! The keys are read once when a recording starts ([`Protection::resolve`])
//! and kept for all of its files: a key change applies to recordings started
//! later, so a channel opened after the change uses the new keys.

use std::io::{self, Write};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use warpgate_common::recording_gate::{self, Decision, Refusal};
use warpgate_db_entities::RecordingKey::{self, RecordingKeyKind};

/// The file format of an encrypted recording file
pub const FORMAT: &str = "age-v1";

/// Longest label of a recording key, in characters
pub const MAX_LABEL_LEN: usize = 64;

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    #[error("not a {0} public key")]
    NotThisKind(&'static str),
    #[error("not in canonical form (no spaces, line breaks or capital letters)")]
    NotCanonical,
}

#[derive(thiserror::Error, Debug)]
pub enum EncryptionError {
    #[error("encryption is on and no recording key is registered")]
    NoKey,
    #[error("a registered recording key is not valid")]
    InvalidKey,
    #[error("more recording keys are registered than allowed")]
    TooManyKeys,
    #[error("cannot encrypt to the registered keys: {0}")]
    Encrypt(String),
}

impl From<Refusal> for EncryptionError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::NoKey => Self::NoKey,
            Refusal::InvalidKey => Self::InvalidKey,
            Refusal::TooManyKeys => Self::TooManyKeys,
        }
    }
}

/// The name a kind is shown by
pub const fn kind_name(kind: RecordingKeyKind) -> &'static str {
    match kind {
        RecordingKeyKind::AgePqMlkem768X25519 => "age post-quantum (ML-KEM-768 + X25519)",
    }
}

/// A recording key that parsed strictly as its kind
#[derive(Clone)]
pub struct ParsedKey {
    pub kind: RecordingKeyKind,
    /// The key as given, which is its canonical form
    pub public_key: String,
    pub fingerprint: String,
    recipient: age::pq::Recipient,
}

/// Parses `text` as a public key of `kind`. Only the canonical form is
/// accepted: the text must be exactly what the key prints back as, so no
/// surrounding space, line break, other case or other key type gets in.
pub fn parse_key(kind: RecordingKeyKind, text: &str) -> Result<ParsedKey, KeyError> {
    match kind {
        RecordingKeyKind::AgePqMlkem768X25519 => {
            let recipient = age::pq::Recipient::from_str(text)
                .map_err(|_| KeyError::NotThisKind(kind_name(kind)))?;
            if recipient.to_string() != text {
                return Err(KeyError::NotCanonical);
            }
            Ok(ParsedKey {
                kind,
                public_key: text.to_owned(),
                fingerprint: fingerprint(text),
                recipient,
            })
        }
    }
}

/// Lowercase hex SHA-256 of a key's canonical text. Reproducible off the
/// gateway: `printf %s 'age1pq1…' | sha256sum`
pub fn fingerprint(public_key: &str) -> String {
    data_encoding::HEXLOWER.encode(&Sha256::digest(public_key.as_bytes()))
}

/// What a recording's files were encrypted to, kept with the recording
/// (`Recording.encryption`)
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RecordingEncryption {
    pub format: String,
    pub kind: RecordingKeyKind,
    pub fingerprints: Vec<String>,
}

impl RecordingEncryption {
    pub fn parse(column: Option<&str>) -> Option<Self> {
        column.and_then(|text| serde_json::from_str(text).ok())
    }
}

/// The keys one recording is encrypted to
pub struct KeySet {
    kind: RecordingKeyKind,
    keys: Vec<ParsedKey>,
}

impl KeySet {
    pub fn describe(&self) -> RecordingEncryption {
        RecordingEncryption {
            format: FORMAT.into(),
            kind: self.kind,
            fingerprints: self.keys.iter().map(|k| k.fingerprint.clone()).collect(),
        }
    }
}

/// How the files of one recording are written. Decided once, when the
/// recording starts, by [`Protection::resolve`]: nothing else can make a
/// plain one, so with encryption on no recording is written plain.
#[derive(Clone)]
pub struct Protection(Inner);

#[derive(Clone)]
enum Inner {
    Plain,
    Encrypted(Arc<KeySet>),
}

impl Protection {
    /// Plain with encryption off; with it on, encrypted to every stored key,
    /// or an error (which refuses the recording's session) when there is no
    /// key, too many, or one that does not parse
    pub fn resolve(
        encryption_on: bool,
        stored: &[RecordingKey::Model],
    ) -> Result<Self, EncryptionError> {
        let parsed: Vec<Result<ParsedKey, KeyError>> = stored
            .iter()
            .map(|key| parse_key(key.kind, &key.public_key))
            .collect();
        match recording_gate::decide(encryption_on, &parsed, Result::is_ok) {
            Decision::Plain => Ok(Self(Inner::Plain)),
            Decision::Refuse(refusal) => Err(refusal.into()),
            Decision::Encrypt => {
                let keys: Vec<ParsedKey> = parsed.into_iter().filter_map(Result::ok).collect();
                let Some(kind) = keys.first().map(|key| key.kind) else {
                    // The gate encrypts only with at least one valid key
                    return Err(EncryptionError::NoKey);
                };
                if keys.iter().any(|k| k.kind != kind) {
                    // One kind at a time: a file is encrypted to keys of one kind
                    return Err(EncryptionError::InvalidKey);
                }
                let keys = KeySet { kind, keys };
                // Fails here, before anything is written, if the library
                // refuses the set
                EncryptingStream::start(&keys)?;
                Ok(Self(Inner::Encrypted(Arc::new(keys))))
            }
        }
    }

    pub const fn keys(&self) -> Option<&Arc<KeySet>> {
        match &self.0 {
            Inner::Plain => None,
            Inner::Encrypted(keys) => Some(keys),
        }
    }

    /// For `Recording.encryption`
    pub fn describe(&self) -> Option<String> {
        self.keys().map(|keys| {
            #[allow(clippy::unwrap_used)] // a plain struct of strings
            serde_json::to_string(&keys.describe()).unwrap()
        })
    }

    #[cfg(test)]
    pub(crate) fn plain_for_tests() -> Self {
        Self(Inner::Plain)
    }
}

/// Ciphertext the stream has produced and not yet handed out
#[derive(Clone, Default)]
struct Produced(Arc<Mutex<Vec<u8>>>);

impl Produced {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.lock())
    }

    #[allow(clippy::unwrap_used)] // only this module locks it, and never panics while holding it
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<u8>> {
        self.0.lock().unwrap()
    }
}

impl Write for Produced {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.lock().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One age file being written, in memory. Plaintext goes in one item at a
/// time; ciphertext comes out as the library completes it (the header at
/// once, then each full 64 KiB chunk, then the last chunk at
/// [`Self::finish`]). Until `finish`, up to one chunk of the latest
/// plaintext is held in memory only.
///
/// A recording file is one such stream today. Closing a stream at an item
/// boundary and starting the next one gives segments whose decrypted
/// contents, in order, are the plaintext file.
pub(crate) struct EncryptingStream {
    writer: age::stream::StreamWriter<Produced>,
    produced: Produced,
}

impl EncryptingStream {
    pub(crate) fn start(keys: &KeySet) -> Result<Self, EncryptionError> {
        let recipients = keys
            .keys
            .iter()
            .map(|key| &key.recipient as &dyn age::Recipient);
        let encryptor = age::Encryptor::with_recipients(recipients)
            .map_err(|error| EncryptionError::Encrypt(error.to_string()))?;
        let produced = Produced::default();
        let writer = encryptor
            .wrap_output(produced.clone())
            .map_err(|error| EncryptionError::Encrypt(error.to_string()))?;
        Ok(Self { writer, produced })
    }

    pub(crate) fn write_item(&mut self, item: &[u8]) -> io::Result<()> {
        self.writer.write_all(item)
    }

    /// The ciphertext completed since the last call
    pub(crate) fn take(&mut self) -> Vec<u8> {
        self.produced.take()
    }

    /// Writes the last chunk; returns the ciphertext not yet taken
    pub(crate) fn finish(self) -> io::Result<Vec<u8>> {
        let produced = self.writer.finish()?;
        Ok(produced.take())
    }
}

#[cfg(test)]
pub(crate) mod test_keys {
    //! Keys made inside tests only

    use std::str::FromStr;

    use super::*;

    pub fn identity() -> age::pq::Identity {
        age::pq::Identity::generate()
    }

    pub fn stored(identity: &age::pq::Identity, label: &str) -> RecordingKey::Model {
        let public_key = identity.to_public().to_string();
        RecordingKey::Model {
            id: uuid::Uuid::new_v4(),
            kind: RecordingKeyKind::AgePqMlkem768X25519,
            fingerprint: fingerprint(&public_key),
            public_key,
            label: label.into(),
            created: time::OffsetDateTime::now_utc(),
        }
    }

    /// Everything the reader gives before its first error, and that error
    pub fn decrypt(file: &[u8], identity: &age::pq::Identity) -> (Vec<u8>, Option<String>) {
        use std::io::Read;
        let decryptor = match age::Decryptor::new(file) {
            Ok(d) => d,
            Err(error) => return (vec![], Some(format!("header: {error}"))),
        };
        let mut reader = match decryptor.decrypt(std::iter::once(identity as &dyn age::Identity)) {
            Ok(r) => r,
            Err(error) => return (vec![], Some(format!("decrypt: {error}"))),
        };
        let mut out = vec![];
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => return (out, None),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(error) => return (out, Some(error.to_string())),
            }
        }
    }

    pub fn parse_identity(text: &str) -> age::pq::Identity {
        #[allow(clippy::unwrap_used)]
        age::pq::Identity::from_str(text).unwrap()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::test_keys::*;
    use super::*;

    const KIND: RecordingKeyKind = RecordingKeyKind::AgePqMlkem768X25519;

    #[test]
    fn a_key_parses_only_in_canonical_form() {
        let key = identity().to_public().to_string();
        assert!(parse_key(KIND, &key).is_ok());
        for bad in [
            format!(" {key}"),
            format!("{key} "),
            format!("{key}\n"),
            key.to_uppercase(),
            format!("{key}q"),
            key.replacen("age1pq1", "age1", 1),
            String::new(),
        ] {
            assert!(parse_key(KIND, &bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn a_classic_or_ssh_key_is_not_this_kind() {
        for other in [
            // The age X25519 example recipient from the age specification
            "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA",
        ] {
            assert_eq!(
                parse_key(KIND, other).err(),
                Some(KeyError::NotThisKind(kind_name(KIND)))
            );
        }
    }

    #[test]
    fn the_fingerprint_is_sha256_of_the_key_text() {
        // sha256("abc")
        assert_eq!(
            fingerprint("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let key = identity().to_public().to_string();
        assert_eq!(
            parse_key(KIND, &key).unwrap().fingerprint,
            fingerprint(&key)
        );
    }

    #[test]
    fn the_gate_refuses_without_a_good_key() {
        let one = identity();
        let two = identity();
        let three = identity();
        assert!(Protection::resolve(false, &[]).unwrap().keys().is_none());
        assert!(matches!(
            Protection::resolve(true, &[]),
            Err(EncryptionError::NoKey)
        ));
        let mut broken = stored(&one, "broken");
        broken.public_key.push('x');
        assert!(matches!(
            Protection::resolve(true, &[stored(&two, "two"), broken]),
            Err(EncryptionError::InvalidKey)
        ));
        assert!(matches!(
            Protection::resolve(
                true,
                &[
                    stored(&one, "one"),
                    stored(&two, "two"),
                    stored(&three, "three")
                ]
            ),
            Err(EncryptionError::TooManyKeys)
        ));
        let protection =
            Protection::resolve(true, &[stored(&one, "one"), stored(&two, "two")]).unwrap();
        let described: RecordingEncryption =
            serde_json::from_str(&protection.describe().unwrap()).unwrap();
        assert_eq!(described.format, FORMAT);
        assert_eq!(
            described.fingerprints,
            vec![
                fingerprint(&one.to_public().to_string()),
                fingerprint(&two.to_public().to_string())
            ]
        );
    }

    fn stream_of(items: &[&[u8]], keys: &KeySet) -> Vec<u8> {
        let mut stream = EncryptingStream::start(keys).unwrap();
        let mut file = stream.take();
        for item in items {
            stream.write_item(item).unwrap();
            file.extend(stream.take());
        }
        file.extend(stream.finish().unwrap());
        file
    }

    #[test]
    fn either_key_decrypts_the_whole_stream() {
        let one = identity();
        let two = identity();
        let protection =
            Protection::resolve(true, &[stored(&one, "one"), stored(&two, "two")]).unwrap();
        let keys = protection.keys().unwrap();
        let big = vec![7u8; 200_000];
        let items: Vec<&[u8]> = vec![b"first\n", &big, b"", b"last\n"];
        let file = stream_of(&items, keys);
        let plain: Vec<u8> = items.concat();
        for id in [&one, &two] {
            assert_eq!(decrypt(&file, id), (plain.clone(), None));
        }
        let stranger = identity();
        assert!(decrypt(&file, &stranger).1.is_some());
    }

    /// Segments closed at item boundaries decrypt, in order, to the plaintext
    #[test]
    fn segments_concatenate_to_the_plaintext() {
        let one = identity();
        let protection = Protection::resolve(true, &[stored(&one, "one")]).unwrap();
        let keys = protection.keys().unwrap();
        let items: Vec<Vec<u8>> = (0..50).map(|i| vec![i as u8; i * 3000]).collect();
        let mut joined = vec![];
        for segment in items.chunks(7) {
            let refs: Vec<&[u8]> = segment.iter().map(Vec::as_slice).collect();
            let (plain, error) = decrypt(&stream_of(&refs, keys), &one);
            assert_eq!(error, None);
            joined.extend(plain);
        }
        assert_eq!(joined, items.concat());
    }

    /// A file whose writer stopped without `finish` (the gateway killed)
    /// gives back every complete chunk, then an error: at most one chunk,
    /// 64 KiB, of the latest plaintext is missing
    #[test]
    fn an_unfinished_file_loses_at_most_one_chunk() {
        const CHUNK: usize = 64 * 1024;
        let one = identity();
        let protection = Protection::resolve(true, &[stored(&one, "one")]).unwrap();
        let keys = protection.keys().unwrap();
        for total in [
            0,
            1,
            CHUNK - 1,
            CHUNK,
            CHUNK + 1,
            5 * CHUNK,
            5 * CHUNK + 1000,
        ] {
            let plain: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
            let mut stream = EncryptingStream::start(keys).unwrap();
            let mut file = stream.take();
            for item in plain.chunks(1000) {
                stream.write_item(item).unwrap();
                file.extend(stream.take());
            }
            drop(stream);
            let (decrypted, error) = decrypt(&file, &one);
            assert!(
                error.is_some(),
                "{total}: an unfinished file read as complete"
            );
            assert!(plain.starts_with(&decrypted), "{total}");
            assert_eq!(decrypted.len() % CHUNK, 0, "{total}");
            assert!(total - decrypted.len() <= CHUNK, "{total}");
        }
    }

    /// The sample under `tests/recording-encryption-sample`, published so
    /// that the owner of the keys can try their own `age` tool on it before
    /// turning encryption on. Its key is a test key made by
    /// `write_the_published_sample`, below, and nothing else.
    mod sample {
        use age::secrecy::ExposeSecret;
        use data_encoding::BASE64;

        use super::*;

        const DIR: &str = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tests/recording-encryption-sample"
        );
        const CHUNK: usize = 64 * 1024;

        fn path(name: &str) -> std::path::PathBuf {
            std::path::Path::new(DIR).join(name)
        }

        /// A terminal recording's data.ndjson, a little over two chunks long
        fn plaintext() -> Vec<u8> {
            let mut out = b"{\"time\":0.0,\"cols\":80,\"rows\":24}\n".to_vec();
            for n in 1..=2000_u32 {
                let line = format!("line {n} of the sample recording\r\n");
                out.extend(
                    format!(
                        "{{\"time\":{:.2},\"stream\":\"Output\",\"data\":\"{}\"}}\n",
                        f64::from(n) * 0.05,
                        BASE64.encode(line.as_bytes())
                    )
                    .into_bytes(),
                );
            }
            out
        }

        /// The full file, and the file as an abrupt stop leaves it: the
        /// header and the complete chunks, without the last one
        fn encrypt(keys: &KeySet, plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let mut stream = EncryptingStream::start(keys).unwrap();
            let mut file = stream.take();
            for item in plain.split_inclusive(|b| *b == b'\n') {
                stream.write_item(item).unwrap();
                file.extend(stream.take());
            }
            let cut = file.clone();
            file.extend(stream.finish().unwrap());
            (file, cut)
        }

        #[test]
        #[ignore = "rewrites the published sample; run by hand with --ignored"]
        fn write_the_published_sample() {
            let key = identity();
            let protection = Protection::resolve(true, &[stored(&key, "sample")]).unwrap();
            let plain = plaintext();
            let (file, cut) = encrypt(protection.keys().unwrap(), &plain);
            let key_file = format!(
                "# A test key, made by a test for this sample only. It is public:\n\
                 # never register its recipient for real recordings.\n\
                 # recipient: {}\n{}\n",
                key.to_public(),
                key.to_string().expose_secret()
            );
            std::fs::write(path("key.txt"), key_file).unwrap();
            std::fs::write(path("recipient.txt"), format!("{}\n", key.to_public())).unwrap();
            std::fs::write(path("data.ndjson"), &plain).unwrap();
            std::fs::write(path("data.ndjson.age"), file).unwrap();
            std::fs::write(path("data.ndjson.truncated.age"), cut).unwrap();
        }

        #[test]
        fn the_published_sample_reads_as_documented() {
            let key_file = std::fs::read_to_string(path("key.txt")).unwrap();
            let key = parse_identity(
                key_file
                    .lines()
                    .find(|line| !line.starts_with('#'))
                    .unwrap(),
            );
            let recipient = std::fs::read_to_string(path("recipient.txt")).unwrap();
            assert_eq!(recipient.trim_end(), key.to_public().to_string());
            assert!(parse_key(KIND, recipient.trim_end()).is_ok());

            let plain = std::fs::read(path("data.ndjson")).unwrap();
            assert_eq!(plain, plaintext());

            let (decrypted, error) =
                decrypt(&std::fs::read(path("data.ndjson.age")).unwrap(), &key);
            assert_eq!(error, None);
            assert_eq!(decrypted, plain);

            let cut = std::fs::read(path("data.ndjson.truncated.age")).unwrap();
            let (decrypted, error) = decrypt(&cut, &key);
            assert!(error.is_some());
            assert_eq!(decrypted.len(), 2 * CHUNK);
            assert!(plain.starts_with(&decrypted));

            // Another key reads neither
            let other = identity();
            assert!(
                decrypt(&std::fs::read(path("data.ndjson.age")).unwrap(), &other)
                    .1
                    .is_some()
            );
        }
    }
}
