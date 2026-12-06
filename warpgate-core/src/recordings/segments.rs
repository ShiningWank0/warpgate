//! An encrypted recording file: one tar archive of age segments.
//!
//! Items of the file go into an age stream (a segment). The segment is closed
//! at an item boundary once [`SEGMENT_TIME`] has passed since its first item
//! or its ciphertext has reached [`SEGMENT_CAP`], and becomes one entry of the
//! archive; the next item starts the next segment. Decrypting the entries in
//! order and joining the outputs gives the file's plaintext byte for byte.
//!
//! * Entries are named `<file>.<number>.age` with an eight-digit number
//!   counting from 1, so they sort in order by name.
//! * An entry is put out whole, in one piece, only once its segment is
//!   complete. A gateway that stops abruptly leaves every earlier entry
//!   complete and extractable with standard tar tools; what is lost is the
//!   segment still open in memory.
//! * The first entry is written when the file is opened and holds no data,
//!   so a sink that cannot be written refuses the recording at its start, and
//!   no archive is without entries.
//! * [`SegmentedArchive::finish`] closes the open segment and ends the
//!   archive with its two zero blocks.
//!
//! The archive is not compressed: it holds ciphertext.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use super::encryption::{EncryptingStream, KeySet};
use super::{Error, Result};

/// A segment is closed at the first item boundary after this long from its
/// first item
pub(crate) const SEGMENT_TIME: Duration = Duration::from_secs(60);

/// A segment is closed at the first item boundary after its ciphertext
/// reaches this size. Bounds the ciphertext held in memory per file
pub(crate) const SEGMENT_CAP: usize = 1024 * 1024;

const BLOCK: usize = 512;

/// The most entries one archive can hold, so that their numbers keep eight
/// digits and sort in order
const MAX_ENTRIES: u32 = 99_999_999;

/// Largest entry a ustar header can describe (eleven octal digits)
const MAX_ENTRY_SIZE: u64 = 0o777_7777_7777;

struct OpenSegment {
    stream: EncryptingStream,
    ciphertext: Vec<u8>,
    first_item: Instant,
}

pub(crate) struct SegmentedArchive {
    keys: Arc<KeySet>,
    file_name: &'static str,
    entries: u32,
    open: Option<OpenSegment>,
}

impl SegmentedArchive {
    /// The archive, and its first entry (a segment with no data) to put out
    pub(crate) fn start(keys: Arc<KeySet>, file_name: &'static str) -> Result<(Self, Vec<u8>)> {
        let mut archive = Self {
            keys,
            file_name,
            entries: 0,
            open: None,
        };
        let stream = EncryptingStream::start(&archive.keys)?;
        let first = archive.entry(stream)?;
        Ok((archive, first))
    }

    /// Adds one item. Returns what to append to the archive: nothing, or a
    /// whole entry when this item closed its segment
    pub(crate) fn write_item(&mut self, item: &[u8], now: Instant) -> Result<Vec<u8>> {
        let segment = match &mut self.open {
            Some(segment) => segment,
            None => {
                let mut stream = EncryptingStream::start(&self.keys)?;
                let ciphertext = stream.take();
                self.open.insert(OpenSegment {
                    stream,
                    ciphertext,
                    first_item: now,
                })
            }
        };
        segment.stream.write_item(item)?;
        segment.ciphertext.extend(segment.stream.take());
        if segment.ciphertext.len() >= SEGMENT_CAP {
            return self.close();
        }
        self.tick(now)
    }

    /// Closes the open segment if its time is up. Returns what to append
    pub(crate) fn tick(&mut self, now: Instant) -> Result<Vec<u8>> {
        match &self.open {
            Some(segment) if now.saturating_duration_since(segment.first_item) >= SEGMENT_TIME => {
                self.close()
            }
            _ => Ok(vec![]),
        }
    }

    /// Closes the open segment and ends the archive. Returns what to append
    pub(crate) fn finish(mut self) -> Result<Vec<u8>> {
        let mut out = self.close()?;
        out.resize(out.len() + 2 * BLOCK, 0);
        Ok(out)
    }

    fn close(&mut self) -> Result<Vec<u8>> {
        let Some(OpenSegment {
            stream,
            mut ciphertext,
            ..
        }) = self.open.take()
        else {
            return Ok(vec![]);
        };
        ciphertext.extend(stream.finish()?);
        self.put(&ciphertext)
    }

    fn entry(&mut self, mut stream: EncryptingStream) -> Result<Vec<u8>> {
        let mut ciphertext = stream.take();
        ciphertext.extend(stream.finish()?);
        self.put(&ciphertext)
    }

    fn put(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if self.entries >= MAX_ENTRIES {
            return Err(Error::Segments("too many segments in one file"));
        }
        self.entries += 1;
        let name = format!("{}.{:08}.age", self.file_name, self.entries);
        let mtime = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        tar_entry(&name, data, mtime)
    }
}

/// One regular-file entry of a ustar archive: header, data, zero padding to
/// a whole block
fn tar_entry(name: &str, data: &[u8], mtime: u64) -> Result<Vec<u8>> {
    let size = data.len() as u64;
    if name.len() > 100 || size > MAX_ENTRY_SIZE || mtime > MAX_ENTRY_SIZE {
        return Err(Error::Segments("segment does not fit a tar header"));
    }
    // The header up to the checksum, and after it
    let mut head = Vec::with_capacity(148);
    field(&mut head, name.as_bytes(), 100);
    field(&mut head, b"0000644", 8);
    field(&mut head, b"0000000", 8);
    field(&mut head, b"0000000", 8);
    field(&mut head, format!("{size:011o}").as_bytes(), 12);
    field(&mut head, format!("{mtime:011o}").as_bytes(), 12);
    let mut tail = Vec::with_capacity(356);
    field(&mut tail, b"0", 1);
    field(&mut tail, b"", 100);
    field(&mut tail, b"ustar", 6);
    field(&mut tail, b"00", 2);
    field(&mut tail, b"", 32 + 32 + 8 + 8 + 155 + 12);
    // The checksum counts its own field as eight spaces
    let sum: u32 = head
        .iter()
        .chain(tail.iter())
        .map(|b| u32::from(*b))
        .sum::<u32>()
        + 8 * u32::from(b' ');

    let mut out = Vec::with_capacity(BLOCK + data.len() + BLOCK);
    out.extend(head);
    out.extend(format!("{sum:06o}\0 ").into_bytes());
    out.extend(tail);
    out.extend_from_slice(data);
    let padded = data.len().div_ceil(BLOCK) * BLOCK;
    out.resize(BLOCK + padded, 0);
    Ok(out)
}

/// `value`, then zeros to `width`. Values are never longer than their field
fn field(out: &mut Vec<u8>, value: &[u8], width: usize) {
    let end = out.len() + width;
    out.extend_from_slice(value);
    out.resize(end, 0);
}

#[cfg(test)]
pub(crate) mod read {
    //! A reader of the archives above, for tests: the documented procedure
    //! (extract, decrypt each entry in order, join) with the crate's reader
    //! in place of the `age` tool

    use super::BLOCK;
    use crate::recordings::encryption::test_keys::{Identity, decrypt};

    /// The entries of an archive, in order, and whether it ended properly
    /// (two zero blocks). A last entry cut short is returned as far as it
    /// goes, as tar tools extract it
    #[allow(clippy::unwrap_used, clippy::indexing_slicing)]
    pub fn entries(archive: &[u8]) -> (Vec<(String, Vec<u8>)>, bool) {
        let mut entries = vec![];
        let mut at = 0;
        while at + BLOCK <= archive.len() {
            let header = &archive[at..at + BLOCK];
            if header.iter().all(|b| *b == 0) {
                let ended = archive.len() >= at + 2 * BLOCK
                    && archive[at + BLOCK..at + 2 * BLOCK].iter().all(|b| *b == 0);
                return (entries, ended);
            }
            assert_eq!(&header[257..263], b"ustar\0", "not a ustar header at {at}");
            let stored: u32 =
                u32::from_str_radix(std::str::from_utf8(&header[148..154]).unwrap(), 8).unwrap();
            let sum: u32 = header
                .iter()
                .enumerate()
                .map(|(i, b)| u32::from(if (148..156).contains(&i) { b' ' } else { *b }))
                .sum();
            assert_eq!(stored, sum, "bad checksum at {at}");
            assert_eq!(header[156], b'0');
            let name_end = header[..100].iter().position(|b| *b == 0).unwrap_or(100);
            let name = String::from_utf8(header[..name_end].to_vec()).unwrap();
            let size =
                usize::from_str_radix(std::str::from_utf8(&header[124..135]).unwrap(), 8).unwrap();
            let start = at + BLOCK;
            let end = (start + size).min(archive.len());
            entries.push((name, archive[start..end].to_vec()));
            at = start + size.div_ceil(BLOCK) * BLOCK;
        }
        (entries, false)
    }

    /// The plaintext the procedure gives, and the first error: the end of the
    /// archive missing, or an entry that does not decrypt (the procedure
    /// stops there, keeping what that entry gave before its error)
    pub fn read_archive(archive: &[u8], identity: &Identity) -> (Vec<u8>, Option<String>) {
        let (entries, ended) = entries(archive);
        let mut out = vec![];
        for (name, data) in entries {
            let (plain, error) = decrypt(&data, identity);
            out.extend(plain);
            if let Some(error) = error {
                return (out, Some(format!("{name}: {error}")));
            }
        }
        (out, (!ended).then(|| "the archive has no end".to_owned()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::time::{Duration, Instant};

    use super::read::{entries, read_archive};
    use super::*;
    use crate::recordings::encryption::Protection;
    use crate::recordings::encryption::test_keys::{Identity, identity, stored};

    fn keys(identity: &Identity) -> Arc<KeySet> {
        Protection::resolve(true, &[stored(identity, "one")])
            .unwrap()
            .keys()
            .unwrap()
            .clone()
    }

    /// Items of varied sizes, some larger than an age chunk
    fn items(count: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|i| {
                let len = if i % 9 == 0 {
                    70_000 + i * 10
                } else {
                    i * 37 % 4000
                };
                (0..len).map(|j| ((i * 31 + j) % 251) as u8).collect()
            })
            .collect()
    }

    /// Writes `items`, one every `step` of time; the archive so far (as an
    /// abrupt stop would leave it) and the finished one
    fn write(
        keys: &Arc<KeySet>,
        items: &[Vec<u8>],
        step: Duration,
    ) -> (Vec<u8>, Vec<u8>, Vec<usize>) {
        let (mut archive, first) = SegmentedArchive::start(keys.clone(), "data.ndjson").unwrap();
        let mut out = first;
        // Plaintext length at each entry's end
        let mut boundaries = vec![0];
        let mut written = 0;
        let mut now = Instant::now();
        for item in items {
            let entry = archive.write_item(item, now).unwrap();
            written += item.len();
            if !entry.is_empty() {
                boundaries.push(written);
            }
            out.extend(entry);
            now += step;
        }
        let cut = out.clone();
        out.extend(archive.finish().unwrap());
        (cut, out, boundaries)
    }

    #[test]
    fn the_segments_join_to_the_plaintext() {
        let one = identity();
        let keys = keys(&one);
        let items = items(400);
        let plain = items.concat();
        for step in [
            Duration::ZERO,
            Duration::from_secs(1),
            Duration::from_secs(61),
        ] {
            let (_, archive, boundaries) = write(&keys, &items, step);
            assert_eq!(read_archive(&archive, &one), (plain.clone(), None));
            let (entries, ended) = entries(&archive);
            assert!(ended);
            assert!(entries.len() > 2, "{step:?}: {} entries", entries.len());
            for (i, (name, data)) in entries.iter().enumerate() {
                assert_eq!(name, &format!("data.ndjson.{:08}.age", i + 1));
                assert!(data.starts_with(b"age-encryption.org/v1\n-> X25519 "));
                // The cap, the item that crossed it, the last chunk
                assert!(data.len() < SEGMENT_CAP + 150_000, "{step:?}: entry {i}");
            }
            // The first entry is empty; closed segments end at item boundaries
            assert_eq!(boundaries[0], 0);
            let mut ends = vec![0];
            ends.extend(items.iter().scan(0, |n, item| {
                *n += item.len();
                Some(*n)
            }));
            assert!(boundaries.iter().all(|b| ends.contains(b)));
        }
    }

    #[test]
    fn a_segment_closes_a_minute_after_its_first_item() {
        let one = identity();
        let (mut archive, _) = SegmentedArchive::start(keys(&one), "index.ndjson").unwrap();
        let t0 = Instant::now();
        // Nothing open: time alone closes nothing
        assert!(archive.tick(t0 + SEGMENT_TIME * 5).unwrap().is_empty());
        assert!(archive.write_item(b"a\n", t0).unwrap().is_empty());
        assert!(
            archive
                .write_item(b"b\n", t0 + SEGMENT_TIME - Duration::from_millis(1))
                .unwrap()
                .is_empty()
        );
        assert!(
            archive
                .tick(t0 + SEGMENT_TIME - Duration::from_millis(1))
                .unwrap()
                .is_empty()
        );
        let entry = archive.tick(t0 + SEGMENT_TIME).unwrap();
        let (entries, ended) = entries(&entry);
        assert!(!ended);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "index.ndjson.00000002.age");
        assert_eq!(
            crate::recordings::encryption::test_keys::decrypt(&entries[0].1, &one),
            (b"a\nb\n".to_vec(), None)
        );
        // The next segment's minute starts with its own first item
        let t1 = t0 + SEGMENT_TIME * 3;
        assert!(archive.write_item(b"c\n", t1).unwrap().is_empty());
        assert!(archive.tick(t1 + SEGMENT_TIME / 2).unwrap().is_empty());
        assert!(!archive.tick(t1 + SEGMENT_TIME).unwrap().is_empty());
    }

    #[test]
    fn a_busy_file_closes_segments_at_the_size_cap() {
        let one = identity();
        let (mut archive, _) = SegmentedArchive::start(keys(&one), "data.tcpdump").unwrap();
        let now = Instant::now();
        let item = vec![1u8; 1500];
        let mut written = 0;
        let mut closed_at = None;
        while closed_at.is_none() {
            let entry = archive.write_item(&item, now).unwrap();
            written += item.len();
            if !entry.is_empty() {
                closed_at = Some((written, entry.len()));
            }
        }
        let (plain, size) = closed_at.unwrap();
        assert!(plain >= SEGMENT_CAP - 64 * 1024 && plain <= SEGMENT_CAP + 1500);
        assert!(size <= SEGMENT_CAP + 64 * 1024 + 2 * BLOCK + 1024);
    }

    /// An abrupt stop leaves the entries written so far: they read in full,
    /// and what is missing is the open segment. Also when the stop cut the
    /// last entry short
    #[test]
    fn an_abrupt_stop_loses_only_the_open_segment() {
        let one = identity();
        let keys = keys(&one);
        let items = items(305);
        let plain = items.concat();
        let (cut, _, boundaries) = write(&keys, &items, Duration::from_secs(7));
        let complete = *boundaries.last().unwrap();
        assert!(complete > 0 && complete < plain.len());

        let (read, error) = read_archive(&cut, &one);
        assert_eq!(read, plain[..complete]);
        assert_eq!(error.as_deref(), Some("the archive has no end"));

        // An entry cut short: the entries before it read in full, then the
        // cut one gives at most a prefix of its own data
        let (entries, _) = entries(&cut);
        let last_len = entries.last().unwrap().1.len();
        let last_start = cut.len() - BLOCK - last_len.div_ceil(BLOCK) * BLOCK;
        for keep in [
            last_start + 100,
            last_start + BLOCK + last_len / 2,
            last_start + BLOCK + last_len - 1,
        ] {
            let (read, error) = read_archive(&cut[..keep], &one);
            assert!(error.is_some());
            assert!(plain.starts_with(&read));
            assert!(read.len() >= boundaries[boundaries.len() - 2]);
        }
    }
}
