//! Every decision of the SFTP audit parser (`sftp_parser.rs`) about a length,
//! a limit or a table size, as small functions over integers. They take no
//! slices and allocate nothing, so the Kani harness
//! `security/kani/sftp_audit.rs` proves them for every value of their
//! arguments. The parser does no arithmetic on lengths or counters of its
//! own: it calls these.
#![deny(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]

/// Why the parser stopped. The caller drops the parser on any error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

// OpenSSH's limit is 256 KiB. Allow headroom for other v3 implementations.
pub const MAX_PACKET_SIZE: usize = 512 * 1024;
pub const LENGTH_FIELD_SIZE: usize = size_of::<u32>();
pub const MAX_IN_FLIGHT: usize = 1024;
pub const MAX_HANDLES: usize = 1024;
pub const MAX_PATH_SIZE: usize = 4096;
pub const MAX_HANDLE_SIZE: usize = 256;

pub const PACKET_SIZE_REFUSED: Invalid = Invalid("unsupported SFTP packet size");
pub const BUFFER_PAST_FRAME: Invalid = Invalid("buffer is larger than the SFTP frame");
pub const STRING_SIZE_REFUSED: Invalid = Invalid("invalid SFTP string size");
pub const STRING_TRUNCATED: Invalid = Invalid("truncated SFTP string");
pub const DATA_LENGTH_REFUSED: Invalid = Invalid("SFTP data length out of range");
pub const REQUEST_REFUSED: Invalid =
    Invalid("duplicate SFTP request id or too many pending requests");
pub const HANDLE_REFUSED: Invalid = Invalid("too many tracked SFTP handles");
pub const STOPPED: Invalid = Invalid("SFTP parser stopped after an earlier error");

// The Kani driver compiles this file as Rust 2015, where `TryFrom` is not in
// the prelude, so the two conversions below name the trait in full.

/// `value` as a `usize`, when it fits.
fn u32_to_usize(value: u32) -> Option<usize> {
    <usize as ::std::convert::TryFrom<u32>>::try_from(value).ok()
}

/// `value` as a `u32`, when it fits.
fn usize_to_u32(value: usize) -> Option<u32> {
    <u32 as ::std::convert::TryFrom<usize>>::try_from(value).ok()
}

/// The length of the frame (length field and packet) for a packet whose
/// length field says `declared`. Refused unless `1 <= declared <=
/// max_packet`.
pub fn frame_length(declared: u32, max_packet: usize) -> Result<usize, Invalid> {
    let size = u32_to_usize(declared).ok_or(PACKET_SIZE_REFUSED)?;
    if size == 0 || size > max_packet {
        return Err(PACKET_SIZE_REFUSED);
    }
    LENGTH_FIELD_SIZE
        .checked_add(size)
        .ok_or(PACKET_SIZE_REFUSED)
}

/// How many of the `available` input bytes to append to a buffer holding
/// `buffered` bytes so that it holds `target` bytes, or all of them if they
/// are fewer. Refused when the buffer already holds more than `target`.
pub fn bytes_to_take(target: usize, buffered: usize, available: usize) -> Result<usize, Invalid> {
    let needed = target.checked_sub(buffered).ok_or(BUFFER_PAST_FRAME)?;
    Ok(needed.min(available))
}

/// The size of an SFTP string whose length field says `declared`, with
/// `remaining` bytes after the length field and a limit of `max`. Refused
/// when over the limit or when fewer bytes remain.
pub fn string_size(declared: u32, remaining: usize, max: usize) -> Result<usize, Invalid> {
    let size = u32_to_usize(declared).ok_or(STRING_SIZE_REFUSED)?;
    if size > max {
        return Err(STRING_SIZE_REFUSED);
    }
    if size > remaining {
        return Err(STRING_TRUNCATED);
    }
    Ok(size)
}

/// A data length as reported in the audit event. Data strings are at most
/// `MAX_PACKET_SIZE` bytes, which always fits.
pub fn data_length(len: usize) -> Result<u32, Invalid> {
    usize_to_u32(len).ok_or(DATA_LENGTH_REFUSED)
}

/// Whether a request may join `pending` requests awaiting a response.
/// Refused when the table is full or its id is already pending.
pub const fn admit_request(
    pending: usize,
    max_in_flight: usize,
    duplicate: bool,
) -> Result<(), Invalid> {
    if pending >= max_in_flight || duplicate {
        return Err(REQUEST_REFUSED);
    }
    Ok(())
}

/// Whether a handle may be recorded while `handles` are tracked. Refused
/// when the table is full, also for a handle already in it.
pub const fn admit_handle(handles: usize, max_handles: usize) -> Result<(), Invalid> {
    if handles >= max_handles {
        return Err(HANDLE_REFUSED);
    }
    Ok(())
}

/// Stops a parser for good at its first error.
#[derive(Default)]
pub struct Gate {
    failed: bool,
}

impl Gate {
    /// Runs `step` unless an earlier step failed. After the first error
    /// every call returns `STOPPED` without running its step.
    pub fn run(&mut self, step: impl FnOnce() -> Result<(), Invalid>) -> Result<(), Invalid> {
        if self.failed {
            return Err(STOPPED);
        }
        let result = step();
        self.failed = result.is_err();
        result
    }
}
