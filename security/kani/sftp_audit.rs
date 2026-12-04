// The SFTP audit parser reads bytes from the client and the target, which
// are untrusted. Its decisions about lengths, limits and table sizes are
// the functions of `sftp_rules.rs`; the harnesses below prove each of them
// for every value of its arguments (no input-size bound), and prove that
// the gate the parser runs every call through stops it for good at its
// first error. Two harnesses run the parser's own byte handling on short
// inputs: the framing (over a fixed array instead of the `Vec` the parser
// uses, so that the solver has no heap of symbolic size) and the reading of
// a length-prefixed string.
//
// What is not proved here (request and response parsing on the real
// tables, long streams, full tables of 1024 entries) is covered by the
// Rust tests named in security/README.md. On an error the caller
// (`ChannelAudit::observe_sftp`) drops the parser; a Rust test in
// `channel_audit_sftp_tests.rs` checks that.
#[path = "../../warpgate-protocol-ssh/src/sftp_parser.rs"]
mod sftp_parser;

use sftp_parser::rules::*;
use sftp_parser::{FrameBuffer, Frames, string};

/// Up to `N` arbitrary bytes, as a fixed buffer and a length so that no
/// allocation of symbolic size is needed.
struct Bytes<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Bytes<N> {
    fn any() -> Self {
        let len: usize = kani::any();
        kani::assume(len <= N);
        Self {
            bytes: kani::any(),
            len,
        }
    }

    fn get(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn be32(bytes: &[u8]) -> usize {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize
}

// -- Decisions, for every value ----------------------------------------------

/// A packet length is accepted exactly when it is 1 to `max_packet`, for
/// every declared length and every limit, and the frame length is the
/// packet plus its length field, without overflow.
#[kani::proof]
fn packet_lengths_are_accepted_exactly_within_the_limit() {
    let declared: u32 = kani::any();
    let max_packet: usize = kani::any();
    let size = declared as usize;
    let result = frame_length(declared, max_packet);
    assert_eq!(result.is_ok(), size >= 1 && size <= max_packet);
    match result {
        Ok(frame) => assert_eq!(frame, size + LENGTH_FIELD_SIZE),
        Err(error) => assert_eq!(error, PACKET_SIZE_REFUSED),
    }
    kani::cover!(
        result.is_ok() && size == max_packet,
        "a packet at the limit"
    );
    kani::cover!(
        result.is_err() && Some(size) == max_packet.checked_add(1),
        "one byte over the limit"
    );
    kani::cover!(result.is_err() && size == 0, "an empty packet");
    kani::cover!(
        result.is_ok() && max_packet == MAX_PACKET_SIZE && size == MAX_PACKET_SIZE,
        "a packet at the production limit"
    );
    kani::cover!(
        result.is_err() && max_packet == MAX_PACKET_SIZE && size == MAX_PACKET_SIZE + 1,
        "one byte over the production limit"
    );
    kani::cover!(
        result.is_ok() && declared == u32::MAX,
        "the largest length a packet can declare"
    );
}

/// Filling the frame buffer never takes more bytes than are available or
/// than the frame still needs, and takes as many as it can. A buffer
/// already past its target is refused.
#[kani::proof]
fn filling_takes_only_what_the_frame_still_needs() {
    let target: usize = kani::any();
    let buffered: usize = kani::any();
    let available: usize = kani::any();
    let result = bytes_to_take(target, buffered, available);
    assert_eq!(result.is_ok(), buffered <= target);
    match result {
        Ok(take) => {
            assert!(take <= available);
            assert!(take <= target - buffered);
            assert!(take == available || buffered + take == target);
        }
        Err(error) => assert_eq!(error, BUFFER_PAST_FRAME),
    }
    kani::cover!(
        result.is_ok_and(|take| take == available && buffered + take < target),
        "the input ends inside the frame"
    );
    kani::cover!(
        result.is_ok_and(|take| take < available && buffered + take == target),
        "the frame completes with input left"
    );
    kani::cover!(result.is_ok_and(|take| take == 0), "nothing to take");
    kani::cover!(result.is_err(), "a buffer past its target");
}

/// An SFTP string's size is accepted exactly when it is within the limit
/// and the bytes are there, for every declared size, remainder and limit.
#[kani::proof]
fn string_sizes_are_accepted_exactly_within_the_limit_and_the_data() {
    let declared: u32 = kani::any();
    let remaining: usize = kani::any();
    let max: usize = kani::any();
    let size = declared as usize;
    let result = string_size(declared, remaining, max);
    assert_eq!(result.is_ok(), size <= max && size <= remaining);
    match result {
        Ok(taken) => assert_eq!(taken, size),
        Err(error) if size > max => assert_eq!(error, STRING_SIZE_REFUSED),
        Err(error) => assert_eq!(error, STRING_TRUNCATED),
    }
    kani::cover!(result.is_ok() && size == max, "a string at its limit");
    kani::cover!(
        result.is_ok() && size == remaining && size < max,
        "a string that ends the packet"
    );
    kani::cover!(
        result.is_err() && Some(size) == max.checked_add(1) && size <= remaining,
        "one byte over the limit"
    );
    kani::cover!(
        result.is_err() && size <= max && Some(size) == remaining.checked_add(1),
        "one byte short"
    );
    kani::cover!(
        result.is_ok() && max == MAX_PATH_SIZE && size == MAX_PATH_SIZE,
        "a path at its limit"
    );
    kani::cover!(
        result.is_err() && max == MAX_HANDLE_SIZE && size == MAX_HANDLE_SIZE + 1,
        "a handle one byte over its limit"
    );
}

/// A data length is reported as it is: never truncated, and every length a
/// packet can hold fits.
#[kani::proof]
fn data_lengths_are_reported_without_truncation() {
    let len: usize = kani::any();
    let result = data_length(len);
    assert_eq!(result.is_ok(), len <= u32::MAX as usize);
    if len <= MAX_PACKET_SIZE {
        assert!(result.is_ok());
    }
    match result {
        Ok(value) => assert_eq!(value as usize, len),
        Err(error) => assert_eq!(error, DATA_LENGTH_REFUSED),
    }
    kani::cover!(
        result.is_ok() && len == MAX_PACKET_SIZE,
        "data at the packet limit"
    );
    kani::cover!(
        result.is_ok() && len == u32::MAX as usize,
        "the largest length"
    );
    kani::cover!(result.is_err(), "a length past u32");
}

/// A request joins the pending table only when the table has room and its
/// id is not pending, so the table never passes its limit.
#[kani::proof]
fn the_pending_table_never_passes_its_limit() {
    let pending: usize = kani::any();
    let max_in_flight: usize = kani::any();
    let duplicate: bool = kani::any();
    let result = admit_request(pending, max_in_flight, duplicate);
    assert_eq!(result.is_ok(), pending < max_in_flight && !duplicate);
    if result.is_ok() {
        assert!(pending + 1 <= max_in_flight);
    } else {
        assert_eq!(result, Err(REQUEST_REFUSED));
    }
    kani::cover!(
        result.is_ok() && pending + 1 == max_in_flight,
        "the table fills up"
    );
    kani::cover!(
        result.is_err() && !duplicate && pending == max_in_flight,
        "a full table refuses"
    );
    kani::cover!(
        result.is_err() && duplicate && pending < max_in_flight,
        "a pending id refuses"
    );
    kani::cover!(
        result.is_ok() && max_in_flight == MAX_IN_FLIGHT && pending == MAX_IN_FLIGHT - 1,
        "the production table fills up"
    );
}

/// A handle is recorded only when the handle table has room, so it never
/// passes its limit.
#[kani::proof]
fn the_handle_table_never_passes_its_limit() {
    let handles: usize = kani::any();
    let max_handles: usize = kani::any();
    let result = admit_handle(handles, max_handles);
    assert_eq!(result.is_ok(), handles < max_handles);
    if result.is_ok() {
        assert!(handles + 1 <= max_handles);
    } else {
        assert_eq!(result, Err(HANDLE_REFUSED));
    }
    kani::cover!(
        result.is_ok() && handles + 1 == max_handles,
        "the table fills up"
    );
    kani::cover!(
        result.is_err() && handles == max_handles,
        "a full table refuses"
    );
    kani::cover!(
        result.is_err() && max_handles == MAX_HANDLES && handles == MAX_HANDLES,
        "the production table refuses"
    );
}

// -- The stop after the first error -------------------------------------------

/// `Session::observe` runs every call through `Gate::run`. Whatever each
/// step returns, the gate runs steps until the first error and passes their
/// results on; from then on every call returns `STOPPED` and does not run
/// its step, so the parser reads and changes nothing.
#[kani::proof]
#[kani::unwind(6)]
fn an_error_stops_the_parser_for_good() {
    let mut gate = Gate::default();
    let mut failed_at = None;
    let mut refused = 0;
    for call in 0..5 {
        let fails: bool = kani::any();
        let mut ran = false;
        let result = gate.run(|| {
            ran = true;
            if fails {
                Err(Invalid("the step failed"))
            } else {
                Ok(())
            }
        });
        if failed_at.is_some() {
            assert!(!ran);
            assert_eq!(result, Err(STOPPED));
            refused += 1;
        } else {
            assert!(ran);
            assert_eq!(result.is_err(), fails);
            if fails {
                assert_eq!(result, Err(Invalid("the step failed")));
                failed_at = Some(call);
            }
        }
    }
    kani::cover!(failed_at.is_none(), "every step succeeds");
    kani::cover!(failed_at == Some(0), "the first step fails");
    kani::cover!(failed_at == Some(2) && refused == 2, "a later step fails");
    kani::cover!(failed_at == Some(4), "the last step fails");
}

// -- Byte handling on short inputs --------------------------------------------

/// A frame buffer of `N` bytes in a fixed array.
struct ArrayBuffer<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Default for ArrayBuffer<N> {
    fn default() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }
}

const ARRAY_FULL: Invalid = Invalid("the harness buffer is full");

impl<const N: usize> FrameBuffer for ArrayBuffer<N> {
    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn append(&mut self, data: &[u8]) -> Result<(), Invalid> {
        let end = self.len + data.len();
        if end > N {
            return Err(ARRAY_FULL);
        }
        self.bytes[self.len..end].copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    fn reset(&mut self) {
        self.len = 0;
    }
}

/// The framing hands on exactly the length-prefixed packets of a stream of
/// up to `N` bytes, in order, split into two chunks at any point, and
/// rejects the first packet whose length is 0 or over the limit. It never
/// holds more than one packet: at most `LENGTH_FIELD_SIZE + max_packet`
/// bytes. The limit is arbitrary, so this includes `MAX_PACKET_SIZE`.
fn frames_hand_on_exactly_the_length_prefixed_packets<const N: usize>() {
    let input = Bytes::<N>::any();
    let stream = input.get();
    let len = stream.len();
    let cut: usize = kani::any();
    kani::assume(cut <= len);
    let max_packet: usize = kani::any();
    // The packet handler refuses the packet with this index (none if larger)
    let refuse_at: usize = kani::any();

    let mut frames = Frames::<ArrayBuffer<N>>::new(max_packet);
    let mut next = 0;
    let mut handed_on = 0;
    let mut largest = 0;
    let mut split = false;
    let mut result = Ok(());
    for (start, end) in [(0, cut), (cut, len)] {
        result = frames.feed(&stream[start..end], |payload| {
            let size = be32(&stream[next..next + LENGTH_FIELD_SIZE]);
            assert_eq!(payload.len(), size);
            assert!(payload == &stream[next + LENGTH_FIELD_SIZE..next + LENGTH_FIELD_SIZE + size]);
            split |= next < start;
            largest = largest.max(size);
            next += LENGTH_FIELD_SIZE + size;
            handed_on += 1;
            if handed_on - 1 == refuse_at {
                Err(Invalid("refused by the packet handler"))
            } else {
                Ok(())
            }
        });
        assert_ne!(result, Err(ARRAY_FULL));
        assert!(frames.buffer.bytes().len() <= LENGTH_FIELD_SIZE.saturating_add(max_packet));
        if result.is_err() {
            break;
        }
    }

    // The same stream read in one pass
    let mut position = 0;
    let mut complete = 0;
    let mut rejected = false;
    while len - position >= LENGTH_FIELD_SIZE {
        let size = be32(&stream[position..position + LENGTH_FIELD_SIZE]);
        if size == 0 || size > max_packet {
            rejected = true;
            break;
        }
        if len - position - LENGTH_FIELD_SIZE < size {
            break;
        }
        complete += 1;
        position += LENGTH_FIELD_SIZE + size;
        if complete - 1 == refuse_at {
            rejected = true;
            break;
        }
    }

    assert_eq!(handed_on, complete);
    assert_eq!(result.is_err(), rejected);
    if !rejected {
        assert_eq!(next, position);
        assert!(frames.buffer.bytes() == &stream[position..]);
    }

    let first_size = if len >= LENGTH_FIELD_SIZE {
        Some(be32(&stream[..LENGTH_FIELD_SIZE]))
    } else {
        None
    };
    kani::cover!(!rejected && handed_on >= 2, "two complete packets");
    kani::cover!(!rejected && split, "a packet split across chunks");
    kani::cover!(
        !rejected && frames.buffer.bytes().len() > LENGTH_FIELD_SIZE,
        "a partial packet is held"
    );
    kani::cover!(
        !rejected && largest == max_packet,
        "a packet at the size limit"
    );
    kani::cover!(
        rejected && handed_on == 0 && first_size == max_packet.checked_add(1),
        "one byte over the size limit is rejected"
    );
    kani::cover!(
        rejected && max_packet == MAX_PACKET_SIZE && first_size == Some(MAX_PACKET_SIZE + 1),
        "the production size limit rejects one byte more"
    );
    kani::cover!(
        rejected && first_size == Some(0),
        "an empty packet is rejected"
    );
    kani::cover!(
        rejected && handed_on == refuse_at + 1,
        "a packet the handler refuses"
    );
}

// The unwind bound is one more than the stream length: the byte
// comparisons loop over at most that many bytes.
#[kani::proof]
#[kani::unwind(11)]
fn frames_10() {
    frames_hand_on_exactly_the_length_prefixed_packets::<10>();
}

#[kani::proof]
#[kani::unwind(13)]
fn frames_12() {
    frames_hand_on_exactly_the_length_prefixed_packets::<12>();
}

/// An SFTP string is read only when it is within its limit and present in
/// full; the limit is arbitrary, so this includes `MAX_PATH_SIZE`,
/// `MAX_HANDLE_SIZE` and `MAX_PACKET_SIZE`.
#[kani::proof]
#[kani::unwind(10)]
fn strings_stay_within_their_limit() {
    let input = Bytes::<8>::any();
    let input = input.get();
    let max: usize = kani::any();
    let mut packet = input;
    let result = string(&mut packet, max);
    if input.len() < LENGTH_FIELD_SIZE {
        assert!(result.is_err());
        return;
    }
    let size = be32(&input[..LENGTH_FIELD_SIZE]);
    let available = input.len() - LENGTH_FIELD_SIZE;
    match result {
        Ok(value) => {
            assert!(size <= max && size <= available);
            assert_eq!(value, &input[LENGTH_FIELD_SIZE..LENGTH_FIELD_SIZE + size]);
            assert_eq!(packet, &input[LENGTH_FIELD_SIZE + size..]);
        }
        Err(_) => {
            assert!(size > max || size > available);
        }
    }
    kani::cover!(
        result.is_ok() && size == max && size > 0,
        "a string at its limit"
    );
    kani::cover!(
        result.is_err() && Some(size) == max.checked_add(1) && size <= available,
        "one byte over the limit is rejected"
    );
    kani::cover!(
        result.is_err() && size <= max,
        "a truncated string is rejected"
    );
}
