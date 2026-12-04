// The SFTP audit parser reads bytes from the client and the target, which
// are untrusted. For every input within the bounds below, in both
// directions and in any chunking, these harnesses show: no panic, no
// arithmetic overflow and no out-of-bounds access; the buffered bytes, the
// pending-request table and the handle table stay within their limits; the
// packets handed on are exactly the length-prefixed packets of the stream;
// and an input the parser rejects ends in an error. On an error the caller
// (`ChannelAudit::observe_sftp`) drops the parser; a Rust test in
// `channel_audit_sftp_tests.rs` checks that.
//
// The bounds are stated in security/README.md. Longer streams, full tables
// (1024 entries) and strings at their real limits are checked by the random
// tests in `warpgate-protocol-ssh/src/sftp_audit_random_tests.rs`.
//
// The harnesses give the parser's vectors their capacity up front. Capacity
// is not part of what the parser decides; it spares the solver reallocations
// of symbolic size.
#[path = "../../warpgate-protocol-ssh/src/sftp_parser.rs"]
mod sftp_parser;

use sftp_parser::*;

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

/// The framing hands on exactly the length-prefixed packets of a stream of
/// up to `N` bytes, in order, whatever the chunking (up to three chunks),
/// and rejects the first packet whose length is 0 or over the limit. It
/// never holds more than one packet: at most `LENGTH_FIELD_SIZE +
/// max_packet` bytes. The limit is arbitrary, so this includes
/// `MAX_PACKET_SIZE`.
fn frames_hand_on_exactly_the_length_prefixed_packets<const N: usize>() {
    let input = Bytes::<N>::any();
    let stream = input.get();
    let len = stream.len();
    let first_cut: usize = kani::any();
    let second_cut: usize = kani::any();
    kani::assume(first_cut <= second_cut && second_cut <= len);
    let max_packet: usize = kani::any();
    kani::assume(max_packet >= 1);
    // The packet handler refuses the packet with this index (none if larger)
    let refuse_at: usize = kani::any();

    let mut frames = Frames::new(max_packet);
    frames.buffer = Vec::with_capacity(N);
    let mut next = 0;
    let mut handed_on = 0;
    let mut largest = 0;
    let mut split = false;
    let mut result = Ok(());
    for (start, end) in [(0, first_cut), (first_cut, second_cut), (second_cut, len)] {
        result = frames.feed(&stream[start..end], |payload| {
            let size = be32(&stream[next..next + LENGTH_FIELD_SIZE]);
            assert_eq!(
                payload,
                &stream[next + LENGTH_FIELD_SIZE..next + LENGTH_FIELD_SIZE + size]
            );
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
        assert!(frames.buffer.len() <= LENGTH_FIELD_SIZE.saturating_add(max_packet));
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
        assert_eq!(frames.buffer.as_slice(), &stream[position..]);
    }

    let first_size = if len >= LENGTH_FIELD_SIZE {
        Some(be32(&stream[..4]))
    } else {
        None
    };
    kani::cover!(!rejected && handed_on >= 2, "two complete packets");
    kani::cover!(!rejected && split, "a packet split across chunks");
    kani::cover!(
        !rejected && frames.buffer.len() > LENGTH_FIELD_SIZE,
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

#[kani::proof]
#[kani::unwind(9)]
fn frames_6() {
    frames_hand_on_exactly_the_length_prefixed_packets::<6>();
}

#[kani::proof]
#[kani::unwind(11)]
fn frames_8() {
    frames_hand_on_exactly_the_length_prefixed_packets::<8>();
}

#[kani::proof]
#[kani::unwind(13)]
fn frames_10() {
    frames_hand_on_exactly_the_length_prefixed_packets::<10>();
}

#[kani::proof]
#[kani::unwind(13)]
#[kani::solver(kissat)]
fn frames_10_kissat() {
    frames_hand_on_exactly_the_length_prefixed_packets::<10>();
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

/// A request whose fields do not matter to the harness.
fn plain_request() -> Box<Request> {
    Box::new(Request {
        operation: "stat",
        path: None,
        second_path: None,
        handle: None,
        offset: None,
        bytes_requested: None,
        flags: None,
    })
}

/// Zero to two arbitrary bytes, each length concrete on its own path.
fn small_bytes() -> Vec<u8> {
    match kani::any::<u8>() {
        0 => vec![],
        1 => vec![kani::any()],
        _ => vec![kani::any(), kani::any()],
    }
}

/// A parser with tables of up to two entries and limits of 0 to 2, in any
/// state its own operations can reach: ids and handles sorted, each once.
/// The limit checks are the same code for every limit; full tables of 1024
/// are covered by the random tests. `request` gives each pending request.
fn any_protocol(request: impl Fn() -> Box<Request>, handles: bool) -> Protocol {
    let max_in_flight: usize = kani::any();
    let max_handles: usize = kani::any();
    kani::assume(max_in_flight <= 2 && max_handles <= 2);
    let mut protocol = Protocol::new(max_in_flight, max_handles);
    protocol.pending = Vec::with_capacity(3);
    protocol.handles = Vec::with_capacity(3);
    protocol.v3 = kani::any();
    let pending: usize = kani::any();
    kani::assume(pending <= max_in_flight);
    for _ in 0..pending {
        let id: u32 = kani::any();
        if let Some((last, _)) = protocol.pending.last() {
            kani::assume(*last < id);
        }
        protocol.pending.push((id, request()));
    }
    if handles {
        let count: usize = kani::any();
        kani::assume(count <= max_handles);
        for _ in 0..count {
            let handle = small_bytes();
            if let Some((last, _)) = protocol.handles.last() {
                kani::assume(last.as_slice() < handle.as_slice());
            }
            // The path only has to be told apart from no path
            protocol.handles.push((handle, b"/opened".to_vec()));
        }
    }
    protocol
}

/// The table invariants: within the limits, sorted, no key twice.
fn assert_tables_bounded(protocol: &Protocol) {
    assert!(protocol.pending.len() <= protocol.max_in_flight);
    assert!(protocol.handles.len() <= protocol.max_handles);
    assert!(
        protocol
            .pending
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0)
    );
    assert!(
        protocol
            .handles
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0)
    );
}

/// A request packet of up to `N` bytes adds at most one entry to the
/// pending table, never past its limit, never an id twice, and leaves the
/// handle table alone.
fn requests_keep_the_pending_table_within_its_limit<const N: usize>() {
    let mut protocol = any_protocol(plain_request, false);
    let before = protocol.pending.len();
    let max_in_flight = protocol.max_in_flight;
    let input = Bytes::<N>::any();
    let packet = input.get();
    let id = if packet.len() >= 5 {
        Some(be32(&packet[1..5]) as u32)
    } else {
        None
    };
    let known_id = protocol.pending.iter().any(|(known, _)| Some(*known) == id);

    let result = protocol.request(packet);

    assert_tables_bounded(&protocol);
    assert!(protocol.handles.is_empty());
    match result {
        Ok(()) if packet[0] == 1 => assert_eq!(protocol.pending.len(), before),
        Ok(()) => {
            assert!(!known_id);
            assert_eq!(protocol.pending.len(), before + 1);
            let id = id.unwrap();
            assert!(protocol.pending.iter().any(|(known, _)| *known == id));
        }
        Err(_) => assert_eq!(protocol.pending.len(), before), // The caller drops the parser
    }

    let refused = Err(Invalid(
        "duplicate SFTP request id or too many pending requests",
    ));
    // Type 99 is an unknown request: only its id is read
    let unknown = packet.len() == 5 && packet[0] == 99;
    kani::cover!(
        result.is_ok() && before + 1 == max_in_flight && max_in_flight == 2,
        "the pending table reaches its limit"
    );
    kani::cover!(
        result == refused && unknown && before == max_in_flight && max_in_flight > 0,
        "a full pending table refuses a request"
    );
    kani::cover!(
        result == refused && unknown && known_id && before < max_in_flight,
        "a duplicate request id is refused"
    );
    kani::cover!(result.is_ok() && packet[0] == 3, "an open request");
    kani::cover!(result.is_ok() && packet[0] == 18, "a rename request");
    kani::cover!(
        result.is_err() && !known_id && before < max_in_flight,
        "a malformed request"
    );
}

#[kani::proof]
#[kani::unwind(12)]
fn requests_9() {
    requests_keep_the_pending_table_within_its_limit::<9>();
}

#[kani::proof]
#[kani::unwind(14)]
fn requests_11() {
    requests_keep_the_pending_table_within_its_limit::<11>();
}

#[kani::proof]
#[kani::unwind(16)]
fn requests_13() {
    requests_keep_the_pending_table_within_its_limit::<13>();
}

/// A request on a handle, in a packet of up to `N` bytes, carries the path
/// the handle was opened with, or none for a handle never opened.
fn requests_on_a_handle_carry_its_path<const N: usize>() {
    let mut protocol = any_protocol(plain_request, true);
    let handles_before = protocol.handles.clone();
    let input = Bytes::<N>::any();
    let packet = input.get();

    let result = protocol.request(packet);

    assert_tables_bounded(&protocol);
    assert_eq!(protocol.handles, handles_before);
    let mut on_known_handle = false;
    if result.is_ok() && matches!(packet[0], 4..=6 | 8 | 10 | 12) {
        let id = be32(&packet[1..5]) as u32;
        let handle = &packet[9..9 + be32(&packet[5..9])];
        let request = &protocol
            .pending
            .iter()
            .find(|(known, _)| *known == id)
            .unwrap()
            .1;
        let opened_as = handles_before
            .iter()
            .find(|(known, _)| known.as_slice() == handle)
            .map(|(_, path)| path.as_slice());
        assert_eq!(request.path.as_deref(), opened_as);
        assert_eq!(request.handle.is_some(), packet[0] == 4);
        on_known_handle = opened_as.is_some();
    }
    kani::cover!(on_known_handle, "a request on a known handle");
    kani::cover!(
        result.is_ok() && packet[0] == 8 && !on_known_handle,
        "a request on an unknown handle"
    );
}

#[kani::proof]
#[kani::unwind(14)]
fn handle_requests_11() {
    requests_on_a_handle_carry_its_path::<11>();
}

/// A pending request with arbitrary fields: open, close or write, with or
/// without a path and a one-byte handle.
fn any_request() -> Box<Request> {
    let operation = match kani::any::<u8>() {
        0 => "open",
        1 => "close",
        _ => "write",
    };
    Box::new(Request {
        operation,
        path: if kani::any() {
            Some(b"/sent".to_vec())
        } else {
            None
        },
        second_path: None,
        handle: if kani::any() {
            Some(vec![kani::any()])
        } else {
            None
        },
        offset: None,
        bytes_requested: kani::any(),
        flags: None,
    })
}

/// A response packet of up to `N` bytes reports its request exactly once
/// and removes only that request; the handle table never passes its limit
/// and follows the handles opened and closed.
fn responses_keep_the_handle_table_within_its_limit<const N: usize>() {
    let mut protocol = any_protocol(any_request, true);
    let v3_before = protocol.v3;
    let max_handles = protocol.max_handles;
    let pending_before: Vec<_> = protocol
        .pending
        .iter()
        .map(|(id, request)| {
            (
                *id,
                request.operation,
                request.path.clone(),
                request.handle.clone(),
            )
        })
        .collect();
    let handles_before = protocol.handles.clone();
    let input = Bytes::<N>::any();
    let packet = input.get();
    let kind = packet.first().copied();
    let id = if packet.len() >= 5 {
        Some(be32(&packet[1..5]) as u32)
    } else {
        None
    };
    let matched = pending_before.iter().any(|entry| Some(entry.0) == id);

    let mut reports = 0;
    let mut reported = None;
    let result = protocol.response(packet, |request, status, transferred| {
        reports += 1;
        reported = Some((request, status, transferred));
    });

    assert_tables_bounded(&protocol);
    let mut closed = false;
    let mut recorded = false;
    match result {
        Ok(()) if kind == Some(2) => {
            assert!(protocol.v3);
            assert_eq!(reports, 0);
            assert_eq!(protocol.pending.len(), pending_before.len());
            assert_eq!(protocol.handles, handles_before);
        }
        Ok(()) => {
            assert!(v3_before && matched);
            assert_eq!(reports, 1);
            let id = id.unwrap();
            assert_eq!(protocol.pending.len() + 1, pending_before.len());
            assert!(protocol.pending.iter().all(|(known, _)| *known != id));
            let (request, status, transferred) = reported.unwrap();
            let original = pending_before.iter().find(|entry| entry.0 == id).unwrap();
            assert_eq!(request.operation, original.1);
            assert_eq!(request.path, original.2);
            assert_eq!(request.handle, original.3);
            match packet[0] {
                101 => {
                    assert_eq!(status as usize, be32(&packet[5..9]));
                    let write = status == 0 && request.operation == "write";
                    assert_eq!(
                        transferred,
                        if write { request.bytes_requested } else { None }
                    );
                    match &request.handle {
                        Some(handle) if status == 0 => {
                            assert!(protocol.handles.iter().all(|(known, _)| known != handle));
                            assert!(protocol.handles.len() + 1 >= handles_before.len());
                            closed = protocol.handles.len() < handles_before.len();
                        }
                        _ => assert_eq!(protocol.handles, handles_before),
                    }
                }
                102 => {
                    assert_eq!((status, transferred), (0, None));
                    let handle = &packet[9..9 + be32(&packet[5..9])];
                    match &request.path {
                        Some(path) => {
                            assert!(protocol.handles.iter().any(|(known, opened_as)| {
                                known.as_slice() == handle && opened_as == path
                            }));
                            recorded = true;
                        }
                        None => assert_eq!(protocol.handles, handles_before),
                    }
                }
                103 => {
                    assert_eq!(status, 0);
                    assert_eq!(transferred, Some(be32(&packet[5..9]) as u32));
                    assert_eq!(protocol.handles, handles_before);
                }
                other => {
                    assert!(matches!(other, 104 | 105 | 201));
                    assert_eq!((status, transferred), (0, None));
                    assert_eq!(protocol.handles, handles_before);
                }
            }
        }
        Err(_) => {
            // Nothing is reported; the caller drops the parser
            assert_eq!(reports, 0);
        }
    }

    kani::cover!(result.is_ok() && kind == Some(2), "the version response");
    kani::cover!(
        result == Err(Invalid("missing SFTP version response")) && matched,
        "a response before the version is rejected"
    );
    kani::cover!(
        result == Err(Invalid("unmatched SFTP response id")),
        "a response without a request is rejected"
    );
    kani::cover!(
        result == Err(Invalid("too many tracked SFTP handles")) && max_handles == 2,
        "a full handle table refuses a handle"
    );
    kani::cover!(
        recorded && handles_before.len() + 1 == max_handles,
        "the handle table reaches its limit"
    );
    kani::cover!(closed, "a successful close forgets its handle");
    kani::cover!(
        result.is_ok() && kind == Some(101) && reports == 1,
        "a status response"
    );
    kani::cover!(result.is_ok() && kind == Some(103), "a data response");
}

#[kani::proof]
#[kani::unwind(12)]
fn responses_9() {
    responses_keep_the_handle_table_within_its_limit::<9>();
}

#[kani::proof]
#[kani::unwind(13)]
fn responses_10() {
    responses_keep_the_handle_table_within_its_limit::<10>();
}

#[kani::proof]
#[kani::unwind(13)]
#[kani::solver(kissat)]
fn responses_10_kissat() {
    responses_keep_the_handle_table_within_its_limit::<10>();
}

/// A session with room for `bytes` buffered bytes per direction.
fn session_with_room(bytes: usize) -> Session {
    let mut session = Session::default();
    session.input.buffer = Vec::with_capacity(bytes);
    session.output.buffer = Vec::with_capacity(bytes);
    session.protocol.pending = Vec::with_capacity(4);
    session.protocol.handles = Vec::with_capacity(4);
    session
}

/// The parser as `SftpAudit::observe` drives it (`Session::observe`), with
/// the production limits: any `STEPS` chunks of up to `CHUNK` bytes, each
/// from the client or the target. A call fails exactly when the session
/// records the failure.
fn any_short_stream_in_both_directions<const STEPS: usize, const CHUNK: usize>() {
    let mut session = session_with_room(STEPS * CHUNK);
    let mut reports = 0;
    let mut rejected = false;
    let mut complete_before_last = 0;
    let mut split = false;
    let mut both_directions = [false, false];
    for _ in 0..STEPS {
        let from_client: bool = kani::any();
        let chunk = Bytes::<CHUNK>::any();
        let side = if from_client { &session.input } else { &session.output };
        let held = side.buffer.len();
        let result = session.observe(chunk.get(), from_client, |_, _, _| reports += 1);
        assert_eq!(session.failed, result.is_err());
        assert!(session.input.buffer.len() <= LENGTH_FIELD_SIZE + MAX_PACKET_SIZE);
        assert!(session.output.buffer.len() <= LENGTH_FIELD_SIZE + MAX_PACKET_SIZE);
        assert!(session.protocol.pending.len() <= MAX_IN_FLIGHT);
        assert!(session.protocol.handles.len() <= MAX_HANDLES);
        // A packet completed when fewer bytes are held than were added
        let side = if from_client { &session.input } else { &session.output };
        let completed = side.buffer.len() < held + chunk.len;
        if result.is_ok() && completed {
            both_directions[usize::from(!from_client)] = true;
            split |= held > 0;
            complete_before_last += 1;
        }
        if result.is_err() {
            rejected = true;
            break;
        }
    }

    kani::cover!(!rejected && both_directions == [true, true], "packets in both directions");
    kani::cover!(!rejected && session.protocol.pending.len() == 1, "a request awaits its response");
    kani::cover!(!rejected && split && session.protocol.pending.len() == 1, "a packet split across chunks");
    kani::cover!(rejected && complete_before_last == 0, "a rejected first chunk");
    kani::cover!(rejected && complete_before_last >= 1, "a rejected chunk after a packet");
}

#[kani::proof]
#[kani::unwind(11)]
fn stream_2x9() {
    any_short_stream_in_both_directions::<2, 9>();
}

#[kani::proof]
#[kani::unwind(8)]
fn stream_3x6() {
    any_short_stream_in_both_directions::<3, 6>();
}

/// After its first error the parser refuses every later call, from either
/// side, without reading or changing anything and without reporting.
fn an_error_stops_the_parser<const N: usize>() {
    let mut session = session_with_room(2 * N);
    let first_from_client: bool = kani::any();
    let first = Bytes::<N>::any();
    let mut reports = 0;
    let result = session.observe(first.get(), first_from_client, |_, _, _| reports += 1);
    kani::assume(result.is_err());
    assert!(session.failed);

    let input = session.input.buffer.clone();
    let output = session.output.buffer.clone();
    let pending: Vec<u32> = session.protocol.pending.iter().map(|(id, _)| *id).collect();
    let handles = session.protocol.handles.clone();
    let v3 = session.protocol.v3;
    let reports_before = reports;
    let from_client: bool = kani::any();
    let next = Bytes::<N>::any();
    let again = session.observe(next.get(), from_client, |_, _, _| reports += 1);

    assert_eq!(again, Err(Invalid("SFTP parser stopped after an earlier error")));
    assert!(session.failed);
    assert_eq!(session.input.buffer, input);
    assert_eq!(session.output.buffer, output);
    assert!(session.protocol.pending.iter().map(|(id, _)| *id).eq(pending));
    assert_eq!(session.protocol.handles, handles);
    assert_eq!(session.protocol.v3, v3);
    assert_eq!(reports, reports_before);

    let valid_next = next.get() == [0, 0, 0, 5, 1, 0, 0, 0, 3].get(..N.min(9)).unwrap_or(&[]);
    kani::cover!(first_from_client && from_client, "refused again from the client");
    kani::cover!(first_from_client && !from_client, "a client error stops the target side");
    kani::cover!(!first_from_client && from_client, "a target error stops the client side");
    kani::cover!(!input.is_empty() && from_client, "bytes held at the error stay as they were");
    kani::cover!(!first_from_client && first.get().len() > 4, "a rejected target packet");
    kani::cover!(valid_next, "a valid packet after the error is refused");
}

#[kani::proof]
#[kani::unwind(10)]
fn an_error_stops_the_parser_6() {
    an_error_stops_the_parser::<6>();
}

#[kani::proof]
#[kani::unwind(12)]
fn an_error_stops_the_parser_9() {
    an_error_stops_the_parser::<9>();
}

fn be64(bytes: &[u8]) -> u64 {
    let mut value = [0; 8];
    value.copy_from_slice(&bytes[..8]);
    u64::from_be_bytes(value)
}

/// Read, write and rename requests (their type fixed, the other up to
/// `N - 1` bytes arbitrary) record exactly the offset, the lengths and the
/// paths the packet carries; a read or write on a known handle records the
/// path it was opened with.
fn reads_writes_and_renames_record_their_fields<const N: usize>() {
    let mut protocol = Protocol::new(1, 1);
    protocol.pending = Vec::with_capacity(2);
    protocol.handles = Vec::with_capacity(2);
    if kani::any() {
        protocol.handles.push((vec![kani::any()], b"/opened".to_vec()));
    }
    let kind = match kani::any::<u8>() {
        0 => 5,
        1 => 6,
        _ => 18,
    };
    let rest = Bytes::<N>::any();
    kani::assume(rest.len < N);
    let mut bytes = [0; N];
    bytes[0] = kind;
    bytes[1..=rest.len].copy_from_slice(rest.get());
    let packet = &bytes[..=rest.len];

    let result = protocol.request(packet);

    let mut recorded = None;
    if result.is_ok() {
        let request = &protocol.pending[0].1;
        let first = be32(&packet[5..9]);
        let first_value = &packet[9..9 + first];
        let after = 9 + first;
        match kind {
            5 | 6 => {
                let opened_as = protocol
                    .handles
                    .iter()
                    .find(|(known, _)| known.as_slice() == first_value)
                    .map(|(_, path)| path.as_slice());
                assert_eq!(request.path.as_deref(), opened_as);
                assert_eq!(request.offset, Some(be64(&packet[after..])));
                let length = be32(&packet[after + 8..]) as u32;
                // A read records the length asked for; a write the length
                // of the data it carries, which the packet holds in full
                assert_eq!(request.bytes_requested, Some(length));
                if kind == 6 {
                    assert!(after + 12 + length as usize <= packet.len());
                }
                assert_eq!((request.second_path.as_ref(), request.flags), (None, None));
                recorded = Some(opened_as.is_some());
            }
            _ => {
                let second = be32(&packet[after..]);
                assert_eq!(request.path.as_deref(), Some(first_value));
                assert_eq!(
                    request.second_path.as_deref(),
                    Some(&packet[after + 4..after + 4 + second])
                );
                assert_eq!((request.offset, request.bytes_requested), (None, None));
                recorded = Some(first > 0 && second > 0);
            }
        }
        assert_eq!(request.operation, ["read", "write", "rename"][usize::from(kind - 5).min(2)]);
    }
    kani::cover!(kind == 5 && recorded == Some(true), "a read on a known handle");
    kani::cover!(kind == 6 && recorded == Some(true), "a write on a known handle");
    kani::cover!(
        kind == 6 && result.is_ok() && protocol.pending[0].1.bytes_requested > Some(0),
        "a write with data"
    );
    kani::cover!(kind == 18 && recorded == Some(true), "a rename of two non-empty paths");
    kani::cover!(kind == 6 && result.is_err(), "a write with less data than it says");
}

#[kani::proof]
#[kani::unwind(25)]
fn reads_writes_and_renames_23() {
    reads_writes_and_renames_record_their_fields::<23>();
}

#[kani::proof]
#[kani::unwind(28)]
fn reads_writes_and_renames_26() {
    reads_writes_and_renames_record_their_fields::<26>();
}
