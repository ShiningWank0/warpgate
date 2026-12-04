//! Named cases for the SFTP audit parser: each limit and one past it, the
//! fields recorded for reads, writes and renames, and the stop after the
//! first error, on the parser the audit uses (`parser::Session`).

use super::parser::rules::STOPPED;
use super::parser::{
    Invalid, LENGTH_FIELD_SIZE, MAX_HANDLE_SIZE, MAX_HANDLES, MAX_IN_FLIGHT, MAX_PACKET_SIZE,
    MAX_PATH_SIZE, Request, Session,
};

type Reported = (Request, u32, Option<u32>);

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    put_u32(out, u32::try_from(value.len()).unwrap());
    out.extend_from_slice(value);
}

/// A packet of type `kind` with request id `id` and then `body`.
fn packet(kind: u8, id: u32, body: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    put_u32(&mut out, u32::try_from(1 + 4 + body.len()).unwrap());
    out.push(kind);
    put_u32(&mut out, id);
    out.extend_from_slice(body);
    out
}

fn strings(values: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![];
    for value in values {
        put_string(&mut out, value);
    }
    out
}

fn status_packet(id: u32, code: u32) -> Vec<u8> {
    packet(101, id, &code.to_be_bytes())
}

/// A session past the version exchange.
fn started() -> Session {
    let mut session = Session::default();
    let init = [0, 0, 0, 5, 1, 0, 0, 0, 3];
    let version = [0, 0, 0, 5, 2, 0, 0, 0, 3];
    session.observe(&init, true, |_, _, _| panic!()).unwrap();
    session
        .observe(&version, false, |_, _, _| panic!())
        .unwrap();
    session
}

fn send(session: &mut Session, bytes: &[u8]) -> Result<(), Invalid> {
    session.observe(bytes, true, |_, _, _| panic!("a request reported"))
}

fn answer(session: &mut Session, bytes: &[u8]) -> Result<Vec<Reported>, Invalid> {
    let mut reported = vec![];
    session.observe(bytes, false, |request, status, transferred| {
        reported.push((request, status, transferred));
    })?;
    Ok(reported)
}

/// Opens `path` and returns the handle the target gave it.
fn open(session: &mut Session, id: u32, path: &[u8], handle: &[u8]) {
    let mut body = strings(&[path]);
    put_u32(&mut body, 3);
    send(session, &packet(3, id, &body)).unwrap();
    let reported = answer(session, &packet(102, id, &strings(&[handle]))).unwrap();
    assert_eq!(reported.len(), 1);
}

#[test]
fn reads_writes_and_renames_record_their_fields() {
    let mut session = started();
    open(&mut session, 1, b"/data/report.csv", b"h1");

    // A read of 4096 bytes at 1 MiB, answered with 3 bytes of data
    let mut read = strings(&[b"h1"]);
    read.extend_from_slice(&(1u64 << 20).to_be_bytes());
    put_u32(&mut read, 4096);
    send(&mut session, &packet(5, 2, &read)).unwrap();
    let reported = answer(&mut session, &packet(103, 2, &strings(&[b"abc"]))).unwrap();
    let [(request, status, transferred)] = reported.as_slice() else {
        panic!("one event expected");
    };
    assert_eq!(request.operation, "read");
    assert_eq!(request.path.as_deref(), Some(&b"/data/report.csv"[..]));
    assert_eq!(request.offset, Some(1 << 20));
    assert_eq!(request.bytes_requested, Some(4096));
    assert_eq!((*status, *transferred), (0, Some(3)));

    // A write of 5 bytes at offset 7: the bytes count once the target
    // confirms
    let mut write = strings(&[b"h1"]);
    write.extend_from_slice(&7u64.to_be_bytes());
    put_string(&mut write, b"12345");
    send(&mut session, &packet(6, 3, &write)).unwrap();
    let reported = answer(&mut session, &status_packet(3, 0)).unwrap();
    let [(request, status, transferred)] = reported.as_slice() else {
        panic!("one event expected");
    };
    assert_eq!(request.operation, "write");
    assert_eq!(request.path.as_deref(), Some(&b"/data/report.csv"[..]));
    assert_eq!(request.offset, Some(7));
    assert_eq!(request.bytes_requested, Some(5));
    assert_eq!((*status, *transferred), (0, Some(5)));

    // A failed write transfers nothing
    send(&mut session, &packet(6, 4, &write)).unwrap();
    let reported = answer(&mut session, &status_packet(4, 4)).unwrap();
    assert_eq!((reported[0].1, reported[0].2), (4, None));

    // A rename and the OpenSSH rename extension record both paths
    send(&mut session, &packet(18, 5, &strings(&[b"/a", b"/b"]))).unwrap();
    let reported = answer(&mut session, &status_packet(5, 0)).unwrap();
    assert_eq!(reported[0].0.operation, "rename");
    assert_eq!(reported[0].0.path.as_deref(), Some(&b"/a"[..]));
    assert_eq!(reported[0].0.second_path.as_deref(), Some(&b"/b"[..]));

    let extension = strings(&[b"posix-rename@openssh.com", b"/c", b"/d"]);
    send(&mut session, &packet(200, 6, &extension)).unwrap();
    let reported = answer(&mut session, &status_packet(6, 0)).unwrap();
    assert_eq!(reported[0].0.operation, "rename_or_link");
    assert_eq!(reported[0].0.path.as_deref(), Some(&b"/c"[..]));
    assert_eq!(reported[0].0.second_path.as_deref(), Some(&b"/d"[..]));

    // Closing the handle forgets its path
    send(&mut session, &packet(4, 7, &strings(&[b"h1"]))).unwrap();
    answer(&mut session, &status_packet(7, 0)).unwrap();
    send(&mut session, &packet(5, 8, &read)).unwrap();
    let reported = answer(&mut session, &status_packet(8, 1)).unwrap();
    assert_eq!(reported[0].0.path, None);
    assert_eq!(session.pending(), 0);
}

#[test]
fn the_pending_table_holds_its_limit_and_refuses_one_more() {
    let mut session = started();
    for id in 0..u32::try_from(MAX_IN_FLIGHT).unwrap() {
        send(&mut session, &packet(17, id, &strings(&[b"/"]))).unwrap();
    }
    assert_eq!(session.pending(), MAX_IN_FLIGHT);
    let refused = send(&mut session, &packet(17, 1 << 20, &strings(&[b"/"])));
    assert_eq!(
        refused,
        Err(Invalid(
            "duplicate SFTP request id or too many pending requests"
        ))
    );
}

#[test]
fn a_pending_id_is_refused_a_second_time() {
    let mut session = started();
    send(&mut session, &packet(17, 9, &strings(&[b"/"]))).unwrap();
    let refused = send(&mut session, &packet(17, 9, &strings(&[b"/x"])));
    assert_eq!(
        refused,
        Err(Invalid(
            "duplicate SFTP request id or too many pending requests"
        ))
    );
}

#[test]
fn the_handle_table_holds_its_limit_and_refuses_one_more() {
    let mut session = started();
    let limit = u32::try_from(MAX_HANDLES).unwrap();
    for id in 0..limit {
        open(&mut session, id, b"/f", &id.to_be_bytes());
    }
    let mut body = strings(&[b"/f"]);
    put_u32(&mut body, 3);
    send(&mut session, &packet(3, limit, &body)).unwrap();
    let refused = answer(&mut session, &packet(102, limit, &strings(&[b"one more"])));
    assert_eq!(
        refused.map(|reported| reported.len()),
        Err(Invalid("too many tracked SFTP handles"))
    );
}

#[test]
fn paths_and_handles_at_their_limit_pass_and_one_byte_more_is_refused() {
    let too_long: Result<(), Invalid> = Err(Invalid("invalid SFTP string size"));

    let mut session = started();
    let path = vec![b'p'; MAX_PATH_SIZE];
    send(&mut session, &packet(17, 1, &strings(&[&path]))).unwrap();
    let path = vec![b'p'; MAX_PATH_SIZE + 1];
    assert_eq!(
        send(&mut session, &packet(17, 2, &strings(&[&path]))),
        too_long
    );

    let mut session = started();
    let handle = vec![b'h'; MAX_HANDLE_SIZE];
    send(&mut session, &packet(4, 1, &strings(&[&handle]))).unwrap();
    let handle = vec![b'h'; MAX_HANDLE_SIZE + 1];
    assert_eq!(
        send(&mut session, &packet(4, 2, &strings(&[&handle]))),
        too_long
    );

    // The same limit holds for a handle the target sends
    let mut session = started();
    let mut body = strings(&[b"/f"]);
    put_u32(&mut body, 3);
    send(&mut session, &packet(3, 1, &body)).unwrap();
    send(&mut session, &packet(3, 2, &body)).unwrap();
    let handle = vec![b'h'; MAX_HANDLE_SIZE];
    answer(&mut session, &packet(102, 1, &strings(&[&handle]))).unwrap();
    let handle = vec![b'h'; MAX_HANDLE_SIZE + 1];
    assert_eq!(
        answer(&mut session, &packet(102, 2, &strings(&[&handle]))).map(|_| ()),
        too_long
    );
}

#[test]
fn a_packet_at_the_size_limit_passes_and_one_byte_more_is_refused() {
    // A write whose data fills the packet to exactly MAX_PACKET_SIZE
    let fixed = 1 + 4 + (4 + 2) + 8 + 4;
    let mut write = strings(&[b"h1"]);
    write.extend_from_slice(&0u64.to_be_bytes());
    put_string(&mut write, &vec![0; MAX_PACKET_SIZE - fixed]);
    let at_limit = packet(6, 1, &write);
    assert_eq!(at_limit.len(), LENGTH_FIELD_SIZE + MAX_PACKET_SIZE);

    let mut session = started();
    send(&mut session, &at_limit).unwrap();
    assert_eq!(session.pending(), 1);

    let mut over = at_limit[..LENGTH_FIELD_SIZE].to_vec();
    over[3] += 1;
    let mut session = started();
    assert_eq!(
        send(&mut session, &over),
        Err(Invalid("unsupported SFTP packet size"))
    );
}

#[test]
fn a_session_refuses_everything_after_its_first_error() {
    for from_client in [true, false] {
        let mut session = started();
        send(&mut session, &packet(17, 1, &strings(&[b"/"]))).unwrap();
        // The other side holds half a packet when the error comes
        let held_request = packet(17, 2, &strings(&[b"/"]));
        let held_response = status_packet(1, 0);
        let empty = [0, 0, 0, 0];
        let first = if from_client {
            answer(&mut session, &held_response[..6]).unwrap();
            send(&mut session, &empty)
        } else {
            send(&mut session, &held_request[..6]).unwrap();
            answer(&mut session, &empty).map(|_| ())
        };
        assert_eq!(first, Err(Invalid("unsupported SFTP packet size")));

        // The rest of the held packet and new valid ones are refused from
        // both sides, and nothing is reported
        if from_client {
            let rest = answer(&mut session, &held_response[6..]);
            assert_eq!(rest.map(|r| r.len()), Err(STOPPED));
        } else {
            assert_eq!(send(&mut session, &held_request[6..]), Err(STOPPED));
        }
        assert_eq!(
            answer(&mut session, &status_packet(1, 0)).map(|r| r.len()),
            Err(STOPPED)
        );
        assert_eq!(
            send(&mut session, &packet(17, 3, &strings(&[b"/"]))),
            Err(STOPPED)
        );
        assert_eq!(send(&mut session, &[]), Err(STOPPED));
        assert_eq!(session.pending(), 1);
    }
}
