//! Long random SFTP sessions for the audit parser, past the bounds of the
//! Kani harness (`security/kani/sftp_audit.rs`): full tables, strings and
//! packets at their real limits, thousands of packets split at random chunk
//! boundaries, and damaged streams.
//!
//! The length of a session is drawn from `[MIN_OPS, MAX_OPS]`, never from
//! zero: every session crosses the table limits (1024 entries) and packet
//! boundaries many times. Every test asserts how deep it got (packets
//! parsed, events reported), so a run that stops early fails.
//!
//! `SFTP_FUZZ_SEED` replaces the fixed seed and `SFTP_FUZZ_CASES` the number
//! of cases; the seed is printed, and a failing run shows it.

use std::collections::{HashMap, HashSet};
use std::io;

use super::parser::{
    LENGTH_FIELD_SIZE, MAX_HANDLE_SIZE, MAX_HANDLES, MAX_IN_FLIGHT, MAX_PACKET_SIZE, MAX_PATH_SIZE,
};
use super::{Frames, Protocol, Request, SftpAudit, parser};

// The parser before it moved to `sftp_parser.rs`, for the differential check
#[path = "sftp_audit_original.rs"]
mod original;

/// Each session has this many request/response pairs at least: more than
/// `MAX_IN_FLIGHT + MAX_HANDLES`.
const MIN_OPS: usize = 2500;
const MAX_OPS: usize = 5000;
const DEFAULT_SEED: u64 = 0x5f7a_2026_1204_0001;
const DEFAULT_CASES: u64 = 30;

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| {
            let value = value.trim();
            match value.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).ok(),
                None => value.parse().ok(),
            }
        })
        .unwrap_or(default)
}

/// SplitMix64: small, fast and reproducible from a seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// A value in `[low, high]`.
    fn range(&mut self, low: usize, high: usize) -> usize {
        low + self.below(high - low + 1)
    }

    fn percent(&mut self, chance: usize) -> bool {
        self.below(100) < chance
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// The audit event of one response.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Event {
    operation: &'static str,
    path: Option<String>,
    second_path: Option<String>,
    offset: Option<u64>,
    bytes_requested: Option<u32>,
    flags: Option<u32>,
    status: u32,
    transferred: Option<u32>,
}

impl Event {
    fn reported(request: Request, status: u32, transferred: Option<u32>) -> Self {
        Self {
            operation: request.operation,
            path: request.path,
            second_path: request.second_path,
            offset: request.offset,
            bytes_requested: request.bytes_requested,
            flags: request.flags,
            status,
            transferred,
        }
    }
}

/// Compares event lists, showing the first difference only.
#[track_caller]
fn assert_events(reported: &[Event], expected: &[Event], context: &str) {
    if let Some(at) =
        (0..reported.len().max(expected.len())).find(|at| reported.get(*at) != expected.get(*at))
    {
        panic!(
            "{context}: event {at} of {} reported, {} expected\nreported: {:?}\nexpected: {:?}",
            reported.len(),
            expected.len(),
            reported.get(at),
            expected.get(at)
        );
    }
}

/// How a path is shown, as the audit showed it before the parser moved to
/// its own file: UTF-8 as it is, anything else escaped.
fn shown(path: &[u8]) -> String {
    match std::str::from_utf8(path) {
        Ok(path) => path.to_owned(),
        Err(_) => path.escape_ascii().to_string(),
    }
}

/// The parser as `SftpAudit::observe` drives it, with counters and the
/// bounds checked after every chunk.
#[derive(Default)]
struct Observed {
    input: Frames,
    output: Frames,
    protocol: Protocol,
    /// The same chunks through `SftpAudit`'s own parser and through the
    /// parser as it was before it moved to `sftp_parser.rs`
    audit: SftpAudit,
    audit_events: Vec<Event>,
    original: original::Original,
    original_events: Vec<Event>,
    /// Events compared so far
    compared: usize,
    events: Vec<Event>,
    requests: usize,
    responses: usize,
    most_pending: usize,
    most_handles: usize,
}

impl Observed {
    fn feed(&mut self, from_client: bool, data: &[u8]) -> io::Result<()> {
        let protocol = &mut self.protocol;
        let (most_pending, most_handles) = (&mut self.most_pending, &mut self.most_handles);
        // The table sizes after every packet
        let mut measure = |protocol: &Protocol| {
            *most_pending = (*most_pending).max(protocol.0.pending.len());
            *most_handles = (*most_handles).max(protocol.0.handles.len());
        };
        let result = if from_client {
            let requests = &mut self.requests;
            self.input.feed(data, |packet| {
                *requests += 1;
                let result = protocol.request(packet);
                measure(protocol);
                result
            })
        } else {
            let (responses, events) = (&mut self.responses, &mut self.events);
            self.output.feed(data, |packet| {
                *responses += 1;
                let result = protocol.response(packet, |request, status, transferred| {
                    events.push(Event::reported(request, status, transferred));
                });
                measure(protocol);
                result
            })
        };

        // The same events, in the same order, and the same error at the
        // same chunk from all three
        let audit_events = &mut self.audit_events;
        let audit_result =
            self.audit
                .0
                .observe(data, from_client, |request, status, transferred| {
                    audit_events.push(Event::reported(request.into(), status, transferred));
                });
        let original_events = &mut self.original_events;
        let original_result =
            self.original.observe(data, from_client, |reported| {
                let (
                    operation,
                    path,
                    second_path,
                    offset,
                    bytes_requested,
                    flags,
                    status,
                    transferred,
                ) = reported;
                original_events.push(Event {
                    operation,
                    path,
                    second_path,
                    offset,
                    bytes_requested,
                    flags,
                    status,
                    transferred,
                });
            });
        let message = |result: &io::Result<()>| result.as_ref().err().map(ToString::to_string);
        assert_eq!(
            message(&result),
            audit_result
                .err()
                .map(|parser::Invalid(why)| why.to_owned())
        );
        assert_eq!(message(&result), message(&original_result));
        assert_eq!(self.events.len(), self.audit_events.len());
        assert_eq!(self.events.len(), self.original_events.len());
        let new = self.compared;
        assert_events(
            &self.audit_events[new..],
            &self.events[new..],
            "SftpAudit's parser",
        );
        assert_events(
            &self.original_events[new..],
            &self.events[new..],
            "the original parser",
        );
        self.compared = self.events.len();

        let parser = &self.protocol.0;
        assert!(self.input.0.buffer.len() <= LENGTH_FIELD_SIZE + MAX_PACKET_SIZE);
        assert!(self.output.0.buffer.len() <= LENGTH_FIELD_SIZE + MAX_PACKET_SIZE);
        assert!(parser.pending.len() <= MAX_IN_FLIGHT);
        assert!(parser.handles.len() <= MAX_HANDLES);
        result
    }
}

struct Packet {
    from_client: bool,
    bytes: Vec<u8>,
    /// The packet from the other direction that must be parsed before this
    /// one (its request, or what the client saw before sending it)
    after: Option<usize>,
    /// For a response, the request it answers
    answers: Option<usize>,
    event: Option<Event>,
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    put_u32(out, value.len() as u32);
    out.extend_from_slice(value);
}

/// A packet: its length, its type, then `body`.
fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(LENGTH_FIELD_SIZE + 1 + body.len());
    put_u32(&mut out, 1 + body.len() as u32);
    out.push(kind);
    out.extend_from_slice(body);
    out
}

struct Pending {
    id: u32,
    packet: usize,
    kind: u8,
    event: Event,
    /// The path as sent
    path: Option<Vec<u8>>,
    /// The handle a close request closes
    closes: Option<Vec<u8>>,
}

/// What a session covered, to show that the run went deep enough.
#[derive(Default)]
struct Reached {
    pending_at_limit: bool,
    handles_at_limit: bool,
    path_at_limit: bool,
    handle_at_limit: bool,
    request_at_packet_limit: bool,
    response_at_packet_limit: bool,
    escaped_path: bool,
    rename_extension: bool,
}

/// Generates a client and a target that follow the protocol, and the
/// events the audit must report for them.
struct Session<'r> {
    rng: &'r mut Rng,
    packets: Vec<Packet>,
    pending: Vec<Pending>,
    /// The model's handle table, kept apart from the parser's own
    handles: HashMap<Vec<u8>, Vec<u8>>,
    open: Vec<Vec<u8>>,
    closing: HashSet<Vec<u8>>,
    created_by: HashMap<Vec<u8>, usize>,
    server_packets: Vec<usize>,
    next_id: u32,
    issued_handles: u32,
    /// How many of the latest target packets a request may overtake
    lag: usize,
    large_packets: bool,
    reached: Reached,
}

impl<'r> Session<'r> {
    fn new(rng: &'r mut Rng) -> Self {
        let lag = rng.range(0, 8);
        let large_packets = rng.percent(50);
        let mut session = Self {
            rng,
            packets: vec![],
            pending: vec![],
            handles: HashMap::new(),
            open: vec![],
            closing: HashSet::new(),
            created_by: HashMap::new(),
            server_packets: vec![],
            next_id: 0,
            issued_handles: 0,
            lag,
            large_packets,
            reached: Reached::default(),
        };
        let mut init = vec![];
        put_u32(&mut init, 3);
        session.push(true, packet(1, &init), None, None, None);
        let mut version = vec![];
        put_u32(&mut version, 3);
        put_string(&mut version, b"posix-rename@openssh.com");
        put_string(&mut version, b"1");
        session.push(false, packet(2, &version), Some(0), None, None);
        session
    }

    fn push(
        &mut self,
        from_client: bool,
        bytes: Vec<u8>,
        after: Option<usize>,
        answers: Option<usize>,
        event: Option<Event>,
    ) -> usize {
        let index = self.packets.len();
        if !from_client {
            self.server_packets.push(index);
        }
        self.packets.push(Packet {
            from_client,
            bytes,
            after,
            answers,
            event,
        });
        index
    }

    /// The target packet a new request waits for: all but the latest `lag`.
    fn seen_by_client(&self, lag: usize) -> Option<usize> {
        let seen = self.server_packets.len().checked_sub(lag + 1)?;
        self.server_packets.get(seen).copied()
    }

    fn path(&mut self) -> Vec<u8> {
        let path = match self.rng.below(100) {
            0..=59 => {
                let len = self.rng.range(1, 40);
                let mut path = b"/".to_vec();
                path.extend(
                    (0..len)
                        .map(|_| b"abcdefghijklmnopqrstuvwxyz0123456789._-/"[self.rng.below(40)]),
                );
                path
            }
            60..=64 => vec![],
            65..=69 => vec![b'p'; MAX_PATH_SIZE],
            70..=74 => vec![b'q'; self.rng.range(MAX_PATH_SIZE - 64, MAX_PATH_SIZE)],
            75..=84 => {
                let len = self.rng.range(1, 32);
                self.rng.bytes(len)
            }
            _ => format!(
                "/home/\u{30d5}\u{30a1}\u{30a4}\u{30eb}{}",
                self.rng.below(1000)
            )
            .into_bytes(),
        };
        self.reached.path_at_limit |= path.len() == MAX_PATH_SIZE;
        self.reached.escaped_path |= std::str::from_utf8(&path).is_err();
        path
    }

    fn new_handle(&mut self) -> Vec<u8> {
        self.issued_handles += 1;
        // Unique: the first four bytes count, and start with 0
        let mut handle = self.issued_handles.to_be_bytes().to_vec();
        match self.rng.below(100) {
            0..=79 => {}
            80..=94 => {
                let extra = self.rng.range(1, 200);
                handle.extend(self.rng.bytes(extra));
            }
            _ => {
                let extra = MAX_HANDLE_SIZE - handle.len();
                handle.extend(self.rng.bytes(extra));
            }
        }
        self.reached.handle_at_limit |= handle.len() == MAX_HANDLE_SIZE;
        handle
    }

    /// An open handle that is not being closed, or one never issued.
    fn some_handle(&mut self) -> Vec<u8> {
        for _ in 0..4 {
            if self.open.is_empty() || self.rng.percent(10) {
                break;
            }
            let handle = &self.open[self.rng.below(self.open.len())];
            if !self.closing.contains(handle) {
                return handle.clone();
            }
        }
        // Issued handles start with 0
        let len = self.rng.range(1, 16);
        let mut handle = self.rng.bytes(len);
        handle[0] = 0xff;
        handle
    }

    fn attrs(&mut self, out: &mut Vec<u8>) {
        if self.rng.percent(50) {
            put_u32(out, 0);
        } else {
            put_u32(out, 4); // permissions
            put_u32(out, 0o644);
        }
    }

    /// Sends a request of `kind` (any kind when `None`), with `path` or
    /// `handle` when given.
    fn request(
        &mut self,
        kind: Option<u8>,
        path: Option<Vec<u8>>,
        handle: Option<Vec<u8>>,
    ) -> usize {
        const KINDS: [u8; 24] = [
            3, 3, 3, 4, 4, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 200,
        ];
        let kind = kind.unwrap_or_else(|| {
            if self.rng.percent(3) {
                [21, 50, 99, 150, 199][self.rng.below(5)]
            } else {
                KINDS[self.rng.below(KINDS.len())]
            }
        });
        let id = if self.rng.percent(5) {
            // Any id not pending
            loop {
                let id = self.rng.next() as u32;
                if self.pending.iter().all(|pending| pending.id != id)
                    && (1 << 31..0xffff_fff0).contains(&id)
                {
                    break id;
                }
            }
        } else {
            self.next_id += 1;
            self.next_id
        };
        let mut after = self.seen_by_client(self.lag);
        let mut body = vec![];
        put_u32(&mut body, id);
        let mut event = Event {
            operation: "unknown",
            path: None,
            second_path: None,
            offset: None,
            bytes_requested: None,
            flags: None,
            status: 0,
            transferred: None,
        };
        let mut closes = None;
        let mut path_sent = None;
        match kind {
            4..=6 | 8 | 10 | 12 => {
                let handle = match handle {
                    Some(handle) => handle,
                    None => self.some_handle(),
                };
                put_string(&mut body, &handle);
                event.path = self.handles.get(&handle).map(|path| shown(path));
                if let Some(created) = self.created_by.get(&handle) {
                    after = after.max(Some(*created));
                }
                match kind {
                    4 => {
                        closes = Some(handle.clone());
                        self.closing.insert(handle.clone());
                    }
                    5 => {
                        let offset = self.rng.next();
                        let len = self.rng.range(1, 1 << 16) as u32;
                        body.extend_from_slice(&offset.to_be_bytes());
                        put_u32(&mut body, len);
                        (event.offset, event.bytes_requested) = (Some(offset), Some(len));
                    }
                    6 => {
                        let offset = self.rng.next();
                        body.extend_from_slice(&offset.to_be_bytes());
                        let len = if self.large_packets && self.rng.percent(1) {
                            // The packet is exactly MAX_PACKET_SIZE
                            self.reached.request_at_packet_limit = true;
                            MAX_PACKET_SIZE - (1 + body.len() + LENGTH_FIELD_SIZE)
                        } else {
                            self.rng.range(0, 300)
                        };
                        put_string(&mut body, &self.rng.bytes(len));
                        (event.offset, event.bytes_requested) = (Some(offset), Some(len as u32));
                    }
                    10 => self.attrs(&mut body),
                    _ => {}
                }
            }
            3 | 7 | 9 | 11 | 13..=20 => {
                let first = match &path {
                    Some(path) => path.clone(),
                    None => self.path(),
                };
                put_string(&mut body, &first);
                event.path = Some(shown(&first));
                if matches!(kind, 18 | 20) {
                    let second = self.path();
                    put_string(&mut body, &second);
                    event.second_path = Some(shown(&second));
                }
                if kind == 3 {
                    let flags = self.rng.range(1, 0x3f) as u32;
                    put_u32(&mut body, flags);
                    event.flags = Some(flags);
                }
                if matches!(kind, 3 | 9 | 14) {
                    self.attrs(&mut body);
                }
                path_sent = Some(first);
            }
            200 => match self.rng.below(4) {
                0 | 1 => {
                    let name: &[u8] = if self.rng.percent(50) {
                        b"posix-rename@openssh.com"
                    } else {
                        b"hardlink@openssh.com"
                    };
                    put_string(&mut body, name);
                    let (first, second) = (self.path(), self.path());
                    put_string(&mut body, &first);
                    put_string(&mut body, &second);
                    event.path = Some(shown(&first));
                    event.second_path = Some(shown(&second));
                    self.reached.rename_extension = true;
                }
                2 => {
                    put_string(&mut body, b"statvfs@openssh.com");
                    let path = self.path();
                    put_string(&mut body, &path);
                }
                _ => {
                    let len = self.rng.range(0, 40);
                    put_string(&mut body, &self.rng.bytes(len));
                    let len = self.rng.range(0, 40);
                    body.extend(self.rng.bytes(len));
                }
            },
            _ => {
                let len = self.rng.range(0, 24);
                body.extend(self.rng.bytes(len));
            }
        }
        event.operation = match kind {
            3 => "open",
            4 => "close",
            5 => "read",
            6 => "write",
            7 => "lstat",
            8 => "fstat",
            9 => "setstat",
            10 => "fsetstat",
            11 => "opendir",
            12 => "readdir",
            13 => "remove",
            14 => "mkdir",
            15 => "rmdir",
            16 => "realpath",
            17 => "stat",
            18 => "rename",
            19 => "readlink",
            20 => "symlink",
            200 if event.path.is_some() => "rename_or_link",
            200 => "extension",
            _ => "unknown",
        };
        let index = self.push(true, packet(kind, &body), after, None, None);
        self.pending.push(Pending {
            id,
            packet: index,
            kind,
            event,
            path: path_sent,
            closes,
        });
        index
    }

    fn status_body(&mut self, id: u32, status: u32) -> Vec<u8> {
        let mut body = vec![];
        put_u32(&mut body, id);
        put_u32(&mut body, status);
        put_string(&mut body, b"message");
        put_string(&mut body, b"");
        body
    }

    /// Answers the pending request at `index`. `strict` makes the response
    /// wait for every client packet sent so far.
    fn respond(&mut self, index: usize, strict: bool, handle: Option<Vec<u8>>) -> usize {
        let Pending {
            id,
            packet: request,
            kind,
            mut event,
            path,
            closes,
        } = self.pending.swap_remove(index);
        let after = if strict {
            self.packets.iter().rposition(|packet| packet.from_client)
        } else {
            Some(request)
        };
        let failed = self.rng.percent(10);
        let (kind_out, body) = match kind {
            3 | 11 if handle.is_some() || (!failed && self.handles.len() < MAX_HANDLES) => {
                let handle = match handle {
                    Some(handle) => handle,
                    None => self.new_handle(),
                };
                let mut body = vec![];
                put_u32(&mut body, id);
                put_string(&mut body, &handle);
                if let Some(path) = path {
                    self.handles.insert(handle.clone(), path);
                    self.open.push(handle.clone());
                    self.created_by.insert(handle, self.packets.len());
                }
                (102, body)
            }
            5 if !failed => {
                let len = if self.large_packets && self.rng.percent(2) {
                    self.reached.response_at_packet_limit = true;
                    MAX_PACKET_SIZE - 9
                } else {
                    self.rng.range(0, 400)
                };
                let mut body = vec![];
                put_u32(&mut body, id);
                put_string(&mut body, &self.rng.bytes(len));
                event.transferred = Some(len as u32);
                (103, body)
            }
            7 | 8 | 17 if !failed => {
                let mut body = vec![];
                put_u32(&mut body, id);
                self.attrs(&mut body);
                (105, body)
            }
            12 | 16 | 19 if !failed => {
                let mut body = vec![];
                put_u32(&mut body, id);
                put_u32(&mut body, 1);
                put_string(&mut body, b"name");
                put_string(&mut body, b"-rw-r--r-- 1 u g 0 Jan 1 name");
                put_u32(&mut body, 0);
                (104, body)
            }
            200 if !failed && self.rng.percent(50) => {
                let mut body = vec![];
                put_u32(&mut body, id);
                let len = self.rng.range(0, 64);
                body.extend(self.rng.bytes(len));
                (201, body)
            }
            _ => {
                let status = if failed {
                    self.rng.range(1, 8) as u32
                } else {
                    0
                };
                event.status = status;
                if status == 0 && kind == 6 {
                    event.transferred = event.bytes_requested;
                }
                if let Some(handle) = &closes {
                    self.closing.remove(handle);
                    if status == 0 && self.handles.remove(handle).is_some() {
                        self.created_by.remove(handle);
                        if let Some(position) = self.open.iter().position(|open| open == handle) {
                            self.open.swap_remove(position);
                        }
                    }
                }
                (101, self.status_body(id, status))
            }
        };
        self.push(
            false,
            packet(kind_out, &body),
            after,
            Some(request),
            Some(event),
        )
    }

    fn answer_some(&mut self) {
        let index = self.rng.below(self.pending.len());
        self.respond(index, false, None);
    }

    /// A complete session of `ops` requests, all answered. Some sessions
    /// fill the pending table or the handle table to their limits.
    fn run(&mut self, ops: usize, fill_pending: bool, fill_handles: bool) {
        let mut fill_pending_at = fill_pending.then(|| self.rng.range(0, ops - MAX_IN_FLIGHT - 1));
        let mut fill_handles_at =
            fill_handles.then(|| self.rng.range(0, ops - 2 * MAX_HANDLES - 1));
        let mut window = self.rng.range(1, 64);
        let mut sent = 0;
        while sent < ops || !self.pending.is_empty() {
            if fill_pending_at.is_some_and(|at| sent >= at) {
                fill_pending_at = None;
                sent += self.fill_pending();
                continue;
            }
            if fill_handles_at.is_some_and(|at| sent >= at) {
                fill_handles_at = None;
                sent += self.fill_handles();
                continue;
            }
            if self.rng.percent(1) {
                window = self.rng.range(1, 64);
            }
            if sent < ops
                && (self.pending.is_empty()
                    || (self.pending.len() < window && self.rng.percent(55)))
            {
                self.request(None, None, None);
                sent += 1;
            } else {
                self.answer_some();
            }
        }
    }

    /// Sends requests until exactly `MAX_IN_FLIGHT` await a response, then
    /// answers them. The client sees every response before each request,
    /// so the parser holds exactly `MAX_IN_FLIGHT` too.
    fn fill_pending(&mut self) -> usize {
        let lag = std::mem::replace(&mut self.lag, 0);
        let mut sent = 0;
        while self.pending.len() < MAX_IN_FLIGHT {
            let kind = [7, 13, 16, 17][self.rng.below(4)];
            self.request(Some(kind), None, None);
            sent += 1;
        }
        self.reached.pending_at_limit = true;
        let first = self.rng.below(self.pending.len());
        self.respond(first, true, None);
        let keep = self.rng.below(32);
        while self.pending.len() > keep {
            self.answer_some();
        }
        self.lag = lag;
        sent
    }

    /// Opens files until exactly `MAX_HANDLES` handles are open, then closes
    /// most of them.
    fn fill_handles(&mut self) -> usize {
        while !self.pending.is_empty() {
            self.answer_some();
        }
        let mut sent = 0;
        while self.handles.len() < MAX_HANDLES {
            self.request(Some(3), None, None);
            let handle = self.new_handle();
            self.respond(self.pending.len() - 1, false, Some(handle));
            sent += 1;
        }
        self.reached.handles_at_limit = true;
        while self.handles.len() > MAX_HANDLES / 4 {
            let handle = self.open[self.rng.below(self.open.len())].clone();
            self.request(Some(4), None, Some(handle));
            self.respond(self.pending.len() - 1, false, None);
            sent += 1;
        }
        sent
    }
}

/// Both directions of a session as byte streams, fed in random chunks.
/// A packet's last byte is never fed before the packet it waits for has
/// been fed in full, so the parser sees the packets in an order the client
/// and the target could have produced.
struct Streams {
    bytes: [Vec<u8>; 2],
    /// Per direction: each packet's end offset, and the largest offset of
    /// the other direction that it or an earlier packet waits for
    ends: [Vec<usize>; 2],
    waits: [Vec<usize>; 2],
    /// Per direction: the generation index of each packet
    indices: [Vec<usize>; 2],
    fed: [usize; 2],
    /// Chunks that ended inside a packet
    splits: usize,
}

impl Streams {
    fn new(packets: &[Packet]) -> Self {
        let mut streams = Self {
            bytes: [vec![], vec![]],
            ends: [vec![], vec![]],
            waits: [vec![], vec![]],
            indices: [vec![], vec![]],
            fed: [0, 0],
            splits: 0,
        };
        let mut ends = vec![0; packets.len()];
        for (index, packet) in packets.iter().enumerate() {
            let side = usize::from(!packet.from_client);
            streams.bytes[side].extend_from_slice(&packet.bytes);
            ends[index] = streams.bytes[side].len();
            let waits = packet.after.map_or(0, |after| {
                assert_ne!(packets[after].from_client, packet.from_client);
                ends[after]
            });
            let waits = waits.max(streams.waits[side].last().copied().unwrap_or(0));
            streams.ends[side].push(ends[index]);
            streams.waits[side].push(waits);
            streams.indices[side].push(index);
        }
        streams
    }

    /// How far `side` may be fed, and no further than `stop`.
    fn limit(&self, side: usize, stop: usize) -> usize {
        let other = self.fed[1 - side];
        // Every packet fed in full waited for no more than `other`
        let blocked = self.waits[side].partition_point(|waits| *waits <= other);
        self.ends[side]
            .get(blocked)
            .map_or(usize::MAX, |end| end - 1)
            .min(stop)
            .min(self.bytes[side].len())
    }

    fn chunk_len(rng: &mut Rng) -> usize {
        match rng.below(1000) {
            0..=499 => rng.range(1, 16),
            500..=849 => rng.range(1, 256),
            850..=997 => rng.range(1, 8192),
            _ => rng.range(1, 1 << 20),
        }
    }

    /// Feeds until both sides reach `stop` or cannot move. Returns the first
    /// error with the side and byte range of the chunk that caused it.
    fn feed(
        &mut self,
        rng: &mut Rng,
        parser: &mut Observed,
        stop: [usize; 2],
    ) -> Option<(usize, usize, usize)> {
        loop {
            let movable = [0, 1].map(|side| self.limit(side, stop[side]) > self.fed[side]);
            let side = match movable {
                [false, false] => return None,
                [true, true] => rng.below(2),
                [client, _] => usize::from(!client),
            };
            let start = self.fed[side];
            let end = (start + Self::chunk_len(rng)).min(self.limit(side, stop[side]));
            if self.ends[side].binary_search(&end).is_err() {
                self.splits += 1;
            }
            self.fed[side] = end;
            if parser
                .feed(side == 0, &self.bytes[side][start..end])
                .is_err()
            {
                return Some((side, start, end));
            }
        }
    }

    /// The events of the target packets fed in full so far, in order.
    fn expected_events(&self, packets: &[Packet]) -> Vec<Event> {
        let complete = self.ends[1].partition_point(|end| *end <= self.fed[1]);
        self.indices[1][..complete]
            .iter()
            .filter_map(|index| packets[*index].event.clone())
            .collect()
    }

    /// Where `packet` starts in its direction.
    fn start_of(&self, packets: &[Packet], packet: usize) -> usize {
        let side = usize::from(!packets[packet].from_client);
        let position = self.indices[side].binary_search(&packet).unwrap();
        self.ends[side][position] - packets[packet].bytes.len()
    }
}

fn cases() -> (u64, u64) {
    let seed = setting("SFTP_FUZZ_SEED", DEFAULT_SEED);
    let cases = setting("SFTP_FUZZ_CASES", DEFAULT_CASES);
    eprintln!("SFTP_FUZZ_SEED={seed:#x} SFTP_FUZZ_CASES={cases}");
    (seed, cases)
}

fn case_rng(seed: u64, test: u64, case: u64) -> Rng {
    let mut rng = Rng(seed ^ test.wrapping_mul(0xa076_1d64_78bd_642f));
    for _ in 0..=case {
        rng.next();
    }
    Rng(rng.next() ^ case)
}

/// Sessions that follow the protocol are reported in full: every packet
/// parsed, every response reported with the request's fields, through full
/// tables and packets of exactly `MAX_PACKET_SIZE`.
#[test]
fn long_valid_sessions_are_reported_in_full() {
    let (seed, cases) = cases();
    let mut all = Reached::default();
    let (mut packets_parsed, mut events_reported, mut splits) = (0, 0, 0);
    for case in 0..cases {
        let mut rng = case_rng(seed, 1, case);
        let ops = rng.range(MIN_OPS, MAX_OPS);
        let mut session = Session::new(&mut rng);
        // Every third case fills one of the tables, the others at random
        session.large_packets |= case % 3 == 2;
        let fill_pending = case % 3 == 0 || session.rng.percent(20);
        let fill_handles = case % 3 == 1 || session.rng.percent(20);
        session.run(ops, fill_pending, fill_handles);
        let Session {
            packets, reached, ..
        } = session;

        let mut streams = Streams::new(&packets);
        let mut parser = Observed::default();
        let error = streams.feed(&mut rng, &mut parser, [usize::MAX, usize::MAX]);
        assert_eq!(error, None, "case {case}");
        assert_eq!(
            streams.fed,
            [streams.bytes[0].len(), streams.bytes[1].len()],
            "case {case}"
        );

        let client = packets.iter().filter(|packet| packet.from_client).count();
        assert_eq!(
            parser.requests, client,
            "case {case}: client packets parsed"
        );
        assert_eq!(
            parser.responses,
            packets.len() - client,
            "case {case}: target packets parsed"
        );
        assert!(
            parser.events.len() >= MIN_OPS,
            "case {case}: only {} events",
            parser.events.len()
        );
        assert_events(
            &parser.events,
            &streams.expected_events(&packets),
            &format!("case {case}"),
        );
        assert!(
            streams.splits >= 100,
            "case {case}: only {} packets split",
            streams.splits
        );
        if reached.pending_at_limit {
            assert_eq!(parser.most_pending, MAX_IN_FLIGHT, "case {case}");
        }
        if reached.handles_at_limit {
            assert_eq!(parser.most_handles, MAX_HANDLES, "case {case}");
        }
        assert_eq!(parser.protocol.0.pending.len(), 0, "case {case}");

        all.pending_at_limit |= parser.most_pending == MAX_IN_FLIGHT;
        all.handles_at_limit |= parser.most_handles == MAX_HANDLES;
        all.path_at_limit |= reached.path_at_limit;
        all.handle_at_limit |= reached.handle_at_limit;
        all.request_at_packet_limit |= reached.request_at_packet_limit;
        all.response_at_packet_limit |= reached.response_at_packet_limit;
        all.escaped_path |= reached.escaped_path;
        all.rename_extension |= reached.rename_extension;
        packets_parsed += parser.requests + parser.responses;
        events_reported += parser.events.len();
        splits += streams.splits;
    }
    eprintln!(
        "{cases} sessions: {packets_parsed} packets, {events_reported} events, {splits} split chunks"
    );
    assert!(
        all.pending_at_limit,
        "no session held MAX_IN_FLIGHT requests"
    );
    assert!(all.handles_at_limit, "no session held MAX_HANDLES handles");
    assert!(all.path_at_limit, "no path of MAX_PATH_SIZE");
    assert!(all.handle_at_limit, "no handle of MAX_HANDLE_SIZE");
    assert!(all.request_at_packet_limit, "no request of MAX_PACKET_SIZE");
    assert!(
        all.response_at_packet_limit,
        "no response of MAX_PACKET_SIZE"
    );
    assert!(all.escaped_path, "no path that is not UTF-8");
    assert!(all.rename_extension, "no rename extension");
}

#[derive(Clone, Copy, Debug)]
enum Limit {
    InFlight,
    Handles,
    PathSize,
    HandleInRequest,
    HandleInResponse,
    PacketSize,
}

/// A complete session, then one step past a limit: the parser rejects
/// exactly the packet that crosses it, after reporting everything before.
#[test]
fn going_past_a_limit_is_rejected_where_it_happens() {
    let (seed, cases) = cases();
    let limits = [
        Limit::InFlight,
        Limit::Handles,
        Limit::PathSize,
        Limit::HandleInRequest,
        Limit::HandleInResponse,
        Limit::PacketSize,
    ];
    let mut events_reported = 0;
    for case in 0..cases.max(limits.len() as u64) {
        let mut rng = case_rng(seed, 2, case);
        let limit = limits[case as usize % limits.len()];
        let ops = rng.range(MIN_OPS, MAX_OPS);
        let mut session = Session::new(&mut rng);
        session.run(ops, false, false);
        session.lag = 0;
        // The packet that crosses the limit, and the byte that makes the
        // parser reject it: the length field or the packet's last byte
        let (crossing, at_length) = match limit {
            Limit::InFlight => {
                while session.pending.len() < MAX_IN_FLIGHT {
                    session.request(Some(17), None, None);
                }
                (session.request(Some(17), None, None), false)
            }
            Limit::Handles => {
                while session.handles.len() < MAX_HANDLES {
                    session.request(Some(3), None, None);
                    let handle = session.new_handle();
                    session.respond(session.pending.len() - 1, false, Some(handle));
                }
                session.request(Some(3), None, None);
                let handle = session.new_handle();
                (
                    session.respond(session.pending.len() - 1, true, Some(handle)),
                    false,
                )
            }
            Limit::PathSize => (
                session.request(Some(17), Some(vec![b'x'; MAX_PATH_SIZE + 1]), None),
                false,
            ),
            Limit::HandleInRequest => {
                let mut body = vec![];
                put_u32(&mut body, u32::MAX);
                put_string(&mut body, &vec![0; MAX_HANDLE_SIZE + 1]);
                let after = session.seen_by_client(0);
                (
                    session.push(true, packet(8, &body), after, None, None),
                    false,
                )
            }
            Limit::HandleInResponse => {
                session.request(Some(3), None, None);
                let handle = vec![0; MAX_HANDLE_SIZE + 1];
                (
                    session.respond(session.pending.len() - 1, true, Some(handle)),
                    false,
                )
            }
            Limit::PacketSize => {
                let mut body = vec![];
                put_u32(&mut body, u32::MAX);
                put_string(&mut body, b"h");
                body.extend_from_slice(&0u64.to_be_bytes());
                // One byte more than MAX_PACKET_SIZE
                let len = MAX_PACKET_SIZE - (1 + body.len() + LENGTH_FIELD_SIZE) + 1;
                put_string(&mut body, &vec![0; len]);
                let after = session.seen_by_client(0);
                (
                    session.push(true, packet(6, &body), after, None, None),
                    true,
                )
            }
        };
        let mut packets = std::mem::take(&mut session.packets);
        assert_eq!(
            packets.len() - 1,
            crossing,
            "case {case}: the crossing packet is the last one"
        );
        // A rejected packet reports nothing
        packets[crossing].event = None;

        let mut streams = Streams::new(&packets);
        let side = usize::from(!packets[crossing].from_client);
        let start = streams.start_of(&packets, crossing);
        let trigger = if at_length {
            start + LENGTH_FIELD_SIZE
        } else {
            streams.bytes[side].len()
        };
        let mut parser = Observed::default();
        // Everything before the crossing packet. When its last byte is the
        // trigger, up to 8 bytes of the packet before it go with its chunks.
        let mut stop = [usize::MAX, usize::MAX];
        stop[side] = start - if at_length { 0 } else { rng.below(8) };
        assert_eq!(
            streams.feed(&mut rng, &mut parser, stop),
            None,
            "case {case}: {limit:?} early"
        );
        let error = streams.feed(&mut rng, &mut parser, [usize::MAX, usize::MAX]);
        let (error_side, from, to) =
            error.unwrap_or_else(|| panic!("case {case}: {limit:?} was accepted"));
        assert_eq!(error_side, side, "case {case}: {limit:?}");
        assert!(
            from < trigger && trigger <= to,
            "case {case}: {limit:?} rejected at {from}..{to}, not {trigger}"
        );
        assert_events(
            &parser.events,
            &streams.expected_events(&packets),
            &format!("case {case}: {limit:?}"),
        );
        assert!(
            parser.events.len() >= ops,
            "case {case}: {limit:?}: only {} events",
            parser.events.len()
        );
        events_reported += parser.events.len();
    }
    eprintln!("{events_reported} events before the limits");
}

#[derive(Clone, Copy, Debug)]
enum Damage {
    FlipBytes,
    Truncate,
    WrongLength,
    Garbage,
    DuplicateId,
    UnknownResponseId,
    OversizedLength,
}

impl Damage {
    /// Whether the parser must reject the damaged packet itself
    const fn always_rejected(self) -> bool {
        matches!(
            self,
            Self::DuplicateId | Self::UnknownResponseId | Self::OversizedLength
        )
    }
}

/// A session damaged at one packet in its last 40 %: everything before the
/// damage is reported exactly as for the intact session, nothing panics,
/// the bounds hold after every chunk, and feeding stops at the first error
/// as `ChannelAudit` does.
#[test]
fn damaged_sessions_are_handled_up_to_the_damage() {
    let (seed, cases) = cases();
    let damages = [
        Damage::FlipBytes,
        Damage::Truncate,
        Damage::WrongLength,
        Damage::Garbage,
        Damage::DuplicateId,
        Damage::UnknownResponseId,
        Damage::OversizedLength,
    ];
    let (mut rejected, mut events_reported) = (0, 0);
    let total = cases.max(damages.len() as u64) * 2;
    for case in 0..total {
        let mut rng = case_rng(seed, 3, case);
        let damage = damages[case as usize % damages.len()];
        let ops = rng.range(MIN_OPS, MAX_OPS);
        let mut session = Session::new(&mut rng);
        let fill_pending = session.rng.percent(30);
        let fill_handles = session.rng.percent(30);
        session.run(ops, fill_pending, fill_handles);
        let mut packets = std::mem::take(&mut session.packets);

        // The damaged packet: in the last 40 %, of the kind the damage needs
        let mut target = rng.range(packets.len() * 3 / 5, packets.len() - 1);
        loop {
            let packet = &packets[target];
            let fits = match damage {
                Damage::DuplicateId => packet.from_client && packet.answers.is_none() && target > 0,
                Damage::UnknownResponseId => !packet.from_client,
                _ => true,
            };
            if fits {
                break;
            }
            target -= 1;
        }
        let bytes = &mut packets[target].bytes;
        match damage {
            Damage::FlipBytes => {
                for _ in 0..rng.range(1, 3) {
                    let at = rng.below(bytes.len());
                    bytes[at] ^= 1 << rng.below(8);
                }
            }
            Damage::Truncate => {
                let keep = rng.range(1, bytes.len() - 1);
                bytes.truncate(keep);
            }
            Damage::WrongLength => {
                let size = u32::from_be_bytes(bytes[..4].try_into().unwrap());
                let delta = rng.range(1, 16) as u32;
                let size = if rng.percent(50) {
                    size.wrapping_add(delta)
                } else {
                    size.saturating_sub(delta)
                };
                bytes[..4].copy_from_slice(&size.to_be_bytes());
            }
            Damage::Garbage => {
                let len = rng.range(1, 64);
                let garbage = rng.bytes(len);
                bytes.splice(0..0, garbage);
            }
            Damage::DuplicateId => {
                // The same request again, while the first awaits its response
                let copy = bytes.clone();
                bytes.extend(copy);
            }
            Damage::UnknownResponseId => {
                bytes[5..9].copy_from_slice(&0xffff_fff0_u32.to_be_bytes())
            }
            Damage::OversizedLength => {
                bytes[..4].copy_from_slice(&(MAX_PACKET_SIZE as u32 + 1).to_be_bytes())
            }
        }

        let mut streams = Streams::new(&packets);
        let side = usize::from(!packets[target].from_client);
        let start = streams.start_of(&packets, target);
        // Everything before the damaged packet in generation order, but up
        // to 8 bytes of the packet before it, which go with its chunks
        let mut before = [0, 0];
        for packet in &packets[..target] {
            before[usize::from(!packet.from_client)] += packet.bytes.len();
        }
        assert_eq!(before[side], start);
        let mut stop = before;
        stop[side] -= rng.below(8).min(start);
        let mut parser = Observed::default();
        assert_eq!(
            streams.feed(&mut rng, &mut parser, stop),
            None,
            "case {case}: {damage:?} before the damage"
        );
        assert_events(
            &parser.events,
            &streams.expected_events(&packets),
            &format!("case {case}: {damage:?}"),
        );
        assert!(
            parser.events.len() >= MIN_OPS / 5,
            "case {case}: {damage:?}: only {} events before the damage",
            parser.events.len()
        );
        events_reported += parser.events.len();

        // The damaged packet (with the rest of the packets before it), then
        // everything else, until the first error
        let mut through = before;
        through[side] = start + packets[target].bytes.len();
        let error = streams.feed(&mut rng, &mut parser, through).or_else(|| {
            assert!(
                !damage.always_rejected(),
                "case {case}: {damage:?} was accepted"
            );
            streams.feed(&mut rng, &mut parser, [usize::MAX, usize::MAX])
        });
        if error.is_some() {
            rejected += 1;
        }
    }
    eprintln!(
        "{total} damaged sessions, {rejected} rejected, {events_reported} events before the damage"
    );
    assert!(
        rejected >= total as usize / 2,
        "only {rejected} of {total} damaged sessions were rejected"
    );
}
