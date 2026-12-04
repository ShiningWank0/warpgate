//! Framing and request/response matching for the SFTP audit
//! (`sftp_audit.rs`). The bytes come from the client and the target, so
//! they are untrusted: they are only measured and copied, and every table
//! has a fixed limit. This file uses only `std` so that the Kani harness
//! `security/kani/sftp_audit.rs` compiles it unchanged.
//!
//! Every length, limit and table-size decision is made by a function in
//! `sftp_rules.rs`. The lints below keep anything that can panic out of
//! this file: bytes are read only through checked accessors, and integers
//! are never added, subtracted or cast here.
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

#[path = "sftp_rules.rs"]
pub mod rules;

use rules::{
    Gate, REQUEST_REFUSED, admit_handle, admit_request, bytes_to_take, data_length, frame_length,
    string_size,
};
pub use rules::{
    Invalid, LENGTH_FIELD_SIZE, MAX_HANDLE_SIZE, MAX_HANDLES, MAX_IN_FLIGHT, MAX_PACKET_SIZE,
    MAX_PATH_SIZE,
};

/// Where `Frames` holds a partial packet. The parser uses a `Vec`; the Kani
/// harness uses a fixed array, which spares the solver heap allocations of
/// symbolic size.
pub trait FrameBuffer: Default {
    /// The bytes held.
    fn bytes(&self) -> &[u8];
    /// Appends `data`. A buffer that cannot hold it refuses.
    fn append(&mut self, data: &[u8]) -> Result<(), Invalid>;
    fn reset(&mut self);
}

impl FrameBuffer for Vec<u8> {
    fn bytes(&self) -> &[u8] {
        self
    }

    fn append(&mut self, data: &[u8]) -> Result<(), Invalid> {
        self.extend_from_slice(data);
        Ok(())
    }

    fn reset(&mut self) {
        self.clear();
    }
}

/// Splits one direction of the stream into packets. It holds at most one
/// packet: `LENGTH_FIELD_SIZE + max_packet` bytes.
pub struct Frames<B: FrameBuffer = Vec<u8>> {
    pub(crate) buffer: B,
    pub(crate) max_packet: usize,
}

impl<B: FrameBuffer> Default for Frames<B> {
    fn default() -> Self {
        Self::new(MAX_PACKET_SIZE)
    }
}

impl<B: FrameBuffer> Frames<B> {
    pub fn new(max_packet: usize) -> Self {
        Self {
            buffer: B::default(),
            max_packet,
        }
    }

    /// Calls `on_frame` with the payload of each complete packet, in order.
    pub fn feed<E: From<Invalid>>(
        &mut self,
        mut data: &[u8],
        mut on_frame: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        while !data.is_empty() {
            if self.buffer.bytes().len() < LENGTH_FIELD_SIZE {
                data = self.fill_to_length(data, LENGTH_FIELD_SIZE)?;
                if self.buffer.bytes().len() < LENGTH_FIELD_SIZE {
                    break;
                }
            }
            let declared = take_u32(&mut self.buffer.bytes())
                .ok_or(Invalid("truncated SFTP packet length"))?;
            let frame_len = frame_length(declared, self.max_packet)?;
            data = self.fill_to_length(data, frame_len)?;
            if self.buffer.bytes().len() == frame_len {
                let payload = self
                    .buffer
                    .bytes()
                    .get(LENGTH_FIELD_SIZE..)
                    .ok_or(Invalid("missing SFTP packet payload"))?;
                on_frame(payload)?;
                self.buffer.reset();
            }
        }
        Ok(())
    }

    fn fill_to_length<'a>(&mut self, data: &'a [u8], len: usize) -> Result<&'a [u8], Invalid> {
        let take = bytes_to_take(len, self.buffer.bytes().len(), data.len())?;
        let (chunk, rest) = data
            .split_at_checked(take)
            .ok_or(Invalid("invalid SFTP frame boundary"))?;
        self.buffer.append(chunk)?;
        Ok(rest)
    }
}

fn take<const N: usize>(packet: &mut &[u8]) -> Option<[u8; N]> {
    let (value, rest) = packet.split_first_chunk::<N>()?;
    *packet = rest;
    Some(*value)
}

fn take_u8(packet: &mut &[u8]) -> Option<u8> {
    take::<1>(packet).map(|[value]| value)
}

fn take_u32(packet: &mut &[u8]) -> Option<u32> {
    take(packet).map(u32::from_be_bytes)
}

fn take_u64(packet: &mut &[u8]) -> Option<u64> {
    take(packet).map(u64::from_be_bytes)
}

/// Reads an SFTP string of at most `max` bytes.
pub fn string<'a>(packet: &mut &'a [u8], max: usize) -> Result<&'a [u8], Invalid> {
    let declared = take_u32(packet).ok_or(Invalid("truncated SFTP string length"))?;
    let size = string_size(declared, packet.len(), max)?;
    let (value, rest) = packet
        .split_at_checked(size)
        .ok_or(rules::STRING_TRUNCATED)?;
    *packet = rest;
    Ok(value)
}

fn path(packet: &mut &[u8]) -> Result<Vec<u8>, Invalid> {
    Ok(string(packet, MAX_PATH_SIZE)?.to_vec())
}

/// A request awaiting its response. Paths are the bytes as sent; the audit
/// event shows them as text.
pub struct Request {
    pub operation: &'static str,
    pub path: Option<Vec<u8>>,
    pub second_path: Option<Vec<u8>>,
    pub handle: Option<Vec<u8>>,
    pub offset: Option<u64>,
    pub bytes_requested: Option<u32>,
    pub flags: Option<u32>,
}

/// Matches responses to requests and handles to paths.
pub struct Protocol {
    /// Requests awaiting a response, sorted by id, each id once.
    pub(crate) pending: Vec<(u32, Box<Request>)>,
    /// Open handles and the path each was opened with, sorted by handle,
    /// each handle once.
    pub(crate) handles: Vec<(Vec<u8>, Vec<u8>)>,
    pub(crate) v3: bool,
    pub(crate) max_in_flight: usize,
    pub(crate) max_handles: usize,
}

impl Default for Protocol {
    fn default() -> Self {
        Self::new(MAX_IN_FLIGHT, MAX_HANDLES)
    }
}

impl Protocol {
    pub const fn new(max_in_flight: usize, max_handles: usize) -> Self {
        Self {
            pending: Vec::new(),
            handles: Vec::new(),
            v3: false,
            max_in_flight,
            max_handles,
        }
    }

    fn path_of(&self, handle: &[u8]) -> Option<&[u8]> {
        let index = self
            .handles
            .binary_search_by(|(known, _)| known.as_slice().cmp(handle))
            .ok()?;
        self.handles.get(index).map(|(_, path)| path.as_slice())
    }

    pub fn request(&mut self, mut packet: &[u8]) -> Result<(), Invalid> {
        let kind = take_u8(&mut packet).ok_or(Invalid("missing SFTP packet type"))?;
        if kind == 1 {
            return Ok(()); // SSH_FXP_INIT. The server selects the version.
        }
        let id = take_u32(&mut packet).ok_or(Invalid("missing SFTP request id"))?;
        let operation = match kind {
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
            200 => "extension",
            _ => "unknown",
        };
        let mut request = Request {
            operation,
            path: None,
            second_path: None,
            handle: None,
            offset: None,
            bytes_requested: None,
            flags: None,
        };
        match kind {
            4..=6 | 8 | 10 | 12 => {
                let handle = string(&mut packet, MAX_HANDLE_SIZE)?;
                request.path = self.path_of(handle).map(<[u8]>::to_vec);
                if kind == 4 {
                    request.handle = Some(handle.to_vec());
                }
                if matches!(kind, 5 | 6) {
                    request.offset =
                        Some(take_u64(&mut packet).ok_or(Invalid("missing SFTP offset"))?);
                    request.bytes_requested = Some(if kind == 5 {
                        take_u32(&mut packet).ok_or(Invalid("missing SFTP read length"))?
                    } else {
                        data_length(string(&mut packet, MAX_PACKET_SIZE)?.len())?
                    });
                }
            }
            3 | 7 | 9 | 11 | 13..=20 => {
                request.path = Some(path(&mut packet)?);
                if matches!(kind, 18 | 20) {
                    request.second_path = Some(path(&mut packet)?);
                }
                if kind == 3 {
                    request.flags =
                        Some(take_u32(&mut packet).ok_or(Invalid("missing SFTP open flags"))?);
                }
            }
            200 => match string(&mut packet, MAX_PATH_SIZE)? {
                b"posix-rename@openssh.com" | b"hardlink@openssh.com" => {
                    request.operation = "rename_or_link";
                    request.path = Some(path(&mut packet)?);
                    request.second_path = Some(path(&mut packet)?);
                }
                _ => {}
            },
            _ => {}
        }
        let slot = self.pending.binary_search_by_key(&id, |(known, _)| *known);
        admit_request(self.pending.len(), self.max_in_flight, slot.is_ok())?;
        let Err(index) = slot else {
            return Err(REQUEST_REFUSED);
        };
        self.pending.insert(index, (id, Box::new(request)));
        Ok(())
    }

    pub fn response(
        &mut self,
        mut packet: &[u8],
        mut report: impl FnMut(Request, u32, Option<u32>),
    ) -> Result<(), Invalid> {
        let kind = take_u8(&mut packet).ok_or(Invalid("missing SFTP packet type"))?;
        if kind == 2 {
            self.v3 = take_u32(&mut packet) == Some(3);
            return if self.v3 {
                Ok(())
            } else {
                Err(Invalid("unsupported SFTP version"))
            };
        }
        if !self.v3 {
            return Err(Invalid("missing SFTP version response"));
        }
        let id = take_u32(&mut packet).ok_or(Invalid("missing SFTP response id"))?;
        let request = match self.pending.binary_search_by_key(&id, |(known, _)| *known) {
            Ok(index) => self.pending.remove(index).1,
            Err(_) => return Err(Invalid("unmatched SFTP response id")),
        };
        let mut transferred = None;
        let status = match kind {
            101 => {
                let status = take_u32(&mut packet).ok_or(Invalid("missing SFTP status"))?;
                if status == 0 {
                    if let Some(handle) = &request.handle {
                        self.forget_handle(handle);
                    }
                    if request.operation == "write" {
                        transferred = request.bytes_requested;
                    }
                }
                status
            }
            102 => {
                let handle = string(&mut packet, MAX_HANDLE_SIZE)?;
                if let Some(path) = &request.path {
                    admit_handle(self.handles.len(), self.max_handles)?;
                    self.remember_handle(handle, path);
                }
                0
            }
            103 => {
                transferred = Some(data_length(string(&mut packet, MAX_PACKET_SIZE)?.len())?);
                0
            }
            104 | 105 | 201 => 0, // NAME, ATTRS and EXTENDED_REPLY.
            _ => return Err(Invalid("unsupported SFTP response")),
        };
        report(*request, status, transferred);
        Ok(())
    }

    /// Maps `handle` to `path`, replacing an earlier path for it.
    fn remember_handle(&mut self, handle: &[u8], path: &[u8]) {
        match self
            .handles
            .binary_search_by(|(known, _)| known.as_slice().cmp(handle))
        {
            Ok(index) => {
                if let Some((_, known)) = self.handles.get_mut(index) {
                    path.clone_into(known);
                }
            }
            Err(index) => self.handles.insert(index, (handle.to_vec(), path.to_vec())),
        }
    }

    fn forget_handle(&mut self, handle: &[u8]) {
        if let Ok(index) = self
            .handles
            .binary_search_by(|(known, _)| known.as_slice().cmp(handle))
        {
            self.handles.remove(index);
        }
    }
}

/// Both directions of one SFTP channel. After the first error it refuses
/// every later call without reading or changing anything, so a parser that
/// lost track of the stream never reports from a stale state.
#[derive(Default)]
pub struct Session {
    pub(crate) input: Frames,
    pub(crate) output: Frames,
    pub(crate) protocol: Protocol,
    pub(crate) gate: Gate,
}

impl Session {
    /// Parses `data` from the client (`from_client`) or from the target,
    /// calling `report` for each response with its request.
    pub fn observe(
        &mut self,
        data: &[u8],
        from_client: bool,
        mut report: impl FnMut(Request, u32, Option<u32>),
    ) -> Result<(), Invalid> {
        let Self {
            input,
            output,
            protocol,
            gate,
        } = self;
        gate.run(|| {
            if from_client {
                input.feed(data, |packet| protocol.request(packet))
            } else {
                output.feed(data, |packet| protocol.response(packet, &mut report))
            }
        })
    }

    /// Requests still awaiting a response.
    pub const fn pending(&self) -> usize {
        self.protocol.pending.len()
    }
}
