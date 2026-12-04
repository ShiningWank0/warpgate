use std::io;

use tracing::{info, warn};
use uuid::Uuid;
use warpgate_common::UserSessionId;

// The framing and matching code reads untrusted bytes. It lives in a file of
// its own, with no dependency beyond `std`, so that the Kani harness
// `security/kani/sftp_audit.rs` checks that exact code.
#[path = "sftp_parser.rs"]
mod parser;

use parser::Invalid;
#[cfg(test)]
use parser::MAX_PACKET_SIZE;

impl From<Invalid> for io::Error {
    fn from(Invalid(message): Invalid) -> Self {
        Self::new(io::ErrorKind::InvalidData, message)
    }
}

/// One direction of the SFTP stream, split into packets.
#[derive(Default)]
struct Frames(parser::Frames);

impl Frames {
    fn feed(
        &mut self,
        data: &[u8],
        on_frame: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.0.feed(data, on_frame)
    }
}

#[derive(Default)]
struct Protocol(parser::Protocol);

/// A completed request, with its paths as shown in the audit event.
struct Request {
    operation: &'static str,
    path: Option<String>,
    second_path: Option<String>,
    offset: Option<u64>,
    bytes_requested: Option<u32>,
    flags: Option<u32>,
}

/// UTF-8 paths as they are; anything else with its bytes escaped.
fn text(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => error.as_bytes().escape_ascii().to_string(),
    }
}

impl From<parser::Request> for Request {
    fn from(request: parser::Request) -> Self {
        Self {
            operation: request.operation,
            path: request.path.map(text),
            second_path: request.second_path.map(text),
            offset: request.offset,
            bytes_requested: request.bytes_requested,
            flags: request.flags,
        }
    }
}

impl Protocol {
    fn request(&mut self, packet: &[u8]) -> io::Result<()> {
        Ok(self.0.request(packet)?)
    }

    fn response(
        &mut self,
        packet: &[u8],
        mut report: impl FnMut(Request, u32, Option<u32>),
    ) -> io::Result<()> {
        Ok(self.0.response(packet, |request, status, transferred| {
            report(request.into(), status, transferred);
        })?)
    }
}

#[derive(Default)]
pub struct SftpAudit {
    input: Frames,
    output: Frames,
    protocol: Protocol,
}

impl SftpAudit {
    pub fn observe(
        &mut self,
        session: UserSessionId,
        channel_id: Uuid,
        data: &[u8],
        from_client: bool,
    ) -> io::Result<()> {
        let protocol = &mut self.protocol;
        if from_client {
            return self.input.feed(data, |packet| protocol.request(packet));
        }
        self.output.feed(data, |packet| {
            protocol.response(packet, |request, status, transferred| {
                info!(
                    target: "audit",
                    _type = "SshSftpOperation1",
                    %session,
                    %channel_id,
                    operation = request.operation,
                    path = request.path.as_deref(),
                    second_path = request.second_path.as_deref(),
                    offset = request.offset,
                    bytes_requested = request.bytes_requested,
                    bytes_transferred = transferred,
                    open_flags = request.flags,
                    status,
                    "Observed SFTP operation result"
                );
            })
        })
    }

    pub fn report_unanswered(&self, session: UserSessionId, channel_id: Uuid) {
        let pending = self.protocol.0.pending.len();
        if pending != 0 {
            warn!(
                target: "audit",
                _type = "SshSftpUnanswered1",
                %session,
                %channel_id,
                pending,
                "SFTP channel closed with unanswered requests"
            );
        }
    }
}

#[cfg(test)]
#[path = "sftp_audit_random_tests.rs"]
mod random_tests;

#[cfg(test)]
mod tests {
    use bytes::BufMut;

    use super::*;

    fn frame(kind: u8, id: u32, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.put_u32(5 + payload.len() as u32);
        bytes.put_u8(kind);
        bytes.put_u32(id);
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn invalid_packet_lengths_never_dispatch_a_frame() {
        for size in [0, MAX_PACKET_SIZE as u32 + 1, u32::MAX] {
            let mut frames = Frames::default();
            let mut dispatched = 0;
            let mut on_frame = |_: &[u8]| {
                dispatched += 1;
                Ok(())
            };
            let length = size.to_be_bytes();
            let (prefix, suffix) = length.split_at(2);
            frames.feed(prefix, &mut on_frame).unwrap();
            let error = frames.feed(suffix, &mut on_frame).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(dispatched, 0);
        }
    }

    #[test]
    fn tracks_handles_and_transfer_results_across_fragmented_packets() {
        let mut input = Frames::default();
        let mut output = Frames::default();
        let mut protocol = Protocol::default();
        let mut events = Vec::new();
        let mut report = |request, status, transferred| events.push((request, status, transferred));

        let open = frame(3, 1, b"\x00\x00\x00\x02/a\x00\x00\x00\x02\0\0\0\0");
        for chunk in open.chunks(3) {
            input
                .feed(chunk, |packet| protocol.request(packet))
                .unwrap();
        }
        let mut initial = frame(2, 3, b"");
        initial.extend(frame(102, 1, b"\x00\x00\x00\x01h"));
        output
            .feed(&initial, |packet| protocol.response(packet, &mut report))
            .unwrap();

        let mut write = Vec::from(b"\x00\x00\x00\x01h".as_slice());
        write.put_u64(42);
        write.put_u32(3);
        write.extend(b"abc");
        input
            .feed(&frame(6, 7, &write), |packet| protocol.request(packet))
            .unwrap();
        output
            .feed(&frame(101, 7, &[0; 4]), |packet| {
                protocol.response(packet, &mut report)
            })
            .unwrap();

        assert_eq!(events.len(), 2);
        let (written, status, bytes) = &events[1];
        assert_eq!(written.operation, "write");
        assert_eq!(written.path.as_deref(), Some("/a"));
        assert_eq!(written.offset, Some(42));
        assert_eq!((*status, *bytes), (0, Some(3)));
    }
}
