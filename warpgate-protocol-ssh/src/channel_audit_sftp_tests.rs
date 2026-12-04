//! The SFTP audit never stands in the way of the traffic: when the parser
//! rejects its input, `ChannelAudit` drops the parser, keeps passing the
//! data on, and parses nothing more on that channel.

use uuid::Uuid;
use warpgate_common::UserSessionId;

use super::ChannelAudit;

fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = (1 + body.len() as u32).to_be_bytes().to_vec();
    out.push(kind);
    out.extend_from_slice(body);
    out
}

fn started() -> ChannelAudit {
    let mut audit = ChannelAudit::new(UserSessionId(Uuid::new_v4()), Uuid::new_v4());
    audit.start_sftp_audit();
    assert!(audit.sftp.is_some());
    audit
}

/// A `stat` request for "/a" with id 7.
fn stat_request() -> Vec<u8> {
    packet(17, b"\0\0\0\x07\0\0\0\x02/a")
}

#[tokio::test]
async fn a_rejected_sftp_stream_drops_the_parser_and_not_the_traffic() {
    // A length of zero from either side, an unknown response id, and a
    // response before the version are each rejected
    let unknown_response = packet(101, b"\0\0\0\x63\0\0\0\0");
    let cases: [(&str, bool, &[u8]); 4] = [
        ("empty packet from the client", true, &[0, 0, 0, 0]),
        ("empty packet from the target", false, &[0, 0, 0, 0]),
        ("unknown response id", false, &unknown_response),
        ("packet over the size limit", true, &[0, 0x08, 0, 1]),
    ];
    for (case, from_client, rejected) in cases {
        let mut audit = started();
        audit.on_input(&packet(1, b"\0\0\0\x03")).await.unwrap();
        audit.on_output(&packet(2, b"\0\0\0\x03")).await.unwrap();
        assert!(audit.sftp.is_some(), "{case}");

        // The data still goes through
        if from_client {
            audit.on_input(rejected).await.unwrap();
        } else {
            audit.on_output(rejected).await.unwrap();
        }
        assert!(audit.sftp.is_none(), "{case}: the parser was kept");

        // Later data, valid or not, is passed on and not parsed
        audit.on_input(&stat_request()).await.unwrap();
        audit.on_output(&[0xff; 64]).await.unwrap();
        audit.on_input(&[0; 16]).await.unwrap();
        assert!(audit.sftp.is_none(), "{case}");

        // Another subsystem request on the channel does not restart it
        audit.start_sftp_audit();
        assert!(audit.sftp.is_none(), "{case}: the parser was restarted");
    }
}

#[tokio::test]
async fn a_response_before_the_version_drops_the_parser() {
    let mut audit = started();
    audit.on_input(&stat_request()).await.unwrap();
    audit
        .on_output(&packet(105, b"\0\0\0\x07\0\0\0\0"))
        .await
        .unwrap();
    assert!(audit.sftp.is_none());
}

#[tokio::test]
async fn a_valid_stream_keeps_the_parser() {
    let mut audit = started();
    let mut input = packet(1, b"\0\0\0\x03");
    input.extend(stat_request());
    // In one-byte chunks
    for byte in input {
        audit.on_input(&[byte]).await.unwrap();
    }
    audit.on_output(&packet(2, b"\0\0\0\x03")).await.unwrap();
    audit
        .on_output(&packet(105, b"\0\0\0\x07\0\0\0\0"))
        .await
        .unwrap();
    assert!(audit.sftp.is_some());
}
