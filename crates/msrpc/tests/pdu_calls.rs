//! Bind results and call PDUs (C706 12.6.4, MS-RPCE 2.2.2.11 for the auth trailer).

use msrpc::pdu::{
    AuthTrailer, BindResult, DecodeError, Header, PacketType, Pdu, PfcFlags, Request, SyntaxId,
};
use msrpc::uuid::Uuid;

const NDR: &str = "8a885d04-1ceb-11c9-9fe8-08002b104860";

fn header(ptype: u8, frag_length: u16, auth_length: u16, call_id: u32) -> Vec<u8> {
    let mut h = vec![5, 0, ptype, 0x03, 0x10, 0, 0, 0];
    h.extend_from_slice(&frag_length.to_le_bytes());
    h.extend_from_slice(&auth_length.to_le_bytes());
    h.extend_from_slice(&call_id.to_le_bytes());
    h
}

fn bind_ack_bytes() -> Vec<u8> {
    let mut b = header(12, 60, 0, 1);
    b.extend_from_slice(&[0xb8, 0x10, 0xb8, 0x10]); // max xmit/recv
    b.extend_from_slice(&0x0001_2345u32.to_le_bytes()); // assoc group
    b.extend_from_slice(&4u16.to_le_bytes());
    b.extend_from_slice(b"135\0"); // secondary address
    b.extend_from_slice(&[0, 0]); // pad to 4
    b.extend_from_slice(&[1, 0, 0, 0]); // one result
    b.extend_from_slice(&[0, 0, 0, 0]); // acceptance, no reason
    b.extend_from_slice(&Uuid::parse_str(NDR).unwrap().to_wire());
    b.extend_from_slice(&[2, 0, 0, 0]);
    b
}

#[test]
fn bind_ack_reports_assoc_group_and_accepted_syntax() {
    let Pdu::BindAck { call_id, ack, auth } = Pdu::decode(&bind_ack_bytes()).unwrap() else {
        panic!("expected bind_ack");
    };
    assert_eq!(call_id, 1);
    assert!(auth.is_none());
    assert_eq!(ack.max_xmit_frag, 4280);
    assert_eq!(ack.assoc_group_id, 0x0001_2345);
    assert_eq!(ack.secondary_address, "135");
    assert_eq!(
        ack.results,
        vec![BindResult::Accepted(SyntaxId::new(
            NDR.parse().unwrap(),
            2,
            0
        ))]
    );
}

#[test]
fn bind_ack_rejection_carries_reason() {
    let mut b = bind_ack_bytes();
    b[36..38].copy_from_slice(&2u16.to_le_bytes()); // provider rejection
    b[38..40].copy_from_slice(&2u16.to_le_bytes()); // proposed transfer syntaxes not supported
    let Pdu::BindAck { ack, .. } = Pdu::decode(&b).unwrap() else {
        panic!()
    };
    assert_eq!(
        ack.results,
        vec![BindResult::ProviderRejection { reason: 2 }]
    );
}

#[test]
fn bind_nak_reports_reason() {
    let mut b = header(13, 18, 0, 1);
    b.extend_from_slice(&4u16.to_le_bytes()); // protocol version not supported
    assert_eq!(
        Pdu::decode(&b).unwrap(),
        Pdu::BindNak {
            call_id: 1,
            reason: 4
        }
    );
}

#[test]
fn request_encodes_alloc_hint_context_opnum_and_stub() {
    let req = Request {
        call_id: 7,
        context_id: 0,
        opnum: 0,
        object: None,
        stub: vec![0xaa; 10],
    };
    let bytes = req.encode();
    assert_eq!(bytes.len(), 24 + 10);
    let h = Header::decode(&bytes).unwrap();
    assert_eq!(h.ptype, PacketType::Request);
    assert_eq!(h.frag_length, 34);
    assert_eq!(h.call_id, 7);
    assert!(!h.flags.contains(PfcFlags::OBJECT_UUID));
    assert_eq!(&bytes[16..24], &[10, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&bytes[24..], &[0xaa; 10]);
}

#[test]
fn request_with_object_uuid_sets_flag_and_carries_uuid() {
    let object: Uuid = "00000000-0000-0000-c000-000000000046".parse().unwrap();
    let req = Request {
        call_id: 1,
        context_id: 1,
        opnum: 3,
        object: Some(object),
        stub: vec![],
    };
    let bytes = req.encode();
    let h = Header::decode(&bytes).unwrap();
    assert!(h.flags.contains(PfcFlags::OBJECT_UUID));
    assert_eq!(&bytes[20..24], &[1, 0, 3, 0]);
    assert_eq!(&bytes[24..40], &object.to_wire());
}

#[test]
fn response_returns_stub_data() {
    let mut b = header(2, 28, 0, 7);
    b.extend_from_slice(&[4, 0, 0, 0, 0, 0, 0, 0]);
    b.extend_from_slice(&[1, 2, 3, 4]);
    assert_eq!(
        Pdu::decode(&b).unwrap(),
        Pdu::Response {
            call_id: 7,
            context_id: 0,
            stub: vec![1, 2, 3, 4],
            auth: None
        }
    );
}

#[test]
fn response_with_auth_trailer_separates_stub_padding_and_token() {
    // stub 3 bytes + 1 pad byte, then 8-byte sec_trailer, then 4-byte token
    let mut b = header(2, 24 + 4 + 8 + 4, 4, 7);
    b.extend_from_slice(&[3, 0, 0, 0, 0, 0, 0, 0]);
    b.extend_from_slice(&[9, 9, 9, 0xff]);
    b.extend_from_slice(&[16, 6, 1, 0, 0x2a, 0, 0, 0]); // kerberos, privacy, 1 pad, ctx 42
    b.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let Pdu::Response { stub, auth, .. } = Pdu::decode(&b).unwrap() else {
        panic!()
    };
    assert_eq!(stub, vec![9, 9, 9]);
    assert_eq!(
        auth,
        Some(AuthTrailer {
            auth_type: 16,
            auth_level: 6,
            context_id: 42,
            token: vec![0xde, 0xad, 0xbe, 0xef]
        })
    );
}

#[test]
fn fault_reports_status() {
    let mut b = header(3, 32, 0, 7);
    b.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    b.extend_from_slice(&5u32.to_le_bytes()); // access denied
    b.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(
        Pdu::decode(&b).unwrap(),
        Pdu::Fault {
            call_id: 7,
            status: 5
        }
    );
}

#[test]
fn decode_rejects_buffer_shorter_than_frag_length() {
    let mut b = bind_ack_bytes();
    b.truncate(50);
    assert_eq!(Pdu::decode(&b), Err(DecodeError::Truncated));
}

#[test]
fn decode_rejects_auth_length_larger_than_pdu() {
    let mut b = header(2, 28, 200, 7);
    b.extend_from_slice(&[0; 12]);
    assert_eq!(Pdu::decode(&b), Err(DecodeError::Malformed("auth trailer")));
}
