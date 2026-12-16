//! Behaviour at the wire boundary: what bytes go out, what bytes are accepted.
//! Vectors follow DCE 1.1 RPC (C706) chapter 12 and MS-RPCE.

use msrpc::pdu::{Bind, ContextElement, DecodeError, Header, PacketType, PfcFlags, SyntaxId};
use msrpc::uuid::Uuid;

const NDR: &str = "8a885d04-1ceb-11c9-9fe8-08002b104860";
const ICERT_PASSAGE: &str = "91ae6020-9e3c-11cf-8d7c-00aa00c091be";

#[test]
fn uuid_wire_form_is_little_endian_for_first_three_fields() {
    let u: Uuid = NDR.parse().unwrap();
    assert_eq!(
        u.to_wire(),
        [
            0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10,
            0x48, 0x60
        ]
    );
    assert_eq!(Uuid::from_wire(&u.to_wire()), u);
    assert_eq!(u.to_string(), NDR);
}

#[test]
fn uuid_rejects_malformed_text() {
    assert!("not-a-uuid".parse::<Uuid>().is_err());
    assert!(
        "8a885d04-1ceb-11c9-9fe8-08002b10486"
            .parse::<Uuid>()
            .is_err()
    );
}

#[test]
fn header_encodes_to_16_bytes_little_endian() {
    let h = Header {
        ptype: PacketType::Bind,
        flags: PfcFlags::FIRST_FRAG | PfcFlags::LAST_FRAG,
        frag_length: 72,
        auth_length: 0,
        call_id: 1,
    };
    assert_eq!(
        h.encode(),
        [5, 0, 11, 0x03, 0x10, 0, 0, 0, 72, 0, 0, 0, 1, 0, 0, 0]
    );
    assert_eq!(Header::decode(&h.encode()).unwrap(), h);
}

#[test]
fn header_decode_rejects_short_buffer_wrong_version_and_big_endian() {
    assert_eq!(Header::decode(&[5, 0, 11]), Err(DecodeError::Truncated));

    let mut bad_version = [5, 0, 11, 3, 0x10, 0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0];
    bad_version[0] = 4;
    assert_eq!(
        Header::decode(&bad_version),
        Err(DecodeError::UnsupportedVersion(4, 0))
    );

    let big_endian = [5, 0, 11, 3, 0x00, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 1];
    assert_eq!(
        Header::decode(&big_endian),
        Err(DecodeError::UnsupportedDataRep)
    );

    let unknown_type = [5, 0, 99, 3, 0x10, 0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0];
    assert_eq!(
        Header::decode(&unknown_type),
        Err(DecodeError::UnknownPacketType(99))
    );
}

#[test]
fn bind_for_icertpassage_over_ndr_matches_wire_layout() {
    let bind = Bind {
        call_id: 1,
        max_xmit_frag: 4280,
        max_recv_frag: 4280,
        assoc_group_id: 0,
        contexts: vec![ContextElement {
            context_id: 0,
            abstract_syntax: SyntaxId::new(ICERT_PASSAGE.parse().unwrap(), 0, 0),
            transfer_syntaxes: vec![SyntaxId::new(NDR.parse().unwrap(), 2, 0)],
        }],
    };

    let bytes = bind.encode();

    // header + 8 bytes bind fields + 4 bytes context list + 4 + 20 + 20 per context
    assert_eq!(bytes.len(), 16 + 8 + 4 + 44);
    let header = Header::decode(&bytes).unwrap();
    assert_eq!(header.ptype, PacketType::Bind);
    assert_eq!(header.frag_length as usize, bytes.len());
    assert_eq!(header.call_id, 1);

    // max_xmit_frag, max_recv_frag, assoc_group_id
    assert_eq!(&bytes[16..24], &[0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0]);
    // one context, padding
    assert_eq!(&bytes[24..28], &[1, 0, 0, 0]);
    // context id 0, one transfer syntax, reserved
    assert_eq!(&bytes[28..32], &[0, 0, 1, 0]);
    // abstract syntax: ICertPassage v0.0
    assert_eq!(
        &bytes[32..48],
        &Uuid::parse_str(ICERT_PASSAGE).unwrap().to_wire()
    );
    assert_eq!(&bytes[48..52], &[0, 0, 0, 0]);
    // transfer syntax: NDR v2.0
    assert_eq!(&bytes[52..68], &Uuid::parse_str(NDR).unwrap().to_wire());
    assert_eq!(&bytes[68..72], &[2, 0, 0, 0]);
}
