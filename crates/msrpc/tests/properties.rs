//! Properties that must hold for any input, not just the spec vectors.

use msrpc::pdu::{Header, PacketType, Pdu, PfcFlags, Request};
use msrpc::uuid::Uuid;
use proptest::prelude::*;

fn packet_type() -> impl Strategy<Value = PacketType> {
    prop_oneof![
        Just(PacketType::Request),
        Just(PacketType::Response),
        Just(PacketType::Fault),
        Just(PacketType::Bind),
        Just(PacketType::BindAck),
        Just(PacketType::BindNak),
        Just(PacketType::AlterContext),
        Just(PacketType::AlterContextResp),
        Just(PacketType::Auth3),
        Just(PacketType::Shutdown),
        Just(PacketType::CoCancel),
        Just(PacketType::Orphaned),
    ]
}

fn response_bytes(
    call_id: u32,
    context_id: u16,
    stub: &[u8],
    auth: Option<(u8, u8, u32, &[u8])>,
) -> Vec<u8> {
    let pad = if auth.is_some() {
        (4 - stub.len() % 4) % 4
    } else {
        0
    };
    let auth_len = auth.map_or(0, |(_, _, _, t)| t.len());
    let frag_len = 24 + stub.len() + pad + if auth.is_some() { 8 + auth_len } else { 0 };
    let mut b = Header {
        ptype: PacketType::Response,
        flags: PfcFlags::FIRST_FRAG | PfcFlags::LAST_FRAG,
        frag_length: frag_len as u16,
        auth_length: auth_len as u16,
        call_id,
    }
    .encode()
    .to_vec();
    b.extend_from_slice(&(stub.len() as u32).to_le_bytes());
    b.extend_from_slice(&context_id.to_le_bytes());
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(stub);
    if let Some((auth_type, auth_level, ctx, token)) = auth {
        b.extend(std::iter::repeat_n(0u8, pad));
        b.extend_from_slice(&[auth_type, auth_level, pad as u8, 0]);
        b.extend_from_slice(&ctx.to_le_bytes());
        b.extend_from_slice(token);
    }
    b
}

proptest! {
    #[test]
    fn uuid_round_trips_through_text_and_wire(bytes in any::<[u8; 16]>()) {
        let u = Uuid::from_wire(&bytes);
        prop_assert_eq!(u.to_wire(), bytes);
        prop_assert_eq!(u.to_string().parse::<Uuid>().unwrap(), u);
    }

    #[test]
    fn header_round_trips(ptype in packet_type(), flags: u8, frag_length: u16, auth_length: u16, call_id: u32) {
        let h = Header { ptype, flags: PfcFlags(flags), frag_length, auth_length, call_id };
        prop_assert_eq!(Header::decode(&h.encode()).unwrap(), h);
    }

    #[test]
    fn decode_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = Pdu::decode(&bytes);
    }

    #[test]
    fn decode_never_panics_on_valid_header_with_arbitrary_body(
        ptype in packet_type(), auth_length in 0u16..64, body in proptest::collection::vec(any::<u8>(), 0..256)
    ) {
        let mut b = Header {
            ptype,
            flags: PfcFlags::FIRST_FRAG | PfcFlags::LAST_FRAG,
            frag_length: (16 + body.len()) as u16,
            auth_length,
            call_id: 1,
        }.encode().to_vec();
        b.extend_from_slice(&body);
        let _ = Pdu::decode(&b);
    }

    #[test]
    fn request_frag_length_matches_bytes(context_id: u16, opnum: u16, object: Option<[u8; 16]>, stub in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let req = Request { call_id: 1, context_id, opnum, object: object.map(|o| Uuid::from_wire(&o)), stub };
        let bytes = req.encode();
        let h = Header::decode(&bytes).unwrap();
        prop_assert_eq!(usize::from(h.frag_length), bytes.len());
        prop_assert_eq!(h.flags.contains(PfcFlags::OBJECT_UUID), req.object.is_some());
    }

    #[test]
    fn response_stub_and_auth_survive_decoding(
        call_id: u32, context_id: u16,
        stub in proptest::collection::vec(any::<u8>(), 0..256),
        auth in proptest::option::of((any::<u8>(), any::<u8>(), any::<u32>(), proptest::collection::vec(any::<u8>(), 1..64)))
    ) {
        let bytes = response_bytes(call_id, context_id, &stub, auth.as_ref().map(|(t, l, c, k)| (*t, *l, *c, k.as_slice())));
        let Pdu::Response { call_id: got_call, context_id: got_ctx, stub: got_stub, auth: got_auth } = Pdu::decode(&bytes).unwrap() else {
            return Err(TestCaseError::fail("expected response"));
        };
        prop_assert_eq!(got_call, call_id);
        prop_assert_eq!(got_ctx, context_id);
        prop_assert_eq!(got_stub, stub);
        prop_assert_eq!(got_auth.map(|a| (a.auth_type, a.auth_level, a.context_id, a.token)), auth);
    }
}
