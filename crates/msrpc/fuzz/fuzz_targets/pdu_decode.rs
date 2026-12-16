#![no_main]

use libfuzzer_sys::fuzz_target;
use msrpc::pdu::Pdu;

fuzz_target!(|data: &[u8]| {
    let _ = Pdu::decode(data);
});
