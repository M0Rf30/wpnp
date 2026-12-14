//! OpenNap server→client messages: `ServerMsg::decode` on arbitrary payloads.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opennap::proto::ServerMsg;

fuzz_target!(|data: &[u8]| {
    let Some((ty, payload)) = data.split_first_chunk::<2>() else {
        return;
    };
    if let Ok(msg) = ServerMsg::decode(u16::from_le_bytes(*ty), payload) {
        let frame = msg.encode();
        assert_eq!(ServerMsg::decode(frame.ty, &frame.payload).ok().as_ref(), Some(&msg));
    }
});
