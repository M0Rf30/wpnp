//! OpenNap client→server messages: `ClientMsg::decode` on arbitrary payloads of every message
//! number; a decoded message encodes and decodes again to the same message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opennap::proto::ClientMsg;

fuzz_target!(|data: &[u8]| {
    let Some((ty, payload)) = data.split_first_chunk::<2>() else {
        return;
    };
    if let Ok(msg) = ClientMsg::decode(u16::from_le_bytes(*ty), payload) {
        let frame = msg.encode();
        assert_eq!(ClientMsg::decode(frame.ty, &frame.payload).ok().as_ref(), Some(&msg));
    }
});
