//! OpenNap server-link messages: `LinkMsg::decode` on arbitrary payloads.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opennap::proto::LinkMsg;

fuzz_target!(|data: &[u8]| {
    let Some((ty, payload)) = data.split_first_chunk::<2>() else {
        return;
    };
    if let Ok(msg) = LinkMsg::decode(u16::from_le_bytes(*ty), payload) {
        let frame = msg.encode();
        assert_eq!(LinkMsg::decode(frame.ty, &frame.payload).ok().as_ref(), Some(&msg));
    }
});
