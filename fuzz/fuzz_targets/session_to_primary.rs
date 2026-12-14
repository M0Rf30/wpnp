//! `ToPrimary::from_frame` (S→P: secondary, transfer and channel-list IDs): no panic, and a
//! decoded message encodes to a frame that decodes to the same message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wpnp_proto::Frame;
use wpnp_proto::session::ToPrimary;

fuzz_target!(|data: &[u8]| {
    let Some((id, payload)) = data.split_first_chunk::<2>() else {
        return;
    };
    let frame = Frame::new(u16::from_le_bytes(*id), payload.to_vec());
    if let Ok(msg) = ToPrimary::from_frame(&frame)
        && let Ok(again) = msg.to_frame()
    {
        assert_eq!(ToPrimary::from_frame(&again).unwrap(), msg);
    }
});
