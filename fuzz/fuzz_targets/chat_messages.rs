//! The chat host connection in both directions (06-chat): no panic, and decoded messages
//! re-encode to something that decodes to the same message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wpnp_proto::Frame;
use wpnp_proto::chat::{ClientMessage, HostMessage, NameRules, format};

fuzz_target!(|data: &[u8]| {
    let Some((id, payload)) = data.split_first_chunk::<2>() else {
        return;
    };
    let frame = Frame::new(u16::from_le_bytes(*id), payload.to_vec());
    if let Ok(msg) = HostMessage::from_frame(&frame)
        && let Ok(again) = msg.to_frame()
    {
        assert_eq!(HostMessage::from_frame(&again).unwrap(), msg);
    }
    if let Ok(msg) = ClientMessage::from_frame(&frame)
        && let Ok(again) = msg.to_frame()
    {
        assert_eq!(ClientMessage::from_frame(&again).unwrap(), msg);
    }
    // The text helpers take whatever the wire holds.
    let _ = format::parse(payload, format::Color::from_index(0));
    let _ = format::strip_controls(payload);
    let _ = format::motd_lines(payload).count();
    let rules = NameRules::default();
    let _ = (rules.valid_shape(payload), rules.collides(payload, payload));
});
