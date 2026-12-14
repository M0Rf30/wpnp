//! A UDP datagram payload of a primary (04-primary §7, §10, §11) and the `M` relay.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wpnp_proto::Payload;
use wpnp_proto::udp::UdpMessage;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = UdpMessage::decode(data)
        && let Ok(again) = msg.to_bytes()
    {
        assert_eq!(UdpMessage::decode(&again).unwrap(), msg);
    }
    // The body decoder of the relay, for every subtype.
    if let Some((subtype, body)) = data.split_first() {
        let _ = wpnp_proto::transfer::relay::Body::decode(*subtype, body);
    }
});
