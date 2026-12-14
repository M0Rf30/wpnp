//! P-frames (04-primary §5) and their typed bodies, including the search frames.
#![no_main]

use libfuzzer_sys::fuzz_target;
use bytes::BytesMut;
use wpnp_proto::plink::{PBody, PFrame};
use wpnp_proto::Payload;

fuzz_target!(|data: &[u8]| {
    let mut buf = BytesMut::from(data);
    while let Ok(Some(frame)) = PFrame::decode(&mut buf) {
        let mut out = BytesMut::new();
        frame.encode(&mut out).expect("a decoded P-frame is encodable");
        if let Ok(body) = frame.body()
            && let Ok(again) = body.to_bytes()
        {
            assert_eq!(PBody::decode(&again).unwrap(), body);
        }
    }
    // The payload alone, as a datagram or link frame body.
    if let Ok(body) = PBody::decode(data)
        && let Ok(again) = body.to_bytes()
    {
        assert_eq!(PBody::decode(&again).unwrap(), body);
    }
});
