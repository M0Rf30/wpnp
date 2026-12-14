//! `Frame::decode` on an arbitrary byte stream: no panic, whole frames re-encode to the bytes
//! they came from, and a failed or incomplete decode leaves the buffer alone.
#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use wpnp_proto::Frame;

fuzz_target!(|data: &[u8]| {
    let mut buf = BytesMut::from(data);
    let mut out = BytesMut::new();
    let mut consumed = 0;
    loop {
        let before = buf.len();
        match Frame::decode(&mut buf) {
            Ok(Some(frame)) => {
                consumed += before - buf.len();
                frame.encode(&mut out).expect("a decoded frame is encodable");
            }
            Ok(None) | Err(_) => {
                assert_eq!(buf.len(), before);
                break;
            }
        }
    }
    assert_eq!(&out[..], &data[..consumed]);
});
