//! The direct transfer connection (05-transfer §4): request lines, push reply, range records and
//! the size text.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wpnp_proto::transfer::direct::{
    GetRequest, PushReply, RangeRecord, SendRequest, verify_size_text,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = GetRequest::parse(data) {
        let mut out = bytes::BytesMut::new();
        if req.encode(&mut out).is_ok() {
            assert_eq!(GetRequest::parse(&out).unwrap(), req);
        }
    }
    if let Ok(req) = SendRequest::parse(data) {
        let mut out = bytes::BytesMut::new();
        if req.encode(&mut out).is_ok() {
            assert_eq!(SendRequest::parse(&out).unwrap(), req);
        }
    }
    let _ = PushReply::parse(data);
    if let Some((rec, rest)) = data.split_first_chunk::<8>() {
        let rec = RangeRecord::from_bytes(*rec);
        assert_eq!(RangeRecord::from_bytes(rec.to_bytes()), rec);
        let _ = rec.action();
        let _ = verify_size_text(rest, u64::from(rec.start));
    }
});
