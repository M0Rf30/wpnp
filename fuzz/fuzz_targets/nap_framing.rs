//! OpenNap framing and the argument reader: the codec on an arbitrary byte stream, the size reply of
//! a direct download, and the payload tokenizer.
#![no_main]

use libfuzzer_sys::fuzz_target;
use bytes::BytesMut;
use opennap::proto::{Args, NapCodec, parse_size_reply, parse_u64};
use tokio_util::codec::Decoder;

fuzz_target!(|data: &[u8]| {
    let mut codec = NapCodec::default();
    let mut buf = BytesMut::from(data);
    while let Ok(Some(frame)) = codec.decode(&mut buf) {
        let _ = frame.to_wire();
    }
    let _ = parse_size_reply(data, None);
    let _ = parse_size_reply(data, parse_u64(data));
    let mut args = Args::new(data);
    while args.field_or_rest().len() > 0 && !args.is_empty() {
        let _ = (args.number(), args.quoted(), args.word());
    }
});
