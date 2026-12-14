//! The data parts of the UDP `J`/`L` transfer-side exchanges (04-primary §12): private messages
//! and the browse exchange. A decoded value re-encodes to something that decodes to the same value.
#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use wpnp_proto::Payload;
use wpnp_proto::udp::tx::{
    BrowseChunk, BrowseChunkRequest, BrowseOpen, BrowseOpened, PmRequest, PmStatusReply,
    pack_chunks, unpack_chunk,
};

fn round<P: Payload + PartialEq + std::fmt::Debug>(data: &Bytes) {
    if let Ok(m) = P::decode_bytes(data)
        && let Ok(again) = m.to_bytes()
    {
        assert_eq!(P::decode_bytes(&again).unwrap(), m);
    }
}

fuzz_target!(|data: &[u8]| {
    let data = Bytes::copy_from_slice(data);
    round::<PmRequest>(&data);
    round::<PmStatusReply>(&data);
    round::<BrowseOpen>(&data);
    round::<BrowseOpened>(&data);
    round::<BrowseChunkRequest>(&data);
    round::<BrowseChunk>(&data);

    // Records of a chunk: whatever parses packs again and unpacks to the same files.
    if let Ok(files) = unpack_chunk(&data) {
        for max in [1, 64, 1400] {
            let chunks = pack_chunks(&files, max);
            let again: Vec<_> = chunks
                .iter()
                .flat_map(|c| unpack_chunk(c).unwrap())
                .collect();
            assert_eq!(again, files);
        }
    }
});
