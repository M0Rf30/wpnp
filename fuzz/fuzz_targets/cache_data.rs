//! Peer-cache data (02-peer-cache): node lists, the session prefix and the blocklist.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wpnp_proto::cache::{Blocklist, CacheSession, NodeRecord, sanitize_nodes};

fuzz_target!(|data: &[u8]| {
    let records = NodeRecord::decode_list(data);
    let mut out = bytes::BytesMut::new();
    NodeRecord::encode_list(&records, &mut out);
    assert_eq!(&out[..], &data[..out.len()]);
    let _ = sanitize_nodes(records);
    if let Ok(s) = CacheSession::parse(data) {
        let _ = s.record_count();
        let rebuilt = CacheSession::build(s.greeting, s.block, s.iv, s.encoded_records);
        if let Ok(rebuilt) = rebuilt {
            assert_eq!(
                CacheSession::parse(&rebuilt).unwrap().encoded_records,
                s.encoded_records
            );
        }
    }
    let list = Blocklist::parse(data);
    for r in list.ranges().iter().take(8) {
        assert!(list.is_blocked(r.first) || r.first > r.last);
    }
    if let Ok(list) = Blocklist::parse_stream(data) {
        let _ = list.is_blocked(std::net::Ipv4Addr::new(1, 2, 3, 4));
    }
    // The merged lookup and the first-match lookup agree on every probe address.
    for probe in data.chunks_exact(4).take(16) {
        let ip = std::net::Ipv4Addr::new(probe[0], probe[1], probe[2], probe[3]);
        assert_eq!(list.is_blocked(ip), list.find(ip).is_some());
    }
});
