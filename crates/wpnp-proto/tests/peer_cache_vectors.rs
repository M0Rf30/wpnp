//! Drives the record and blocklist cases of `docs/spec/vectors/peer-cache.json`.

use std::net::Ipv4Addr;

use bytes::BytesMut;
use serde_json::Value;
use wpnp_proto::Payload;
use wpnp_proto::cache::{Blocklist, CacheSession, NodeRecord, sanitize_nodes};

fn vectors() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/spec/vectors/peer-cache.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap()).unwrap()
}

fn check_node(rec: &NodeRecord, n: &Value) {
    assert_eq!(
        rec.ip,
        n["ip"].as_str().unwrap().parse::<Ipv4Addr>().unwrap()
    );
    assert_eq!(u64::from(rec.udp_port), n["udp_port"].as_u64().unwrap());
    assert_eq!(u64::from(rec.tcp_port), n["tcp_port"].as_u64().unwrap());
    assert_eq!(u64::from(rec.c1), n["c1"].as_u64().unwrap());
    assert_eq!(u64::from(rec.c2), n["c2"].as_u64().unwrap());
    assert_eq!(u64::from(rec.age_s), n["age_s"].as_u64().unwrap());
}

#[test]
fn every_cache_vector() {
    let mut seen = [0usize; 3];
    for v in vectors() {
        let name = v["name"].as_str().unwrap();
        match v["kind"].as_str().unwrap() {
            "live_session" => {
                seen[0] += 1;
                let raw = hex(&v, "raw_session");
                assert_eq!(raw.len(), CacheSession::LIVE_LEN, "{name}");
                let s = CacheSession::parse(&raw).unwrap();
                assert_eq!(s.greeting, hex(&v, "greeting_digit")[0], "{name}");
                assert_eq!(&s.block[..], &hex(&v, "block")[..], "{name}");
                assert_eq!(s.block[0], 0x31); // sanity: first byte of the shared block
                assert_eq!(&s.iv[..], &hex(&v, "iv")[..], "{name}");
                assert_eq!(s.record_count(), CacheSession::LIVE_RECORDS);

                let decoded: Vec<Vec<u8>> = v["decoded_records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| hex::decode(h.as_str().unwrap()).unwrap())
                    .collect();
                let nodes = v["nodes"].as_array().unwrap();
                assert_eq!(decoded.len(), nodes.len());

                let mut all = Vec::new();
                for (bytes, node) in decoded.iter().zip(nodes) {
                    let rec = NodeRecord::decode(bytes).unwrap();
                    check_node(&rec, node);
                    assert_eq!(
                        &rec.to_bytes().unwrap()[..],
                        &bytes[..],
                        "{name}: round trip"
                    );
                    all.extend_from_slice(bytes);
                }
                let list = NodeRecord::decode_list(&all);
                let mut out = BytesMut::new();
                NodeRecord::encode_list(&list, &mut out);
                assert_eq!(&out[..], &all[..]);
            }
            "chain_encode" => {
                // The cipher is wpnp-crypto's; the plaintext records must still parse.
                seen[1] += 1;
                let iv = hex(&v, "iv");
                let encoded = hex(&v, "encoded");
                let recs = v["records"].as_array().unwrap();
                assert_eq!(encoded.len(), iv.len() + 12 * recs.len());
                for r in recs {
                    let b = hex::decode(r.as_str().unwrap()).unwrap();
                    let rec = NodeRecord::decode(&b).unwrap();
                    assert_eq!(&rec.to_bytes().unwrap()[..], &b[..]);
                }
            }
            "blocklist" => {
                seen[2] += 1;
                let raw = hex(&v, "raw_stream");
                assert_eq!(raw.len() - 4, v["length_field"].as_u64().unwrap() as usize);
                let list = Blocklist::parse_stream(&raw).unwrap();
                let ranges = v["ranges"].as_array().unwrap();
                assert_eq!(list.len(), v["range_count"].as_u64().unwrap() as usize);
                assert_eq!(list.len(), ranges.len());
                for (got, want) in list.ranges().iter().zip(ranges) {
                    let first: Ipv4Addr = want[0].as_str().unwrap().parse().unwrap();
                    let end: Ipv4Addr = want[1].as_str().unwrap().parse().unwrap();
                    assert_eq!((got.first, got.last), (first, end), "{name}");
                    assert!(list.is_blocked(first) && list.is_blocked(end));
                    assert!(list.find(first).is_some());
                    let mid = u32::from(first) + (u32::from(end) - u32::from(first)) / 2;
                    assert!(list.is_blocked(Ipv4Addr::from(mid)));
                }
                assert_eq!(list.ranges()[0].label.as_bytes(), b"PSINet-COGENT  \t");
                assert!(!list.is_blocked(Ipv4Addr::new(12, 158, 235, 0)));
                assert!(!list.is_blocked(Ipv4Addr::new(12, 158, 233, 255)));
                assert!(!list.is_blocked(Ipv4Addr::new(8, 8, 8, 8)));
                assert!(list.is_blocked(Ipv4Addr::new(38, 102, 227, 255)));
                assert!(!list.is_blocked(Ipv4Addr::new(38, 102, 228, 0)));
                assert!(list.is_blocked(Ipv4Addr::new(64, 33, 160, 243)));
                assert!(!list.is_blocked(Ipv4Addr::new(64, 33, 160, 244)));
            }
            k => panic!("unhandled vector kind {k}"),
        }
    }
    assert_eq!(seen, [4, 1, 1]);
}

#[test]
fn live_lists_sanitize_as_recommended() {
    // First list of the live captures contains a 65535 TCP port entry and no duplicates; the
    // second contains duplicates (the pair 77.251.174.208 and 49.212.145.77 twice).
    let v = vectors();
    let list = |name: &str| -> Vec<NodeRecord> {
        let vec = v.iter().find(|v| v["name"] == name).unwrap();
        vec["decoded_records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| NodeRecord::decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
            .collect()
    };
    let first = list("live_cache_191_96_110_18");
    assert_eq!(sanitize_nodes(first.clone()).len(), first.len() - 1);
    let second = list("live_cache_68_60_190_190");
    let clean = sanitize_nodes(second);
    assert_eq!(clean.len(), 8);
    assert_eq!(clean[0].ip, Ipv4Addr::new(49, 212, 145, 77));
}
