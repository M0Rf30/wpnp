//! Drives `docs/spec/vectors/primary.json`: P-frames, node records, UDP link packets, whois,
//! the result datagram and its conversion to `0x177A`. (The datagram cipher cases of the same
//! file are checked in `wpnp-node`, which depends on `wpnp-crypto`.)

#![allow(clippy::many_single_char_names, clippy::similar_names)]

use std::net::Ipv4Addr;

use bytes::BytesMut;
use serde_json::Value;
use wpnp_proto::Payload;
use wpnp_proto::cache::NodeRecord;
use wpnp_proto::plink::{PBody, PFrame, dup_checksum};
use wpnp_proto::udp::tx::{BrowseChunk, BrowseOpen, PmRequest, PmStatusReply, Step, unpack_chunk};
use wpnp_proto::udp::{
    LinkChallenge, LinkConfirm, LinkConnect, LinkNoSlot, LinkProbe, ResultDatagram, TxPacket,
    UdpMessage, Whois, result,
};

fn vectors() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/spec/vectors/primary.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn case(name: &str) -> Value {
    vectors().into_iter().find(|v| v["name"] == name).unwrap()
}

fn hex(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap_or_else(|| panic!("missing {key}"))).unwrap()
}

fn all_of_kind(kind: &str) -> Vec<Value> {
    vectors()
        .into_iter()
        .filter(|v| v["kind"] == kind)
        .collect()
}

#[test]
fn p_frames() {
    let cases = all_of_kind("p_frame");
    assert_eq!(cases.len(), 6);
    for v in cases {
        let raw = hex(&v, "frame");
        let mut buf = BytesMut::from(&raw[..]);
        let f = PFrame::decode(&mut buf).unwrap().unwrap();
        assert!(buf.is_empty(), "{}", v["name"]);
        assert_eq!(f.payload, hex(&v, "payload"), "{}", v["name"]);
        if let Some(sum) = v["dup_checksum"].as_str() {
            let sum = u32::from_str_radix(sum, 16).unwrap();
            assert_eq!(f.dup_checksum(), sum, "{}", v["name"]);
            assert_eq!(dup_checksum(&f.payload), sum);
        }
        assert_eq!(f.to_bytes().unwrap(), raw, "{}", v["name"]);
        // The typed body re-encodes to the same payload.
        let body = f.body().unwrap();
        if v["name"] == "pframe-keyword-search-s" {
            // The vector spells an empty second string with a NUL; the encoder omits it (§10.1).
            let mut canonical = f.payload.to_vec();
            canonical.pop();
            assert_eq!(body.to_bytes().unwrap(), canonical);
        } else {
            assert_eq!(body.to_bytes().unwrap(), f.payload, "{}", v["name"]);
        }
    }
}

#[test]
fn p_frame_fields() {
    let f = {
        let raw = hex(&case("pframe-keyword-search-s"), "frame");
        PFrame::decode(&mut BytesMut::from(&raw[..]))
            .unwrap()
            .unwrap()
    };
    assert_eq!(f.header.origin, Ipv4Addr::new(0xc0, 0, 2, 1));
    assert_eq!(f.header.udp_port, 0x1871);
    assert_eq!(f.header.tcp_port, 0x1a2b);
    assert_eq!(f.header.sequence, 0x1100_0400);
    assert_eq!(f.header.hop, 3);
    assert_eq!(f.header.spare_primary, 0);
    assert_eq!(f.header.spare_secondary, 4);
    let PBody::KeywordSearch(k) = f.body().unwrap() else {
        panic!("not a keyword search");
    };
    assert!(!k.firewalled);
    assert_eq!(k.keywords.as_bytes(), b"metallica");
    assert!(k.second.is_empty());

    let raw = hex(&case("pframe-hash-search-u"), "frame");
    let f = PFrame::decode(&mut BytesMut::from(&raw[..]))
        .unwrap()
        .unwrap();
    let PBody::HashSearch(h) = f.body().unwrap() else {
        panic!("not a hash search");
    };
    assert_eq!(
        h.digest,
        *b"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f"
    );
}

#[test]
fn node_record() {
    let v = case("node-record-12");
    let raw = hex(&v, "record");
    let rec = NodeRecord::decode(&raw).unwrap();
    assert_eq!(rec.ip, Ipv4Addr::new(0x47, 0xac, 0xa3, 0x35));
    assert_eq!(rec.udp_port, 0x1871);
    assert_eq!(rec.tcp_port, 0x1a2b);
    assert_eq!(rec.to_bytes().unwrap(), raw);
}

fn token(b: &[u8]) -> [u8; 6] {
    b.try_into().unwrap()
}

#[test]
fn link_packets() {
    let a = hex(&case("udp-link-a"), "payload");
    let probe = LinkProbe::decode(&a).unwrap();
    assert_eq!(probe.token, token(&a[1..7]));
    assert_eq!((probe.spare_primary, probe.spare_secondary), (1, 3));
    assert_eq!(probe.tcp_port, 0x1a2b);
    assert_eq!(probe.to_bytes().unwrap(), a);

    let b = hex(&case("udp-link-b"), "payload");
    let ch = LinkChallenge::decode(&b).unwrap();
    assert_eq!(ch.echo, probe.token);
    assert_eq!(ch.to_bytes().unwrap(), b);

    let c = hex(&case("udp-link-c"), "payload");
    let conf = LinkConfirm::decode(&c).unwrap();
    assert_eq!(conf.echo, ch.echo_bytes());
    assert_eq!(conf.to_bytes().unwrap(), c);

    let d = hex(&case("udp-link-d-one-record"), "payload");
    let no_slot = LinkNoSlot::decode(&d).unwrap();
    assert_eq!(no_slot.echo, conf.echo);
    assert_eq!(no_slot.your_ip, Ipv4Addr::new(0xcb, 0, 0x71, 9));
    assert_eq!(no_slot.nodes.len(), 1);
    assert_eq!(no_slot.to_bytes().unwrap(), d);

    let e = hex(&case("udp-link-e-one-link-one-record"), "payload");
    let conn = LinkConnect::decode(&e).unwrap();
    assert_eq!(conn.tcp_port, 0x1a2b);
    assert_eq!(conn.peers, vec![Ipv4Addr::new(10, 0, 0, 1)]);
    assert_eq!(conn.nodes, no_slot.nodes);
    assert_eq!(conn.to_bytes().unwrap(), e);

    for (name, letter) in [
        ("udp-link-a", b'A'),
        ("udp-link-b", b'B'),
        ("udp-link-c", b'C'),
        ("udp-link-d-one-record", b'D'),
        ("udp-link-e-one-link-one-record", b'E'),
    ] {
        let p = hex(&case(name), "payload");
        let m = UdpMessage::decode(&p).unwrap();
        assert_eq!(m.letter(), letter);
        assert_eq!(m.to_bytes().unwrap(), p, "{name}");
    }
}

#[test]
fn whois() {
    let a = hex(&case("udp-k-a"), "payload");
    let Whois::Request { token: t, user } = Whois::decode(&a).unwrap() else {
        panic!("not a request");
    };
    assert_eq!(user.as_bytes(), b"bob_4321");
    assert_eq!(Whois::Request { token: t, user }.to_bytes().unwrap(), a);

    let b = hex(&case("udp-k-b"), "payload");
    let w = Whois::decode(&b).unwrap();
    let Whois::Reply {
        token: echo,
        line_type,
        online_secs,
        files,
        info,
    } = &w
    else {
        panic!("not a reply");
    };
    assert_eq!(*echo, t);
    assert_eq!(line_type.to_u8(), 7);
    assert_eq!(*online_secs, 0x4_2c0);
    assert_eq!(*files, 0x033b);
    assert_eq!(info.as_bytes(), b"9002 2 of 2 available");
    assert_eq!(w.to_bytes().unwrap(), b);
}

#[test]
fn result_datagram() {
    let v = case("udp-n-result-mp3");
    let p = hex(&v, "payload");
    let d = ResultDatagram::decode(&p).unwrap();
    assert_eq!(d.search_id, 0x5a0a_03e8);
    assert_eq!(d.file.path.as_bytes(), b"Music\\song.mp3");
    assert_eq!(d.file.hash.size, 4_000_000);
    assert_eq!(d.file.size, 4_000_000);
    let m = d.file.media.unwrap();
    assert_eq!((m.bitrate, m.frequency, m.duration), (128, 44100, 250));
    assert_eq!(d.line_type.to_u8(), 7);
    assert_eq!(d.owner_ip, Ipv4Addr::new(0x54, 0x4d, 0x2a, 0x25));
    assert_eq!(d.owner.as_bytes(), b"alice_12345");
    assert_eq!(d.queue.as_bytes(), b"9002 1 of 2 available");
    assert_eq!(d.to_bytes().unwrap(), p);
    assert_eq!(UdpMessage::decode(&p).unwrap().to_bytes().unwrap(), p);
}

#[test]
fn n_to_177a() {
    let v = case("search-n-to-177a");
    let dg = hex(&v, "n_datagram");
    let ip: [u8; 4] = hex(&v, "source_ip").try_into().unwrap();
    let port = u16::try_from(v["source_udp_port"].as_u64().unwrap()).unwrap();
    let id = u32::try_from(v["secondary_search_id"].as_u64().unwrap()).unwrap();
    let out = result::to_search_result(&dg, id, Ipv4Addr::from(ip), port);
    assert_eq!(out, hex(&v, "payload_177a"));
}

#[test]
fn m_example_is_an_m_packet() {
    // The `kind3` example carries three strings where 05-transfer §3.5 has four, so the typed
    // transfer decoder rejects it; the envelope facts (letters, tokens, subtype) hold.
    let p = hex(&case("udp-m-c-kind3-example"), "payload");
    assert_eq!(&p[..2], b"MC");
    assert_eq!(p[14], 3);
    assert!(p.len() >= 17);
}

/// Every captured datagram payload of the file decodes to a typed message and encodes back to
/// the same bytes (cipher cases are checked in `wpnp-node`). The one known exception is a
/// vector whose layout differs from the spec text (see `docs/spec/QUESTIONS.md`).
#[test]
fn every_capture_round_trips() {
    let mut n = 0;
    for v in all_of_kind("udp_capture") {
        let name = v["name"].as_str().unwrap().to_owned();
        if name == "udp-m-c-kind3-example" {
            continue;
        }
        let payload = hex(&v, "payload");
        let m = UdpMessage::decode(&payload).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(m.letter(), payload[0], "{name}");
        assert!(!matches!(m, UdpMessage::Opaque(_)), "{name} is typed");
        assert_eq!(m.to_bytes().unwrap(), payload, "{name}");
        n += 1;
    }
    assert!(n >= 17, "{n}");
}

#[test]
fn legacy_seed_exchange() {
    let probe = hex(&case("udp-orig-5"), "payload");
    let UdpMessage::LegacyProbe(p) = UdpMessage::decode(&probe).unwrap() else {
        panic!("not a legacy probe");
    };
    assert_eq!(p.tcp_port, 0x1a2b);
    assert_eq!(p.location, 0);
    let ch = hex(&case("udp-orig-2"), "payload");
    let UdpMessage::LegacyChallenge(c) = UdpMessage::decode(&ch).unwrap() else {
        panic!("not a legacy challenge");
    };
    assert_eq!(c.echo, p.token);
    let nodes = hex(&case("udp-orig-4"), "payload");
    let UdpMessage::LegacyNodes(n) = UdpMessage::decode(&nodes).unwrap() else {
        panic!("not legacy nodes");
    };
    assert_eq!(n.nodes.len(), 3);
    assert_eq!(n.your_ip, Ipv4Addr::new(0xc6, 0x12, 0x4d, 0x0b));
}

#[test]
fn original_p_frames_decode() {
    for name in ["pframe-orig-n", "pframe-orig-z", "pframe-orig-s"] {
        let raw = hex(&case(name), "frame");
        let mut buf = BytesMut::from(&raw[..]);
        let f = PFrame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(f.letter(), Some(f.payload[0]));
    }
    let raw = hex(&case("pframe-orig-s"), "frame");
    let mut buf = BytesMut::from(&raw[..]);
    let f = PFrame::decode(&mut buf).unwrap().unwrap();
    let PBody::KeywordSearch(k) = f.body().unwrap() else {
        panic!("not a keyword search");
    };
    assert_eq!(k.keywords.as_bytes(), b"wpnptest");
    assert!(k.second.is_empty());
}

fn tx(name: &str) -> TxPacket {
    let p = hex(&case(name), "payload");
    let UdpMessage::Tx(t) = UdpMessage::decode(&p).unwrap_or_else(|e| panic!("{name}: {e}")) else {
        panic!("{name} is not a transaction packet");
    };
    assert_eq!(t.to_bytes().unwrap(), p, "{name} round trip");
    t
}

/// Whois (04 §11.2) as captured from the original client.
#[test]
fn original_whois_layouts() {
    let p = hex(&case("udp-orig-k-a"), "payload");
    let Whois::Request { token, user } = Whois::decode(&p).unwrap() else {
        panic!("not a request");
    };
    assert_eq!(user.as_bytes(), b"mxshare107_49761");
    let b = hex(&case("udp-orig-k-b"), "payload");
    let w = Whois::decode(&b).unwrap();
    let Whois::Reply {
        token: echo,
        line_type,
        online_secs,
        files,
        info,
    } = &w
    else {
        panic!("not a reply");
    };
    assert_eq!(*echo, token);
    assert_eq!(line_type.to_u8(), 8);
    assert_eq!((*online_secs, *files), (0x17f, 1));
    assert_eq!(info.as_bytes(), b"9004 4 of 4 available");
    assert_eq!(w.to_bytes().unwrap(), b);
}

/// PM (04 §11.3): sender, target, text; and the single status `D`.
#[test]
fn original_pm_layouts() {
    let c = tx("udp-orig-j-c");
    assert_eq!(c.step, Step::C);
    let req = PmRequest::decode(&c.data).unwrap();
    assert_eq!(req.from.0.as_bytes(), b"bed5101_54671");
    assert_eq!(req.to.0.as_bytes(), b"mxshare107_49761");
    assert_eq!(req.text.as_bytes(), b"hello from original wmx5");
    assert_eq!(PmRequest::decode(&req.to_bytes().unwrap()).unwrap(), req);

    for (name, text) in [
        ("udp-orig-j-d", &b"SENT"[..]),
        (
            "udp-orig-j-d-privacy",
            b"Message not allowed due to privacy settings.",
        ),
    ] {
        let d = tx(name);
        assert_eq!(d.step, Step::D, "{name}");
        assert_eq!(
            PmStatusReply::decode(&d.data).unwrap().status.as_bytes(),
            text
        );
    }
}

/// Browse (04 §11.5): request, chunk count, chunk request and a chunk.
#[test]
fn original_browse_layouts() {
    let a = tx("udp-orig-l-a");
    assert_eq!(
        BrowseOpen::decode(&a.data).unwrap().user.as_bytes(),
        b"mxshare107_49761"
    );
    let b = tx("udp-orig-l-b");
    assert_eq!(b.step, Step::B);
    let c = tx("udp-orig-l-c");
    assert_eq!(c.step, Step::C);
    let d = tx("udp-orig-l-d");
    let chunk = BrowseChunk::decode(&d.data).unwrap();
    assert_eq!(chunk.index, 0);
    let files = unpack_chunk(&chunk.data).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path.as_bytes(), b"share\\wpnptest-sample.mp3");
}

/// `M` subtypes 2 (push) and 5 (queue position) as the original client builds them
/// (05 §3, 04 §11.4).
#[test]
fn original_m_subtypes_2_and_5() {
    use wpnp_proto::transfer::relay::{Body, Packet};
    for (name, subtype) in [("udp-orig-plain-m-2", 2u8), ("udp-orig-plain-m-5", 5)] {
        let v = vectors()
            .into_iter()
            .find(|v| v["name"] == name)
            .unwrap_or_else(|| panic!("vector {name} missing"));
        let p = hex(&v, "payload");
        let pkt = Packet::decode(&p).unwrap_or_else(|e| panic!("{name}: {e}"));
        let Packet::Message { body, .. } = &pkt else {
            panic!("{name}: not a C packet");
        };
        assert_eq!(body.subtype(), subtype, "{name}");
        match body {
            Body::PushRequest(b) => {
                assert_eq!(b.ip, Ipv4Addr::new(198, 18, 77, 15), "{name}");
                assert_eq!(b.src.as_bytes(), b"bed5101_11352");
                assert_eq!(b.dst.as_bytes(), b"bed6101_61779");
                assert_eq!(b.path.as_bytes(), b"share\\wpnptest-fwb.mp3");
            }
            Body::QueuePosition(b) => {
                assert_eq!(b.position, 1, "{name}");
                assert_eq!(b.path.as_bytes(), b"share\\wpnptest-two.mp3");
            }
            other => panic!("{name}: {other:?}"),
        }
        assert_eq!(pkt.to_bytes().unwrap(), p, "{name} round trip");
    }
}
