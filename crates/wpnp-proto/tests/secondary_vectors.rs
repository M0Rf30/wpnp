//! Drives every case of `docs/spec/vectors/secondary.json`.

use std::net::{Ipv4Addr, SocketAddrV4};

use bytes::BytesMut;
use serde_json::Value;
use wpnp_proto::Payload;
use wpnp_proto::frame::Frame;
use wpnp_proto::session::{FromPrimary, ToPrimary};
use wpnp_proto::types::{LineType, PeerId};

fn vectors() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/secondary.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap_or_else(|| panic!("missing {key}"))).unwrap()
}

fn frames(mut buf: BytesMut) -> Vec<Frame> {
    let mut out = Vec::new();
    while let Some(f) = Frame::decode(&mut buf).unwrap() {
        out.push(f);
    }
    assert!(buf.is_empty(), "stream ends mid-frame");
    out
}

fn reencode(frames: &[Frame]) -> Vec<u8> {
    let mut b = BytesMut::new();
    for f in frames {
        f.encode(&mut b).unwrap();
    }
    b.to_vec()
}

#[test]
fn session_stream_login_plaintext() {
    let v = vectors()
        .into_iter()
        .find(|v| v["name"] == "session-stream-login")
        .unwrap();

    let c2s = hex(&v, "c2s_plain");
    let fs = frames(BytesMut::from(&c2s[..]));
    assert_eq!(reencode(&fs), c2s);
    let msgs: Vec<_> = fs
        .iter()
        .map(|f| ToPrimary::from_frame(f).unwrap())
        .collect();
    assert_eq!(msgs.len(), 3);
    let ToPrimary::Login(login) = &msgs[0] else {
        panic!("{:?}", msgs[0])
    };
    assert_eq!(login.name.as_bytes(), b"SpecProbe");
    assert_eq!(login.line_type, LineType::Cable);
    assert_eq!(login.port, 0);
    let ToPrimary::QueueStatus(q) = &msgs[1] else {
        panic!("{:?}", msgs[1])
    };
    assert_eq!(q.status.as_bytes(), b"9001 1 of 1 available");
    assert!(matches!(msgs[2], ToPrimary::Keepalive(_)));

    let s2c = hex(&v, "s2c_plain");
    let fs = frames(BytesMut::from(&s2c[..]));
    assert_eq!(reencode(&fs), s2c);
    let FromPrimary::ClientId(c) = FromPrimary::from_frame(&fs[0]).unwrap() else {
        panic!()
    };
    assert_eq!(c.client_id, 0x91C7);
}

#[test]
fn every_message_vector() {
    let mut handled = 0;
    for v in vectors() {
        let name = v["name"].as_str().unwrap();
        if name == "session-stream-login" {
            continue;
        }
        let packet = hex(&v, "packet");
        let payload = hex(&v, "payload");
        let expected_id = v.get("id").map(|i| i.as_u64().unwrap() as u16);

        // Framing.
        let mut buf = BytesMut::from(&packet[..]);
        let frame = Frame::decode(&mut buf).unwrap().unwrap();
        assert!(buf.is_empty(), "{name}");
        assert_eq!(&frame.payload[..], &payload[..], "{name}");
        if let Some(i) = expected_id {
            assert_eq!(frame.id, i, "{name}");
        }

        // Dispatch by direction; never Unknown; byte-exact round trip.
        let reencoded = match v["direction"].as_str().unwrap() {
            "S->P" => {
                let m = ToPrimary::from_frame(&frame).unwrap();
                assert!(!matches!(m, ToPrimary::Unknown(_)), "{name} unhandled");
                check_s2p(name, &m);
                assert_eq!(m.id(), frame.id);
                m.to_frame().unwrap()
            }
            "P->S" => {
                let m = FromPrimary::from_frame(&frame).unwrap();
                assert!(!matches!(m, FromPrimary::Unknown(_)), "{name} unhandled");
                check_p2s(name, &m);
                assert_eq!(m.id(), frame.id);
                m.to_frame().unwrap()
            }
            d => panic!("{name}: direction {d}"),
        };
        assert_eq!(reencoded, frame, "{name}: round trip");
        let mut out = BytesMut::new();
        reencoded.encode(&mut out).unwrap();
        assert_eq!(&out[..], &packet[..], "{name}: packet bytes");
        handled += 1;
    }
    assert_eq!(handled, vectors().len() - 1);
}

const USER_RAW: &[u8] = b"\xab\xa4\xa3\xefzard-\xa3ix\xa4\xbb666_19222";
const PEER: &[u8] = b"WinMX 4a7519adb170";

fn check_s2p(name: &str, m: &ToPrimary) {
    use ToPrimary as M;
    match (name, m) {
        ("login-3e9", M::Login(l)) => {
            assert_eq!(l.name.as_bytes(), b"SpecProbe");
            assert_eq!(l.line_type, LineType::Cable);
            assert_eq!(l.port, 0);
        }
        ("queue-status-384", M::QueueStatus(q)) => {
            assert_eq!(q.status.as_bytes(), b"9001 1 of 1 available");
            assert!(q.status.is_valid());
            assert_eq!(q.status.slots(), Some((1, 1)));
        }
        ("search-keyword-1771", M::KeywordSearch(s)) => {
            assert_eq!(s.search_id, 2);
            assert_eq!(s.filter.min_line_type, LineType::Unknown);
            assert_eq!(s.filter.media.to_u8(), 0);
            assert_eq!(s.keywords.as_bytes(), b"linux");
            assert!(s.second.is_empty());
            let terms = s.terms();
            assert_eq!(terms.terms().len(), 1);
            assert_eq!(terms.terms()[0].text, b"linux");
        }
        ("search-hash-1772", M::HashSearch(s)) => {
            assert_eq!(s.search_id, 3);
            assert_eq!(s.filter.min_line_type, LineType::Unknown);
            assert_eq!(s.filter.media.to_u8(), 0);
            assert_eq!(hex::encode(s.digest), "fcf684db6da7ccdd101721f6d9e0bfd2");
        }
        ("whois-1389", M::Whois(w)) => {
            assert_eq!(w.peer.as_bytes(), PEER);
            assert_eq!(w.user.as_bytes(), USER_RAW);
            assert_eq!(w.user.client_id(), Some(19222));
            assert_eq!(
                w.peer.addr(),
                Some(SocketAddrV4::new(Ipv4Addr::new(173, 25, 117, 74), 0xB170))
            );
        }
        ("whois-unknown-user-1389", M::Whois(w)) => {
            assert_eq!(w.peer.as_bytes(), b"WinMX 5b890b7d1871");
            assert_eq!(w.user.as_bytes(), b"NoSuchUser_1");
        }
        ("pm-browse-13ec", M::SendPm(p)) => {
            assert_eq!(p.peer.as_bytes(), b"WinMX 5b890b7d1871");
            assert_eq!(p.user.as_bytes(), b"SpecProbe123_10927");
            assert_eq!(p.text.as_bytes(), b"wpnp spec test pm");
        }
        ("pm-browse-144f", M::PmAck(a)) => {
            assert_eq!(a.peer.as_bytes(), b"WinMX 5b890b7d1871");
            assert_eq!(a.user.as_bytes(), b"SpecProbe123_10927");
            assert_eq!(hex::encode(a.message_id), "72aaee474a77cb5132dd56c9");
            assert_eq!(a.status.as_bytes(), b"SENT");
        }
        ("pm-browse-1b59", M::BrowseRequest(b)) => {
            assert_eq!(b.peer.as_bytes(), b"WinMX 5b890b7d1871");
            assert_eq!(b.user.as_bytes(), b"SpecProbe123_10927");
        }
        ("pm-browse-1b5a", M::BrowseEnd(b)) => {
            assert_eq!(b.peer.as_bytes(), b"WinMX 5b890b7d1871");
            assert_eq!(b.user.as_bytes(), b"SpecProbe123_10927");
        }
        ("keepalive-fde8", M::Keepalive(_)) => {}
        (n, m) => panic!("vector {n} decoded to unexpected {m:?}"),
    }
}

#[allow(clippy::too_many_lines)]
fn check_p2s(name: &str, m: &FromPrimary) {
    use FromPrimary as M;
    match (name, m) {
        ("client-id-460", M::ClientId(c)) => assert_eq!(c.client_id, 18759),
        ("search-result-177a-1" | "search-result-177a-hash", M::SearchResult(r)) => {
            assert_eq!(r.search_id, if name.ends_with("hash") { 3 } else { 2 });
            assert_eq!(r.primary_ip, Ipv4Addr::new(173, 25, 117, 74));
            assert_eq!(r.primary_udp_port, 0xB170);
            assert_eq!(
                r.file.path.as_bytes(),
                b"Specialshares\\[Tool]WinMX and Utatane on Ubuntu Linux.txt"
            );
            assert_eq!(
                r.file.hash.digest,
                hex::decode("fcf684db6da7ccdd101721f6d9e0bfd2").unwrap()[..]
            );
            assert_eq!(r.file.hash.size, 5585);
            assert_eq!(r.file.size, 5585);
            assert!(r.file.media.is_none());
            assert_eq!(r.file.media_or_default().bitrate, 24);
            assert_eq!(r.line_type, LineType::Cable);
            assert_eq!(r.line_flags, 0);
            assert_eq!(r.owner_ip, Ipv4Addr::new(84, 77, 42, 37));
            assert_eq!(r.user.as_bytes(), USER_RAW);
            assert_eq!(r.queue_status.as_bytes(), b"9002 2 of 2 available");
            if name.ends_with("hash") {
                assert_eq!(r.relay_tag, [0x4e, 0xe2, 0x04, 0x00, 0xdb]);
            } else {
                assert_eq!(r.relay_tag, [0x4e, 0xe0, 0x04, 0x00, 0x45]);
            }
            // The PM/whois address of this user is derivable from the result.
            assert_eq!(PeerId::new(r.primary_addr()).as_bytes(), PEER);
        }
        ("search-result-177a-2", M::SearchResult(r)) => {
            assert_eq!(r.primary_ip, Ipv4Addr::new(68, 50, 192, 119));
            assert!(
                r.file
                    .path
                    .as_bytes()
                    .ends_with(b"Linux.Pro.Dicembre.2026.Gennaio.2027.pdf")
            );
            assert_eq!(r.line_type, LineType::T3);
            assert!(r.user.as_bytes().ends_with(b".:.SHELL-ROBY000_29868"));
            assert!(r.user.as_bytes().starts_with(b".:.\xb0\xc6\xb0]|[`MCL"));
            assert_eq!(r.user.client_id(), Some(29868));
            assert_eq!(r.queue_status.slots(), Some((48, 50)));
        }
        ("search-result-177a-3" | "search-result-177a-4", M::SearchResult(r)) => {
            assert_eq!(r.primary_ip, Ipv4Addr::new(173, 206, 62, 123));
            assert_eq!(r.line_type, LineType::T3);
            assert_eq!(r.owner_ip, Ipv4Addr::new(173, 206, 62, 123));
            assert_eq!(r.user.as_bytes(), b"UniT3_2026___111___456_23102");
            assert_eq!(r.queue_status.slots(), Some((3, 3)));
        }
        ("whois-reply-138a", M::WhoisReply(r)) => {
            assert_eq!(r.peer.as_bytes(), PEER);
            assert_eq!(r.user.as_bytes(), USER_RAW);
            assert_eq!(r.line_type, LineType::Cable);
            assert_eq!(r.online_secs, 17088);
            assert_eq!(r.file_count, 827);
            assert_eq!(r.queue_status.as_bytes(), b"9002 2 of 2 available");
        }
        ("whois-failed-138b", M::WhoisFailed(f)) => {
            assert_eq!(f.peer.as_bytes(), b"WinMX 5b890b7d1871");
            assert_eq!(f.user.as_bytes(), b"NoSuchUser_1");
            assert_eq!(f.message.as_bytes(), b"User offline or switched hosts.");
        }
        ("alt-nodes-3a1", M::AltPrimaries(a)) => {
            assert_eq!(a.nodes.len(), 8);
            let n = a.nodes[0];
            assert_eq!(n.ip, Ipv4Addr::new(71, 172, 163, 53));
            assert_eq!(
                (
                    n.udp_port,
                    n.tcp_port,
                    n.spare_primary,
                    n.spare_secondary,
                    n.age_s
                ),
                (6699, 6699, 0, 4, 0)
            );
            assert_eq!(a.nodes[1].ip, Ipv4Addr::new(66, 11, 183, 148));
            assert_eq!(a.nodes[2].udp_port, 6257);
            assert_eq!(a.nodes[4].udp_port, 6211);
            assert_eq!(
                (a.nodes[5].spare_primary, a.nodes[5].spare_secondary),
                (2, 3)
            );
        }
        ("pm-browse-13f6", M::PmDelivery(d)) => {
            assert_eq!(hex::encode(d.message_id), "72aaee474a77cb5132dd56c9");
            assert_eq!(d.peer.as_bytes(), b"WinMX 5b890b7d1871");
            assert_eq!(d.user.as_bytes(), b"SpecProbe123_10927");
            assert_eq!(d.text.as_bytes(), b"wpnp spec test pm");
            // §10.3: the answer is the delivery's identity plus SENT — same bytes as the capture.
            let ack = d.ack().to_bytes().unwrap();
            assert_eq!(
                hex::encode(&ack),
                "57696e4d5820356238393062376431383731005370656350726f62653132335f31303932370072aaee474a77cb5132dd56c953454e5400"
            );
        }
        ("pm-browse-13ed", M::PmStatus(s)) => {
            assert_eq!(s.peer.as_bytes(), b"WinMX 5b890b7d1871");
            assert_eq!(s.user.as_bytes(), b"SpecProbe123_10927");
            assert_eq!(s.status.as_bytes(), b"SENT");
        }
        ("pm-browse-1bd0", M::BrowseFinishedAlt(d)) => {
            assert_eq!(d.user.as_bytes(), b"SpecProbe123_10927");
            assert_eq!(hex::encode(&d.trailer), "715a5e95c48200");
        }
        (n, m) => panic!("vector {n} decoded to unexpected {m:?}"),
    }
}
