//! Encode atomicity, decode limits of the messages a primary receives, and the opaque variants.

use std::net::{Ipv4Addr, SocketAddrV4};

use bytes::{Bytes, BytesMut};
use wpnp_proto::chat::{UserEntry, UserKey, UserUpdate};
use wpnp_proto::plink::PBody;
use wpnp_proto::secondary::{BrowseEnd, BrowseRequest, PmAck, SendPm, Whois, limits};
use wpnp_proto::transfer::relay::{Body, subtype};
use wpnp_proto::types::{LineType, PeerId, RawString, UserName};
use wpnp_proto::udp::tx::BrowseChunkRequest;
use wpnp_proto::udp::{LinkConnect, UdpMessage, UdpWhois};
use wpnp_proto::{Error, Payload};

fn s(v: &str) -> RawString {
    RawString::try_from(v).unwrap()
}

fn user(len: usize) -> UserName {
    UserName(s(&"u".repeat(len)))
}

fn peer(len: usize) -> PeerId {
    PeerId(s(&"p".repeat(len)))
}

/// `encode` must leave a shared buffer untouched when it fails.
fn assert_atomic<P: Payload>(m: &P) {
    let mut dst = BytesMut::from(&b"prefix"[..]);
    assert!(m.encode(&mut dst).is_err());
    assert_eq!(&dst[..], b"prefix");
}

#[test]
fn failed_encodes_write_nothing() {
    assert_atomic(&UdpWhois::Request {
        token: [0; 6],
        user: user(62),
    });
    assert_atomic(&UdpWhois::Request {
        token: [0; 6],
        user: user(0),
    });
    let addr = SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 6699);
    assert_atomic(&UserUpdate {
        old: UserKey {
            name: user(5),
            ip: *addr.ip(),
            port: addr.port(),
        },
        new: UserEntry::new(user(62), addr, LineType::Cable, 0),
    });
}

fn check_limits<P: Payload + std::fmt::Debug>(build: impl Fn(PeerId, UserName) -> P) {
    let ok = build(peer(limits::PEER_ID), user(limits::USER_NAME));
    assert!(P::decode(&ok.to_bytes().unwrap()).is_ok());

    for (p, u) in [(peer(limits::PEER_ID + 1), user(1)), (peer(1), user(62))] {
        let m = build(p, u);
        assert!(m.to_bytes().is_err(), "encode must refuse {m:?}");
    }
}

fn wire(strings: &[&str]) -> Vec<u8> {
    let mut v = Vec::new();
    for x in strings {
        v.extend_from_slice(x.as_bytes());
        v.push(0);
    }
    v
}

#[test]
fn secondary_to_primary_peer_and_user_limits_are_enforced_on_decode() {
    check_limits(|peer, user| Whois { peer, user });
    check_limits(|peer, user| BrowseRequest { peer, user });
    check_limits(|peer, user| BrowseEnd { peer, user });
    check_limits(|peer, user| SendPm {
        peer,
        user,
        text: s("hi"),
    });
    check_limits(|peer, user| PmAck {
        peer,
        user,
        message_id: [0; 12],
        status: s("SENT"),
    });

    let long_peer = "p".repeat(limits::PEER_ID + 1);
    let long_user = "u".repeat(limits::USER_NAME + 1);
    let e = Whois::decode(&wire(&[&long_peer, "bob_1"])).unwrap_err();
    assert!(e.is_limit_violation(), "{e}");
    let e = Whois::decode(&wire(&["WinMX 0b4d12c61871", &long_user])).unwrap_err();
    assert!(matches!(e, Error::TooLong { .. }) && e.is_limit_violation());
    assert!(BrowseRequest::decode(&wire(&[&long_peer, "bob_1"])).is_err());
    assert!(BrowseEnd::decode(&wire(&["WinMX 0b4d12c61871", &long_user])).is_err());
    assert!(SendPm::decode(&wire(&[&long_peer, "bob_1", "hi"])).is_err());
    let mut ack = wire(&["WinMX 0b4d12c61871", &long_user]);
    ack.extend_from_slice(&[0; 12]);
    ack.extend_from_slice(b"SENT\0");
    assert!(PmAck::decode(&ack).is_err());
}

#[test]
fn truncation_is_not_a_limit_violation() {
    let e = Whois::decode(b"WinMX 0b4d12c61871\0bob").unwrap_err();
    assert!(matches!(e, Error::Truncated { .. }));
    assert!(!e.is_limit_violation());
}

fn link_connect(count: u8, records: usize) -> Vec<u8> {
    let mut v = vec![b'E'];
    v.extend_from_slice(&[7; 12]); // echo
    v.extend_from_slice(&6699u16.to_le_bytes());
    v.extend_from_slice(&[1, 2, 3, 4]); // your ip
    v.extend_from_slice(&[0; 4]); // constants
    v.push(count);
    v.extend_from_slice(&vec![9; records * 4]);
    v
}

#[test]
fn announced_counts_must_fit_the_datagram() {
    // Exactly as many records as announced decodes, in order.
    let ok = LinkConnect::decode(&link_connect(3, 3)).unwrap();
    assert_eq!(ok.peers.len(), 3);
    // 255 announced with only 3 records present is an error, not three garbage peers.
    let mut bad = link_connect(255, 3);
    bad.extend_from_slice(&[0; 11]);
    assert!(matches!(
        LinkConnect::decode(&bad),
        Err(Error::Truncated { .. })
    ));

    let ok = BrowseChunkRequest::decode(&[2, 1, 0, 2, 0]).unwrap();
    assert_eq!(ok.indices, [1, 2]);
    assert!(matches!(
        BrowseChunkRequest::decode(&[200, 1, 0, 2, 0]),
        Err(Error::Truncated { .. })
    ));
}

#[test]
fn opaque_variants_that_would_not_round_trip_are_refused() {
    for payload in [&b""[..], b"A12345678", b"~", b"K", b"n\0\0\0\0"] {
        assert!(
            UdpMessage::Opaque(Bytes::copy_from_slice(payload))
                .to_bytes()
                .is_err(),
            "{payload:?}"
        );
    }
    let ok = UdpMessage::Opaque(Bytes::from_static(b"^\x01\x02"));
    assert_eq!(UdpMessage::decode(&ok.to_bytes().unwrap()).unwrap(), ok);

    for payload in [&b""[..], b"B\x01", b"S", b"U", b"N", b"Z"] {
        let m = PBody::Other {
            payload: Bytes::copy_from_slice(payload),
        };
        assert!(m.to_bytes().is_err(), "{payload:?}");
    }
    // A heartbeat letter with a body is not a heartbeat, so it stays opaque.
    for payload in [&b"Nx"[..], b"Zzz", b"^"] {
        let m = PBody::Other {
            payload: Bytes::copy_from_slice(payload),
        };
        assert_eq!(PBody::decode(&m.to_bytes().unwrap()).unwrap(), m);
    }
}

#[test]
fn relay_bodies_enforce_the_string_limits_on_decode() {
    let long_name = "n".repeat(62);
    let long_path = "x".repeat(901);
    let mut file = vec![0, 8];
    file.extend(wire(&["me_1", "you_2", "a.mp3"]));
    assert!(Body::decode(subtype::FILE_REQUEST, &file).is_ok());

    let mut bad = vec![0, 8];
    bad.extend(wire(&[&long_name, "you_2", "a.mp3"]));
    assert!(matches!(
        Body::decode(subtype::FILE_REQUEST, &bad),
        Err(Error::TooLong { .. })
    ));

    let mut bad = vec![0, 8];
    bad.extend(wire(&["me_1", "you_2", &long_path]));
    assert!(Body::decode(subtype::FILE_REQUEST, &bad).is_err());

    let mut push = vec![1, 2, 3, 4, 0x2b, 0x1a];
    push.extend(wire(&["me_1", &long_name, "a.mp3"]));
    assert!(Body::decode(subtype::PUSH_REQUEST, &push).is_err());
    assert!(Body::decode(subtype::READY, &push).is_err());

    let status = "s".repeat(257);
    assert!(Body::decode(subtype::FAILURE, &wire(&["u_1", "d_2", "a.mp3", &status])).is_err());
    assert!(Body::decode(subtype::FAILURE, &wire(&["u_1", "d_2", "a.mp3", "Busy"])).is_ok());

    let mut q = wire(&[&long_name, "d_2", "a.mp3"]);
    q.extend_from_slice(&1u32.to_le_bytes());
    assert!(Body::decode(subtype::QUEUE_POSITION, &q).is_err());
}
