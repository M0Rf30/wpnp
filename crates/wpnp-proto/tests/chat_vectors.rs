//! Drives `docs/spec/vectors/chat.json`: message framing, channel names, user-name rules,
//! channel list messages and the `'G'` announce datagram.

use std::net::Ipv4Addr;

use bytes::BytesMut;
use serde_json::Value;
use wpnp_proto::Payload;
use wpnp_proto::chat::{
    Announce, ChannelName, ClientMessage, HostMessage, ListEntry, ListRequest, Login, NameRules,
    UserFlags, id,
};
use wpnp_proto::frame::Frame;
use wpnp_proto::types::{LineType, RawString};

fn vectors() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/spec/vectors/chat.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn case(name: &str) -> Value {
    vectors().into_iter().find(|v| v["name"] == name).unwrap()
}

fn hex(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap_or_else(|| panic!("missing {key}"))).unwrap()
}

fn frame(v: &Value) -> Frame {
    let mut b = BytesMut::from(&hex(v, "frame")[..]);
    let f = Frame::decode(&mut b).unwrap().unwrap();
    assert!(b.is_empty());
    assert_eq!(
        u64::from(f.id),
        v["type"].as_u64().unwrap(),
        "{}",
        v["name"]
    );
    assert_eq!(&f.payload[..], &hex(v, "payload")[..], "{}", v["name"]);
    f
}

fn raw(s: &str) -> RawString {
    RawString::new(s).unwrap()
}

fn encoded(f: &Frame) -> Vec<u8> {
    let mut b = BytesMut::new();
    f.encode(&mut b).unwrap();
    b.to_vec()
}

#[test]
fn host_to_client_vectors_decode_and_roundtrip() {
    let mut seen = 0;
    for v in vectors() {
        let name = v["name"].as_str().unwrap();
        if !name.starts_with("h2c-") {
            continue;
        }
        let f = frame(&v);
        let msg = HostMessage::from_frame(&f).unwrap();
        assert!(!matches!(msg, HostMessage::Unknown(_)), "{name}");
        assert_eq!(msg.id(), f.id);
        let out = msg.to_frame().unwrap();
        // Spec: markers carry `'1'`, keepalive is empty, and the 0x190 host variant has no NUL.
        if name == "h2c-0x190-redirect" {
            assert_eq!(&out.payload[..out.payload.len() - 1], &f.payload[..]);
        } else {
            assert_eq!(encoded(&out), hex(&v, "frame"), "{name}");
        }
        seen += 1;
    }
    assert_eq!(seen, 17);
}

#[test]
fn host_message_contents() {
    let own = HostMessage::from_frame(&frame(&case("h2c-0x71-join-own"))).unwrap();
    let HostMessage::UserJoined(e) = own else {
        panic!("{own:?}")
    };
    assert_eq!(e.name.as_bytes(), b"wpnpobs123_43302");
    assert_eq!(e.ip, Ipv4Addr::UNSPECIFIED);
    assert_eq!(e.port, 6699);
    assert_eq!(e.line_type, LineType::Isdn128k);
    assert_eq!((e.files, e.flags), (0, UserFlags(0)));

    let op = HostMessage::from_frame(&frame(&case("h2c-0x72-list-op"))).unwrap();
    let HostMessage::UserListed(e) = op else {
        panic!()
    };
    assert_eq!(e.ip, Ipv4Addr::new(10, 1, 2, 3));
    assert_eq!(e.files, 120);
    assert!(e.flags.op() && !e.flags.voice());

    let real = HostMessage::from_frame(&frame(&case("h2c-0x75-join-realip"))).unwrap();
    let HostMessage::UserJoinedReal(r) = real else {
        panic!()
    };
    assert_eq!(r.real_ip, Ipv4Addr::new(10, 9, 9, 9));
    assert_eq!(r.entry.name.as_bytes(), b"Joiner321_22222");

    let legacy = HostMessage::from_frame(&frame(&case("h2c-0x6e-legacy-join"))).unwrap();
    let HostMessage::LegacyJoined(e) = legacy else {
        panic!()
    };
    assert_eq!(e.flags, UserFlags(0));

    let upd = HostMessage::from_frame(&frame(&case("h2c-0x74-rename"))).unwrap();
    let HostMessage::UserUpdated(u) = upd else {
        panic!()
    };
    assert_eq!(u.old.name, u.new.name);
    assert_eq!(u.new.line_type, LineType::Dsl);
    assert_eq!(u.new.flags, UserFlags(1));

    let HostMessage::Chat(c) = HostMessage::from_frame(&frame(&case("h2c-0xc9-chat-op"))).unwrap()
    else {
        panic!()
    };
    assert_eq!(c.sender.as_bytes(), b"Alice");
    assert_eq!(c.text.as_bytes(), b"hello world");
    assert_eq!(c.flag, Some(true));
    let HostMessage::Chat(c) = HostMessage::from_frame(&frame(&case("h2c-0xc9-chat"))).unwrap()
    else {
        panic!()
    };
    assert_eq!(c.flag, None);

    let HostMessage::Redirect(r) =
        HostMessage::from_frame(&frame(&case("h2c-0x190-redirect"))).unwrap()
    else {
        panic!()
    };
    assert_eq!(r.as_bytes(), b"Other Room_0100007F1A2A");
    let ch = ChannelName::parse(r.as_bytes()).unwrap();
    assert_eq!(ch.addr.ip(), &Ipv4Addr::LOCALHOST);
    assert_eq!(ch.addr.port(), 6698);
}

#[test]
fn legacy_downgrade() {
    let join = HostMessage::from_frame(&frame(&case("h2c-0x71-join-own"))).unwrap();
    let f = join.to_legacy_frame().unwrap();
    assert_eq!(f.id, id::LEGACY_JOINED);
    assert_eq!(f.payload.len(), "wpnpobs123_43302".len() + 1 + 12);
    let sys = HostMessage::System(raw("hi")).to_legacy_frame().unwrap();
    assert_eq!(
        (sys.id, &sys.payload[..]),
        (id::ACTION_LINE, &b"\0hi\0"[..])
    );
    // 06-chat §4.1: `>`, NUL, text, NUL.
    let prompt = HostMessage::NameLine(raw("hi")).to_legacy_frame().unwrap();
    assert_eq!(
        (prompt.id, &prompt.payload[..]),
        (id::ACTION_LINE, &b">\0hi\0"[..])
    );
    let upd = HostMessage::from_frame(&frame(&case("h2c-0x74-rename"))).unwrap();
    let f = upd.to_legacy_frame().unwrap();
    assert_eq!(f.id, id::LEGACY_UPDATED);
    let back = HostMessage::from_frame(&f).unwrap();
    assert!(matches!(back, HostMessage::LegacyUpdated(_)));
}

#[test]
fn client_to_host_vectors() {
    for v in vectors() {
        let name = v["name"].as_str().unwrap();
        if !name.starts_with("c2h-") {
            continue;
        }
        let f = frame(&v);
        let msg = ClientMessage::from_frame(&f).unwrap();
        assert!(!matches!(msg, ClientMessage::Unknown(_)), "{name}");
        assert_eq!(
            encoded(&msg.to_frame().unwrap()),
            hex(&v, "frame"),
            "{name}"
        );
    }
    // 0x1450: the whole payload is the line, no NUL (06-chat §6).
    for (name, text) in [
        ("c2h-0x1450-text", &b"hello mx host"[..]),
        ("c2h-0x1450-me", b"/me waves at mx"),
    ] {
        let ClientMessage::Line(l) = ClientMessage::from_frame(&frame(&case(name))).unwrap() else {
            panic!("{name}")
        };
        assert_eq!(l.as_bytes(), text, "{name}");
    }
    let ClientMessage::InfoUpdate(i) =
        ClientMessage::from_frame(&frame(&case("c2h-0x65-info"))).unwrap()
    else {
        panic!()
    };
    assert_eq!(i.port, 6699);
    assert_eq!(i.files, 42);
    assert_eq!(i.name.as_bytes(), b"wpnpobs123_43302");
}

#[test]
fn live_login_frame() {
    let v = case("chat-handshake-live");
    let mut b = BytesMut::from(&hex(&v, "client_plain")[..]);
    let marker = Frame::decode(&mut b).unwrap().unwrap();
    assert_eq!(
        ClientMessage::from_frame(&marker).unwrap(),
        ClientMessage::NewClient
    );
    assert_eq!(
        encoded(&ClientMessage::NewClient.to_frame().unwrap()),
        hex(&v, "client_plain")[..5]
    );
    let login = Frame::decode(&mut b).unwrap().unwrap();
    assert!(b.is_empty());
    let ClientMessage::Login(l) = ClientMessage::from_frame(&login).unwrap() else {
        panic!()
    };
    assert_eq!(l.channel.as_bytes(), b"WinMxWorld.Com_BABA1354BABE");
    assert_eq!(l.line_type, LineType::Isdn128k);
    assert_eq!(l.ip, Ipv4Addr::UNSPECIFIED);
    assert_eq!(l.port, 6699);
    assert_eq!(l.files, 0);
    assert_eq!(l.name.as_bytes(), b"wpnpobs123_43302");
    assert_eq!(l.to_bytes().unwrap(), login.payload);
    let ch = ChannelName::parse(l.channel.as_bytes()).unwrap();
    assert_eq!(ch.base.as_bytes(), b"WinMxWorld.Com");
    assert_eq!(*ch.addr.ip(), Ipv4Addr::new(84, 19, 186, 186));
    assert_eq!(ch.addr.port(), 0xBABE);

    // Host side: the plaintext up to the topic.
    let mut b = BytesMut::from(&hex(&v, "host_plain")[..]);
    let mut msgs = Vec::new();
    while let Some(f) = Frame::decode(&mut b).unwrap() {
        msgs.push(HostMessage::from_frame(&f).unwrap());
    }
    assert!(b.is_empty());
    assert_eq!(msgs[0], HostMessage::LoginAccepted);
    assert_eq!(msgs[1], HostMessage::LoginMarker);
    assert!(matches!(msgs[2], HostMessage::Unknown(_)));
    assert!(matches!(&msgs[3], HostMessage::Unknown(f) if f.id == id::EXT_9905));
    let HostMessage::Topic(t) = &msgs[4] else {
        panic!("{msgs:?}")
    };
    assert_eq!(t.as_bytes(), b"Welcome to the WinMXWorld.com Room!");
}

#[test]
fn login_must_be_exact() {
    let v = case("chat-handshake-live");
    let mut b = BytesMut::from(&hex(&v, "client_plain")[..]);
    let _ = Frame::decode(&mut b).unwrap();
    let login = Frame::decode(&mut b).unwrap().unwrap();
    let mut longer = login.payload.to_vec();
    longer.push(0);
    assert!(Login::decode(&longer).is_err());
    assert!(Login::decode(&login.payload[..login.payload.len() - 1]).is_err());
}

#[test]
fn channel_name_vectors() {
    let mut n = 0;
    for v in vectors() {
        if !v["name"].as_str().unwrap().starts_with("channel-name-") {
            continue;
        }
        let ip: Ipv4Addr = v["ip"].as_str().unwrap().parse().unwrap();
        let port = u16::try_from(v["port"].as_u64().unwrap()).unwrap();
        let c = ChannelName::new(raw(v["base"].as_str().unwrap()), ip, port);
        let want = v["channel_name"].as_str().unwrap();
        assert_eq!(c.to_raw().as_bytes(), want.as_bytes());
        assert_eq!(ChannelName::parse(want.as_bytes()).unwrap(), c);
        n += 1;
    }
    assert_eq!(n, 4);
    assert!(ChannelName::parse(b"short").is_err());
    assert!(ChannelName::parse(b"Lobby_0100007F1A2G").is_err());
    assert!(ChannelName::matches_base(b"Lobby_0100007F1A2A", b"Lobby"));
    assert!(ChannelName::matches_base(b"Lobby_FFFFFFFFFFFF", b"Lobby"));
    assert!(!ChannelName::matches_base(b"Lobby_0100007F1A2A", b"lobby"));
    assert!(!ChannelName::matches_base(b"_0100007F1A2A", b""));
}

#[test]
fn user_name_vectors() {
    for v in vectors() {
        let name = v["name"].as_str().unwrap();
        if !name.starts_with("chat-username-") {
            continue;
        }
        let user = v["user_name"].as_str().unwrap().as_bytes();
        // Every vector runs with the default settings (shape 0, uniqueness 1, display 1).
        let mode = NameRules::default();
        assert_eq!(
            mode.valid_shape(user),
            v["valid"].as_bool().unwrap(),
            "{name}"
        );
        if let Some(d) = v["display_name"].as_str() {
            let others: [&[u8]; 0] = [];
            assert_eq!(mode.display_name(user, others), d.as_bytes(), "{name}");
        }
    }
}

#[test]
fn name_collisions() {
    // Default uniqueness ignores the last six bytes: same nick and digits collide, other
    // digits do not (06-chat §3.4).
    let m = NameRules::default();
    assert!(m.collides(b"Raps111_51899", b"Raps111_12345"));
    assert!(m.collides(b"Alice000_00001", b"ALICE000_20000"));
    assert!(!m.collides(b"Raps111_51899", b"Raps222_12345"));
    assert!(!m.collides(b"Alice000_00001", b"Alicia000_00001"));
    // Bytes above 0x7F are not folded.
    assert!(!m.collides("\u{c9}x111_12345".as_bytes(), "\u{e9}x111_12345".as_bytes()));
    let ignore9 = NameRules { uniqueness: 0, ..m };
    assert!(ignore9.collides(b"Raps111_51899", b"Raps222_12345"));
    let ignore0 = NameRules { uniqueness: 2, ..m };
    assert!(ignore0.collides(b"x_12345", b"X_12345"));
    assert!(!ignore0.collides(b"x_12345", b"x_12346"));
    assert!(NameRules { uniqueness: 3, ..m }.requires_same_ip());
}

#[test]
fn name_shapes_and_display() {
    let d = NameRules::default();
    assert!(d.valid_shape(b"Raps111_51899"));
    assert!(!d.valid_shape(b"Raps_51899"));
    // The shape setting is the minimum of the three settings.
    let relaxed = NameRules {
        shape: 1,
        uniqueness: 1,
        display: 1,
    };
    assert!(relaxed.valid_shape(b"Raps_51899") && !relaxed.valid_shape(b"Raps_5189"));
    assert!(
        !NameRules {
            shape: 1,
            uniqueness: 0,
            display: 1
        }
        .valid_shape(b"Raps_51899")
    );
    // Display: default drops six bytes (nick and digits stay), mode 0 drops nine.
    let none: [&[u8]; 0] = [];
    assert_eq!(d.display_name(b"Raps111_51899", none), b"Raps111");
    assert_eq!(
        NameRules { display: 0, ..d }.display_name(b"Raps111_51899", none),
        b"Raps"
    );
    assert_eq!(
        NameRules { display: 2, ..d }.display_name(b"Raps111_51899", none),
        b"Raps111_51899"
    );
    // A same-length name that shares more than the nick keeps the full name apart.
    assert_eq!(
        d.display_name(b"Raps111_51899", [&b"RAPS111_51800"[..]]),
        b"Raps111_51899"
    );
}

#[test]
fn list_messages() {
    let v = case("list-request-0x238d");
    let mut b = BytesMut::from(&hex(&v, "frame")[..]);
    let f = Frame::decode(&mut b).unwrap().unwrap();
    assert_eq!(f.id, id::LIST_REQUEST);
    assert_eq!(ListRequest::decode(&f.payload).unwrap(), ListRequest);
    assert_eq!(f.payload, ListRequest.to_bytes().unwrap());

    let v = case("list-entry-0x238e");
    let mut b = BytesMut::from(&hex(&v, "frame")[..]);
    let f = Frame::decode(&mut b).unwrap().unwrap();
    assert_eq!(f.id, id::LIST_ENTRY);
    let e = ListEntry::decode(&f.payload).unwrap();
    assert_eq!(u64::from(e.users), v["users"].as_u64().unwrap());
    assert_eq!(u64::from(e.max), v["max"].as_u64().unwrap());
    assert_eq!(
        e.name.as_bytes(),
        v["room_name"].as_str().unwrap().as_bytes()
    );
    assert_eq!(e.topic.as_bytes(), v["topic"].as_str().unwrap().as_bytes());
    assert_eq!(e.to_bytes().unwrap(), f.payload);
    let ch = e.channel().unwrap();
    assert_eq!(ch.base.as_bytes(), b"Test Room");
    assert_eq!(*ch.addr.ip(), Ipv4Addr::new(85, 10, 193, 14));
    assert_eq!(ch.addr.port(), 4000);
}

#[test]
fn announce_datagram() {
    let v = case("announce-G-datagram");
    let plain = hex(&v, "payload");
    assert!(Announce::looks_like(&plain));
    let a = Announce::decode(&plain).unwrap();
    assert_eq!(a.token, 0x1122_3344);
    assert_eq!((a.users, a.max, a.port), (9, 500, 6699));
    assert_eq!(a.base.as_bytes(), b"Test Room");
    assert_eq!(a.topic.as_bytes(), b"a topic");
    assert_eq!(a.to_bytes().unwrap(), plain);
    let name = a.channel_name(Ipv4Addr::new(85, 10, 193, 14));
    assert_eq!(name.to_raw().as_bytes(), b"Test Room_0EC10A551A2B");
    let e = a.list_entry(Ipv4Addr::LOCALHOST);
    assert_eq!(e.name.as_bytes(), b"Test Room_0100007F1A2B");

    // Missing terminators at the end are tolerated; size limits and the letter are enforced.
    assert!(Announce::decode(&plain[..plain.len() - 1]).is_ok());
    let mut bad = plain.clone();
    bad[0] = b'N';
    assert!(Announce::decode(&bad).is_err());
    let mut bad = plain.clone();
    bad[5..9].copy_from_slice(&601u32.to_le_bytes());
    assert!(Announce::decode(&bad).is_err());
    assert!(Announce::decode(&plain[..14]).is_err());
}

#[test]
fn tolerant_receivers() {
    // Missing NUL at the end, trailing garbage, empty payloads, unknown IDs.
    let f = Frame::new(id::TOPIC, &b"no nul"[..]);
    assert!(
        matches!(HostMessage::from_frame(&f).unwrap(), HostMessage::Topic(t) if t.as_bytes() == b"no nul")
    );
    let f = Frame::new(id::TOPIC, &b""[..]);
    assert!(matches!(HostMessage::from_frame(&f).unwrap(), HostMessage::Topic(t) if t.is_empty()));
    let f = Frame::new(id::KEEPALIVE, &b"\xe8\xfd\0\0"[..]);
    assert_eq!(HostMessage::from_frame(&f).unwrap(), HostMessage::Keepalive);
    let f = Frame::new(id::EXT_9905, &b"x\0y\0"[..]);
    assert!(matches!(
        HostMessage::from_frame(&f).unwrap(),
        HostMessage::Unknown(_)
    ));
    let f = Frame::new(id::CHAT_LINE, &b"Al\0hi\0\x01extra"[..]);
    assert!(
        matches!(HostMessage::from_frame(&f).unwrap(), HostMessage::Chat(c) if c.flag == Some(true))
    );
    // Truncated user entry: malformed, dropped.
    let f = Frame::new(id::USER_LISTED, &b"Al\0\x01\x02"[..]);
    assert!(HostMessage::from_frame(&f).is_err());
}
