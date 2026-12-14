//! Transfer messages (05-transfer §2–§4): round trips, limits and the spec's wire example.

use std::net::{Ipv4Addr, SocketAddrV4};

use wpnp_proto::Payload;
use wpnp_proto::frame::Frame;
use wpnp_proto::session::{FromPrimary, ToPrimary};
use wpnp_proto::transfer::direct::{
    GetRequest, Mode, PushReply, RangeAction, RangeRecord, SendRequest,
};
use wpnp_proto::transfer::relay::{
    Body, FailureBody, FileRequestBody, Packet, PushRequestBody, QueuePositionBody, ReadyBody,
};
use wpnp_proto::transfer::{
    FailureKind, QueuePosition, RefusalStatus, RequestFile, StartTransfer, TransferFailure,
    UploadRefused, UploadRequest, id,
};
use wpnp_proto::types::{LineType, PeerId, RawString, UserName};

fn s(v: &str) -> RawString {
    RawString::try_from(v).unwrap()
}

fn user(v: &str) -> UserName {
    UserName(s(v))
}

fn node() -> PeerId {
    PeerId::new(SocketAddrV4::new(Ipv4Addr::new(173, 25, 117, 74), 45424))
}

#[test]
fn request_file_layout() {
    let m = RequestFile {
        node: node(),
        user: user("bob_77"),
        path: s("Music\\a.mp3"),
        queue: true,
    };
    let b = m.to_bytes().unwrap();
    let mut want = b"WinMX 4a7519adb170\0bob_77\0Music\\a.mp3\0".to_vec();
    want.push(1);
    assert_eq!(&b[..], &want[..]);
    assert_eq!(RequestFile::decode(&b).unwrap(), m);
    // Any non-zero option byte means "queue".
    let last = want.len() - 1;
    want[last] = 9;
    assert!(RequestFile::decode(&want).unwrap().queue);
}

#[test]
fn limits_are_enforced_both_ways() {
    let long_name = "n".repeat(62);
    let m = RequestFile {
        node: node(),
        user: user(&long_name),
        path: s("x"),
        queue: false,
    };
    assert!(m.to_bytes().is_err());
    let mut raw = b"WinMX 4a7519adb170\0".to_vec();
    raw.extend_from_slice(long_name.as_bytes());
    raw.extend_from_slice(b"\0x\0\0");
    assert!(RequestFile::decode(&raw).is_err());
    let mut raw = b"WinMX 4a7519adb170\0bob\0".to_vec();
    raw.extend_from_slice("p".repeat(901).as_bytes());
    raw.extend_from_slice(b"\0\0");
    assert!(RequestFile::decode(&raw).is_err());
    assert!(RequestFile::decode(b"WinMX 4a7519adb170\0bob\0x\0").is_err());
}

#[test]
fn refusal_status_word() {
    assert_eq!(RefusalStatus::busy(5).0, 0x2_0005);
    assert!(RefusalStatus::busy(5).is_busy());
    assert_eq!(RefusalStatus::busy(5).queue_len(), 5);
    assert_eq!(RefusalStatus::busy(5).text(), s("Busy (5 in queue)"));
    assert_eq!(RefusalStatus::NOT_SHARED.text(), s("File not shared"));
    // Any code but 2 is "not shared".
    assert_eq!(RefusalStatus(0x0007_0003).text(), s("File not shared"));
    let m = UploadRefused {
        node: node(),
        user: user("d_1"),
        path: s("p"),
        status: RefusalStatus::busy(3),
    };
    let b = m.to_bytes().unwrap();
    assert_eq!(&b[b.len() - 4..], &[3, 0, 2, 0]);
    assert_eq!(UploadRefused::decode(&b).unwrap(), m);
}

#[test]
fn failure_kind() {
    let mk = |t: &str| TransferFailure {
        node: node(),
        user: user("u_1"),
        path: s("p"),
        status: s(t),
    };
    assert_eq!(
        mk("Busy (12 in queue)").kind(),
        FailureKind::Busy { queue: Some(12) }
    );
    assert_eq!(mk("Busy (x").kind(), FailureKind::Busy { queue: None });
    assert_eq!(
        mk("File not shared").kind(),
        FailureKind::Failed(s("File not shared"))
    );
    assert_eq!(mk("Busy now").kind(), FailureKind::Failed(s("Busy now")));
}

#[test]
fn start_transfer_roundtrip_and_ip_order() {
    let m = StartTransfer {
        local: user("me_1"),
        node: node(),
        user: user("u_2"),
        path: s("a\\b.txt"),
        ip: Ipv4Addr::new(10, 1, 2, 3),
        port: 6699,
    };
    let b = m.to_bytes().unwrap();
    assert_eq!(&b[b.len() - 6..], &[10, 1, 2, 3, 0x2B, 0x1A]);
    assert_eq!(StartTransfer::decode(&b).unwrap(), m);
}

#[test]
fn upload_request_line_type_is_u16() {
    let m = UploadRequest {
        node: node(),
        user: user("d_1"),
        path: s("p"),
        line_type: LineType::Dsl,
        queue: false,
    };
    let b = m.to_bytes().unwrap();
    assert_eq!(&b[b.len() - 3..], &[8, 0, 0]);
    assert_eq!(UploadRequest::decode(&b).unwrap(), m);
}

#[test]
fn enums_dispatch_by_id() {
    let m = ToPrimary::RequestFile(RequestFile {
        node: node(),
        user: user("u_1"),
        path: s("p"),
        queue: false,
    });
    let f = m.to_frame().unwrap();
    assert_eq!(f.id, id::REQUEST_FILE);
    assert_eq!(ToPrimary::from_frame(&f).unwrap(), m);
    // An S→P ID is unknown to the P→S dispatcher.
    assert!(matches!(
        FromPrimary::from_frame(&f).unwrap(),
        FromPrimary::Unknown(u) if u == f
    ));
    let f = Frame::new(id::QUEUE_POSITION, b"a\0b\0c\0".to_vec());
    assert!(FromPrimary::from_frame(&f).is_err());
    let q = FromPrimary::QueuePosition(QueuePosition {
        node: node(),
        user: user("u_1"),
        path: s("p"),
        position: 4,
    });
    assert_eq!(FromPrimary::from_frame(&q.to_frame().unwrap()).unwrap(), q);
    assert!(id::is_transfer(0x1F40) && id::is_transfer(0x1FFF) && !id::is_transfer(0x2000));
}

#[test]
fn m_packet_forms_and_lengths() {
    let a = [1, 2, 3, 4, 5, 6];
    let b = [7, 8, 9, 10, 11, 12];
    let offer = Packet::Offer { tok_a: a };
    assert_eq!(
        &offer.to_bytes().unwrap()[..],
        b"MA\x01\x02\x03\x04\x05\x06"
    );
    let ch = Packet::Challenge { tok_a: a, tok_b: b };
    let bytes = ch.to_bytes().unwrap();
    assert_eq!(bytes.len(), 14);
    assert_eq!(Packet::decode(&bytes).unwrap(), ch);
    let d = Packet::Delivered { tok_a: a, tok_b: b };
    assert_eq!(Packet::decode(&d.to_bytes().unwrap()).unwrap(), d);

    // Wrong lengths are errors.
    assert!(Packet::decode(b"MA\x01\x02\x03\x04\x05").is_err());
    assert!(Packet::decode(b"MA\x01\x02\x03\x04\x05\x06\x07").is_err());
    let mut long_b = bytes.to_vec();
    long_b.push(0);
    assert!(Packet::decode(&long_b).is_err());
    // `C` needs at least 17 bytes and a known subtype.
    let mut c = b"MC".to_vec();
    c.extend_from_slice(&a);
    c.extend_from_slice(&b);
    c.push(1);
    assert!(Packet::decode(&c).is_err());
    c.extend_from_slice(b"\x00\x08");
    assert!(Packet::decode(&c).is_err()); // no strings
    let mut bad = b"MC".to_vec();
    bad.extend_from_slice(&a);
    bad.extend_from_slice(&b);
    bad.extend_from_slice(&[9, 0, 0]);
    assert!(Packet::decode(&bad).is_err());
    assert!(Packet::decode(b"MZ\x01\x02\x03\x04\x05\x06").is_err());
    assert!(Packet::decode(b"NA\x01\x02\x03\x04\x05\x06").is_err());
}

#[test]
fn m_bodies_roundtrip_and_deliver() {
    let tok_a = [1; 6];
    let tok_b = [2; 6];
    let ip = Ipv4Addr::new(1, 2, 3, 4);
    let bodies = [
        Body::FileRequest(FileRequestBody {
            queue: true,
            line_type: 7,
            src: user("d_1"),
            dst: user("u_2"),
            path: s("C:\\x.mp3"),
        }),
        Body::PushRequest(PushRequestBody {
            ip,
            port: 6699,
            src: user("d_1"),
            dst: user("u_2"),
            path: s("x"),
        }),
        Body::Failure(FailureBody {
            src: user("u_2"),
            dst: user("d_1"),
            path: s("x"),
            status: s("Busy (2 in queue)"),
        }),
        Body::Ready(ReadyBody {
            ip,
            port: 0,
            src: user("u_2"),
            dst: user("d_1"),
            path: s("x"),
        }),
        Body::QueuePosition(QueuePositionBody {
            src: user("u_2"),
            dst: user("d_1"),
            path: s("x"),
            position: 3,
        }),
    ];
    for (i, body) in bodies.into_iter().enumerate() {
        let p = Packet::Message {
            tok_a,
            tok_b,
            body: body.clone(),
        };
        let b = p.to_bytes().unwrap();
        assert!(b.len() >= 17);
        assert_eq!(&b[..2], b"MC");
        assert_eq!(b[14], i as u8 + 1);
        assert_eq!(Packet::decode(&b).unwrap(), p);
    }

    // Layout of subtype 4: ip, port, SRC, DST, PATH.
    let ready = ReadyBody {
        ip,
        port: 6699,
        src: user("u"),
        dst: user("d"),
        path: s("p"),
    };
    let mut out = bytes::BytesMut::new();
    Body::Ready(ready.clone()).encode(&mut out).unwrap();
    assert_eq!(&out[..], b"\x01\x02\x03\x04\x2b\x1au\0d\0p\0");

    let src_node = node();
    let st = ready.deliver(src_node.clone());
    assert_eq!(st.local, user("d"));
    assert_eq!(st.user, user("u"));
    assert_eq!((st.ip, st.port), (ip, 6699));
    assert_eq!(st.node, src_node);
}

#[test]
fn m_conversions_from_signalling() {
    let req = RequestFile {
        node: node(),
        user: user("u_2"),
        path: s("p"),
        queue: true,
    };
    let body = FileRequestBody::from_request(&req, user("d_1"), LineType::Cable);
    assert_eq!(
        (body.src.clone(), body.dst.clone()),
        (user("d_1"), user("u_2"))
    );
    let up = body.deliver(PeerId::new(SocketAddrV4::new(Ipv4Addr::new(9, 9, 9, 9), 1)));
    assert_eq!(up.user, user("d_1"));
    assert_eq!(up.line_type, LineType::Cable);
    assert!(up.queue);

    let refusal = UploadRefused {
        node: node(),
        user: user("d_1"),
        path: s("p"),
        status: RefusalStatus::busy(4),
    };
    let f = FailureBody::from_refusal(&refusal, user("u_2"));
    assert_eq!(f.status, s("Busy (4 in queue)"));
    assert_eq!(
        f.deliver(node()).kind(),
        FailureKind::Busy { queue: Some(4) }
    );
}

#[test]
fn get_request_wire_example() {
    // Spec §4.2 wire example.
    let r = GetRequest {
        name: user("alice_1234"),
        path: s("C:\\Music\\a.mp3"),
        mode: Mode::Offset(0),
    };
    let wire = r.to_wire().unwrap();
    assert_eq!(&wire[..], b"GETalice_1234 \"C:\\Music\\a.mp3\" 0");
    assert_eq!(GetRequest::parse(&wire[3..]).unwrap(), r);
    let m = GetRequest {
        mode: Mode::Ranges,
        ..r.clone()
    };
    assert_eq!(
        &m.to_wire().unwrap()[..],
        b"GETalice_1234 \"C:\\Music\\a.mp3\" M"
    );
    assert_eq!(
        GetRequest::parse(b"x_1 \"a b\" 1234567890").unwrap().mode,
        Mode::Offset(1_234_567_890)
    );
}

#[test]
fn request_line_parsing_edge_cases() {
    use wpnp_proto::Error;
    // Incomplete lines are `Truncated` so a reader can wait for more.
    for partial in [
        &b"alice"[..],
        b"alice \"C:\\a",
        b"alice \"C:\\a\"",
        b"alice \"C:\\a\" ",
    ] {
        assert!(
            matches!(GetRequest::parse(partial), Err(Error::Truncated { .. })),
            "{partial:?}"
        );
    }
    // Malformed ones are not.
    for bad in [
        &b"alice C:\\a 0"[..],
        b" \"a\" 0",
        b"alice \"a\" -1",
        b"alice \"a\" 1x",
        b"alice \"a\" 99999999999999999999999",
    ] {
        assert!(
            matches!(GetRequest::parse(bad), Err(Error::Invalid { .. })),
            "{bad:?}"
        );
    }
    // Trailing NUL / CRLF are tolerated; a space in the name or a quote in the path is refused
    // on encode.
    assert_eq!(
        GetRequest::parse(b"a \"p\" 5\r\n").unwrap().mode,
        Mode::Offset(5)
    );
    let bad_name = GetRequest {
        name: user("a b"),
        path: s("p"),
        mode: Mode::Ranges,
    };
    assert!(bad_name.to_wire().is_err());
    let bad_path = GetRequest {
        name: user("a"),
        path: s("p\"q"),
        mode: Mode::Ranges,
    };
    assert!(bad_path.to_wire().is_err());
}

#[test]
fn send_request_and_push_reply() {
    let r = SendRequest {
        name: user("bob_9"),
        path: s("Music\\b.mp3"),
        size: 4_000_000,
    };
    let wire = r.to_wire().unwrap();
    assert_eq!(&wire[..], b"SENDbob_9 \"Music\\b.mp3\" 4000000");
    assert_eq!(SendRequest::parse(&wire[4..]).unwrap(), r);
    assert!(SendRequest::parse(b"bob \"p\" M").is_err());
    assert_eq!(
        PushReply::parse(b"1048576").unwrap(),
        PushReply(Mode::Offset(1_048_576))
    );
    assert_eq!(PushReply::parse(b"M").unwrap(), PushReply(Mode::Ranges));
    assert_eq!(&PushReply(Mode::Offset(7)).to_wire()[..], b"7");
    assert_eq!(&PushReply(Mode::Ranges).to_wire()[..], b"M");
    assert!(PushReply::parse(b"").is_err());
    assert!(PushReply::parse(b"MM").is_err());
}

#[test]
fn range_records() {
    let r = RangeRecord {
        start: 0x0102_0304,
        end: 0x0A0B_0C0D,
    };
    assert_eq!(r.to_bytes(), [4, 3, 2, 1, 0x0D, 0x0C, 0x0B, 0x0A]);
    assert_eq!(RangeRecord::from_bytes(r.to_bytes()), r);
    assert_eq!(r.action(), RangeAction::Request);
    assert_eq!(RangeRecord::IGNORED.action(), RangeAction::Ignore);
    assert_eq!(RangeRecord::CLEAR.action(), RangeAction::Clear);
    assert_eq!(RangeRecord { start: 10, end: 4 }.len(), 0);
    assert!(RangeRecord { start: 10, end: 10 }.is_empty());
    assert_eq!(RangeRecord { start: 10, end: 14 }.len(), 4);
}
