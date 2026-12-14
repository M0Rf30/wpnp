//! Property tests: round trips, decoder robustness, and the behaviours fixed for 0.1.0.
//!
//! Every property runs with a fixed seed, so a failure reproduces.

use std::net::{Ipv4Addr, SocketAddrV4};

use bytes::{Bytes, BytesMut};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};
use wpnp_proto::cache::{BlockRange, Blocklist, CacheSession, NodeRecord};
use wpnp_proto::chat::{ChannelName, ClientMessage, HostMessage};
use wpnp_proto::frame::{Frame, MAX_PAYLOAD};
use wpnp_proto::plink::{self, PFrame, PHeader};
use wpnp_proto::search::MediaCode;
use wpnp_proto::secondary::{Keepalive, Login, PmAck, SendPm, SetQueueStatus};
use wpnp_proto::session::{FromPrimary, ToPrimary};
use wpnp_proto::transfer::direct;
use wpnp_proto::types::{FileHash, LineType, PeerId, QueueStatus, RawString, UserName};
use wpnp_proto::udp::UdpMessage;
use wpnp_proto::{Error, Payload};

fn config() -> Config {
    Config {
        cases: 256,
        rng_seed: RngSeed::Fixed(0x57_50_4e_50),
        failure_persistence: None,
        ..Config::default()
    }
}

// --- strategies -------------------------------------------------------------------------------

/// Bytes without NUL, as `RawString` requires.
fn raw(max: usize) -> impl Strategy<Value = RawString> {
    prop::collection::vec(1..=255u8, 0..=max).prop_map(|v| RawString::new(v).unwrap())
}

fn addr() -> impl Strategy<Value = SocketAddrV4> {
    (any::<[u8; 4]>(), any::<u16>())
        .prop_map(|(ip, port)| SocketAddrV4::new(Ipv4Addr::from(ip), port))
}

fn node_record() -> impl Strategy<Value = NodeRecord> {
    (addr(), any::<u16>(), any::<u8>(), any::<u8>(), any::<u16>()).prop_map(
        |(a, tcp, p, s, age)| {
            let mut r = NodeRecord::new(*a.ip(), a.port(), tcp);
            r.spare_primary = p;
            r.spare_secondary = s;
            r.age_s = age;
            r
        },
    )
}

// --- framing ----------------------------------------------------------------------------------

proptest! {
    #![proptest_config(config())]

    /// Frames cut at arbitrary points of the byte stream come out whole and in order.
    #[test]
    fn frames_survive_any_segmentation(
        frames in prop::collection::vec((any::<u16>(), prop::collection::vec(any::<u8>(), 0..=300)), 0..8),
        cuts in prop::collection::vec(1usize..64, 1..16),
    ) {
        let frames: Vec<Frame> = frames.into_iter().map(|(id, p)| Frame::new(id, p)).collect();
        let mut wire = BytesMut::new();
        for f in &frames {
            f.encode(&mut wire).unwrap();
        }
        let wire = wire.freeze();
        let mut buf = BytesMut::new();
        let mut got = Vec::new();
        let (mut at, mut i) = (0, 0);
        while at < wire.len() {
            let end = (at + cuts[i % cuts.len()]).min(wire.len());
            buf.extend_from_slice(&wire[at..end]);
            at = end;
            i += 1;
            while let Some(f) = Frame::decode(&mut buf).unwrap() {
                got.push(f);
            }
        }
        prop_assert!(buf.is_empty());
        prop_assert_eq!(got, frames);
    }

    /// The frame decoder never panics and never consumes bytes of an incomplete frame.
    #[test]
    fn frame_decoder_is_total(bytes in prop::collection::vec(any::<u8>(), 0..=64)) {
        let mut buf = BytesMut::from(&bytes[..]);
        let before = buf.clone();
        if let Ok(Some(f)) = Frame::decode(&mut buf) {
            prop_assert_eq!(buf.len() + f.wire_len(), before.len());
        } else {
            prop_assert_eq!(buf, before);
        }
    }

    /// A P-frame is encodable exactly when it is decodable (the payload limit is symmetric).
    #[test]
    fn plink_limit_is_symmetric(len in (MAX_PAYLOAD - 2)..=(MAX_PAYLOAD + 3), seq: u32) {
        let hdr = PHeader::new(Ipv4Addr::new(1, 2, 3, 4), 6257, 6699, seq);
        let f = PFrame::new(hdr, vec![b'N'; len]);
        let mut wire = BytesMut::new();
        match f.encode(&mut wire) {
            Ok(()) => {
                prop_assert!(len <= plink::MAX_PAYLOAD);
                prop_assert_eq!(PFrame::decode(&mut wire).unwrap().unwrap(), f);
            }
            Err(e) => {
                prop_assert!(len > plink::MAX_PAYLOAD);
                let too_long = matches!(e, Error::PayloadTooLong { .. });
                prop_assert!(too_long);
                prop_assert!(wire.is_empty());
            }
        }
    }

    #[test]
    fn plink_header_round_trips(hdr in (addr(), any::<u16>(), any::<u32>(), any::<[u8; 3]>()), body in prop::collection::vec(any::<u8>(), 0..=64)) {
        let (a, tcp, seq, [hop, sp, ss]) = hdr;
        let mut h = PHeader::new(*a.ip(), a.port(), tcp, seq);
        h.hop = hop;
        h.spare_primary = sp;
        h.spare_secondary = ss;
        let f = PFrame::new(h, body);
        let mut wire = BytesMut::new();
        f.encode(&mut wire).unwrap();
        prop_assert_eq!(wire.len(), f.wire_len());
        prop_assert_eq!(PFrame::decode(&mut wire).unwrap().unwrap(), f);
    }

    /// The sequence counter never leaves its range, whatever it is fed.
    #[test]
    fn counter_stays_in_range(c: u32) {
        let n = plink::next_counter(c);
        prop_assert!((plink::SEQUENCE_START..=plink::SEQUENCE_MAX).contains(&n));
    }
}

// --- decoders: no panic, and a decoded value re-encodes to something that decodes to itself ---

fn fixed_point<M: Payload + PartialEq + std::fmt::Debug>(
    bytes: &[u8],
) -> Result<(), TestCaseError> {
    if let Ok(m) = M::decode(bytes)
        && let Ok(again) = m.to_bytes()
    {
        prop_assert_eq!(M::decode(&again).unwrap(), m);
    }
    Ok(())
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn session_enums_are_total_and_stable(id: u16, payload in prop::collection::vec(any::<u8>(), 0..=300)) {
        let frame = Frame::new(id, payload);
        if let Ok(m) = ToPrimary::from_frame(&frame) {
            prop_assert_eq!(m.id(), id);
            if let Ok(f) = m.to_frame() {
                prop_assert_eq!(ToPrimary::from_frame(&f).unwrap(), m);
            }
        }
        if let Ok(m) = FromPrimary::from_frame(&frame) {
            prop_assert_eq!(m.id(), id);
            if let Ok(f) = m.to_frame() {
                prop_assert_eq!(FromPrimary::from_frame(&f).unwrap(), m);
            }
        }
    }

    #[test]
    fn chat_enums_are_total_and_stable(id: u16, payload in prop::collection::vec(any::<u8>(), 0..=300)) {
        let frame = Frame::new(id, payload);
        if let Ok(m) = HostMessage::from_frame(&frame)
            && let Ok(f) = m.to_frame()
        {
            prop_assert_eq!(HostMessage::from_frame(&f).unwrap(), m);
        }
        if let Ok(m) = ClientMessage::from_frame(&frame)
            && let Ok(f) = m.to_frame()
        {
            prop_assert_eq!(ClientMessage::from_frame(&f).unwrap(), m);
        }
    }

    #[test]
    fn udp_payloads_are_total_and_stable(bytes in prop::collection::vec(any::<u8>(), 0..=200), letter in prop::sample::select(b"ABCDEQRSTNGJLMKHyzn~2345".to_vec())) {
        fixed_point::<UdpMessage>(&bytes)?;
        let mut with_letter = bytes;
        if let Some(first) = with_letter.first_mut() {
            *first = letter;
        }
        fixed_point::<UdpMessage>(&with_letter)?;
    }

    #[test]
    fn plink_bodies_are_total_and_stable(bytes in prop::collection::vec(any::<u8>(), 0..=200), letter in prop::sample::select(b"ABNOPSTUVW".to_vec())) {
        fixed_point::<wpnp_proto::plink::PBody>(&bytes)?;
        let mut with_letter = bytes;
        if let Some(first) = with_letter.first_mut() {
            *first = letter;
        }
        fixed_point::<wpnp_proto::plink::PBody>(&with_letter)?;
    }

    #[test]
    fn direct_lines_never_panic(line in prop::collection::vec(any::<u8>(), 0..=200)) {
        let _ = direct::GetRequest::parse(&line);
        let _ = direct::SendRequest::parse(&line);
        let _ = direct::PushReply::parse(&line);
    }

    #[test]
    fn blocklist_text_never_panics(text in prop::collection::vec(any::<u8>(), 0..=300)) {
        let _ = Blocklist::parse(&text);
        let _ = Blocklist::parse_stream(&text);
        let _ = CacheSession::parse(&text);
    }
}

// --- messages ---------------------------------------------------------------------------------

proptest! {
    #![proptest_config(config())]

    #[test]
    fn login_round_trips(name in raw(61), lt: u8, port: u16) {
        let m = ToPrimary::Login(Login { name, line_type: LineType::from_u8(lt), port });
        let f = m.to_frame().unwrap();
        prop_assert_eq!(ToPrimary::from_frame(&f).unwrap(), m);
    }

    #[test]
    fn send_pm_round_trips_and_shares_the_payload(peer in raw(63), user in raw(61), text in raw(900)) {
        let m = SendPm { peer: PeerId(peer), user: UserName(user), text };
        let payload = m.to_bytes().unwrap();
        let back = SendPm::decode_bytes(&payload).unwrap();
        prop_assert_eq!(&back, &m);
        // Zero-copy: the decoded text lies inside the payload buffer.
        if !back.text.is_empty() {
            let range = payload.as_ptr_range();
            let p = back.text.as_bytes().as_ptr();
            prop_assert!(range.contains(&p));
        }
    }

    /// Tolerant messages ignore bytes after their last field (03-secondary §3).
    #[test]
    fn tolerant_messages_ignore_trailing_bytes(
        peer in raw(63), user in raw(61), id: [u8; 12], status in raw(20),
        extra in prop::collection::vec(any::<u8>(), 1..=16),
    ) {
        let m = PmAck { peer: PeerId(peer), user: UserName(user), message_id: id, status };
        let mut b = m.to_bytes().unwrap().to_vec();
        b.extend_from_slice(&extra);
        prop_assert_eq!(PmAck::decode(&b).unwrap(), m);
        prop_assert!(Keepalive::decode(&extra).is_ok());
    }

    /// The four fixed-length messages still demand their exact length.
    #[test]
    fn exact_messages_reject_trailing_bytes(name in raw(61), extra in prop::collection::vec(any::<u8>(), 1..=8)) {
        let mut b = Login { name, line_type: LineType::from_u8(8), port: 1 }.to_bytes().unwrap().to_vec();
        b.extend_from_slice(&extra);
        prop_assert!(Login::decode(&b).is_err());
    }

    #[test]
    fn queue_status_clamps_its_lead_number(free: u16, total: u16) {
        let q = QueueStatus::available(free, total);
        prop_assert!(q.is_valid());
        prop_assert_eq!(q.slots(), Some((free, total)));
        let lead: u32 = std::str::from_utf8(q.as_bytes()).unwrap().split(' ').next().unwrap().parse().unwrap();
        prop_assert!((9000..=9999).contains(&lead));
        let encoded = SetQueueStatus { status: q }.to_bytes();
        prop_assert!(encoded.is_ok());
    }
}

// --- types ------------------------------------------------------------------------------------

proptest! {
    #![proptest_config(config())]

    #[test]
    fn peer_id_round_trips(a in addr()) {
        let id = PeerId::new(a);
        prop_assert_eq!(id.addr(), Some(a));
        prop_assert_eq!(id.as_bytes().len(), 18);
    }

    #[test]
    fn channel_name_round_trips(base in prop::collection::vec(0x21..=0x7eu8, 1..=20), a in addr()) {
        let c = ChannelName::new(RawString::new(&base).unwrap(), a);
        let raw = c.to_raw();
        prop_assert_eq!(ChannelName::parse(raw.as_bytes()).unwrap(), c);
        prop_assert!(raw.as_bytes().ends_with(ChannelName::suffix(a).as_bytes()));
    }

    #[test]
    fn file_hash_text_round_trips(raw in any::<[u8; 20]>()) {
        let h = FileHash::from_bytes(&raw);
        let text = h.to_string();
        prop_assert_eq!(text.len(), 40);
        prop_assert!(text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        prop_assert_eq!(text.parse::<FileHash>().unwrap(), h);
        prop_assert_eq!(text.to_uppercase().parse::<FileHash>().unwrap(), h);
        prop_assert_eq!(h.to_bytes(), raw);
    }

    /// The assigned name always has the `<base><3 digits>_<id>` shape, whatever the base.
    #[test]
    fn assigned_names_have_the_documented_shape(base in raw(61), id: u16, r in 0u32..10_000) {
        let name = UserName::assign(&base, id, |lo, hi| lo + r % (hi - lo + 1));
        prop_assert_eq!(name.client_id(), Some(id));
        let b = name.as_bytes();
        let us = b.iter().rposition(|&c| c == b'_').unwrap();
        prop_assert!(us >= 5);
        prop_assert!(b[us - 3..us].iter().all(u8::is_ascii_digit));
        prop_assert!(us <= 40 + 4);
    }

    #[test]
    fn media_code_matching_ignores_case(code: u8, stem in "[a-z0-9 ]{0,12}", ext in "(mp3|ogg|wav|avi|zip)", kbps in 0u16..400) {
        let lower = format!("{stem}.{ext}");
        let upper = format!("{stem}.{}", ext.to_uppercase());
        let m = MediaCode::from_u8(code);
        prop_assert_eq!(m.matches(lower.as_bytes(), kbps), m.matches(upper.as_bytes(), kbps));
    }

    #[test]
    fn size_text_is_read_exactly(size: u64, other: u64) {
        let text = direct::size_text(size);
        prop_assert_eq!(text.len(), direct::size_text_len(size));
        prop_assert!(direct::verify_size_text(text.as_bytes(), size).is_ok());
        prop_assert_eq!(direct::verify_size_text(text.as_bytes(), other).is_ok(), size == other);
    }
}

// --- peer cache -------------------------------------------------------------------------------

proptest! {
    #![proptest_config(config())]

    #[test]
    fn node_records_round_trip(records in prop::collection::vec(node_record(), 0..=12)) {
        for r in &records {
            prop_assert_eq!(NodeRecord::from_bytes(&r.to_array()), *r);
            prop_assert_eq!(r.udp_addr(), SocketAddrV4::new(r.ip, r.udp_port));
        }
        let mut b = BytesMut::new();
        NodeRecord::encode_list(&records, &mut b);
        prop_assert_eq!(b.len(), records.len() * NodeRecord::LEN);
        prop_assert_eq!(NodeRecord::decode_list(&b), records);
    }

    #[test]
    fn cache_session_build_parses_back(digit in b'0'..=b'9', block: [u8; 16], iv: [u8; 12], records in prop::collection::vec(any::<[u8; 12]>(), 0..=10)) {
        let enc: Vec<u8> = records.concat();
        let wire = CacheSession::build(digit, &block, &iv, &enc).unwrap();
        let s = CacheSession::parse(&wire).unwrap();
        prop_assert_eq!((s.greeting, *s.block, *s.iv, s.encoded_records), (digit, block, iv, &enc[..]));
        prop_assert_eq!(s.record_count(), records.len());
    }

    #[test]
    fn cache_session_build_refuses_partial_records(len in 1usize..60) {
        prop_assume!(len % NodeRecord::LEN != 0);
        prop_assert!(CacheSession::build(b'8', &[0; 16], &[0; 12], &vec![0; len]).is_err());
    }

    /// The merged lookup agrees with a linear scan of the ranges.
    #[test]
    fn blocklist_matches_a_naive_scan(
        ranges in prop::collection::vec((any::<u32>(), any::<u32>()), 0..=20),
        probes in prop::collection::vec(any::<u32>(), 1..=32),
    ) {
        let ranges: Vec<BlockRange> = ranges.into_iter().map(|(a, b)| {
            let mut r = BlockRange::parse_line(b"x:1.0.0.1-1.0.0.2").unwrap();
            r.first = Ipv4Addr::from(a);
            r.last = Ipv4Addr::from(b);
            r
        }).collect();
        let list = Blocklist::from_ranges(ranges.clone());
        for p in probes.iter().copied().chain(ranges.iter().flat_map(|r| [u32::from(r.first), u32::from(r.last)])) {
            let ip = Ipv4Addr::from(p);
            let naive = ranges.iter().any(|r| r.contains(ip));
            prop_assert_eq!(list.is_blocked(ip), naive, "{}", ip);
        }
    }
}

#[test]
fn decoding_a_slice_owns_its_strings() {
    let payload = SendPm {
        peer: PeerId(RawString::new("p").unwrap()),
        user: UserName(RawString::new("u").unwrap()),
        text: RawString::new("t").unwrap(),
    }
    .to_bytes()
    .unwrap();
    let a = SendPm::decode(&payload[..]).unwrap();
    drop(payload);
    assert_eq!(a.text.as_bytes(), b"t");
}

#[test]
fn session_enums_cover_the_three_families() {
    use wpnp_proto::chat::{ListEntry, ListRequest};
    use wpnp_proto::secondary::PmStatus;
    // Channel list IDs ride the secondary session.
    let f = ToPrimary::ListRequest(ListRequest).to_frame().unwrap();
    assert_eq!(f.id, 0x238D);
    assert!(matches!(
        ToPrimary::from_frame(&f).unwrap(),
        ToPrimary::ListRequest(_)
    ));
    let entry = ListEntry {
        users: 3,
        max: 50,
        name: RawString::new("Lobby_0100007F1A2A").unwrap(),
        topic: RawString::new("hi").unwrap(),
    };
    let f = FromPrimary::ListEntry(entry.clone()).to_frame().unwrap();
    assert_eq!(f.id, 0x238E);
    assert_eq!(
        FromPrimary::from_frame(&f).unwrap(),
        FromPrimary::ListEntry(entry)
    );
    // 0x13ED is the PM status on a session, and the new-client marker on a host connection.
    let f = Frame::new(0x13ED, Bytes::from_static(b"p\0u\0SENT\0"));
    let _: PmStatus = PmStatus::decode(&f.payload).unwrap();
    assert!(matches!(
        FromPrimary::from_frame(&f).unwrap(),
        FromPrimary::PmStatus(_)
    ));
    assert!(matches!(
        ClientMessage::from_frame(&Frame::new(0x13ED, Bytes::new())).unwrap(),
        ClientMessage::NewClient
    ));
}

#[test]
fn counter_wraps_after_its_maximum() {
    assert_eq!(
        plink::next_counter(plink::SEQUENCE_MAX - 1),
        plink::SEQUENCE_MAX
    );
    assert_eq!(
        plink::next_counter(plink::SEQUENCE_MAX),
        plink::SEQUENCE_START
    );
    assert_eq!(plink::next_counter(0), plink::SEQUENCE_START);
}

#[test]
fn legacy_user_entries_carry_no_flag_byte() {
    use wpnp_proto::chat::HostMessage;
    // Found by fuzzing: a byte after the entry of 0x6E/0x6F is not a flag byte.
    let mut payload = vec![0, 0, 0, 0xF3, 3, 0x4F, 0, 0, 0, 0, 0, 0xF7, 0x58];
    let plain = HostMessage::from_frame(&Frame::new(0x6E, payload.clone())).unwrap();
    payload.push(1);
    let with_extra = HostMessage::from_frame(&Frame::new(0x6E, payload)).unwrap();
    assert_eq!(plain, with_extra);
    let again = plain.to_frame().unwrap();
    assert_eq!(HostMessage::from_frame(&again).unwrap(), plain);
}

#[test]
fn refusal_status_ignores_its_top_byte() {
    use wpnp_proto::transfer::signal::{RefusalStatus, UploadRefused};
    // Found by fuzzing: bits 24–31 are zero on the wire, so they never survive a decode.
    let payload = [0, 0x5E, 0x1F, 0, 0, 0xE9, 3, 0, 0xFD, 0, 0, 0x5B, 0x23];
    let m = ToPrimary::from_frame(&Frame::new(0x1F54, payload.to_vec())).unwrap();
    let ToPrimary::UploadRefused(refused) = &m else {
        panic!("not an upload refusal: {m:?}")
    };
    let _: &UploadRefused = refused;
    assert_eq!(refused.status, RefusalStatus(0x0000_03E9));
    assert_eq!(ToPrimary::from_frame(&m.to_frame().unwrap()).unwrap(), m);
}

#[test]
fn whois_reply_without_info_is_not_encodable() {
    use wpnp_proto::udp::UdpWhois;
    // Found by fuzzing: a `K B` under 17 bytes is dropped by the initiator (04 §11.2).
    let mut wire = b"KB\x01!A\xF6B\0\0\0\0\0\0\0\0\0\0\0".to_vec();
    wire.extend([1, 4]);
    let UdpMessage::Whois(UdpWhois::Reply { info, .. }) = UdpMessage::decode(&wire).unwrap() else {
        panic!("not a whois reply")
    };
    assert!(info.0.is_empty());
    let reply = UdpMessage::decode(&wire).unwrap();
    assert!(reply.to_bytes().is_err());
}

#[test]
fn whois_request_without_user_is_not_encodable() {
    use wpnp_proto::udp::UdpWhois;
    // Found by fuzzing: the decoder accepts the 9-byte form, the encoder would emit one the
    // peer drops.
    let wire = b"KA\x01BmAB.\0\0\0\0";
    let msg = UdpMessage::decode(wire).unwrap();
    assert!(matches!(msg, UdpMessage::Whois(UdpWhois::Request { .. })));
    assert!(msg.to_bytes().is_err());
}
