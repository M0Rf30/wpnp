//! Behaviour not covered by captured vectors: framing edge cases, limits, search model, name rules,
//! metadata blocks, blocklist parsing.

use std::net::{Ipv4Addr, SocketAddrV4};

use bytes::{Bytes, BytesMut};
use wpnp_proto::cache::{BlockRange, Blocklist, CacheSession, NodeRecord};
use wpnp_proto::frame::{Frame, MAX_PAYLOAD};
use wpnp_proto::search::{
    BitrateCmp, BitrateFilter, BitrateFormat, Keywords, MediaCode, lower_case, parse_hash_query,
};
use wpnp_proto::secondary::{
    BrowseDone, BrowseEntry, IndexAddFile, IndexAddFolder, IndexFolderFile, IndexRemoveFile,
    KeywordSearch, Login, SearchResult, SecondaryWhoisReply, SetQueueStatus,
};
use wpnp_proto::session::{FromPrimary, ToPrimary};
use wpnp_proto::types::{
    FileHash, FileInfo, LineType, MediaInfo, PeerId, QueueStatus, RawString, SharedFile, UserName,
};
use wpnp_proto::{Error, Payload};

fn rs(s: &str) -> RawString {
    RawString::new(s).unwrap()
}

// --- framing ------------------------------------------------------------------------------

#[test]
fn frame_decoder_is_incremental_and_zero_copy_split() {
    let mut wire = BytesMut::new();
    Frame::new(0x03E9, Bytes::from_static(b"abc"))
        .encode(&mut wire)
        .unwrap();
    Frame::new(0xFDE8, Bytes::new()).encode(&mut wire).unwrap();
    let all = wire.to_vec();

    // Feed one byte at a time: frames pop out exactly when complete.
    let mut buf = BytesMut::new();
    let mut got = Vec::new();
    for b in &all {
        buf.extend_from_slice(&[*b]);
        while let Some(f) = Frame::decode(&mut buf).unwrap() {
            got.push(f);
        }
    }
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].id, &got[0].payload[..]), (0x03E9, &b"abc"[..]));
    assert_eq!((got[1].id, got[1].payload.len()), (0xFDE8, 0));
    assert!(buf.is_empty());

    // Incomplete frame leaves the buffer untouched.
    let mut buf = BytesMut::from(&all[..5]);
    assert!(Frame::decode(&mut buf).unwrap().is_none());
    assert_eq!(buf.len(), 5);
}

#[test]
fn frame_length_limit() {
    // 3999 is the largest valid length, 4000 is an error on both sides.
    let ok = Frame::new(1, vec![0u8; MAX_PAYLOAD]);
    let mut b = BytesMut::new();
    ok.encode(&mut b).unwrap();
    assert_eq!(Frame::decode(&mut b).unwrap().unwrap(), ok);

    let too_big = Frame::new(1, vec![0u8; MAX_PAYLOAD + 1]);
    let mut b = BytesMut::new();
    assert!(matches!(
        too_big.encode(&mut b),
        Err(Error::PayloadTooLong {
            len: 4000,
            max: 3999
        })
    ));
    assert!(b.is_empty());

    let mut hdr = BytesMut::from(&[0x01, 0x00, 0xA0, 0x0F][..]);
    assert!(matches!(
        Frame::decode(&mut hdr),
        Err(Error::FrameTooLong {
            len: 4000,
            max: 3999
        })
    ));
}

#[cfg(feature = "codec")]
#[test]
fn codec_roundtrip() {
    use tokio_util::codec::{Decoder, Encoder};
    let mut c = wpnp_proto::frame::FrameCodec;
    let mut b = BytesMut::new();
    c.encode(Frame::new(0x1771, Bytes::from_static(b"xy")), &mut b)
        .unwrap();
    assert_eq!(&b[..], &[0x71, 0x17, 2, 0, b'x', b'y']);
    let f = c.decode(&mut b).unwrap().unwrap();
    assert_eq!((f.id, &f.payload[..]), (0x1771, &b"xy"[..]));
    assert!(c.decode(&mut b).unwrap().is_none());
}

#[test]
fn unknown_ids_are_passed_through() {
    let f = Frame::new(0x1F40, Bytes::from_static(b"\x01\x02"));
    let m = ToPrimary::from_frame(&f).unwrap();
    assert!(matches!(&m, ToPrimary::Unknown(u) if *u == f));
    assert_eq!(m.to_frame().unwrap(), f);
    let m = FromPrimary::from_frame(&f).unwrap();
    assert!(matches!(&m, FromPrimary::Unknown(u) if *u == f));
    // A secondary-only ID is unknown to the P→S dispatcher.
    let login = ToPrimary::Login(Login {
        name: rs("Abc123"),
        line_type: LineType::Dsl,
        port: 6699,
    });
    let fr = login.to_frame().unwrap();
    assert!(matches!(
        FromPrimary::from_frame(&fr).unwrap(),
        FromPrimary::Unknown(_)
    ));
}

// --- limits and strictness ------------------------------------------------------------------

#[test]
fn login_name_limit_and_length_rules() {
    let long = RawString::new(vec![b'a'; 62]).unwrap();
    let l = Login {
        name: long,
        line_type: LineType::Cable,
        port: 0,
    };
    assert!(matches!(l.to_bytes(), Err(Error::TooLong { max: 61, .. })));
    let ok = Login {
        name: RawString::new(vec![b'a'; 61]).unwrap(),
        ..l.clone()
    };
    let bytes = ok.to_bytes().unwrap();
    assert_eq!(bytes.len(), 61 + 5);
    assert_eq!(Login::decode(&bytes).unwrap(), ok);

    // A primary rejects an over-long name (it closes the connection).
    let mut raw = vec![b'a'; 62];
    raw.extend_from_slice(&[0, 7, 0, 0, 0]);
    assert!(Login::decode(&raw).is_err());
    // Trailing byte: payload must be exactly n + 5.
    let mut raw = bytes.to_vec();
    raw.push(0);
    assert!(matches!(
        Login::decode(&raw),
        Err(Error::TrailingBytes { .. })
    ));
    // Missing NUL.
    assert!(matches!(
        Login::decode(b"abc"),
        Err(Error::Truncated { .. })
    ));
}

#[test]
fn hash_search_is_exactly_24_bytes() {
    use wpnp_proto::secondary::HashSearch;
    assert!(matches!(
        HashSearch::decode(&[0; 23]),
        Err(Error::BadLength {
            expected: 24,
            got: 23,
            ..
        })
    ));
    assert!(matches!(
        HashSearch::decode(&[0; 25]),
        Err(Error::BadLength { .. })
    ));
}

#[test]
fn queue_status_limits_and_helpers() {
    let q = QueueStatus::available(48, 50);
    assert_eq!(q.as_bytes(), b"9048 48 of 50 available");
    assert!(q.is_valid());
    assert_eq!(q.slots(), Some((48, 50)));
    assert!(!QueueStatus(rs("short")).is_valid());
    assert!(QueueStatus(rs("8998 (0 of 2 available)")).is_valid());
    let big = SetQueueStatus {
        status: QueueStatus(RawString::new(vec![b'a'; 201]).unwrap()),
    };
    assert!(big.to_bytes().is_err());
    assert!(SetQueueStatus::decode(&[b'a'; 201]).is_err());
}

#[test]
fn keepalive_ignores_its_payload() {
    use wpnp_proto::secondary::Keepalive;
    assert!(Keepalive::decode(&[]).is_ok());
    assert!(Keepalive::decode(&[0, 1]).is_ok());
    assert!(Keepalive.to_bytes().unwrap().is_empty());
}

#[test]
fn raw_string_rejects_nul_and_keeps_bytes() {
    assert!(matches!(RawString::new(b"a\0b"), Err(Error::InteriorNul)));
    let s = RawString::new(b"\xab\xa4\x80z").unwrap();
    assert_eq!(s.as_bytes(), b"\xab\xa4\x80z");
    assert_eq!(s.to_string_lossy(), "\u{ab}\u{a4}\u{20ac}z");
}

// --- names ----------------------------------------------------------------------------------

#[test]
fn user_name_assignment_rules() {
    let mut calls = Vec::new();
    let mut rng = |lo, hi| {
        calls.push((lo, hi));
        lo
    };
    // Already ends with three digits: kept.
    let n = UserName::assign(&rs("SpecProbe123"), 10927, &mut rng);
    assert_eq!(n.as_bytes(), b"SpecProbe123_10927");
    assert_eq!(n.client_id(), Some(10927));
    // No digits: random three-digit number.
    let n = UserName::assign(&rs("SpecProbe"), 7, &mut rng);
    assert_eq!(n.as_bytes(), b"SpecProbe105_7");
    // Too short: 4-digit number first; the result is shorter than 5 bytes of digits → suffixed.
    let n = UserName::assign(&rs("a"), 1, &mut rng);
    assert_eq!(n.as_bytes(), b"a1050_1");
    let n = UserName::assign(&rs(""), 1, &mut rng);
    assert_eq!(n.as_bytes(), b"1050105_1");
    // Truncated to 40 bytes before the digit test.
    let long = RawString::new([b"x".repeat(45), b"123".to_vec()].concat()).unwrap();
    let n = UserName::assign(&long, 65535, &mut rng);
    assert_eq!(
        n.as_bytes(),
        [b"x".repeat(40), b"105_65535".to_vec()].concat()
    );
    assert_eq!(
        calls,
        [
            (105, 956),
            (1050, 9477),
            (1050, 9477),
            (105, 956),
            (105, 956)
        ]
    );

    assert_eq!(UserName(rs("name_")).client_id(), None);
    assert_eq!(UserName(rs("name_99999")).client_id(), None);
    assert_eq!(UserName(rs("a_b_12")).client_id(), Some(12));
}

#[test]
fn peer_id_encoding() {
    let id = PeerId::new(SocketAddrV4::new(Ipv4Addr::new(173, 25, 117, 74), 0xB170));
    assert_eq!(id.as_bytes(), b"WinMX 4a7519adb170");
    assert_eq!(
        id.addr(),
        Some(SocketAddrV4::new(Ipv4Addr::new(173, 25, 117, 74), 0xB170))
    );
    // Default UDP port 6257 prints as 1871.
    assert_eq!(
        PeerId::new(SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 6257)).as_bytes(),
        b"WinMX 040302011871"
    );
    assert_eq!(PeerId(rs("garbage")).addr(), None);
    assert_eq!(PeerId(rs("WinMX 4a7519adb17")).addr(), None);
}

#[test]
fn line_type_values() {
    for v in 0..=255u8 {
        assert_eq!(LineType::from_u8(v).to_u8(), v);
    }
    assert_eq!(LineType::from_u8(8).label(), Some("DSL"));
    assert!(matches!(LineType::from_u8(11), LineType::Other(u) if u.get() == 11));
    assert_eq!(LineType::from_u16(300), LineType::Unknown);
}

// --- search model ---------------------------------------------------------------------------

#[test]
fn media_code_roundtrip_and_layout() {
    for v in 0..=255u8 {
        assert_eq!(MediaCode::from_u8(v).to_u8(), v, "code {v}");
    }
    assert_eq!(MediaCode::from_u8(3), MediaCode::Video);
    assert!(matches!(MediaCode::from_u8(7), MediaCode::Other(u) if u.get() == 7));
    assert!(matches!(MediaCode::from_u8(144), MediaCode::Other(u) if u.get() == 144));
    // Spot checks of the three bitrate groups.
    let f = |format, cmp, kbps| MediaCode::Bitrate(BitrateFilter::new(format, cmp, kbps).unwrap());
    assert_eq!(f(BitrateFormat::Mp3, BitrateCmp::AtLeast, 32).to_u8(), 13);
    assert_eq!(
        f(BitrateFormat::Mp3, BitrateCmp::Equal, 128).to_u8(),
        27 + 8
    );
    assert_eq!(f(BitrateFormat::Mp3, BitrateCmp::AtMost, 320).to_u8(), 54);
    assert_eq!(
        f(BitrateFormat::Mp3OrOgg, BitrateCmp::AtLeast, 192).to_u8(),
        60 + 10
    );
    assert_eq!(
        f(BitrateFormat::Mp3OrOgg, BitrateCmp::AtMost, 32).to_u8(),
        88
    );
    assert_eq!(
        f(BitrateFormat::Ogg, BitrateCmp::Equal, 64).to_u8(),
        116 + 4
    );
    assert_eq!(f(BitrateFormat::Ogg, BitrateCmp::AtMost, 320).to_u8(), 143);
    assert!(BitrateFilter::new(BitrateFormat::Mp3, BitrateCmp::Equal, 100).is_none());
}

#[test]
fn media_code_matching() {
    let mp3 = b"Music\\Album\\Track.MP3";
    assert!(MediaCode::Any.matches(b"x", 0));
    assert!(MediaCode::Mp3.matches(mp3, 128));
    assert!(!MediaCode::NotMp3.matches(mp3, 128));
    assert!(MediaCode::NotMp3.matches(b"Books\\x.pdf", 24));
    assert!(MediaCode::NotMp3.matches(b"noext", 24));
    assert!(MediaCode::Video.matches(b"a\\b.avi", 24));
    assert!(!MediaCode::Video.matches(b"a.b\\avi", 24)); // the dot is in the folder part
    assert!(MediaCode::Archive.matches(b"x.r07", 24));
    assert!(!MediaCode::Archive.matches(b"x.r7z", 24));
    let ge128 = MediaCode::Bitrate(
        BitrateFilter::new(BitrateFormat::Mp3, BitrateCmp::AtLeast, 128).unwrap(),
    );
    assert!(ge128.matches(mp3, 128) && ge128.matches(mp3, 320) && !ge128.matches(mp3, 112));
    assert!(!ge128.matches(b"a.ogg", 192));
    let le96 = MediaCode::Bitrate(
        BitrateFilter::new(BitrateFormat::Mp3OrOgg, BitrateCmp::AtMost, 96).unwrap(),
    );
    assert!(le96.matches(b"a.ogg", 64) && le96.matches(mp3, 96) && !le96.matches(mp3, 128));
    assert!(!MediaCode::from_u8(9).matches(mp3, 128));
}

#[test]
fn keyword_terms() {
    let k = Keywords::parse(b"Linux  -net ~work \"a b\" - x");
    let seen: Vec<(&[u8], bool, bool)> = k
        .terms()
        .iter()
        .map(|t| (t.text.as_slice(), t.negate, t.substring))
        .collect();
    assert_eq!(
        seen,
        [
            (&b"linux"[..], false, false),
            (b"net", true, false),
            (b"work", false, true),
            (b"a b", false, false),
            (b"-", false, false),
            (b"x", false, false),
        ]
    );
    // By word: `network` finds `Networks`, `net` does not.
    let path = b"Books\\Networks & computers\\Advanced Linux Networking.pdf";
    assert!(Keywords::parse(b"network").matches(path));
    assert!(!Keywords::parse(b"net").matches(path));
    assert!(Keywords::parse(b"~etwork LINUX").matches(path));
    assert!(!Keywords::parse(b"linux -advanced").matches(path));
    assert!(Keywords::parse(b"\"advanced linux\"").matches(path));
    assert!(!Keywords::parse(b"\"linux advanced\"").matches(path));
    // Any order.
    assert!(Keywords::parse(b"linux advanced").matches(path));
}

#[test]
fn keyword_case_rule_applies_to_query_and_path_alike() {
    // A letter right after a byte >= 0x80 is not lower-cased, on either side.
    let path = b"x\\\xc9R\xe9pertoire.txt";
    assert!(Keywords::parse(b"~\xc9R").matches(path));
    assert!(!Keywords::parse(b"~\xc9r").matches(path));
    assert_eq!(lower_case(b"\xc9RA"), b"\xc9Ra");
}

#[test]
fn keyword_stop_list_gate() {
    assert!(!Keywords::parse(b"mp3 the").is_searchable());
    assert!(!Keywords::parse(b"a").is_searchable());
    assert!(!Keywords::parse(b"-linux the").is_searchable());
    assert!(Keywords::parse(b"the linux").is_searchable());
    // The stop words are still matched.
    assert!(!Keywords::parse(b"the linux").matches(b"linux.txt"));
}

#[test]
fn hash_query_text() {
    assert_eq!(
        parse_hash_query(b"HASH>fcf684db6da7ccdd101721f6d9e0bfd2"),
        Some([
            0xfc, 0xf6, 0x84, 0xdb, 0x6d, 0xa7, 0xcc, 0xdd, 0x10, 0x17, 0x21, 0xf6, 0xd9, 0xe0,
            0xbf, 0xd2
        ])
    );
    assert_eq!(parse_hash_query(b"HASH>fcf6"), None);
    assert_eq!(parse_hash_query(b"fcf684db6da7ccdd101721f6d9e0bfd2"), None);
    assert_eq!(
        parse_hash_query(b"HASH>zzf684db6da7ccdd101721f6d9e0bfd2"),
        None
    );
}

#[test]
fn keyword_search_builder_encodes_filter_bytes() {
    let q = KeywordSearch::new(0x0102_0304, rs("linux"))
        .with_min_line_type(LineType::T3)
        .with_media(MediaCode::Video);
    let b = q.to_bytes().unwrap();
    assert_eq!(&b[..], b"\x04\x03\x02\x01\x0a\x00\x03\x00linux\x00\x00");
    assert_eq!(KeywordSearch::decode(&b).unwrap(), q);
    let big = KeywordSearch::new(1, RawString::new(vec![b'a'; 401]).unwrap());
    assert!(matches!(
        big.to_bytes(),
        Err(Error::TooLong { max: 400, .. })
    ));
}

// --- results, browse and index with metadata --------------------------------------------------

fn sample_file(media: Option<MediaInfo>) -> SharedFile {
    SharedFile {
        path: rs("Music\\a.mp3"),
        hash: FileHash {
            digest: [7; 16],
            size: 4_000_000,
        },
        size: 4_000_000,
        media,
    }
}

#[test]
fn search_result_with_metadata_block() {
    let media = MediaInfo {
        bitrate: 192,
        frequency: 44100,
        duration: 215,
    };
    let mut r = SearchResult::new(
        9,
        SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 6257),
        sample_file(Some(media)),
        Ipv4Addr::new(5, 6, 7, 8),
        UserName(rs("u123_5")),
        QueueStatus::available(1, 1),
    );
    r.relay_tag = [1, 2, 3, 4, 5];
    r.line_type = LineType::Dsl;
    r.line_flags = 0x10;
    let b = r.to_bytes().unwrap();
    // meta length 11, tag 'M', bitrate, frequency, duration (little-endian).
    let at = b
        .windows(3)
        .position(|w| w == [0x0b, b'M', 192])
        .expect("metadata block");
    assert_eq!(
        &b[at..at + 12],
        b"\x0bM\xc0\x00\x44\xac\x00\x00\xd7\x00\x00\x00"
    );
    // High bits of the line-type byte are preserved, the line type is the low nibble.
    let back = SearchResult::decode(&b).unwrap();
    assert_eq!(back, r);
    assert_eq!(back.line_type, LineType::Dsl);
    assert_eq!(back.file.media_or_default(), media);

    // Bytes after the queue-status string are ignored.
    let mut extra = b.to_vec();
    extra.extend_from_slice(b"junk");
    assert_eq!(SearchResult::decode(&extra).unwrap(), r);
    // Truncation anywhere is an error, never a panic.
    for n in 0..b.len() {
        assert!(SearchResult::decode(&b[..n]).is_err(), "cut at {n}");
    }
}

#[test]
fn unexpected_meta_length_means_no_metadata() {
    let mut f = sample_file(None);
    let mut b = BytesMut::new();
    BrowseEntry {
        peer: PeerId(rs("WinMX 000000001871")),
        user: UserName(rs("u_1")),
        file: f.clone(),
    }
    .encode(&mut b)
    .unwrap();
    // Replace the final `meta length = 0` by 3 and append three bytes: skipped, no metadata.
    let last = b.len() - 1;
    b[last] = 3;
    b.extend_from_slice(&[9, 9, 9]);
    let e = BrowseEntry::decode(&b).unwrap();
    f.media = None;
    assert_eq!(e.file, f);
    assert_eq!(e.file.media_or_default(), MediaInfo::NONE);
}

#[test]
fn browse_done_keeps_trailer() {
    let d = BrowseDone::decode(b"p\0u\0\x01\x02").unwrap();
    assert_eq!(&d.trailer[..], &[1, 2]);
    assert_eq!(&d.to_bytes().unwrap()[..], b"p\0u\0\x01\x02");
}

#[test]
fn index_messages() {
    let info = FileInfo {
        hash: FileHash {
            digest: [1; 16],
            size: 10,
        },
        size: 10,
        media: MediaInfo::NONE,
    };
    let add = IndexAddFile {
        path: rs("Share\\x.txt"),
        info,
    };
    let b = add.to_bytes().unwrap();
    assert_eq!(b.len(), "Share\\x.txt".len() + 35);
    // Defaults on the wire: 24 kbit/s, 16000 Hz, 600 s.
    assert_eq!(
        &b[b.len() - 10..],
        b"\x18\x00\x80\x3e\x00\x00\x58\x02\x00\x00"
    );
    assert_eq!(IndexAddFile::decode(&b).unwrap(), add);
    assert!(IndexAddFile::decode(&b[..b.len() - 1]).is_err());
    assert!(
        IndexAddFile {
            path: RawString::new(vec![b'a'; 1025]).unwrap(),
            info
        }
        .to_bytes()
        .is_err()
    );

    let folder = IndexAddFolder {
        folder: rs("Share"),
        files: vec![
            IndexFolderFile {
                name: rs("a.txt"),
                info,
            },
            IndexFolderFile {
                name: rs("b.txt"),
                info,
            },
        ],
    };
    let b = folder.to_bytes().unwrap();
    assert_eq!(b.len(), 6 + 2 * (6 + 34));
    assert_eq!(IndexAddFolder::decode(&b).unwrap(), folder);

    // 0x0FA2: with or without the terminator.
    assert_eq!(
        IndexRemoveFile::decode(b"a\\b").unwrap().path.as_bytes(),
        b"a\\b"
    );
    assert_eq!(
        IndexRemoveFile::decode(b"a\\b\0").unwrap().path.as_bytes(),
        b"a\\b"
    );
    assert_eq!(
        &IndexRemoveFile { path: rs("a\\b") }.to_bytes().unwrap()[..],
        b"a\\b\0"
    );
}

#[test]
fn to_frame_rejects_oversized_payload() {
    let files = (0..120)
        .map(|i| IndexFolderFile {
            name: rs(&format!("file{i}.bin")),
            info: FileInfo {
                hash: FileHash {
                    digest: [0; 16],
                    size: 0,
                },
                size: 0,
                media: MediaInfo::NONE,
            },
        })
        .collect();
    let m = ToPrimary::IndexAddFolder(IndexAddFolder {
        folder: rs("F"),
        files,
    });
    assert!(matches!(m.to_frame(), Err(Error::PayloadTooLong { .. })));
}

// --- peer cache data ---------------------------------------------------------------------------

#[test]
fn node_record_layout_and_helpers() {
    let bytes = [10, 1, 2, 3, 0x71, 0x18, 0x2b, 0x1a, 9, 0, 0x34, 0x12];
    let r = NodeRecord::from_bytes(&bytes);
    assert_eq!(r.ip, Ipv4Addr::new(10, 1, 2, 3));
    assert_eq!((r.udp_port, r.tcp_port, r.age_s), (6257, 6699, 0x1234));
    assert_eq!(r.clamped().spare_primary, NodeRecord::SPARE_MAX);
    assert_eq!(r.to_array(), bytes);
    assert!(r.is_usable());
    let with = |f: fn(&mut NodeRecord)| {
        let mut x = r;
        f(&mut x);
        x
    };
    assert!(!with(|x| x.tcp_port = 65535).is_usable());
    assert!(!with(|x| x.ip = Ipv4Addr::UNSPECIFIED).is_usable());
    assert!(!with(|x| x.udp_port = 0).is_usable());
    assert!(NodeRecord::decode(&bytes[..11]).is_err());
    // A trailing partial record is ignored in lists.
    let mut two = bytes.to_vec();
    two.extend_from_slice(&bytes);
    two.extend_from_slice(&bytes[..5]);
    assert_eq!(NodeRecord::decode_list(&two).len(), 2);
}

#[test]
fn cache_session_split_rejects_short_input() {
    assert!(CacheSession::parse(&[b'8'; 28]).is_err());
    let s = CacheSession::parse(&[b'8'; 29]).unwrap();
    assert_eq!(s.record_count(), 0);
}

#[test]
fn blocklist_line_rules() {
    let text = b"A B \t:1.2.3.4-1.2.3.9\nbad line\nzero:0.0.0.0-1.1.1.1\nx:1.1.1.1-0.0.0.0\n\
                 y:300.1.1.1-300.1.1.2\nlabel:with:colon:10.0.0.0-10.0.0.255\r\nlast:10.0.1.0-10.0.1.5";
    let list = Blocklist::parse(text);
    assert_eq!(list.len(), 3);
    assert_eq!(list.ranges()[0].label.as_bytes(), b"A B \t");
    assert_eq!(list.ranges()[1].label.as_bytes(), b"label:with:colon");
    assert!(list.is_blocked(Ipv4Addr::new(1, 2, 3, 9)));
    assert!(!list.is_blocked(Ipv4Addr::new(1, 2, 3, 10)));
    // Adjacent ranges merge for lookup but keep their own labels.
    assert!(list.is_blocked(Ipv4Addr::new(10, 0, 0, 255)));
    assert!(list.is_blocked(Ipv4Addr::new(10, 0, 1, 0)));
    assert_eq!(
        list.find(Ipv4Addr::new(10, 0, 1, 3))
            .unwrap()
            .label
            .as_bytes(),
        b"last"
    );
    assert!(BlockRange::parse_line(b"no-colon-here").is_none());

    // Stream form: a short body is an error, extra bytes are ignored.
    let mut s = (text.len() as u32).to_le_bytes().to_vec();
    s.extend_from_slice(text);
    assert_eq!(Blocklist::parse_stream(&s).unwrap().len(), 3);
    assert!(Blocklist::parse_stream(&s[..s.len() - 1]).is_err());
}

#[test]
fn blocklist_extremes() {
    let l = Blocklist::parse(b"all:0.0.0.1-255.255.255.255\ninverted:9.9.9.9-9.9.9.1");
    assert_eq!(l.len(), 2);
    assert!(l.is_blocked(Ipv4Addr::BROADCAST));
    assert!(!l.is_blocked(Ipv4Addr::UNSPECIFIED));
    let inv = Blocklist::parse(b"inverted:9.9.9.9-9.9.9.1");
    assert!(!inv.is_blocked(Ipv4Addr::new(9, 9, 9, 5)));
    assert!(Blocklist::default().is_empty());
}

#[test]
fn whois_messages_ignore_trailing_bytes() {
    use wpnp_proto::secondary::Whois;
    let whois = Whois {
        peer: PeerId::new(SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 6257)),
        user: UserName(rs("alice123_10001")),
    };
    let mut bytes = whois.to_bytes().unwrap().to_vec();
    bytes.extend_from_slice(&[0, 9, 9]);
    assert_eq!(Whois::decode(&bytes).unwrap(), whois);

    let reply = SecondaryWhoisReply {
        peer: whois.peer.clone(),
        user: whois.user.clone(),
        line_type: LineType::from_u8(6),
        online_secs: 77,
        file_count: 3,
        queue_status: QueueStatus::available(1, 2),
    };
    let mut bytes = reply.to_bytes().unwrap().to_vec();
    bytes.extend_from_slice(b"extra");
    assert_eq!(SecondaryWhoisReply::decode(&bytes).unwrap(), reply);
}
