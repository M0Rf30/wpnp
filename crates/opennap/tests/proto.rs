//! Protocol tests: every case of `docs/spec/vectors/opennap.json`, round trips of every typed
//! message, framing and tokenizer edge cases.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::assert_is_empty,
    clippy::match_wildcard_for_single_variants
)]

use std::net::Ipv4Addr;
use std::path::Path;

use bytes::{Bytes, BytesMut};
use opennap::Error;
use opennap::proto::*;
use serde_json::Value;
use tokio_util::codec::{Decoder, Encoder};

fn vectors() -> Vec<Value> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/opennap.json");
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn t(s: &str) -> NapText {
    NapText::from(s)
}

// ---- vectors ----

/// Inflate one direction of a link after the plain handshake frames: ONE zlib stream (07 §12.3),
/// fed in pieces to prove that a frame may straddle reads.
fn inflate_stream(data: &[u8], chunk: usize) -> Vec<u8> {
    let mut z = flate2::Decompress::new(true);
    let mut out = Vec::new();
    for piece in data.chunks(chunk) {
        let mut input = piece;
        while !input.is_empty() {
            let before = z.total_in();
            out.reserve(4096);
            z.decompress_vec(input, &mut out, flate2::FlushDecompress::Sync)
                .expect("inflate");
            input = &input[usize::try_from(z.total_in() - before).unwrap()..];
        }
    }
    out
}

fn parse_frames(mut buf: BytesMut) -> Vec<NapFrame> {
    let mut c = NapCodec::default();
    let mut v = Vec::new();
    while let Some(f) = c.decode(&mut buf).unwrap() {
        v.push(f);
    }
    assert!(buf.is_empty(), "trailing partial frame");
    v
}

fn link_stream(v: &Value) {
    let name = v["name"].as_str().unwrap();
    let wire = hex::decode(v["stream_hex"].as_str().unwrap()).unwrap();
    let prefix = usize::try_from(v["plain_prefix_len"].as_u64().unwrap()).unwrap();
    let plain = parse_frames(BytesMut::from(&wire[..prefix]));
    assert_eq!(
        plain.iter().map(|f| f.ty).collect::<Vec<_>>(),
        [ty::LINK_HELLO, ty::LINK_DIGEST],
        "{name}"
    );
    assert!(matches!(
        LinkMsg::decode(plain[0].ty, &plain[0].payload),
        Ok(LinkMsg::Hello { .. })
    ));
    assert!(wire[prefix..].starts_with(&[0x78]), "{name}: zlib header");
    let want = v["inflated_frames"].as_array().unwrap();
    for chunk in [wire.len(), 7, 1] {
        let frames = parse_frames(BytesMut::from(
            inflate_stream(&wire[prefix..], chunk).as_slice(),
        ));
        assert_eq!(frames.len(), want.len(), "{name}");
        for (f, w) in frames.iter().zip(want) {
            assert_eq!(u64::from(f.ty), w["type"].as_u64().unwrap(), "{name}");
            assert_eq!(
                f.payload.as_ref(),
                w["payload_ascii"].as_str().unwrap().as_bytes(),
                "{name}"
            );
            // every inflated frame is a handled link message that re-encodes to itself
            let m = LinkMsg::decode(f.ty, &f.payload).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(!matches!(m, LinkMsg::Other(_)), "{name}: {}", f.ty);
            same_link_frame(name, &m, f);
        }
    }
}

/// A link message re-encodes to the frame it came from. The extended login is the exception: a
/// peer may quote the speed (`"5"`), we send it bare; both mean the same. Likewise a link search
/// whose BITRATE/FREQ numbers a peer quotes is sent back bare.
fn same_link_frame(name: &str, m: &LinkMsg, f: &NapFrame) {
    let enc = m.encode();
    if f.ty == ty::LOGIN || name.ends_with("_quoted_bitrate") {
        assert_eq!(&LinkMsg::decode(enc.ty, &enc.payload).unwrap(), m, "{name}");
    } else {
        assert_eq!(&enc, f, "{name}: re-encode of {}", f.ty);
    }
}

fn link_digest_case(v: &Value) {
    let s = |k: &str| v[k].as_str().unwrap().as_bytes().to_vec();
    assert_eq!(
        link_digest(
            &s("verifier_nonce"),
            &s("prover_nonce"),
            &s("prover_password")
        ),
        v["digest"].as_str().unwrap(),
        "{}",
        v["name"]
    );
}

#[test]
fn every_vector_case_is_handled() {
    let mut handled = 0;
    for v in vectors() {
        let name = v["name"].as_str().unwrap();
        let dir = v["dir"].as_str().unwrap();
        handled += 1;
        if dir == "C2C" {
            c2c(&v);
            continue;
        }
        if v.get("stream_hex").is_some() {
            link_stream(&v);
            continue;
        }
        if v.get("verifier_nonce").is_some() {
            link_digest_case(&v);
            continue;
        }
        if v.get("raw_hex").is_some() {
            data_request(&v);
            continue;
        }
        let ty = u16::try_from(v["type"].as_u64().unwrap()).unwrap();
        let payload = match v.get("payload_ascii") {
            // each character is one byte (Latin-1), also for the control and high bytes
            Some(p) => p
                .as_str()
                .unwrap()
                .chars()
                .map(|c| u8::try_from(u32::from(c)).expect("payload_ascii holds bytes"))
                .collect(),
            None => hex::decode(v["payload_hex"].as_str().unwrap()).unwrap(),
        };
        let payload = payload.as_slice();
        let wire = hex::decode(v["frame_hex"].as_str().unwrap()).unwrap();

        // The frame layout reproduces from type + payload and parses back.
        let frame = NapFrame::new(ty, Bytes::copy_from_slice(payload));
        assert_eq!(
            frame.to_wire().unwrap().as_ref(),
            wire.as_slice(),
            "{name}: frame"
        );
        let mut buf = BytesMut::from(wire.as_slice());
        let got = NapCodec::default().decode(&mut buf).unwrap().unwrap();
        assert_eq!(got, frame, "{name}: decode");
        assert!(buf.is_empty());

        // link frames (10000 and up, or a number relayed as `:<origin> …`) are decoded as such
        // whichever side the capture labels them
        let dir = if dir == "S2C" && (ty >= 10_000 || payload.first() == Some(&b':')) {
            "S2S"
        } else {
            dir
        };
        match dir {
            "C2S" => {
                let m = ClientMsg::decode(ty, payload).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert!(
                    !matches!(m, ClientMsg::Unknown(_)),
                    "{name}: unhandled type {ty}"
                );
                assert_eq!(m.encode(), frame, "{name}: re-encode");
            }
            "S2C" => {
                let m = ServerMsg::decode(ty, payload).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert!(
                    !matches!(m, ServerMsg::Unknown(_)),
                    "{name}: unhandled type {ty}"
                );
                if name.ends_with("_wrong") {
                    // a form that is read but never written
                    assert_ne!(m.encode(), frame, "{name}: re-encode");
                } else {
                    assert_eq!(m.encode(), frame, "{name}: re-encode");
                }
            }
            "S2S" => {
                let m = LinkMsg::decode(ty, payload).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert!(
                    !matches!(m, LinkMsg::Other(_)),
                    "{name}: unhandled type {ty}"
                );
                same_link_frame(name, &m, &frame);
                if let LinkMsg::Encap { raw, .. } = &m {
                    let inner = LinkMsg::encap_inner(raw).unwrap();
                    // the inner frame is a complete client message of a known number
                    assert!(
                        !matches!(
                            ServerMsg::decode(inner.ty, &inner.payload),
                            Ok(ServerMsg::Unknown(_))
                        ),
                        "{name}: inner type {}",
                        inner.ty
                    );
                }
            }
            other => panic!("{name}: unhandled direction {other}"),
        }
    }
    assert_eq!(handled, vectors().len());
}

/// A direct-transfer connection as WinMX answers it (07 §5.1, §18 Q1-Q3): the request line and
/// what the uploader's first reply bytes mean for a downloader that knows the total.
/// The request line of a data connection (`GET<nick> "<path>" <offset>` or `SEND<nick> "<path>"
/// <size>`), as recorded byte for byte.
fn data_request(v: &Value) {
    let name = v["name"].as_str().unwrap();
    let raw = hex::decode(v["raw_hex"].as_str().unwrap()).unwrap();
    assert_eq!(raw, v["raw_ascii"].as_str().unwrap().as_bytes(), "{name}");
    if let Some(line) = raw.strip_prefix(b"GET") {
        let req = wpnp_proto::transfer::direct::GetRequest::parse(line).unwrap();
        assert!(!req.name.as_bytes().is_empty(), "{name}");
        let offset: u64 = std::str::from_utf8(line.rsplit(|&b| b == b' ').next().unwrap())
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            req.mode,
            wpnp_proto::transfer::direct::Mode::Offset(offset),
            "{name}"
        );
    } else if let Some(line) = raw.strip_prefix(b"SEND") {
        let mut a = Args::new(line);
        assert!(a.word().is_some_and(|n| !n.is_empty()), "{name}");
        assert!(a.field().is_some_and(|p| p.starts_with(b"C:")), "{name}");
        assert!(a.number().is_some(), "{name}");
        assert!(a.word().is_none(), "{name}");
    } else {
        panic!("{name}: neither GET nor SEND");
    }
}

fn c2c(v: &Value) {
    let name = v["name"].as_str().unwrap();
    let ascii = v["connector_sends_ascii"].as_str().unwrap().as_bytes();
    if let Some(h) = v.get("connector_sends_hex") {
        assert_eq!(ascii, hex::decode(h.as_str().unwrap()).unwrap().as_slice());
    }
    assert_eq!(
        hex::decode(v["acceptor_sends_hex"].as_str().unwrap()).unwrap(),
        b"1"
    );
    let line = ascii.strip_prefix(b"GET").unwrap();
    let req = wpnp_proto::transfer::direct::GetRequest::parse(line).unwrap();
    assert!(!req.name.as_bytes().is_empty(), "{name}");
    let offset: u64 = std::str::from_utf8(line.rsplit(|&b| b == b' ').next().unwrap())
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        req.mode,
        wpnp_proto::transfer::direct::Mode::Offset(offset),
        "{name}"
    );
    let Some(head) = v.get("reply_head_ascii") else {
        // silent close (or nothing recorded): nothing comes back
        assert!(v.get("reply_total_bytes").is_none_or(|n| n == 0), "{name}");
        return;
    };
    let head = head.as_str().unwrap().as_bytes();
    let total = v["reply_total_bytes"].as_u64().unwrap();
    let size = 200_000;
    match parse_size_reply(head, Some(size)) {
        SizeReply::Size { total: t, digits } => {
            assert_eq!((t, digits), (size, 6), "{name}");
            // the TOTAL is announced; the rest of the bytes are the data from the offset on
            assert_eq!(
                total,
                6 + (size - offset),
                "{name}: bytes on the wire after a resume"
            );
        }
        SizeReply::NotSize => {
            assert_eq!(head, b"INVALID REQUEST", "{name}");
            assert!(offset >= size, "{name}");
            assert_eq!(total, head.len() as u64);
        }
        other => panic!("{name}: {other:?}"),
    }
}

#[test]
fn size_reply_reads_exactly_the_digits_of_the_known_total() {
    // 199999: the data begins with a digit, which must not extend the size
    assert_eq!(
        parse_size_reply(b"2000003", Some(200_000)),
        SizeReply::Size {
            total: 200_000,
            digits: 6
        }
    );
    // size unknown: the digits are read greedily, so the first data digit is absorbed
    assert_eq!(
        parse_size_reply(b"2000003...", None),
        SizeReply::Size {
            total: 2_000_003,
            digits: 7
        }
    );
    assert_eq!(parse_size_reply(b"123456789012", None), SizeReply::NeedMore);
    assert_eq!(
        parse_size_reply(b"123456789012x", None),
        SizeReply::Size {
            total: 123_456_789_012,
            digits: 12
        }
    );
    // as many digits as u64::MAX has, not one more
    assert_eq!(
        parse_size_reply(b"18446744073709551615x", None),
        SizeReply::Size {
            total: u64::MAX,
            digits: 20
        }
    );
    assert_eq!(
        parse_size_reply(b"99999999999999999999x", None),
        SizeReply::Mismatch
    );
    assert_eq!(
        parse_size_reply(b"2000", Some(200_000)),
        SizeReply::NeedMore
    );
    assert_eq!(parse_size_reply(b"", None), SizeReply::NeedMore);
    assert_eq!(parse_size_reply(b"123", None), SizeReply::NeedMore);
    assert_eq!(
        parse_size_reply(b"200001x", Some(200_000)),
        SizeReply::Mismatch
    );
    assert_eq!(parse_size_reply(b"20x", Some(200_000)), SizeReply::Mismatch);
    assert_eq!(
        parse_size_reply(b"FILE NOT FOUND", None),
        SizeReply::NotSize
    );
    assert_eq!(
        parse_size_reply(b"0", Some(0)),
        SizeReply::Size {
            total: 0,
            digits: 1
        }
    );
}

#[test]
fn vector_values_decode_to_the_documented_fields() {
    let m = ServerMsg::decode(
        ty::SEARCH_RESULT,
        br#""C:\bobmusic\x.mp3" 00000000000000000000000000000000 5000 128 44100 200 bob 206443206 5"#,
    )
    .unwrap();
    let ServerMsg::SearchResult(h) = m else {
        panic!()
    };
    assert_eq!(h.ip, Ipv4Addr::new(198, 18, 78, 12));
    assert_eq!(h.speed, LinkSpeed::Isdn64);
    assert_eq!(h.file.audio.freq, 44100);
    assert_eq!(h.nick, t("bob"));

    let m = ServerMsg::decode(
        ty::WHOIS_REPLY,
        br#"bob "User" 28 " #wmxtest " "Active" 2 0 0 5 "bobprobe 0.1""#,
    )
    .unwrap();
    let ServerMsg::Whois(w) = m else { panic!() };
    assert_eq!(w.level, Level::User);
    assert_eq!(w.channels, vec![t("#wmxtest")]);
    assert_eq!(w.client, t("bobprobe 0.1"));
    assert!(w.extra.is_none());

    let ClientMsg::Login(l) =
        ClientMsg::decode(ty::LOGIN, br#"nwmxuser secret 6699 "WinMX v3.54 beta 4" 8"#).unwrap()
    else {
        panic!()
    };
    assert_eq!((l.port, l.speed), (6699, LinkSpeed::Dsl));
    assert_eq!(l.client, t("WinMX v3.54 beta 4"));
}

// ---- round trips ----

fn file(path: &str) -> NapShareFile {
    NapShareFile {
        path: t(path),
        md5: t("db2f5df4a83809fbf232507d946c9a61-200000"),
        size: 200_000,
        audio: AudioInfo {
            bitrate: 128,
            freq: 44100,
            duration: 200,
        },
    }
}

fn login() -> Login {
    Login {
        nick: t("alice"),
        password: t("pw").into(),
        port: 0,
        client: t("WinMX v3.54 beta 4"),
        speed: LinkSpeed::Cable,
        extra: NapText::default(),
    }
}

fn np() -> NickPath {
    NickPath {
        nick: t("bob"),
        path: t(r"C:\a b\c.mp3"),
    }
}

fn member() -> ChannelMember {
    ChannelMember {
        channel: t("#chan"),
        nick: t("bob"),
        shared: 7,
        speed: LinkSpeed::T1,
    }
}

fn offer() -> FileOffer {
    FileOffer {
        nick: t("bob"),
        ip: Ipv4Addr::new(10, 1, 2, 3),
        port: 6699,
        path: t(r"C:\x.mp3"),
        md5: t("0".repeat(32).as_str()),
        speed: LinkSpeed::Dsl,
    }
}

fn ban() -> BanEntry {
    BanEntry {
        target: t("1.2.3."),
        setter: t("admin"),
        reason: t("spam and more"),
        time: 1_700_000_000,
        timeout: 3600,
    }
}

#[test]
fn client_messages_round_trip() {
    let search = SearchRequest {
        contains: vec![t("two words"), t("more")],
        excludes: vec![t("bad")],
        max_results: Some(50),
        linespeed: Some((Cmp::AtLeast, 4)),
        bitrate: Some((Cmp::EqualTo, 128)),
        freq: Some((Cmp::AtBest, 44100)),
        size: Some((Cmp::AtLeast, 1_000_000)),
        duration: Some((Cmp::AtBest, 300)),
        media: Some(MediaType::Video),
        local_only: true,
    };
    let msgs = vec![
        ClientMsg::Login(login()),
        ClientMsg::Login(Login {
            extra: t("1234"),
            ..login()
        }),
        ClientMsg::NewUser(NewUser {
            login: login(),
            email: t("a@b.c"),
        }),
        ClientMsg::NickCheck(t("alice")),
        ClientMsg::VersionCheck(t("2.0")),
        ClientMsg::LoginOptions(t("x y")),
        ClientMsg::OptionalPorts(t("1 2")),
        ClientMsg::ChangeSpeed(LinkSpeed::T3),
        ClientMsg::ChangePassword(t("new pw").into()),
        ClientMsg::ChangeEmail(t("a@b.c")),
        ClientMsg::ChangePort(0),
        ClientMsg::ShareAdd(file(r"C:\share\artist - title.mp3")),
        ClientMsg::ShareAddDir(ShareDir {
            dir: t(r"C:\share"),
            files: vec![
                DirFile {
                    name: t("a b.mp3"),
                    md5: t("aa"),
                    size: 5,
                    audio: AudioInfo::FILLER,
                },
                DirFile {
                    name: t("c.mp3"),
                    md5: t("bb-9"),
                    size: 9,
                    audio: AudioInfo::default(),
                },
            ],
        }),
        ClientMsg::ShareAddTyped(ShareTyped {
            path: t(r"C:\v\movie.avi"),
            size: 12,
            md5: t("cc"),
            media: MediaType::Video,
        }),
        ClientMsg::ShareRemove(t(r"C:\share\artist - title.mp3")),
        ClientMsg::UnshareAll,
        ClientMsg::Search(search),
        ClientMsg::Search(SearchRequest::words("napsample one")),
        ClientMsg::ResumeSearch {
            md5: t("dd"),
            size: 77,
        },
        ClientMsg::DownloadRequest(np()),
        ClientMsg::PushRequest(np()),
        ClientMsg::UploadAccept(np()),
        ClientMsg::AcceptFailed(np()),
        ClientMsg::LimitReached {
            nick: t("bob"),
            path: t(r"C:\a.mp3"),
            limit: 3,
        },
        ClientMsg::CantConnect(t("bob")),
        ClientMsg::DownloadBegin,
        ClientMsg::DownloadEnd,
        ClientMsg::UploadBegin,
        ClientMsg::UploadEnd,
        ClientMsg::Browse {
            nick: t("bob"),
            max: None,
        },
        ClientMsg::Browse {
            nick: t("bob"),
            max: Some(10),
        },
        ClientMsg::DirectBrowse(t("bob")),
        ClientMsg::DirectBrowseAccept(t("bob")),
        ClientMsg::HotlistAdd(t("bob")),
        ClientMsg::HotlistAdd2(t("bob")),
        ClientMsg::HotlistRemove(t("bob")),
        ClientMsg::IgnoreList,
        ClientMsg::IgnoreAdd(t("bob")),
        ClientMsg::IgnoreRemove(t("bob")),
        ClientMsg::IgnoreClear,
        ClientMsg::PrivateMsg {
            nick: t("bob"),
            text: t("  hi   there \"q\" "),
        },
        ClientMsg::PrivateMsg {
            nick: t("bob"),
            text: t("//WantQueue"),
        },
        ClientMsg::Whois(t("bob")),
        ClientMsg::SpeedRequest(t("bob")),
        ClientMsg::PingServer(None),
        ClientMsg::PingServer(Some(t("srv"))),
        ClientMsg::PingUser(PingMsg {
            nick: t("bob"),
            text: t("t e"),
        }),
        ClientMsg::Pong(PingMsg {
            nick: t("bob"),
            text: NapText::default(),
        }),
        ClientMsg::MotdRequest,
        ClientMsg::StatsRequest,
        ClientMsg::Join(t("#c")),
        ClientMsg::Part(t("#c")),
        ClientMsg::Public {
            channel: t("#c"),
            text: t("hello  world"),
        },
        ClientMsg::Emote {
            channel: t("#c"),
            text: t("waves"),
        },
        ClientMsg::SetTopic {
            channel: t("#c"),
            topic: t("new topic"),
        },
        ClientMsg::ListChannels,
        ClientMsg::ListChannelsExt,
        ClientMsg::ChannelUsers(t("#c")),
        ClientMsg::Kick {
            channel: t("#c"),
            nick: t("bob"),
            reason: Some(t("bye now")),
        },
        ClientMsg::Kick {
            channel: t("#c"),
            nick: t("bob"),
            reason: None,
        },
        ClientMsg::ClearChannel {
            channel: t("#c"),
            reason: None,
        },
        ClientMsg::ChannelLevel {
            channel: t("#c"),
            level: Some(Level::Moderator),
        },
        ClientMsg::ChannelLevel {
            channel: t("#c"),
            level: None,
        },
        ClientMsg::ChannelLimit {
            channel: t("#c"),
            limit: Some(9),
        },
        ClientMsg::ChannelBanList(t("#c")),
        ClientMsg::ChannelBan {
            channel: t("#c"),
            target: t("bob!1.2.3.4"),
            reason: Some(t("r")),
        },
        ClientMsg::ChannelUnban {
            channel: t("#c"),
            target: t("bob"),
            reason: None,
        },
        ClientMsg::ChannelClearBans(t("#c")),
        ClientMsg::ChannelUser {
            op: ChannelUserOp::Voice,
            channel: t("#c"),
            nicks: vec![t("a"), t("b")],
        },
        ClientMsg::ChannelUser {
            op: ChannelUserOp::Unmuzzle,
            channel: t("#c"),
            nicks: vec![t("a")],
        },
        ClientMsg::ChannelWallop {
            channel: t("#c"),
            text: t("to ops"),
        },
        ClientMsg::ChannelMode {
            channel: t("#c"),
            modes: vec![t("+PRIVATE"), t("-MODERATED")],
        },
        ClientMsg::ChannelInvite {
            channel: t("#c"),
            nick: t("bob"),
        },
        ClientMsg::ChannelOpList(t("#c")),
        ClientMsg::ChannelDrop(t("#c")),
        ClientMsg::SetLevel {
            nick: t("bob"),
            level: Level::Admin,
        },
        ClientMsg::Kill {
            nick: t("bob"),
            reason: Some(t("flood")),
        },
        ClientMsg::Nuke {
            nick: t("bob"),
            reason: None,
        },
        ClientMsg::Unnuke(t("bob")),
        ClientMsg::Ban {
            target: t("1.2.3."),
            reason: Some(t("r r")),
            secs: Some(60),
        },
        ClientMsg::Ban {
            target: t("bob"),
            reason: None,
            secs: None,
        },
        ClientMsg::Unban {
            target: t("bob"),
            reason: None,
        },
        ClientMsg::BanList,
        ClientMsg::Muzzle {
            nick: t("bob"),
            reason: Some(t("x")),
        },
        ClientMsg::Unmuzzle {
            nick: t("bob"),
            reason: None,
        },
        ClientMsg::ForcePort {
            nick: t("bob"),
            port: 0,
            reason: None,
        },
        ClientMsg::SetUserSpeed {
            nick: t("bob"),
            speed: LinkSpeed::Kbps56,
        },
        ClientMsg::ModMessage(t("to mods")),
        ClientMsg::GlobalMessage(t("to all")),
        ClientMsg::Cloak(None),
        ClientMsg::Cloak(Some(true)),
        ClientMsg::Cloak(Some(false)),
        ClientMsg::SetPassword {
            nick: t("bob"),
            password: t("x").into(),
            reason: None,
        },
        ClientMsg::ConfigReset(t("var")),
        ClientMsg::ServerVersion,
        ClientMsg::Config {
            var: None,
            value: None,
        },
        ClientMsg::Config {
            var: Some(t("max_results")),
            value: Some(t("100")),
        },
        ClientMsg::Redirect {
            nick: t("bob"),
            host: t("h.example"),
            port: 8888,
        },
        ClientMsg::Reconnect {
            nick: t("bob"),
            host: t("h.example"),
        },
        ClientMsg::UserFlags {
            nick: t("bob"),
            flags: t("Friend"),
        },
        ClientMsg::LinkServer {
            server: t("peer"),
            via: None,
        },
        ClientMsg::UnlinkServer {
            server: t("peer"),
            reason: Some(t("maint")),
        },
        ClientMsg::Register {
            nick: t("bob"),
            password: t("pw").into(),
            email: t("a@b"),
            level: Some(Level::Elite),
        },
        ClientMsg::UserMode(vec![t("ALL")]),
        ClientMsg::Admin {
            ty: ty::WHO_WAS,
            args: t("bob"),
        },
        ClientMsg::Unknown(NapFrame::new(31337, &b"raw \xff bytes"[..])),
    ];
    for m in msgs {
        let f = m.encode();
        let back = ClientMsg::decode(f.ty, &f.payload).unwrap_or_else(|e| panic!("{m:?}: {e}"));
        assert_eq!(back, m, "{m:?} via {:?}", f.payload);
    }
}

#[test]
fn server_messages_round_trip() {
    let msgs = vec![
        ServerMsg::Error(t("Invalid Password")),
        ServerMsg::LoginAck {
            email: t("anon@nsrv.nap"),
        },
        ServerMsg::VersionReply(NapText::default()),
        ServerMsg::Upgrade(t("2.0 host:file")),
        ServerMsg::NickFree,
        ServerMsg::NickRegistered,
        ServerMsg::NickInvalid(t("Invalid nick: x")),
        ServerMsg::Motd(t("Welcome bob!")),
        ServerMsg::Motd(NapText::default()),
        ServerMsg::Stats(Stats {
            users: 6,
            files: 100,
            gigs: 3,
        }),
        ServerMsg::Notice(t("channel join failed: invite only")),
        ServerMsg::Disconnect(t("0")),
        ServerMsg::DuplicateLogin(NapText::default()),
        ServerMsg::SearchResult(SearchHit {
            file: file(r"C:\x y\z.mp3"),
            nick: t("bob"),
            ip: Ipv4Addr::new(198, 18, 78, 12),
            speed: LinkSpeed::Cable,
        }),
        ServerMsg::SearchEnd,
        ServerMsg::DownloadAck(offer()),
        ServerMsg::Push(offer()),
        ServerMsg::DownloadError(np()),
        ServerMsg::UploadRequest {
            nick: t("bob"),
            path: t(r"C:\a b\c.mp3"),
            speed: None,
        },
        ServerMsg::UploadRequest {
            nick: t("bob"),
            path: t(r"C:\a b\c.mp3"),
            speed: Some(LinkSpeed::Dsl),
        },
        ServerMsg::LimitNotice {
            nick: t("bob"),
            path: t(r"C:\a.mp3"),
            size: 9,
            limit: 2,
        },
        ServerMsg::CantConnect(t("bob")),
        ServerMsg::PrivateMsg {
            nick: t("bob"),
            text: t("hello there"),
        },
        ServerMsg::UserOnline {
            nick: t("bob"),
            speed: LinkSpeed::Dsl,
        },
        ServerMsg::UserOffline(t("bob")),
        ServerMsg::SpeedReply {
            nick: t("bob"),
            speed: LinkSpeed::Dsl,
        },
        ServerMsg::BrowseEntry {
            nick: t("bob"),
            file: file(r"C:\x.mp3"),
        },
        ServerMsg::BrowseEnd {
            nick: t("bob"),
            ip: Some(Ipv4Addr::new(1, 2, 3, 4)),
        },
        ServerMsg::BrowseEnd {
            nick: t("bob"),
            ip: None,
        },
        ServerMsg::ResumeHit(ResumeHit {
            nick: t("bob"),
            ip: Ipv4Addr::new(1, 2, 3, 4),
            port: 7,
            path: t(r"C:\x.mp3"),
            md5: t("ab"),
            size: 77,
            speed: LinkSpeed::T1,
        }),
        ServerMsg::ResumeEnd,
        ServerMsg::HotlistAck(t("bob")),
        ServerMsg::HotlistError(t("bob")),
        ServerMsg::IgnoreEntry(t("bob")),
        ServerMsg::IgnoreListEnd(3),
        ServerMsg::IgnoreAdded(t("bob")),
        ServerMsg::IgnoreRemoved(t("bob")),
        ServerMsg::NotIgnored(t("bob")),
        ServerMsg::AlreadyIgnored(t("bob")),
        ServerMsg::IgnoreCleared(2),
        ServerMsg::Unshared(12),
        ServerMsg::PartEcho(t("#c")),
        ServerMsg::ChannelJoinOk(t("#c")),
        ServerMsg::ChannelUserJoined(member()),
        ServerMsg::ChannelUserLeft(member()),
        ServerMsg::ChannelMember(member()),
        ServerMsg::ChannelMembersEnd(t("#c")),
        ServerMsg::ChannelTopic {
            channel: t("#c"),
            topic: t("a topic here"),
        },
        ServerMsg::ChannelMessage {
            channel: t("#c"),
            nick: t("bob"),
            text: t("hello  there"),
        },
        ServerMsg::ChannelEmote {
            channel: t("#c"),
            nick: t("bob"),
            text: t("waves"),
        },
        ServerMsg::ChannelListEntry(ChannelInfo {
            channel: t("#c"),
            users: 4,
            topic: t("Welcome to the #c channel."),
        }),
        ServerMsg::ChannelListEnd,
        ServerMsg::ChannelListExtEntry(ChannelInfoExt {
            channel: t("#c"),
            users: 4,
            user_created: true,
            level: Level::User,
            limit: 100,
            topic: t("topic"),
        }),
        ServerMsg::ChannelListExtEnd,
        ServerMsg::ChannelUserEntry(member()),
        ServerMsg::ChannelUsersEnd,
        ServerMsg::ChannelBanEntry(ban()),
        ServerMsg::ChannelBanListEnd,
        ServerMsg::BanEntry(ban()),
        ServerMsg::BanNickEntry(t("bob")),
        ServerMsg::BanListEnd,
        ServerMsg::Whois(NapWhois {
            nick: t("bob"),
            level: Level::User,
            online_secs: 28,
            channels: vec![t("#a"), t("#b")],
            status: t("Active"),
            shared: 2,
            downloads: 0,
            uploads: 1,
            speed: LinkSpeed::Isdn64,
            client: t("bobprobe 0.1"),
            extra: None,
        }),
        ServerMsg::Whois(NapWhois {
            nick: t("bob"),
            level: Level::Moderator,
            online_secs: 1,
            channels: vec![],
            status: t("Active"),
            shared: 0,
            downloads: 0,
            uploads: 0,
            speed: LinkSpeed::Unknown,
            client: t("c"),
            extra: Some(WhoisMod {
                total_down: 10,
                total_up: 20,
                ip: t("1.2.3.4"),
                conn_port: 5,
                data_port: 6,
                email: t("a@b"),
                server: Some(t("srv")),
            }),
        }),
        ServerMsg::WhoisOffline {
            nick: t("bob"),
            level: Level::Leech,
            last_seen: 1_700_000_000,
        },
        ServerMsg::ForcePort(6699),
        ServerMsg::ModMessage {
            nick: t("mod"),
            text: t("a b"),
        },
        ServerMsg::GlobalMessage {
            nick: t("admin"),
            text: t("a b"),
        },
        ServerMsg::DirectBrowse {
            browser: t("bob"),
            connect: None,
        },
        ServerMsg::DirectBrowse {
            browser: t("bob"),
            connect: Some((Ipv4Addr::new(9, 8, 7, 6), 1234)),
        },
        ServerMsg::DirectBrowseAccepted {
            nick: t("bob"),
            ip: Ipv4Addr::new(9, 8, 7, 6),
            port: 1234,
        },
        ServerMsg::DirectBrowseError {
            nick: t("bob"),
            text: t("Both you and bob are firewalled."),
        },
        ServerMsg::PingServer(NapText::default()),
        ServerMsg::PingUser(PingMsg {
            nick: t("bob"),
            text: NapText::default(),
        }),
        ServerMsg::Pong(PingMsg {
            nick: t("bob"),
            text: t("x"),
        }),
        ServerMsg::Redirect {
            host: t("h"),
            port: 8888,
        },
        ServerMsg::Reconnect { host: t("h") },
        ServerMsg::Unknown(NapFrame::new(4242, &b"x"[..])),
    ];
    for m in msgs {
        let f = m.encode();
        let back = ServerMsg::decode(f.ty, &f.payload).unwrap_or_else(|e| panic!("{m:?}: {e}"));
        assert_eq!(back, m, "{m:?} via {:?}", f.payload);
    }
}

#[test]
fn link_messages_round_trip() {
    let msgs = vec![
        LinkMsg::Hello {
            name: t("srv.one"),
            nonce: t("0123456789ABCDEF"),
            compression: 0,
        },
        LinkMsg::Digest(t("E3A844BCB9DA71DF066BE5375C58F1EA")),
        LinkMsg::Info {
            name: t("a"),
            port: 8888,
            peer: t("b"),
            peer_port: 8889,
            hops: 2,
        },
        LinkMsg::Time {
            server: t("a"),
            unix: 1_700_000_000,
        },
        LinkMsg::UserLogin(UserLogin {
            login: login(),
            email: t("anon@a"),
            connect_time: 1_700_000_000,
            ip: Ipv4Addr::new(1, 2, 3, 4),
            server: t("a"),
            server_port: 8888,
        }),
        LinkMsg::UserQuit(t("bob")),
        LinkMsg::UserShares {
            nick: t("bob"),
            shared: 3,
            size_kb: 4000,
        },
        LinkMsg::Registration {
            server: t("a"),
            nick: t("bob"),
            password: t("pw").into(),
            email: t("a@b"),
            level: Level::Admin,
            created: 5,
        },
        LinkMsg::Search {
            origin: t("a"),
            id: t("CNJWAKTM"),
            request: SearchRequest::words("one two"),
        },
        LinkMsg::SearchResult {
            id: t("CNJWAKTM"),
            nick: t("bob"),
            file: file(r"C:\x.mp3"),
        },
        LinkMsg::SearchEnd(t("CNJWAKTM")),
        LinkMsg::Encap {
            server: t("a"),
            target: t("bob"),
            raw: Bytes::from_static(b"205 hi there"),
        },
        LinkMsg::Ping {
            sender: t("bob"),
            server: t("b"),
        },
        LinkMsg::Pong {
            server: t("b"),
            recipient: t("bob"),
        },
        LinkMsg::ModNotice {
            server: t("a"),
            level: 2,
            message: t("Server b killed bob: reason"),
        },
        LinkMsg::WhoisNotice {
            sender: t("root"),
            nick: t("bob"),
        },
        LinkMsg::Unlink {
            by: Some(t("root")),
            server: t("b"),
            reason: Some(t("maintenance")),
        },
        LinkMsg::Unlink {
            by: None,
            server: t("b"),
            reason: None,
        },
        LinkMsg::SyncEnd,
        LinkMsg::SyncAck,
        LinkMsg::relay(ty::CHANNEL_JOIN, b"bob", b"#chan"),
        LinkMsg::relay(ty::PRIVATE_MSG, b"bob", b"alice hello there"),
        LinkMsg::Other(NapFrame::new(9999, &b"peer"[..])),
    ];
    for m in msgs {
        let f = m.encode();
        let back = LinkMsg::decode(f.ty, &f.payload).unwrap_or_else(|e| panic!("{m:?}: {e}"));
        assert_eq!(back, m, "{m:?} via {:?}", f.payload);
    }
}

#[test]
fn the_deprecated_server_quit_number_means_unlink() {
    assert_eq!(
        LinkMsg::decode(ty::LINK_SERVER_QUIT, b":root peer \"bye\"").unwrap(),
        LinkMsg::decode(ty::UNLINK_SERVER, b":root peer \"bye\"").unwrap()
    );
    assert_eq!(
        LinkMsg::decode(ty::LINK_SERVER_QUIT, b"peer").unwrap(),
        LinkMsg::Unlink {
            by: None,
            server: t("peer"),
            reason: None
        }
    );
}

#[test]
fn link_digest_is_uppercase_md5_of_the_concatenation() {
    assert_eq!(
        link_digest(b"0123456789ABCDEF", b"FEDCBA9876543210", b"linkpass"),
        "E3A844BCB9DA71DF066BE5375C58F1EA"
    );
    // Order matters: verifier nonce first, then prover nonce.
    assert_ne!(
        link_digest(b"FEDCBA9876543210", b"0123456789ABCDEF", b"linkpass"),
        "E3A844BCB9DA71DF066BE5375C58F1EA"
    );
}

// ---- errors ----

#[test]
fn bad_payloads_are_errors_not_panics() {
    for (ty, p) in [
        (ty::LOGIN, &b"nick pw"[..]),
        (ty::LOGIN, b"nick pw 99999 \"c\" 8"),
        (ty::SHARE_ADD, b"\"path\" md5 x 1 2 3"),
        (ty::SEARCH, b"FILENAME CONTAINS"),
        (ty::SEARCH, b"WMA-FILE"),
        (ty::SEARCH, b"BITRATE \"AT LEAST\""),
        (ty::SHARE_ADD_TYPED, b"\"p\" 1 md5 mp3"),
        (ty::DOWNLOAD_REQUEST, b"bob"),
        (ty::CHANNEL_LEVEL, b"#c Wizard"),
    ] {
        assert!(ClientMsg::decode(ty, p).is_err(), "{ty} {p:?}");
    }
    assert!(ServerMsg::decode(ty::SEARCH_RESULT, b"\"p\" 1").is_err());
    assert!(ServerMsg::decode(ty::DOWNLOAD_ACK, b"bob notanumber 1 \"p\" md 1").is_err());
    assert!(LinkMsg::decode(ty::LINK_HELLO, b"only-name").is_err());
    // Non-UTF-8 survives and never panics when displayed.
    let m = ClientMsg::decode(ty::PRIVATE_MSG, b"bob caf\xe9 \xff\xfe").unwrap();
    let ClientMsg::PrivateMsg { text, .. } = m else {
        panic!()
    };
    assert_eq!(text.as_bytes(), b"caf\xe9 \xff\xfe");
    assert_eq!(text.to_string_lossy(), "café ÿþ");
}

#[test]
fn invalid_login_speed_reports_the_number() {
    let e = ClientMsg::decode(ty::LOGIN, br#"n p 1 "c" 11"#).unwrap_err();
    assert!(matches!(e, Error::InvalidSpeed(11)));
    assert_eq!(e.to_string(), "11: invalid speed");
    let e = ClientMsg::decode(ty::LOGIN, br#"n p 1 "c" 999999999999"#).unwrap_err();
    assert!(matches!(e, Error::Malformed { .. }));
}

// ---- search clauses ----

#[test]
fn search_clauses_parse_in_any_order_and_case() {
    let s = SearchRequest::parse(
        200,
        br#"max_results 5 filename contains "a b" FILENAME EXCLUDES "c" BITRATE "AT LEAST" "128" linespeed "at best" 7 type any local"#,
    )
    .unwrap();
    assert_eq!(s.contains, vec![t("a b")]);
    assert_eq!(s.excludes, vec![t("c")]);
    assert_eq!(s.max_results, Some(5));
    assert_eq!(s.bitrate, Some((Cmp::AtLeast, 128)));
    assert_eq!(s.linespeed, Some((Cmp::AtBest, 7)));
    assert_eq!(s.media, Some(MediaType::Any));
    assert!(s.local_only);
    // Unquoted numbers work as well.
    let s = SearchRequest::parse(200, br#"SIZE "EQUAL TO" 5000 DURATION "AT LEAST" "60""#).unwrap();
    assert_eq!(s.size, Some((Cmp::EqualTo, 5000)));
    assert_eq!(s.duration, Some((Cmp::AtLeast, 60)));
    assert!(SearchRequest::parse(200, b"").unwrap().contains.is_empty());
}

#[test]
fn winmx_search_is_one_contains_per_word_without_other_clauses() {
    let f = ClientMsg::Search(SearchRequest::words("two  words")).encode();
    assert_eq!(
        f.payload.as_ref(),
        br#"FILENAME CONTAINS "two" FILENAME CONTAINS "words""#
    );
}

#[test]
fn index_words_follow_the_tokenizer_rules() {
    assert_eq!(
        index_words(b"C:\\Dir\\Don't Stop - ca\xe9.mp3"),
        vec![
            b"c".to_vec(),
            b"dir".to_vec(),
            b"don't".to_vec(),
            b"stop".to_vec(),
            b"ca\xe9".to_vec(),
            b"mp3".to_vec()
        ]
    );
}

#[test]
fn audio_quantisation_follows_the_tables() {
    assert_eq!(quantize_bitrate(151), 160);
    assert_eq!(quantize_bitrate(128), 128);
    assert_eq!(quantize_bitrate(9999), 8);
    assert_eq!(quantize_freq(37138), 44100);
    assert_eq!(quantize_freq(16000), 16000);
    assert_eq!(quantize_freq(22050), 24000);
    assert_eq!(quantize_freq(99999), 16000);
}

#[test]
fn address_number_is_little_endian() {
    assert_eq!(ip_to_u32(Ipv4Addr::new(198, 18, 78, 12)), 206_443_206);
    assert_eq!(u32_to_ip(206_443_206), Ipv4Addr::new(198, 18, 78, 12));
}

#[test]
fn levels_and_speeds() {
    assert_eq!(Level::from_name(b"moderator"), Some(Level::Moderator));
    assert_eq!(Level::from_name(b"Wizard"), None);
    assert!(Level::Admin > Level::User);
    assert_eq!(LinkSpeed::from_u32(10), Some(LinkSpeed::T3));
    assert_eq!(LinkSpeed::from_u32(11), None);
    assert_eq!(LinkSpeed::from_u32_lossy(11), LinkSpeed::Unknown);
}

// ---- tokenizer ----

#[test]
fn tokenizer_quoted_fields_follow_the_closing_rule() {
    // Inner quote not followed by a space or the end does not close the field.
    let mut a = Args::new(br#""say "hi"now" 5"#);
    assert_eq!(a.field(), Some(&br#"say "hi"now"#[..]));
    // A quote followed by a space closes the field, so that cannot be written inside one.
    let mut b = Args::new(br#""say "hi" now" 5"#);
    assert_eq!(b.field(), Some(&br#"say "hi"#[..]));
    assert_eq!(a.number(), Some(5));
    assert_eq!(a.field(), None);
    // Empty quoted field, runs of spaces between fields.
    let mut a = Args::new(br#"""    word   "a b""#);
    assert_eq!(a.field(), Some(&b""[..]));
    assert_eq!(a.word(), Some(&b"word"[..]));
    assert_eq!(a.quoted(), Some(&b"a b"[..]));
    assert!(a.is_empty());
    // A missing closing quote takes the rest.
    let mut a = Args::new(b"\"unterminated text");
    assert_eq!(a.field(), Some(&b"unterminated text"[..]));
    // quoted() only matches quotes.
    let mut a = Args::new(b"bare");
    assert_eq!(a.quoted(), None);
    assert_eq!(a.word(), Some(&b"bare"[..]));
}

#[test]
fn tokenizer_rest_and_numbers() {
    let mut a = Args::new(b"bob  two  spaces ");
    assert_eq!(a.word(), Some(&b"bob"[..]));
    // Exactly one separator is dropped: inner spacing of free text is kept.
    assert_eq!(a.rest(), b" two  spaces ");
    assert_eq!(parse_u64(b"18446744073709551615"), Some(u64::MAX));
    assert_eq!(parse_u64(b"18446744073709551616"), None);
    assert_eq!(parse_u64(b"-1"), None);
    assert_eq!(parse_u64(b""), None);
    assert_eq!(parse_u64(b"12a"), None);
    let mut a = Args::new(b"4294967296");
    assert_eq!(a.number32(), None);
}

#[test]
fn quoted_path_with_inner_quote_and_spaces_round_trips() {
    let m = ClientMsg::DownloadRequest(NickPath {
        nick: t("bob"),
        path: t(r#"C:\a "b"c\x.mp3"#),
    });
    let f = m.encode();
    assert_eq!(ClientMsg::decode(f.ty, &f.payload).unwrap(), m);
}

#[test]
fn text_conversion_round_trips_latin1() {
    let s = NapText::from("café – ü");
    // "–" is outside Latin-1 but inside cp1252: one byte each.
    assert_eq!(s.as_bytes(), b"caf\xe9 \x96 \xfc");
    assert_eq!(s.to_string_lossy(), "café – ü");
    // Outside cp1252 falls back to UTF-8.
    assert_eq!(NapText::from("日本").as_bytes(), "日本".as_bytes());
    assert_eq!(NapText::from("日本").to_string_lossy(), "日本");
}

// ---- framing ----

#[test]
fn codec_handles_split_and_concatenated_frames() {
    let mut codec = NapCodec::default();
    let mut wire = BytesMut::new();
    for f in [
        NapFrame::new(ty::MOTD, &b"line"[..]),
        NapFrame::empty(ty::SEARCH_END),
        NapFrame::new(ty::NOTICE, &b"\xff\x00x"[..]),
    ] {
        codec.encode(f, &mut wire).unwrap();
    }
    let all = wire.to_vec();
    // Feed one byte at a time.
    let mut buf = BytesMut::new();
    let mut got = Vec::new();
    for b in all {
        buf.extend_from_slice(&[b]);
        while let Some(f) = codec.decode(&mut buf).unwrap() {
            got.push(f);
        }
    }
    assert_eq!(
        got,
        vec![
            NapFrame::new(ty::MOTD, &b"line"[..]),
            NapFrame::empty(ty::SEARCH_END),
            NapFrame::new(ty::NOTICE, &b"\xff\x00x"[..]),
        ]
    );
    assert!(buf.is_empty());
}

#[test]
fn codec_limits() {
    let mut codec = NapCodec::default();
    // Receive cap.
    let mut buf = BytesMut::from(&[0x01, 0x09, 0x02, 0x00][..]); // len 2305
    assert!(matches!(
        codec.decode(&mut buf),
        Err(Error::FrameTooLong(2305))
    ));
    // A larger cap accepts it once the bytes are there.
    let mut big = NapCodec::with_max_payload(4096);
    let mut buf = BytesMut::from(&[0x01, 0x09, 0x02, 0x00][..]);
    assert!(big.decode(&mut buf).unwrap().is_none());
    // Send side: only the 16-bit field is enforced.
    let mut out = BytesMut::new();
    let huge = NapFrame::new(1, vec![b'a'; 70_000]);
    assert!(matches!(
        codec.encode(huge, &mut out),
        Err(Error::FrameTooLong(70_000))
    ));
    assert!(out.is_empty());
    let ok = NapFrame::new(1, vec![b'a'; MAX_SEND_PAYLOAD]);
    codec.encode(ok, &mut out).unwrap();
    assert_eq!(out.len(), MAX_SEND_PAYLOAD + HEADER_LEN);
}

#[test]
fn a_hash_with_spaces_or_quotes_cannot_inject_fields() {
    // read: a quoted hash is not one word, so the fields after it are not what they should be
    for p in [
        &b"\"p\" \"a b\" 1 2 3 4"[..],
        b"\"p\" \"abc\" 1 2 3 4",
        b"\"p\" a\x01b 1 2 3 4",
    ] {
        assert!(
            matches!(
                ClientMsg::decode(ty::SHARE_ADD, p),
                Err(Error::Malformed { .. })
            ),
            "{p:?}"
        );
    }
    // write: a value that was built from outside is made harmless, whatever the message
    let mut f = file("a.mp3");
    f.md5 = t("aa bb\"cc\x00dd");
    let enc = ClientMsg::ShareAdd(f).encode();
    let back = ClientMsg::decode(ty::SHARE_ADD, &enc.payload).expect("still one file");
    let ClientMsg::ShareAdd(back) = back else {
        panic!("wrong message");
    };
    assert_eq!(back.md5, t("aa_bb_cc_dd"));
    assert_eq!(back.size, 200_000);
    // free text is untouched
    let m = ClientMsg::PrivateMsg {
        nick: t("bob"),
        text: t("two words \"quoted\""),
    };
    assert_eq!(
        ClientMsg::decode(ty::PRIVATE_MSG, &m.encode().payload).expect("pm"),
        m
    );
}

#[test]
fn link_search_writes_audio_numbers_bare_and_the_client_form_quotes_them() {
    let request = SearchRequest {
        bitrate: Some((Cmp::AtLeast, 128)),
        freq: Some((Cmp::AtBest, 44100)),
        size: Some((Cmp::AtLeast, 1000)),
        ..SearchRequest::words("song")
    };
    let link = LinkMsg::Search {
        origin: t("a"),
        id: t("CNJWAKTM"),
        request: request.clone(),
    };
    let f = link.encode();
    let text = String::from_utf8_lossy(&f.payload).into_owned();
    assert!(text.contains(r#"BITRATE "AT LEAST" 128"#), "{text}");
    assert!(text.contains(r#"FREQ "AT BEST" 44100"#), "{text}");
    assert_eq!(LinkMsg::decode(f.ty, &f.payload).expect("decode"), link);
    let client = ClientMsg::Search(request).encode();
    let text = String::from_utf8_lossy(&client.payload).into_owned();
    assert!(text.contains(r#"BITRATE "AT LEAST" "128""#), "{text}");
    assert!(text.contains(r#"SIZE "AT LEAST" 1000"#), "{text}");
}

#[test]
fn format_vectors_strip_403_text() {
    let mut seen = 0;
    for v in vectors() {
        if v["kind"] != "format" {
            continue;
        }
        assert_eq!(v["type"], 403, "unhandled format vector {}", v["name"]);
        let payload = v["payload_ascii"].as_str().unwrap();
        let text = payload.splitn(3, ' ').nth(2).unwrap();
        let want: String = v["render"][1][1].as_str().unwrap().to_owned();
        let got = opennap::proto::strip_controls(text.as_bytes());
        assert_eq!(&got[..], want.as_bytes(), "{}", v["name"]);
        seen += 1;
    }
    assert_eq!(seen, 2);
}

// ---- hostile input ----

/// A tiny deterministic generator, so a failure repeats.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
}

/// Bytes that stress the tokenizer: separators, quotes, colons, digits, high bytes.
fn hostile_payload(rng: &mut Rng) -> Vec<u8> {
    const ALPHABET: &[u8] = b"  \"\":: 0123456789abcZ#\\-+\0\r\n\xe9\xff";
    let len = rng.below(80);
    (0..len)
        .map(|_| ALPHABET[rng.below(ALPHABET.len())])
        .collect()
}

#[test]
fn hostile_payloads_never_panic_in_any_decoder() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let types: Vec<u16> = (0..=1200).chain(10_000..=10_400).collect();
    for ty in types {
        for _ in 0..40 {
            let p = hostile_payload(&mut rng);
            if let Ok(m) = ClientMsg::decode(ty, &p) {
                let _ = m.encode();
            }
            if let Ok(m) = ServerMsg::decode(ty, &p) {
                let _ = m.encode();
            }
            if let Ok(m) = LinkMsg::decode(ty, &p) {
                let _ = m.encode();
            }
        }
    }
}

/// `decode → encode → decode` gives the same message back, or the encoding is refused.
fn assert_stable(ty: u16, payload: &[u8]) {
    macro_rules! check {
        ($msg:ident) => {
            if let Ok(first) = $msg::decode(ty, payload) {
                let frame = first.encode();
                let second = $msg::decode(frame.ty, &frame.payload).unwrap_or_else(|e| {
                    panic!(
                        "{} {ty} {payload:?}: {first:?} re-encodes to {:?}, which no longer decodes: {e}",
                        stringify!($msg),
                        frame.payload
                    )
                });
                assert_eq!(
                    first,
                    second,
                    "{} {ty} {payload:?} is not stable through encode",
                    stringify!($msg)
                );
            }
        };
    }
    check!(ClientMsg);
    check!(ServerMsg);
    check!(LinkMsg);
}

#[test]
fn a_word_the_encoder_would_rewrite_is_refused_not_altered() {
    // 603 `[01]`: a control byte inside the nick; the fuzzer's first find
    assert!(ClientMsg::decode(603, &[0x01]).is_err());
    assert!(ClientMsg::decode(603, b"a\"b").is_err());
    assert_eq!(
        ClientMsg::decode(603, b"alice").unwrap(),
        ClientMsg::Whois(t("alice"))
    );
}

#[test]
fn decode_encode_decode_is_stable_for_every_vector_and_random_payload() {
    // payloads over an alphabet with the bytes the tokenizer treats specially, control bytes
    // and the delete byte included
    const ALPHABET: &[u8] = b"  \"\":: 0123456789abcZ#\\-+\0\x01\t\r\n\x7f\xe9\xff1 1 1";
    for v in vectors() {
        let Some(hex) = v.get("frame_hex").and_then(Value::as_str) else {
            continue;
        };
        let Ok(raw) = hex::decode(hex) else {
            continue;
        };
        if raw.len() >= HEADER_LEN {
            let ty = u16::from_le_bytes([raw[2], raw[3]]);
            assert_stable(ty, &raw[HEADER_LEN..]);
        }
    }
    let mut rng = Rng(0xC0FF_EE11);
    let types: Vec<u16> = (0..=1200).chain(10_000..=10_400).collect();
    for ty in types {
        for _ in 0..300 {
            let len = rng.below(40);
            let p: Vec<u8> = (0..len)
                .map(|_| ALPHABET[rng.below(ALPHABET.len())])
                .collect();
            assert_stable(ty, &p);
        }
    }
}

#[test]
fn every_truncation_and_mutation_of_a_vector_is_handled() {
    let mut rng = Rng(42);
    for v in vectors() {
        let Some(hex) = v.get("frame_hex").and_then(Value::as_str) else {
            continue;
        };
        let Ok(raw) = hex::decode(hex) else {
            continue;
        };
        if raw.len() < HEADER_LEN {
            continue;
        }
        let ty = u16::from_le_bytes([raw[2], raw[3]]);
        let payload = &raw[HEADER_LEN..];
        for cut in 0..payload.len() {
            let _ = ClientMsg::decode(ty, &payload[..cut]);
            let _ = ServerMsg::decode(ty, &payload[..cut]);
            let _ = LinkMsg::decode(ty, &payload[..cut]);
        }
        for _ in 0..8 {
            let mut m = payload.to_vec();
            if m.is_empty() {
                continue;
            }
            let at = rng.below(m.len());
            m[at] = u8::try_from(rng.next() & 0xff).unwrap();
            let _ = ClientMsg::decode(ty, &m);
            let _ = ServerMsg::decode(ty, &m);
            let _ = LinkMsg::decode(ty, &m);
        }
    }
}

#[test]
fn the_codec_survives_random_streams_in_random_chunks() {
    let mut rng = Rng(7);
    for _ in 0..200 {
        let mut codec = NapCodec::default();
        let mut buf = BytesMut::new();
        'stream: for _ in 0..20 {
            let chunk: Vec<u8> = (0..rng.below(64))
                .map(|_| u8::try_from(rng.next() & 0xff).unwrap())
                .collect();
            buf.extend_from_slice(&chunk);
            loop {
                match codec.decode(&mut buf) {
                    Ok(Some(f)) => assert!(f.payload.len() <= 2048),
                    Ok(None) => break,
                    // an oversized length is an error, and the stream is abandoned
                    Err(_) => break 'stream,
                }
            }
        }
        // whatever is left waits for more bytes: it never exceeds one frame
        assert!(buf.len() <= 2048 + HEADER_LEN + 64);
    }
}

#[test]
fn unquoted_free_text_with_inner_quotes_survives_decoding() {
    use opennap::proto::ServerMsg;
    for (ty, payload) in [
        (ty::CHANNEL_EMOTE, &b"#c nick waves \"hi\" bye"[..]),
        (ty::DIRECT_BROWSE_ERROR, &b"nick User \"x\" is offline"[..]),
    ] {
        ServerMsg::decode(ty, payload).expect("decodes");
    }
}
