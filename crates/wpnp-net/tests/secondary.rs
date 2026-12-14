//! The secondary client against an in-process fake primary. Time is paused wherever a timer
//! matters, so these tests run instantly and deterministically.

mod common;

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use bytes::Bytes;
use common::FakePrimary;
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, DuplexStream, duplex};
use tokio::net::TcpListener;
use tokio::time::{Instant, sleep, timeout};
use wpnp_net::Error;
use wpnp_net::cache::answer_cache_mode;
use wpnp_net::secondary::{
    SearchEnd, SearchOptions, Secondary, SecondaryConfig, SecondaryDisconnect, SecondaryEvent,
    SecondaryEvents, ShareEntry, UserRef,
};
use wpnp_proto::Payload;
use wpnp_proto::cache::NodeRecord;
use wpnp_proto::chat::ListEntry;
use wpnp_proto::frame::Frame;
use wpnp_proto::secondary::{
    AltPrimaries, BrowseDone, BrowseEntry, PmDelivery, PmStatus, PrimaryRenamed, SearchResult,
    SecondaryWhoisReply, WhoisFailed,
};
use wpnp_proto::session::{FromPrimary, ToPrimary};
use wpnp_proto::types::{
    FileHash, FileInfo, LineType, MediaInfo, PeerId, QueueStatus, RawString, SharedFile, UserName,
};

const CLIENT_ID: u16 = 10007;

fn rs(s: &str) -> RawString {
    RawString::new(s).expect("no NUL")
}

fn cfg(name: &str) -> SecondaryConfig {
    SecondaryConfig::new(rs(name))
}

async fn session_with(cfg: SecondaryConfig) -> (Secondary, SecondaryEvents, FakePrimary) {
    let (a, b) = duplex(1 << 20);
    let announce = cfg.announce_name;
    let fake = tokio::spawn(async move {
        let mut p = FakePrimary::accept(b).await;
        p.login(CLIENT_ID).await;
        assert!(matches!(p.recv().await, ToPrimary::QueueStatus(_)));
        if announce {
            assert!(matches!(p.recv().await, ToPrimary::AnnounceName(_)));
        }
        p
    });
    let (sec, events) = Secondary::connect_stream(a, cfg.clone(), None)
        .await
        .expect("login");
    (sec, events, fake.await.expect("fake primary"))
}

async fn session() -> (Secondary, SecondaryEvents, FakePrimary) {
    session_with(cfg("Prober")).await
}

fn peer() -> PeerId {
    PeerId::new(SocketAddrV4::new(Ipv4Addr::new(5, 6, 7, 8), 6257))
}

fn target(name: &str) -> UserRef {
    UserRef::new(peer(), UserName(rs(name)))
}

fn result(search_id: u32, user: &str, path: &str) -> FromPrimary {
    let mut r = SearchResult::new(
        search_id,
        SocketAddrV4::new(Ipv4Addr::new(5, 6, 7, 8), 6257),
        SharedFile {
            path: rs(path),
            hash: FileHash {
                digest: [7; 16],
                size: 1234,
            },
            size: 1234,
            media: None,
        },
        Ipv4Addr::new(9, 9, 9, 9),
        UserName(rs(user)),
        QueueStatus::available(1, 1),
    );
    r.relay_tag = *b"N\0\0\0\0";
    r.line_type = LineType::from_u8(6);
    FromPrimary::SearchResult(r)
}

fn entry(path: &str) -> ShareEntry {
    ShareEntry {
        path: rs(path),
        info: FileInfo {
            hash: FileHash {
                digest: [3; 16],
                size: 99,
            },
            size: 99,
            media: MediaInfo::NONE,
        },
    }
}

async fn expect_stop(p: &mut FakePrimary) -> u32 {
    match p.recv().await {
        ToPrimary::StopSearch(s) => s.search_id,
        other => panic!("expected a stop, got {other:?}"),
    }
}

#[allow(clippy::many_single_char_names)]
#[tokio::test(start_paused = true)]
async fn login_sequence_and_names() {
    let (a, b) = duplex(1 << 16);
    let mut config = cfg("SpecProbe");
    config.line_type = LineType::from_u8(6);
    config.port = 6699;
    config.announce_name = true;
    let fake = tokio::spawn(async move {
        let mut p = FakePrimary::accept(b).await;
        let login = p.login(CLIENT_ID).await;
        let ToPrimary::QueueStatus(q) = p.recv().await else {
            panic!("queue status")
        };
        let ToPrimary::AnnounceName(n) = p.recv().await else {
            panic!("announce")
        };
        (login, q, n)
    });
    let (sec, _events) = Secondary::connect_stream(a, config.clone(), None)
        .await
        .expect("login");
    let (login, q, announce) = fake.await.expect("fake");

    let info = sec.info();
    assert_eq!(info.client_id, CLIENT_ID);
    assert_eq!(login.name, info.base_name);
    assert_eq!((login.line_type, login.port), (LineType::from_u8(6), 6699));
    let base = info.base_name.as_bytes();
    assert_eq!(&base[..9], b"SpecProbe");
    assert_eq!(base.len(), 12);
    let digits: u32 = std::str::from_utf8(&base[9..])
        .expect("ascii")
        .parse()
        .expect("digits");
    assert!((105..=956).contains(&digits));
    assert_eq!(
        info.user_name.to_string(),
        format!("{}_{CLIENT_ID}", info.base_name)
    );
    assert_eq!(announce.name, info.user_name);
    assert_eq!(q.status, config.queue_status);
}

#[tokio::test(start_paused = true)]
async fn base_name_rules() {
    async fn base_of(name: &str) -> String {
        let (sec, _e, _p) = session_with(cfg(name)).await;
        sec.info().base_name.to_string()
    }
    // Already ends in three digits and is long enough: kept.
    assert_eq!(base_of("Nick123").await, "Nick123");
    // Too short: padded to two bytes, then three digits.
    let b = base_of("a").await;
    assert!(b.starts_with("ax") && b.len() == 5, "{b}");
    // Overlong names are cut so that the whole base stays within 40 bytes.
    let b = base_of(&"n".repeat(60)).await;
    assert_eq!(b.len(), 40);
    assert!(b[..37].bytes().all(|c| c == b'n'));
    assert!(b[37..].bytes().all(|c| c.is_ascii_digit()));
}

#[tokio::test(start_paused = true)]
async fn name_announcement_is_off_by_default_and_feeds_the_rename_notice() {
    let (sec, _e, mut p) = session().await; // the helper expects no `0x038D`
    sec.set_queue_status(QueueStatus::available(3, 4))
        .expect("status");
    let ToPrimary::QueueStatus(q) = p.recv().await else {
        panic!("queue status")
    };
    assert_eq!(q.status, QueueStatus::available(3, 4));
    assert!(sec.set_queue_status(QueueStatus(rs("nope"))).is_err());

    // `0x038E` carries the previous full name, which needs `_<client ID>`.
    sec.rename_queued(rs("OldNick123_20001"), Ipv4Addr::new(5, 6, 7, 8), 6257)
        .expect("rename");
    let ToPrimary::RenameQueued(r) = p.recv().await else {
        panic!("rename")
    };
    assert_eq!(r.previous_name, rs("OldNick123_20001"));
    assert_eq!((r.ip, r.udp_port), (Ipv4Addr::new(5, 6, 7, 8), 6257));
    assert!(
        sec.rename_queued(rs("NoIdHere"), Ipv4Addr::LOCALHOST, 1)
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn share_upload_is_throttled_and_skips_invalid_entries() {
    let mut config = cfg("Sharer123");
    config.share = (0..150)
        .map(|i| entry(&format!("C:\\music\\song{i:03}.mp3")))
        .collect();
    config.share.push(entry(&"x".repeat(1100)));
    let (a, b) = duplex(1 << 20);
    let fake = tokio::spawn(async move {
        let mut p = FakePrimary::accept(b).await;
        p.welcome(CLIENT_ID).await;
        let start = Instant::now();
        let mut paths = Vec::new();
        for _ in 0..150 {
            let ToPrimary::IndexAddFile(f) = p.recv().await else {
                panic!("index add")
            };
            paths.push(f.path.to_string());
        }
        (paths, start.elapsed(), p)
    });
    let (sec, _e) = Secondary::connect_stream(a, config.clone(), None)
        .await
        .expect("login");
    assert_eq!(sec.info().skipped_index_entries, 1);
    let (paths, elapsed, _p) = fake.await.expect("fake");
    let expected: Vec<_> = (0..150)
        .map(|i| format!("C:\\music\\song{i:03}.mp3"))
        .collect();
    assert_eq!(paths, expected);
    // Batches of 64 every 100 ms: three batches, the last two ticks later.
    assert!(elapsed >= Duration::from_millis(200), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(400), "{elapsed:?}");
}

#[tokio::test(start_paused = true)]
async fn later_index_changes_use_the_same_queue() {
    let (sec, _e, mut p) = session().await;
    sec.index_add(&entry("C:\\new.mp3")).expect("add");
    sec.index_remove(rs("C:\\old.mp3")).expect("remove");
    let ToPrimary::IndexAddFile(f) = p.recv().await else {
        panic!("add")
    };
    assert_eq!(f.path, rs("C:\\new.mp3"));
    let ToPrimary::IndexRemoveFile(f) = p.recv().await else {
        panic!("remove")
    };
    assert_eq!(f.path, rs("C:\\old.mp3"));
}

#[tokio::test(start_paused = true)]
async fn login_failures() {
    // Primary closes before assigning an ID.
    let (a, b) = duplex(1 << 16);
    let fake = tokio::spawn(async move {
        let mut p = FakePrimary::accept(b).await;
        p.recv().await;
    });
    let err = Secondary::connect_stream(a, cfg("Nobody"), None)
        .await
        .expect_err("closed");
    assert!(matches!(err, Error::LoginFailed(_)), "{err:?}");
    fake.await.expect("fake");

    // Primary never answers: the login timeout applies.
    let (a, b) = duplex(1 << 16);
    let fake = tokio::spawn(async move {
        let mut p = FakePrimary::accept(b).await;
        p.recv().await;
        sleep(Duration::from_secs(3600)).await;
    });
    let start = Instant::now();
    let err = Secondary::connect_stream(a, cfg("Nobody"), None)
        .await
        .expect_err("timeout");
    assert!(matches!(err, Error::LoginFailed(_)), "{err:?}");
    assert_eq!(start.elapsed(), Duration::from_secs(10));
    fake.abort();
}

#[tokio::test(start_paused = true)]
async fn a_node_without_a_slot_answers_as_a_cache() {
    let nodes: Vec<NodeRecord> = (1..=4)
        .map(|i| common::record(Ipv4Addr::new(10, 1, 1, i), 6257, 6699, 1, 1, 3))
        .collect();
    let (a, mut b) = duplex(1 << 16);
    let served = nodes.clone();
    let fake = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        b.write_all(b"1").await.expect("digit");
        let mut block = [0u8; 16];
        b.read_exact(&mut block).await.expect("block");
        answer_cache_mode(&mut b, &served).await.expect("answer");
        b.shutdown().await.expect("close");
    });
    let err = Secondary::connect_stream(a, cfg("Nobody"), None)
        .await
        .expect_err("cache");
    let Error::CacheMode(list) = err else {
        panic!("expected cache mode")
    };
    let got: HashSet<_> = list.iter().map(|n| n.ip).collect();
    assert_eq!(got, nodes.iter().map(|n| n.ip).collect());
    fake.await.expect("fake");
}

#[tokio::test(start_paused = true)]
async fn keyword_search_routes_results_and_times_out() {
    let (sec, mut events, mut p) = session().await;
    let opts = SearchOptions::new().min_line_type(LineType::from_u8(6));
    let s1 = sec.search("love song", opts).expect("search 1");
    let s2 = sec
        .search("blue", SearchOptions::default())
        .expect("search 2");
    assert_ne!(s1.id(), s2.id());

    let ToPrimary::KeywordSearch(k1) = p.recv().await else {
        panic!("search 1")
    };
    let ToPrimary::KeywordSearch(k2) = p.recv().await else {
        panic!("search 2")
    };
    assert_eq!(
        (k1.search_id, k1.keywords.as_bytes()),
        (s1.id(), &b"love song"[..])
    );
    assert_eq!(k1.filter.min_line_type, LineType::from_u8(6));
    assert_eq!(
        (k2.search_id, k2.keywords.as_bytes()),
        (s2.id(), &b"blue"[..])
    );

    p.send(result(s2.id(), "bob_1", "b1.mp3")).await;
    p.send(result(s1.id(), "amy_2", "a1.mp3")).await;
    p.send(result(s2.id(), "cid_3", "b2.mp3")).await;
    p.send(result(9999, "ghost_4", "g.mp3")).await; // unknown search: ignored

    let start = Instant::now();
    let (r1, r2) = tokio::join!(s1.collect::<Vec<_>>(), s2.collect::<Vec<_>>());
    assert_eq!(
        start.elapsed(),
        Duration::from_secs(20),
        "no end message: ends at the timeout"
    );
    let paths = |v: &[wpnp_proto::secondary::SearchResult]| -> Vec<String> {
        v.iter().map(|r| r.file.path.to_string()).collect()
    };
    assert_eq!(paths(&r1), ["a1.mp3"]);
    assert_eq!(paths(&r2), ["b1.mp3", "b2.mp3"]);
    assert_eq!(r2[0].user.to_string(), "bob_1");

    // Ending a search tells the primary to stop, once per search.
    let stopped: HashSet<u32> =
        HashSet::from([expect_stop(&mut p).await, expect_stop(&mut p).await]);
    assert_eq!(stopped.len(), 2);
    assert!(
        events.try_recv().is_none(),
        "search traffic is not an event"
    );
}

#[tokio::test(start_paused = true)]
async fn halting_a_search_stops_it_and_ignores_late_results() {
    let (sec, mut events, mut p) = session().await;
    let s = sec.search("zzz", SearchOptions::default()).expect("search");
    let id = s.id();
    assert!(matches!(p.recv().await, ToPrimary::KeywordSearch(_)));
    s.halt();
    assert_eq!(expect_stop(&mut p).await, id);
    p.send(result(id, "late_1", "late.mp3")).await;

    // The session is still fine; the late result vanished.
    let user = target("bob_1");
    let (reply, ()) = tokio::join!(sec.whois(&user), async {
        assert!(matches!(p.recv().await, ToPrimary::Whois(_)));
        p.send(FromPrimary::WhoisFailed(WhoisFailed {
            peer: peer(),
            user: user.user.clone(),
            message: rs("User not online"),
        }))
        .await;
    });
    assert!(matches!(reply, Err(Error::WhoisFailed(m)) if m == rs("User not online")));
    assert!(events.try_recv().is_none());
}

#[tokio::test(start_paused = true)]
async fn dropping_a_search_stream_halts_it() {
    let (sec, _e, mut p) = session().await;
    let s = sec.search("zzz", SearchOptions::default()).expect("search");
    let id = s.id();
    assert!(matches!(p.recv().await, ToPrimary::KeywordSearch(_)));
    drop(s);
    assert_eq!(expect_stop(&mut p).await, id);
}

#[tokio::test(start_paused = true)]
async fn hash_queries_become_hash_searches() {
    let (sec, _e, mut p) = session().await;
    let _s = sec
        .search(
            "HASH>0123456789abcdef0123456789ABCDEF",
            SearchOptions::default(),
        )
        .expect("search");
    let ToPrimary::HashSearch(h) = p.recv().await else {
        panic!("hash search")
    };
    assert_eq!(
        h.digest,
        [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef
        ]
    );
    let s2 = sec
        .search_hash([5; 16], SearchOptions::default())
        .expect("search");
    let ToPrimary::HashSearch(h) = p.recv().await else {
        panic!("hash search")
    };
    assert_eq!((h.digest, h.search_id), ([5; 16], s2.id()));
}

#[tokio::test(start_paused = true)]
async fn search_rate_limit_is_ten_per_minute() {
    let (sec, _e, _p) = session().await;
    for i in 0..10 {
        sec.search(format!("word{i}"), SearchOptions::default())
            .expect("within limit");
    }
    let err = sec
        .search("one more", SearchOptions::default())
        .expect_err("rate limit");
    assert!(matches!(err, Error::RateLimited { .. }), "{err:?}");
    sleep(Duration::from_secs(61)).await;
    sec.search("one more", SearchOptions::default())
        .expect("window passed");
}

#[tokio::test(start_paused = true)]
async fn identical_queries_are_limited_to_four_per_minute() {
    let (sec, _e, mut p) = session().await;
    let opts = SearchOptions::default();
    let mut streams = Vec::new();
    for _ in 0..4 {
        streams.push(sec.search("same", opts).expect("within limit"));
    }
    let err = sec.search("same", opts).expect_err("fifth identical query");
    assert!(matches!(err, Error::RepeatedSearch { .. }), "{err:?}");
    // A different query or different filter is a different search.
    let _other = sec.search("other", opts).expect("other query");
    for _ in 0..4 {
        assert!(matches!(p.recv().await, ToPrimary::KeywordSearch(k) if k.keywords == rs("same")));
    }
    assert!(matches!(p.recv().await, ToPrimary::KeywordSearch(k) if k.keywords == rs("other")));
    // The rejected one never reached the wire.
    assert!(timeout(Duration::from_secs(1), p.recv()).await.is_err());
    sleep(Duration::from_secs(61)).await;
    sec.search("same", opts).expect("window passed");
}

#[tokio::test(start_paused = true)]
async fn a_ninth_search_halts_the_oldest() {
    let (sec, _e, mut p) = session().await;
    let mut streams = Vec::new();
    for i in 0..8 {
        streams.push(
            sec.search(format!("w{i}"), SearchOptions::default())
                .expect("search"),
        );
    }
    for _ in 0..8 {
        assert!(matches!(p.recv().await, ToPrimary::KeywordSearch(_)));
    }
    let oldest = streams[0].id();
    let ninth = sec.search("w8", SearchOptions::default()).expect("ninth");
    // The primary is told to stop the oldest before it sees the ninth.
    assert_eq!(expect_stop(&mut p).await, oldest);
    let ToPrimary::KeywordSearch(k) = p.recv().await else {
        panic!("ninth search")
    };
    assert_eq!(k.search_id, ninth.id());
    // The displaced stream ends; the others keep receiving.
    let mut first = streams.remove(0);
    assert!(first.next().await.is_none());
    assert_eq!(first.end(), Some(SearchEnd::Displaced));
    p.send(result(streams[0].id(), "bob_1", "still.mp3")).await;
    assert!(streams[0].next().await.is_some());
    p.send(result(oldest, "bob_1", "late.mp3")).await;
    // Finishing a displaced search later must not free a slot twice: 8 are still running.
    drop(first);
    let _tenth = sec.search("w9", SearchOptions::default()).expect("tenth");
    assert_eq!(expect_stop(&mut p).await, streams[0].id());
}

#[tokio::test(start_paused = true)]
async fn whois_success_failure_and_timeout() {
    let (sec, _e, mut p) = session().await;
    let user = target("bob123_10005");

    let (reply, ()) = tokio::join!(sec.whois(&user), async {
        let ToPrimary::Whois(w) = p.recv().await else {
            panic!("whois")
        };
        assert_eq!((&w.peer, &w.user), (&user.peer, &user.user));
        p.send(FromPrimary::WhoisReply(SecondaryWhoisReply {
            peer: user.peer.clone(),
            user: user.user.clone(),
            line_type: LineType::from_u8(6),
            online_secs: 4242,
            file_count: 17,
            queue_status: QueueStatus::available(2, 3),
        }))
        .await;
    });
    let reply = reply.expect("reply");
    assert_eq!((reply.online_secs, reply.file_count), (4242, 17));

    let (reply, ()) = tokio::join!(sec.whois(&user), async {
        assert!(matches!(p.recv().await, ToPrimary::Whois(_)));
        p.send(FromPrimary::WhoisFailed(WhoisFailed {
            peer: user.peer.clone(),
            user: user.user.clone(),
            message: rs("gone"),
        }))
        .await;
    });
    assert!(matches!(reply, Err(Error::WhoisFailed(_))));

    let start = Instant::now();
    let err = sec.whois(&user).await.expect_err("no answer");
    assert!(matches!(err, Error::Timeout(_)), "{err:?}");
    assert_eq!(start.elapsed(), Duration::from_secs(15));
}

#[tokio::test(start_paused = true)]
async fn concurrent_whois_replies_are_routed_by_user() {
    let (sec, _e, mut p) = session().await;
    let (u1, u2) = (target("amy_1"), target("bob_2"));
    let (r1, r2, ()) = tokio::join!(sec.whois(&u1), sec.whois(&u2), async {
        let mut asked = Vec::new();
        for _ in 0..2 {
            let ToPrimary::Whois(w) = p.recv().await else {
                panic!("whois")
            };
            asked.push(w.user);
        }
        // Answer in reverse order.
        for (n, user) in asked.into_iter().rev().enumerate() {
            p.send(FromPrimary::WhoisReply(SecondaryWhoisReply {
                peer: peer(),
                file_count: n as u16 + 1,
                user,
                line_type: LineType::from_u8(6),
                online_secs: 1,
                queue_status: QueueStatus::available(1, 1),
            }))
            .await;
        }
    });
    let (r1, r2) = (r1.expect("amy"), r2.expect("bob"));
    assert_eq!(r1.user, u1.user);
    assert_eq!(r2.user, u2.user);
    assert_eq!((r1.file_count, r2.file_count), (2, 1));
}

#[tokio::test(start_paused = true)]
async fn private_messages_out_and_in() {
    let (sec, mut events, mut p) = session().await;
    let user = target("bob_1");

    let (sent, ()) = tokio::join!(sec.send_pm(&user, "hello there"), async {
        let ToPrimary::SendPm(m) = p.recv().await else {
            panic!("pm")
        };
        assert_eq!(
            (m.user.clone(), m.text.as_bytes()),
            (user.user.clone(), &b"hello there"[..])
        );
        p.send(FromPrimary::PmStatus(PmStatus {
            peer: user.peer.clone(),
            user: user.user.clone(),
            status: rs("SENT"),
        }))
        .await;
    });
    sent.expect("delivered");

    let (sent, ()) = tokio::join!(sec.send_pm(&user, "again"), async {
        assert!(matches!(p.recv().await, ToPrimary::SendPm(_)));
        p.send(FromPrimary::PmStatus(PmStatus {
            peer: user.peer.clone(),
            user: user.user.clone(),
            status: rs("OFFLINE"),
        }))
        .await;
    });
    assert!(matches!(sent, Err(Error::PmRejected(s)) if s == rs("OFFLINE")));

    // An unsolicited status is an event.
    p.send(FromPrimary::PmStatus(PmStatus {
        peer: user.peer.clone(),
        user: user.user.clone(),
        status: rs("SENT"),
    }))
    .await;
    assert!(matches!(
        events.recv().await,
        Some(SecondaryEvent::PmStatus(_))
    ));

    // Incoming message: event plus automatic acknowledgement with the same message ID.
    let id = *b"abcdefghijkl";
    p.send(FromPrimary::PmDelivery(PmDelivery {
        message_id: id,
        peer: user.peer.clone(),
        user: user.user.clone(),
        text: rs("psst"),
    }))
    .await;
    let Some(SecondaryEvent::PrivateMessage(pm)) = events.recv().await else {
        panic!("pm event")
    };
    assert_eq!(
        (pm.text, pm.message_id, pm.from.user),
        (rs("psst"), id, user.user.clone())
    );
    let ToPrimary::PmAck(ack) = p.recv().await else {
        panic!("ack")
    };
    assert_eq!(
        (ack.message_id, ack.status, ack.user),
        (id, rs("SENT"), user.user.clone())
    );
}

#[tokio::test(start_paused = true)]
async fn browse_collects_entries_until_finished() {
    let (sec, _e, mut p) = session().await;
    let user = target("bob_1");
    let (files, ()) = tokio::join!(sec.browse(&user), async {
        assert!(matches!(p.recv().await, ToPrimary::BrowseRequest(_)));
        for name in ["a.mp3", "b.mp3", "c.mp3"] {
            p.send(FromPrimary::BrowseEntry(BrowseEntry {
                peer: user.peer.clone(),
                user: user.user.clone(),
                file: SharedFile {
                    path: rs(name),
                    hash: FileHash {
                        digest: [1; 16],
                        size: 5,
                    },
                    size: 5,
                    media: None,
                },
            }))
            .await;
        }
        p.send(FromPrimary::BrowseFinishedAlt(BrowseDone {
            peer: user.peer.clone(),
            user: user.user.clone(),
            trailer: Bytes::new(),
        }))
        .await;
    });
    let names: Vec<_> = files
        .expect("browse")
        .iter()
        .map(|f| f.path.to_string())
        .collect();
    assert_eq!(names, ["a.mp3", "b.mp3", "c.mp3"]);
    assert!(
        matches!(p.recv().await, ToPrimary::BrowseEnd(_)),
        "the client closes the browse"
    );
}

#[tokio::test(start_paused = true)]
async fn browse_gives_up_when_the_primary_goes_quiet() {
    let mut c = cfg("Prober");
    c.browse_timeout = Duration::from_secs(30);
    let (sec, _e, mut p) = session_with(c).await;
    let user = target("bob_1");
    let start = Instant::now();
    let (res, ()) = tokio::join!(sec.browse(&user), async {
        assert!(matches!(p.recv().await, ToPrimary::BrowseRequest(_)));
    });
    assert!(matches!(res, Err(Error::Timeout(_))));
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    assert!(matches!(p.recv().await, ToPrimary::BrowseEnd(_)));
}

fn browse_entry(user: &UserRef, name: &str) -> FromPrimary {
    FromPrimary::BrowseEntry(BrowseEntry {
        peer: user.peer.clone(),
        user: user.user.clone(),
        file: SharedFile {
            path: rs(name),
            hash: FileHash {
                digest: [1; 16],
                size: 5,
            },
            size: 5,
            media: None,
        },
    })
}

#[tokio::test(start_paused = true)]
async fn browse_deadline_is_overall_not_per_message() {
    let mut c = cfg("Prober");
    c.browse_timeout = Duration::from_secs(30);
    let (sec, _e, mut p) = session_with(c).await;
    let user = target("bob_1");
    let start = Instant::now();
    // An entry every 10 s for 200 s: no gap approaches the timeout, the total does.
    let (res, ()) = tokio::join!(
        async {
            let r = sec.browse(&user).await;
            (r, start.elapsed())
        },
        async {
            assert!(matches!(p.recv().await, ToPrimary::BrowseRequest(_)));
            for i in 0..20 {
                p.send(browse_entry(&user, &format!("f{i}.mp3"))).await;
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    );
    let (res, elapsed) = res;
    assert!(matches!(res, Err(Error::Timeout(_))), "{res:?}");
    assert_eq!(elapsed, Duration::from_secs(30));
    assert!(matches!(p.recv().await, ToPrimary::BrowseEnd(_)));
}

#[tokio::test(start_paused = true)]
async fn browse_caps_the_number_of_entries() {
    let mut c = cfg("Prober");
    c.max_browse_entries = 5;
    let (sec, _e, mut p) = session_with(c).await;
    let user = target("bob_1");
    let (res, ()) = tokio::join!(sec.browse(&user), async {
        assert!(matches!(p.recv().await, ToPrimary::BrowseRequest(_)));
        for i in 0..10 {
            p.send(browse_entry(&user, &format!("f{i}.mp3"))).await;
        }
    });
    assert!(
        matches!(res, Err(Error::TooLarge { max: 5, .. })),
        "{res:?}"
    );
    assert!(
        matches!(p.recv().await, ToPrimary::BrowseEnd(_)),
        "the client tells the primary to stop"
    );
}

#[tokio::test(start_paused = true)]
async fn unsolicited_primary_messages_become_events() {
    let (sec, mut events, mut p) = session().await;
    let alt = common::record(Ipv4Addr::new(10, 2, 3, 4), 6257, 6699, 2, 2, 5);
    p.send(FromPrimary::AltPrimaries(AltPrimaries { nodes: vec![alt] }))
        .await;
    p.send(FromPrimary::PrimaryRenamed(PrimaryRenamed {
        old_name: rs("old"),
        new_name: rs("new"),
        ip: Ipv4Addr::new(1, 1, 1, 1),
        udp_port: 6257,
    }))
    .await;
    // A frame with an ID nobody defines is forwarded untouched.
    let raw = Frame::new(0x7E57, vec![1, 2, 3, 4, 5]);
    p.conn.send(raw.clone()).await.expect("raw send");

    let Some(SecondaryEvent::AltPrimaries(nodes)) = events.recv().await else {
        panic!("alt primaries")
    };
    assert_eq!(nodes, [alt]);
    let Some(SecondaryEvent::PrimaryRenamed(r)) = events.recv().await else {
        panic!("rename")
    };
    assert_eq!(r.new_name, rs("new"));
    let Some(SecondaryEvent::Message(FromPrimary::Unknown(f))) = events.recv().await else {
        panic!("raw message")
    };
    assert_eq!(f, raw);

    // And raw frames go out the same way.
    let out = Frame::new(0x1FA5, vec![9, 9]);
    sec.send_frame(out.clone()).expect("send");
    let ToPrimary::Unknown(f) = p.recv().await else {
        panic!("raw out")
    };
    assert_eq!(f, out);
}

#[tokio::test(start_paused = true)]
async fn keepalive_after_a_minute_of_silence() {
    let (sec, _e, mut p) = session().await;
    let t0 = Instant::now();
    let msg = timeout(Duration::from_secs(120), p.recv())
        .await
        .expect("a keepalive");
    assert!(matches!(msg, ToPrimary::Keepalive(_)));
    assert_eq!(t0.elapsed(), Duration::from_secs(60));

    // Sending anything restarts the countdown.
    sleep(Duration::from_secs(40)).await;
    let t1 = Instant::now();
    sec.set_queue_status(QueueStatus::available(1, 1))
        .expect("status");
    assert!(matches!(p.recv().await, ToPrimary::QueueStatus(_)));
    let msg = timeout(Duration::from_secs(120), p.recv())
        .await
        .expect("a keepalive");
    assert!(matches!(msg, ToPrimary::Keepalive(_)));
    assert_eq!(t1.elapsed(), Duration::from_secs(60));
}

#[tokio::test(start_paused = true)]
async fn a_silent_primary_is_dropped_after_six_minutes() {
    let (_sec, mut events, mut p) = session().await;
    let t0 = Instant::now();
    sleep(Duration::from_secs(300)).await;
    p.send(FromPrimary::Keepalive(wpnp_proto::secondary::Keepalive))
        .await;
    // The primary's keepalive restarts the idle clock and is not an event.
    let Some(SecondaryEvent::Disconnected(SecondaryDisconnect::Error(Error::IdleTimeout(d)))) =
        events.recv().await
    else {
        panic!("idle disconnect")
    };
    assert_eq!(d, Duration::from_secs(360));
    assert_eq!(t0.elapsed(), Duration::from_mins(11));
    assert!(
        events.recv().await.is_none(),
        "Disconnected is the last event"
    );
}

#[tokio::test(start_paused = true)]
async fn shutdown_closes_the_connection_cleanly() {
    let (sec, mut events, mut p) = session().await;
    let other = sec.clone();
    sec.shutdown().await;
    assert!(p.try_recv().await.is_none(), "primary sees end of stream");
    assert!(matches!(
        events.recv().await,
        Some(SecondaryEvent::Disconnected(SecondaryDisconnect::Shutdown))
    ));
    assert!(other.is_closed());
    assert!(matches!(
        other.search("x", SearchOptions::default()),
        Err(Error::SessionClosed)
    ));
    assert!(matches!(
        other.whois(&target("a_1")).await,
        Err(Error::SessionClosed)
    ));
    other.shutdown().await; // idempotent
}

#[tokio::test(start_paused = true)]
async fn dropping_every_handle_ends_the_session() {
    let (sec, events, mut p) = session().await;
    drop(sec);
    assert!(p.try_recv().await.is_none());
    drop(events);
}

#[tokio::test(start_paused = true)]
async fn peer_close_fails_pending_requests_and_is_reported() {
    let (sec, mut events, mut p) = session().await;
    let user = target("bob_1");
    let (res, ()) = tokio::join!(sec.whois(&user), async {
        assert!(matches!(p.recv().await, ToPrimary::Whois(_)));
        drop(p);
    });
    assert!(matches!(res, Err(Error::SessionClosed)), "{res:?}");
    assert!(matches!(
        events.recv().await,
        Some(SecondaryEvent::Disconnected(
            SecondaryDisconnect::PeerClosed
        ))
    ));
}

#[tokio::test(start_paused = true)]
async fn whois_replies_match_the_canonical_peer_id() {
    let (sec, _e, mut p) = session().await;
    let ip = Ipv4Addr::new(10, 11, 12, 13);
    // Queried with a non-canonical (upper case) peer ID; the primary answers with its own text.
    let canonical = PeerId::new(SocketAddrV4::new(ip, 6257));
    let shouted = PeerId(rs(&canonical
        .to_string()
        .to_uppercase()
        .replace("WINMX", "WinMX")));
    assert_ne!(shouted, canonical);
    let user = UserRef::new(shouted.clone(), UserName(rs("bob_1")));
    let (reply, ()) = tokio::join!(sec.whois(&user), async {
        let ToPrimary::Whois(w) = p.recv().await else {
            panic!("whois")
        };
        assert_eq!(w.peer, shouted, "sent as given");
        p.send(FromPrimary::WhoisReply(SecondaryWhoisReply {
            peer: canonical.clone(),
            user: user.user.clone(),
            line_type: LineType::from_u8(6),
            online_secs: 1,
            file_count: 1,
            queue_status: QueueStatus::available(1, 1),
        }))
        .await;
    });
    assert_eq!(reply.expect("matched").peer, canonical);
}

#[tokio::test(start_paused = true)]
async fn equal_names_on_different_primaries_are_told_apart() {
    let (sec, _e, mut p) = session().await;
    let name = UserName(rs("same_10001"));
    let (pa, pb) = (
        PeerId::new(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 6257)),
        PeerId::new(SocketAddrV4::new(Ipv4Addr::new(2, 2, 2, 2), 6257)),
    );
    let (ua, ub) = (
        UserRef::new(pa.clone(), name.clone()),
        UserRef::new(pb.clone(), name.clone()),
    );
    let (ra, rb, ()) = tokio::join!(sec.whois(&ua), sec.whois(&ub), async {
        for _ in 0..2 {
            assert!(matches!(p.recv().await, ToPrimary::Whois(_)));
        }
        for (peer, files) in [(pb.clone(), 22), (pa.clone(), 11)] {
            p.send(FromPrimary::WhoisReply(SecondaryWhoisReply {
                peer,
                user: name.clone(),
                line_type: LineType::from_u8(6),
                online_secs: 1,
                file_count: files,
                queue_status: QueueStatus::available(1, 1),
            }))
            .await;
        }
    });
    assert_eq!(
        (ra.expect("a").file_count, rb.expect("b").file_count),
        (11, 22)
    );
}

#[tokio::test(start_paused = true)]
async fn whois_enforces_the_primary_limits() {
    let (sec, _e, mut p) = session().await;
    let long_peer = UserRef::new(PeerId(rs(&"p".repeat(65))), UserName(rs("a_1")));
    assert!(matches!(sec.whois(&long_peer).await, Err(Error::Proto(_))));
    let long_name = UserRef::new(peer(), UserName(rs(&"n".repeat(62))));
    assert!(matches!(sec.whois(&long_name).await, Err(Error::Proto(_))));
    let max_name = UserRef::new(peer(), UserName(rs(&"n".repeat(61))));
    let sec2 = sec.clone();
    let first = tokio::spawn(async move { sec2.whois(&max_name).await });
    assert!(matches!(p.recv().await, ToPrimary::Whois(_)));
    first.abort();

    // 128 outstanding requests fill the table; the 129th is refused locally.
    let mut tasks = Vec::new();
    for i in 0..128 {
        let sec = sec.clone();
        tasks.push(tokio::spawn(async move {
            sec.whois(&target(&format!("u{i}_1"))).await
        }));
    }
    for _ in 0..128 {
        assert!(matches!(p.recv().await, ToPrimary::Whois(_)));
    }
    let err = sec
        .whois(&target("one_too_many_1"))
        .await
        .expect_err("full");
    assert!(matches!(err, Error::TooManyPending(_)), "{err:?}");
    // Requests that time out free their slots.
    sleep(Duration::from_secs(16)).await;
    for t in tasks {
        assert!(matches!(t.await.expect("task"), Err(Error::Timeout(_))));
    }
    let again = target("again_1");
    let (reply, ()) = tokio::join!(sec.whois(&again), async {
        assert!(matches!(p.recv().await, ToPrimary::Whois(_)));
    });
    assert!(matches!(reply, Err(Error::Timeout(_))));
}

/// A node list over real TCP: dead node, a node that answers as a cache, the real primary.
#[tokio::test]
async fn connect_nodes_falls_back_and_follows_cache_answers() {
    async fn listener(ip: &str) -> (TcpListener, u16) {
        let l = TcpListener::bind((ip, 0)).await.expect("bind");
        let port = l.local_addr().expect("addr").port();
        (l, port)
    }
    fn record(ip: Ipv4Addr, port: u16) -> NodeRecord {
        common::record(ip, 6257, port, 1, 1, 1)
    }
    let (dead, dead_port) = listener("127.0.0.3").await;
    drop(dead);
    let (cache_l, cache_port) = listener("127.0.0.1").await;
    let (primary_l, primary_port) = listener("127.0.0.2").await;
    let primary_ip = Ipv4Addr::new(127, 0, 0, 2);

    // The cache-mode node lists only the real primary.
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        loop {
            let (mut s, _) = cache_l.accept().await.expect("accept");
            s.write_all(b"1").await.expect("digit");
            let mut block = [0u8; 16];
            s.read_exact(&mut block).await.expect("block");
            answer_cache_mode(&mut s, &[record(primary_ip, primary_port)])
                .await
                .expect("answer");
        }
    });
    let primary = tokio::spawn(async move {
        let (s, _) = primary_l.accept().await.expect("accept");
        let mut p = FakePrimary::accept(s).await;
        p.welcome(CLIENT_ID).await;
        while p.try_recv().await.is_some() {}
    });

    let nodes = vec![
        record(Ipv4Addr::new(127, 0, 0, 3), dead_port),
        record(Ipv4Addr::LOCALHOST, cache_port),
    ];
    let (sec, mut events) = Secondary::connect_nodes(nodes, cfg("Walker123"))
        .await
        .expect("connected");
    assert_eq!(sec.info().primary.map(|n| n.ip), Some(primary_ip));
    assert_eq!(
        sec.info().primary_addr.map(|a| a.port()),
        Some(primary_port)
    );
    assert_eq!(
        sec.info().primary_peer,
        Some(PeerId::new(SocketAddrV4::new(primary_ip, 6257)))
    );
    sec.shutdown().await;
    assert!(matches!(
        events.recv().await,
        Some(SecondaryEvent::Disconnected(SecondaryDisconnect::Shutdown))
    ));
    primary.await.expect("primary task");

    // Nothing reachable: NoPrimary with the attempt count.
    let (dead, dead_port) = listener("127.0.0.4").await;
    drop(dead);
    let err = Secondary::connect_nodes(
        vec![record(Ipv4Addr::new(127, 0, 0, 4), dead_port)],
        cfg("Walker123"),
    )
    .await
    .expect_err("unreachable");
    assert!(matches!(err, Error::NoPrimary { tried: 1, .. }), "{err:?}");
    let err = Secondary::connect_nodes(Vec::new(), cfg("Walker123"))
        .await
        .expect_err("no nodes");
    assert!(matches!(err, Error::NoPrimary { tried: 0, .. }), "{err:?}");
}

#[tokio::test(start_paused = true)]
async fn a_search_reports_why_it_ended() {
    let (sec, _e, mut p) = session().await;
    let mut s = sec
        .search("blue", SearchOptions::default())
        .expect("search");
    assert!(matches!(p.recv().await, ToPrimary::KeywordSearch(_)));
    assert_eq!(s.end(), None);
    p.send(result(s.id(), "bob_1", "b1.mp3")).await;
    assert!(s.next().await.is_some());
    assert_eq!((s.received(), s.end()), (1, None));
    assert!(s.next().await.is_none());
    assert_eq!(s.end(), Some(SearchEnd::Timeout));
    expect_stop(&mut p).await;

    // a lost session is not mistaken for a finished search
    let mut s = sec.search("red", SearchOptions::default()).expect("search");
    assert!(matches!(p.recv().await, ToPrimary::KeywordSearch(_)));
    drop(p);
    assert!(s.next().await.is_none());
    assert_eq!(s.end(), Some(SearchEnd::SessionEnded));
}

#[tokio::test(start_paused = true)]
async fn browse_stream_yields_entries_before_the_list_is_complete() {
    let (sec, _e, mut p) = session().await;
    let user = target("bob_1");
    let mut s = sec.browse_stream(&user).expect("stream");
    assert!(matches!(p.recv().await, ToPrimary::BrowseRequest(_)));
    p.send(browse_entry(&user, "a.mp3")).await;
    let first = s.next().await.expect("item").expect("file");
    assert_eq!(first.path.to_string(), "a.mp3");
    assert_eq!(s.received(), 1);
    p.send(browse_entry(&user, "b.mp3")).await;
    p.send(FromPrimary::BrowseFinished(BrowseDone {
        peer: user.peer.clone(),
        user: user.user.clone(),
        trailer: Bytes::new(),
    }))
    .await;
    assert_eq!(
        s.next()
            .await
            .expect("item")
            .expect("file")
            .path
            .to_string(),
        "b.mp3"
    );
    assert!(s.next().await.is_none());
    assert!(s.next().await.is_none(), "stays ended");
    assert!(matches!(p.recv().await, ToPrimary::BrowseEnd(_)));
    // a finished stream sends nothing more when dropped; the next browse works
    drop(s);
    let again = sec.browse_stream(&user).expect("stream");
    assert!(matches!(p.recv().await, ToPrimary::BrowseRequest(_)));
    drop(again);
    assert!(matches!(p.recv().await, ToPrimary::BrowseEnd(_)));
}

#[tokio::test(start_paused = true)]
async fn browse_stream_errors_arrive_as_the_last_item() {
    let mut c = cfg("Prober");
    c.max_browse_entries = 2;
    let (sec, _e, mut p) = session_with(c).await;
    let user = target("bob_1");

    // past the cap
    let mut s = sec.browse_stream(&user).expect("stream");
    assert!(matches!(p.recv().await, ToPrimary::BrowseRequest(_)));
    for n in 0..3 {
        p.send(browse_entry(&user, &format!("{n}.mp3"))).await;
    }
    assert!(s.next().await.expect("1").is_ok());
    assert!(s.next().await.expect("2").is_ok());
    assert!(matches!(
        s.next().await,
        Some(Err(Error::TooLarge { len: 3, max: 2 }))
    ));
    assert!(s.next().await.is_none());
    assert!(matches!(p.recv().await, ToPrimary::BrowseEnd(_)));

    // the same user twice
    let first = sec.browse_stream(&user).expect("stream");
    assert!(matches!(p.recv().await, ToPrimary::BrowseRequest(_)));
    let mut second = sec.browse_stream(&user).expect("stream");
    assert!(matches!(
        second.next().await,
        Some(Err(Error::AlreadyBrowsing))
    ));
    assert!(second.next().await.is_none());
    drop(second);
    drop(first);
    assert!(matches!(p.recv().await, ToPrimary::BrowseEnd(_)));

    // a lost session
    let mut s = sec.browse_stream(&user).expect("stream");
    assert!(matches!(p.recv().await, ToPrimary::BrowseRequest(_)));
    drop(p);
    assert!(matches!(s.next().await, Some(Err(Error::SessionClosed))));
}

#[tokio::test(start_paused = true)]
async fn browse_stream_times_out_with_an_error_item() {
    let mut c = cfg("Prober");
    c.browse_timeout = Duration::from_secs(30);
    let (sec, _e, mut p) = session_with(c).await;
    let user = target("bob_1");
    let mut s = sec.browse_stream(&user).expect("stream");
    assert!(matches!(p.recv().await, ToPrimary::BrowseRequest(_)));
    let start = Instant::now();
    assert!(matches!(s.next().await, Some(Err(Error::Timeout(_)))));
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    assert!(s.next().await.is_none());
    assert!(matches!(p.recv().await, ToPrimary::BrowseEnd(_)));
}

#[tokio::test(start_paused = true)]
async fn channel_list_entries_are_recognised_in_the_event_stream() {
    let (_sec, mut events, mut p) = session().await;
    let entry = ListEntry {
        users: 12,
        max: 100,
        name: rs("Lounge_1.2.3.4_6699"),
        topic: rs("hello"),
    };
    p.conn
        .send(Frame::new(
            wpnp_proto::chat::id::LIST_ENTRY,
            entry.to_bytes().expect("encode"),
        ))
        .await
        .expect("send");
    p.conn
        .send(Frame::new(wpnp_proto::chat::id::LIST_ENTRY, vec![1]))
        .await
        .expect("send");
    p.conn
        .send(Frame::new(0x7E57, vec![1, 2, 3]))
        .await
        .expect("send");
    let ev = events.recv().await.expect("entry");
    assert_eq!(ev.channel_entry(), Some(entry));
    // The malformed entry produced no event at all.
    let other = events.recv().await.expect("other");
    assert_eq!(other.channel_entry(), None);
}

#[allow(dead_code)]
fn _types(_: DuplexStream) {}

#[tokio::test(start_paused = true)]
async fn pm_is_not_acked_automatically_when_the_application_decides() {
    let mut c = cfg("Prober");
    c.auto_ack_pm = false;
    let (sec, mut events, mut p) = session_with(c).await;
    let user = target("bob_1");
    let id = *b"abcdefghijkl";
    p.send(FromPrimary::PmDelivery(PmDelivery {
        message_id: id,
        peer: user.peer.clone(),
        user: user.user.clone(),
        text: rs("psst"),
    }))
    .await;
    let Some(SecondaryEvent::PrivateMessage(pm)) = events.recv().await else {
        panic!("pm event")
    };
    assert!(!pm.auto_acked);
    assert!(timeout(Duration::from_secs(1), p.recv()).await.is_err());
    sec.ack_pm(&pm, rs("Message not allowed due to privacy settings."))
        .expect("ack");
    let ToPrimary::PmAck(ack) = p.recv().await else {
        panic!("ack")
    };
    assert_eq!(
        (ack.message_id, ack.status),
        (id, rs("Message not allowed due to privacy settings."))
    );
}

#[tokio::test(start_paused = true)]
async fn a_slow_consumer_loses_events_not_the_session() {
    let mut c = cfg("Prober");
    c.event_queue = 4;
    let (sec, mut events, mut p) = session_with(c).await;
    let user = target("bob_1");
    for n in 0..20u8 {
        let mut id = *b"abcdefghijkl";
        id[0] = b'a' + n;
        p.send(FromPrimary::PmDelivery(PmDelivery {
            message_id: id,
            peer: user.peer.clone(),
            user: user.user.clone(),
            text: rs("x"),
        }))
        .await;
    }
    // Let the actor read everything while nobody drains the queue.
    sleep(Duration::from_secs(1)).await;
    assert!(!sec.is_closed(), "overflow must not end the session");
    let mut got = 0u64;
    let mut lagged = 0u64;
    while let Ok(Some(e)) = timeout(Duration::from_millis(100), events.recv()).await {
        match e {
            SecondaryEvent::PrivateMessage(_) => got += 1,
            SecondaryEvent::Lagged(n) => lagged += n,
            _ => {}
        }
    }
    assert_eq!(got + lagged, 20, "got {got}, lagged {lagged}");
    assert!(lagged > 0);
}

#[tokio::test]
async fn the_cache_pair_has_no_stream_cipher() {
    let (a, _b) = duplex(64);
    let err = wpnp_net::conn::Connection::new(
        a,
        wpnp_net::conn::ConnInfo::new(
            wpnp_net::conn::Role::Connector,
            wpnp_cipher::HandshakePair::Cache,
            wpnp_net::conn::random_block(0x54),
        ),
    )
    .expect_err("no stream cipher");
    assert!(matches!(err, Error::NoStreamCipher(_)), "{err:?}");
}

#[tokio::test(start_paused = true)]
async fn ack_pm_is_refused_after_the_primary_dropped_the_transaction() {
    let mut c = cfg("Prober");
    c.auto_ack_pm = false;
    let (sec, mut events, mut p) = session_with(c).await;
    let user = target("bob_1");
    for n in 0..2u8 {
        let mut id = *b"abcdefghijkl";
        id[0] = b'a' + n;
        p.send(FromPrimary::PmDelivery(PmDelivery {
            message_id: id,
            peer: user.peer.clone(),
            user: user.user.clone(),
            text: rs("x"),
        }))
        .await;
    }
    let Some(SecondaryEvent::PrivateMessage(first)) = events.recv().await else {
        panic!("first pm")
    };
    let Some(SecondaryEvent::PrivateMessage(second)) = events.recv().await else {
        panic!("second pm")
    };
    sleep(Duration::from_secs(24)).await;
    sec.ack_pm(&first, rs("SENT")).expect("within the deadline");
    assert!(matches!(p.recv().await, ToPrimary::PmAck(_)));
    sleep(Duration::from_secs(2)).await;
    let err = sec.ack_pm(&second, rs("SENT")).expect_err("too late");
    assert!(matches!(err, Error::AckExpired), "{err:?}");
    assert!(
        timeout(Duration::from_secs(1), p.recv()).await.is_err(),
        "nothing went out"
    );
}

#[test]
fn client_search_limits_match_the_primary() {
    let cfg = cfg("Prober");
    assert_eq!(cfg.max_searches_per_minute, 10);
    assert_eq!(cfg.max_identical_searches_per_minute, 4);
}

#[tokio::test(start_paused = true)]
async fn dropping_a_busy_browse_stream_leaves_the_running_browse_alone() {
    let (sec, _e, mut p) = session().await;
    let user = target("bob_1");
    let mut a = sec.browse_stream(&user).expect("a");
    assert!(matches!(p.recv().await, ToPrimary::BrowseRequest(_)));
    // A second browse of the same user is refused; dropping it must not cancel the first.
    let mut b = sec.browse_stream(&user).expect("b");
    assert!(matches!(b.recv().await, Some(Err(Error::AlreadyBrowsing))));
    drop(b);
    p.send(browse_entry(&user, "a.mp3")).await;
    let first = a.recv().await.expect("entry").expect("ok");
    assert_eq!(first.path.to_string(), "a.mp3");
    p.send(FromPrimary::BrowseFinishedAlt(BrowseDone {
        peer: user.peer.clone(),
        user: user.user.clone(),
        trailer: Bytes::new(),
    }))
    .await;
    assert!(
        a.recv().await.is_none(),
        "the first browse finished normally"
    );
}

#[tokio::test(start_paused = true)]
async fn browse_caps_the_bytes_of_paths() {
    let mut c = cfg("Prober");
    c.max_browse_bytes = 10;
    let (sec, _e, mut p) = session_with(c).await;
    let user = target("bob_1");
    let (res, ()) = tokio::join!(sec.browse(&user), async {
        assert!(matches!(p.recv().await, ToPrimary::BrowseRequest(_)));
        for name in ["aaaaaa.mp3", "bbbbbb.mp3"] {
            p.send(browse_entry(&user, name)).await;
        }
    });
    assert!(
        matches!(res, Err(Error::TooLarge { max: 10, .. })),
        "{res:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_zero_index_interval_does_not_kill_the_session() {
    let mut c = cfg("Prober");
    c.index_interval = Duration::ZERO;
    let (sec, _e, _p) = session_with(c).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(sec.send_frame(Frame::new(0x1FA5, vec![1])).is_ok());
}
