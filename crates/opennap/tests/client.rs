//! Client tests against a scripted fake server: login, share announcements, search, browse,
//! whois, messages, channels, keepalive and shutdown.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::assert_is_empty,
    clippy::match_wildcard_for_single_variants
)]

mod common;

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{LIMIT, accept_login, accept_raw, connect, event, lo, t, v4};
use opennap::Error;
use opennap::client::{
    ChannelEvent, DEFAULT_CLIENT_INFO, NapClient, NapClientConfig, NapDisconnect, NapEvent,
    NapWhoisReply, ReconnectPolicy, ShareStyle, announce_frames, diff_frames,
};
use opennap::proto::{
    AudioInfo, ChannelInfo, ChannelMember, ClientMsg, Level, LinkSpeed, NapShareFile, NapWhois,
    PingMsg, SearchHit, ServerMsg, Stats, ty,
};
use tokio::net::TcpListener;
use wpnp_proto::types::{FileHash, MediaInfo, RawString};
use wpnp_share::share::{ShareFile as Local, ShareIndex, Snapshot};

fn local(path: &str, size: u64, digest: [u8; 16], media: MediaInfo) -> Local {
    Local {
        path: RawString::new(path).expect("path"),
        real: PathBuf::from("/nonexistent/file"),
        root: PathBuf::from("/nonexistent"),
        size,
        hash: FileHash {
            digest,
            size: size as u32,
        },
        media,
    }
}

fn snapshot(files: Vec<Local>) -> Arc<Snapshot> {
    ShareIndex::from_files(files).snapshot()
}

fn shared(path: &str, size: u64) -> NapShareFile {
    NapShareFile {
        path: t(path),
        md5: t("00000000000000000000000000000000"),
        size,
        audio: AudioInfo {
            bitrate: 128,
            freq: 44100,
            duration: 200,
        },
    }
}

// ---------------------------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn existing_user_login_motd_and_ready() {
    let cfg = NapClientConfig::new("nwmxuser")
        .password("secret")
        .listen(lo());
    let (client, mut events, mut fake, login) = connect(cfg).await;
    assert_eq!(login.nick, t("nwmxuser"));
    assert_eq!(login.password, "secret".into());
    assert_eq!(login.client.to_string_lossy(), DEFAULT_CLIENT_INFO);
    assert_eq!(login.speed, LinkSpeed::Dsl);
    let info = client.info();
    assert_ne!(login.port, 0, "a listening client announces its port");
    assert_eq!(login.port, info.port);
    assert_eq!(info.email, t("nobody@example.org"));

    fake.send(ServerMsg::Motd(t("VERSION nsrv 1.2"))).await;
    fake.send(ServerMsg::Motd(t("SERVER nsrv.nap"))).await;
    fake.send(ServerMsg::Motd(t("Welcome"))).await;
    let stats = Stats {
        users: 3,
        files: 40,
        gigs: 7,
    };
    fake.send(ServerMsg::Stats(stats)).await;
    let ready = event(&mut events, |e| match e {
        NapEvent::Ready(s) => Some(s),
        _ => None,
    })
    .await;
    assert_eq!(ready, stats);
    let si = client.server_info();
    assert_eq!(si.version, Some(t("nsrv 1.2")));
    assert_eq!(si.name, Some(t("nsrv.nap")));
    assert_eq!(si.motd.len(), 3);
    assert_eq!(si.stats, Some(stats));
}

#[tokio::test]
async fn firewalled_new_user_registers_with_six() {
    let mut cfg = NapClientConfig::new("newbie");
    cfg.register_email = Some(t("me@example.org"));
    cfg.client_info = t("custom 1.0");
    let l = TcpListener::bind(lo()).await.expect("bind");
    let addr = v4(l.local_addr().expect("addr"));
    let (c, s) = tokio::join!(NapClient::connect_addr(addr, cfg), async {
        let (mut f, m) = accept_raw(&l).await;
        f.send(ServerMsg::LoginAck {
            email: t("me@example.org"),
        })
        .await;
        (f, m)
    });
    let (client, _events) = c.expect("login");
    let (_fake, m) = s;
    let ClientMsg::NewUser(nu) = m else {
        panic!("expected 6, got {m:?}");
    };
    assert_eq!(nu.email, t("me@example.org"));
    assert_eq!(nu.login.nick, t("newbie"));
    assert_eq!(nu.login.port, 0, "no listener: firewalled");
    assert_eq!(nu.login.client, t("custom 1.0"));
    let p = nu.login.password;
    assert_eq!(p.len(), 7, "a blank password becomes 7 random characters");
    assert!(p.iter().all(u8::is_ascii_alphanumeric));
    assert_eq!(client.info().port, 0);
}

#[tokio::test]
async fn refused_login_reports_the_text() {
    let l = TcpListener::bind(lo()).await.expect("bind");
    let addr = v4(l.local_addr().expect("addr"));
    let (c, _s) = tokio::join!(
        NapClient::connect_addr(addr, NapClientConfig::new("bob").password("x")),
        async {
            let (mut f, _) = accept_raw(&l).await;
            f.send(ServerMsg::Error(t("Invalid Password"))).await;
            f
        }
    );
    match c {
        Err(Error::LoginRefused(text)) => assert_eq!(text, t("Invalid Password")),
        other => panic!("expected a refusal, got {other:?}"),
    }
    // A bad nick is `10 Invalid nick: <nick>` (unquoted) and a close.
    let (c, _s) = tokio::join!(
        NapClient::connect_addr(addr, NapClientConfig::new("-bob").password("x")),
        async {
            let (mut f, _) = accept_raw(&l).await;
            f.send(ServerMsg::NickInvalid(t("Invalid nick: -bob")))
                .await;
        }
    );
    match c {
        Err(Error::LoginRefused(text)) => assert_eq!(text, t("Invalid nick: -bob")),
        other => panic!("expected a refusal, got {other:?}"),
    }
    // A bare close after a notice is also a refusal.
    let (c, _s) = tokio::join!(
        NapClient::connect_addr(addr, NapClientConfig::new("bob").password("x")),
        async {
            let (mut f, _) = accept_raw(&l).await;
            f.send(ServerMsg::Notice(t("You are banned"))).await;
        }
    );
    match c {
        Err(Error::LoginRefused(text)) => assert_eq!(text, t("You are banned")),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn retry_covers_busy_servers_but_not_refusals() {
    let l = TcpListener::bind(lo()).await.expect("bind");
    let addr = v4(l.local_addr().expect("addr"));
    let server = tokio::spawn(async move {
        let (mut f, _) = accept_raw(&l).await;
        f.send(ServerMsg::Error(t("Server is full, try later")))
            .await;
        drop(f);
        let (f, login) = accept_login(&l).await;
        (l, f, login)
    });
    let mut policy = ReconnectPolicy::default();
    policy.max_attempts = 3;
    policy.delay = Duration::from_millis(10);
    policy.max_delay = Duration::from_millis(20);
    let cfg = NapClientConfig::new("bob").password("x");
    let (client, _ev) = NapClient::connect_retry(&[addr], &cfg, policy)
        .await
        .expect("second try");
    let (l, _f, login) = server.await.expect("server");
    assert_eq!(login.nick, t("bob"));
    drop(client);

    let server = tokio::spawn(async move {
        let (mut f, _) = accept_raw(&l).await;
        f.send(ServerMsg::Error(t("Invalid Password"))).await;
        // Never accepts a second connection; a retry would hang the test.
        f
    });
    let err = NapClient::connect_retry(&[addr], &cfg, policy)
        .await
        .expect_err("refused");
    assert!(matches!(err, Error::LoginRefused(_)), "{err:?}");
    let _ = server.await;
}

#[tokio::test]
async fn silent_server_times_out_and_peer_close_is_reported() {
    let mut cfg = NapClientConfig::new("bob").password("x");
    cfg.idle_timeout = Duration::from_millis(700);
    cfg.keepalive_interval = Duration::from_millis(200);
    let (client, mut events, mut fake, _) = connect(cfg).await;
    // The client keeps the connection alive with 750 while the server says nothing.
    assert_eq!(fake.recv().await, ClientMsg::PingServer(None));
    let why = event(&mut events, |e| match e {
        NapEvent::Disconnected(d) => Some(d),
        _ => None,
    })
    .await;
    assert!(
        matches!(&*why, NapDisconnect::Error(Error::Timeout(_))),
        "{why:?}"
    );
    assert!(client.is_closed());

    let (client, mut events, fake, _) = connect(NapClientConfig::new("bob").password("x")).await;
    drop(fake);
    let why = event(&mut events, |e| match e {
        NapEvent::Disconnected(d) => Some(d),
        _ => None,
    })
    .await;
    assert!(matches!(&*why, NapDisconnect::PeerClosed), "{why:?}");
    assert!(matches!(client.ping_server(), Err(Error::Closed)));
}

#[tokio::test]
async fn shutdown_ends_the_session_cleanly() {
    let (client, mut events, mut fake, _) =
        connect(NapClientConfig::new("bob").password("x")).await;
    client.shutdown().await;
    let why = event(&mut events, |e| match e {
        NapEvent::Disconnected(d) => Some(d),
        _ => None,
    })
    .await;
    assert!(matches!(&*why, NapDisconnect::Shutdown));
    assert!(fake.recv_opt().await.is_none(), "the connection is closed");
    assert!(matches!(client.say("#c", "hi"), Err(Error::Closed)));
}

#[tokio::test]
async fn server_ping_is_answered_and_keepalive_is_sent() {
    let mut cfg = NapClientConfig::new("bob").password("x");
    cfg.keepalive_interval = Duration::from_millis(300);
    let (_client, _events, mut fake, _) = connect(cfg).await;
    fake.send(ServerMsg::PingUser(PingMsg {
        nick: t("alice"),
        text: t("hello"),
    }))
    .await;
    assert_eq!(
        fake.recv().await,
        ClientMsg::Pong(PingMsg {
            nick: t("alice"),
            text: t("hello"),
        })
    );
    assert_eq!(fake.recv().await, ClientMsg::PingServer(None));
}

// ---------------------------------------------------------------------------------------------
// shares
// ---------------------------------------------------------------------------------------------

const VECTOR_DIGEST: [u8; 16] = [
    0xf4, 0x5d, 0x2f, 0xdb, 0xfb, 0x09, 0x38, 0xa8, 0x7d, 0x50, 0x32, 0xf2, 0x61, 0x9a, 0x6c, 0x94,
];

#[test]
fn legacy_announcement_matches_the_vector() {
    let snap = snapshot(vec![
        local(
            r"share\wpnp test artist - napsample one.mp3",
            200_000,
            VECTOR_DIGEST,
            MediaInfo {
                bitrate: 151,
                frequency: 37138,
                duration: 9,
            },
        ),
        local("share\\plain.bin", 10, [1; 16], MediaInfo::NONE),
    ]);
    let frames = announce_frames(snap.files(), ShareStyle::Legacy100);
    assert_eq!(frames.len(), 2);
    assert!(frames.iter().all(|f| f.ty == ty::SHARE_ADD));
    let lines: Vec<String> = frames
        .iter()
        .map(|f| String::from_utf8_lossy(&f.payload).into_owned())
        .collect();
    assert!(
        lines.contains(
            &r#""C:\share\wpnp test artist - napsample one.mp3" db2f5df4a83809fbf232507d946c9a61-200000 200000 151 37138 9"#
                .to_owned()
        ),
        "{lines:?}"
    );
    // Without media information the filler values of 05 §7.2 are announced.
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with(r#""C:\share\plain.bin" "#) && l.ends_with(" 10 24 16000 600")),
        "{lines:?}"
    );
}

#[test]
fn names_with_a_quote_are_never_announced() {
    let snap = snapshot(vec![
        local("share\\say \"hi\".mp3", 10, [1; 16], MediaInfo::NONE),
        local("share\\fine.mp3", 10, [2; 16], MediaInfo::NONE),
    ]);
    for style in [
        ShareStyle::Legacy100,
        ShareStyle::Batched870,
        ShareStyle::Typed10300,
    ] {
        let frames = announce_frames(snap.files(), style);
        let text: String = frames
            .iter()
            .map(|f| String::from_utf8_lossy(&f.payload).into_owned())
            .collect();
        assert!(text.contains("fine.mp3"), "{style:?}: {text}");
        assert!(!text.contains("say"), "{style:?}: {text}");
    }
}

#[test]
fn batched_announcement_splits_below_the_frame_limit() {
    let files: Vec<Local> = (0..300)
        .map(|i| {
            local(
                &format!("deep folder\\a fairly long file name number {i:04}.mp3"),
                1000 + i,
                [i as u8; 16],
                MediaInfo::NONE,
            )
        })
        .collect();
    let snap = snapshot(files);
    let frames = announce_frames(snap.files(), ShareStyle::Batched870);
    assert!(frames.len() > 1, "300 long names do not fit one frame");
    let mut count = 0;
    for f in &frames {
        assert_eq!(f.ty, ty::SHARE_ADD_DIR);
        assert!(f.payload.len() <= 2044, "{} bytes", f.payload.len());
        let ClientMsg::ShareAddDir(d) = ClientMsg::decode(f.ty, &f.payload).expect("decode") else {
            panic!("not 870");
        };
        count += d.files.len();
    }
    assert_eq!(count, 300);
}

#[test]
fn typed_announcement_uses_10300_for_non_audio() {
    let snap = snapshot(vec![
        local("v\\song.mp3", 10, [1; 16], MediaInfo::NONE),
        local("v\\clip.avi", 20, [2; 16], MediaInfo::NONE),
    ]);
    let tys: Vec<u16> = announce_frames(snap.files(), ShareStyle::Typed10300)
        .iter()
        .map(|f| f.ty)
        .collect();
    assert_eq!(tys.len(), 2);
    assert!(
        tys.contains(&ty::SHARE_ADD) && tys.contains(&ty::SHARE_ADD_TYPED),
        "{tys:?}"
    );
}

#[test]
fn share_diff_removes_then_adds() {
    let a = local("m\\a.mp3", 10, [1; 16], MediaInfo::NONE);
    let b = local("m\\b.mp3", 20, [2; 16], MediaInfo::NONE);
    let c = local("m\\c.mp3", 30, [3; 16], MediaInfo::NONE);
    let old = snapshot(vec![a, b.clone()]);
    let new = snapshot(vec![b, c]);
    let frames = diff_frames(&old, &new, ShareStyle::Legacy100);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].ty, ty::SHARE_REMOVE);
    assert_eq!(&frames[0].payload[..], br#""C:\m\a.mp3""#);
    assert_eq!(frames[1].ty, ty::SHARE_ADD);
    assert!(frames[1].payload.starts_with(br#""C:\m\c.mp3" "#));
    assert!(diff_frames(&new, &new, ShareStyle::Legacy100).is_empty());
}

#[tokio::test]
async fn login_is_followed_by_the_share_and_resync_sends_the_delta() {
    let snap_a = local("m\\a.mp3", 10, [1; 16], MediaInfo::NONE);
    let cfg = NapClientConfig::new("bob")
        .password("x")
        .share(ShareIndex::from_files([snap_a]));
    let (client, _events, mut fake, _) = connect(cfg).await;
    let ClientMsg::ShareAdd(f) = fake.recv().await else {
        panic!("expected 100");
    };
    assert_eq!(f.path, t("C:\\m\\a.mp3"));
    assert_eq!(f.size, 10);
    client.resync_shares().expect("resync");
    fake.quiet(150).await;
    client.unshare_all().expect("110");
    assert_eq!(fake.recv().await, ClientMsg::UnshareAll);
    client.unshare_file("C:\\m\\a.mp3").expect("102");
    assert_eq!(fake.recv().await, ClientMsg::ShareRemove(t("C:\\m\\a.mp3")));
}

// ---------------------------------------------------------------------------------------------
// requests
// ---------------------------------------------------------------------------------------------

fn hit(nick: &str, path: &str) -> SearchHit {
    SearchHit {
        file: shared(path, 1234),
        nick: t(nick),
        ip: Ipv4Addr::new(198, 18, 78, 12),
        speed: LinkSpeed::Cable,
    }
}

#[tokio::test]
async fn searches_run_one_at_a_time_and_end_at_202() {
    let (client, _events, mut fake, _) = connect(NapClientConfig::new("bob").password("x")).await;
    let s1 = client.search_words("napsample one").expect("search");
    let s2 = client.search_words("other").expect("search");
    let ClientMsg::Search(r1) = fake.recv().await else {
        panic!("expected 200");
    };
    assert_eq!(r1.contains.len(), 2);
    fake.quiet(150).await; // the second waits for the first to end

    fake.send(ServerMsg::SearchResult(hit("alice", "C:\\a\\one.mp3")))
        .await;
    fake.send(ServerMsg::SearchResult(hit("carol", "C:\\c\\two.mp3")))
        .await;
    fake.send(ServerMsg::SearchEnd).await;
    let hits = tokio::time::timeout(LIMIT, s1.collect_all())
        .await
        .expect("first search");
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].nick, t("alice"));
    assert_eq!(hits[1].file.path, t("C:\\c\\two.mp3"));

    let ClientMsg::Search(r2) = fake.recv().await else {
        panic!("expected the second 200");
    };
    assert_eq!(r2.contains, vec![t("other")]);
    fake.send(ServerMsg::SearchEnd).await;
    let hits = tokio::time::timeout(LIMIT, s2.collect_all())
        .await
        .expect("second search");
    assert!(hits.is_empty());
}

#[tokio::test]
async fn a_search_without_202_gives_up_at_the_timeout() {
    let mut cfg = NapClientConfig::new("bob").password("x");
    cfg.search_timeout = Duration::from_millis(300);
    let (client, _events, mut fake, _) = connect(cfg).await;
    let s = client.search_words("lost").expect("search");
    let _ = fake.recv().await;
    let hits = tokio::time::timeout(LIMIT, s.collect_all())
        .await
        .expect("ends by itself");
    assert!(hits.is_empty());
}

#[tokio::test]
async fn browse_through_the_server_collects_212_until_213() {
    let (client, _events, mut fake, _) = connect(NapClientConfig::new("bob").password("x")).await;
    let c = client.clone();
    let task = tokio::spawn(async move { c.browse("Alice").await });
    assert_eq!(
        fake.recv().await,
        ClientMsg::Browse {
            nick: t("Alice"),
            max: None,
        }
    );
    // Replies are matched to the request without regard to case.
    for p in ["C:\\a\\1.mp3", "C:\\a\\2.mp3"] {
        fake.send(ServerMsg::BrowseEntry {
            nick: t("alice"),
            file: shared(p, 5),
        })
        .await;
    }
    fake.send(ServerMsg::BrowseEnd {
        nick: t("alice"),
        ip: Some(Ipv4Addr::new(10, 0, 0, 9)),
    })
    .await;
    let b = task.await.expect("join").expect("browse");
    assert_eq!(b.files.len(), 2);
    assert_eq!(b.ip, Some(Ipv4Addr::new(10, 0, 0, 9)));
    assert!(b.online);
}

#[tokio::test]
async fn browse_of_an_offline_user_is_flagged() {
    let (client, _events, mut fake, _) = connect(NapClientConfig::new("bob").password("x")).await;
    let c = client.clone();
    let task = tokio::spawn(async move { c.browse("ghost").await });
    let _ = fake.recv().await;
    fake.send(ServerMsg::UserOffline(t("ghost"))).await;
    fake.send(ServerMsg::BrowseEnd {
        nick: t("ghost"),
        ip: None,
    })
    .await;
    let b = task.await.expect("join").expect("browse");
    assert!(!b.online);
    assert!(b.files.is_empty());
}

fn whois_reply(nick: &str) -> NapWhois {
    NapWhois {
        nick: t(nick),
        level: Level::User,
        online_secs: 28,
        channels: vec![t("#wmxtest")],
        status: t("Active"),
        shared: 2,
        downloads: 0,
        uploads: 0,
        speed: LinkSpeed::Kbps56,
        client: t("bobprobe 0.1"),
        extra: None,
    }
}

#[tokio::test]
async fn whois_online_offline_and_unknown() {
    let (client, mut events, mut fake, _) = connect(NapClientConfig::new("me").password("x")).await;

    let c = client.clone();
    let task = tokio::spawn(async move { c.whois("bob").await });
    assert_eq!(fake.recv().await, ClientMsg::Whois(t("bob")));
    fake.send(ServerMsg::Whois(whois_reply("bob"))).await;
    match task.await.expect("join").expect("whois") {
        NapWhoisReply::Online(w) => assert_eq!(*w, whois_reply("bob")),
        other => panic!("{other:?}"),
    }

    let c = client.clone();
    let task = tokio::spawn(async move { c.whois("old").await });
    let _ = fake.recv().await;
    fake.send(ServerMsg::WhoisOffline {
        nick: t("old"),
        level: Level::User,
        last_seen: 1_700_000_000,
    })
    .await;
    match task.await.expect("join").expect("whois") {
        NapWhoisReply::Offline {
            nick, last_seen, ..
        } => {
            assert_eq!(nick, t("old"));
            assert_eq!(last_seen, 1_700_000_000);
        }
        other => panic!("{other:?}"),
    }

    let c = client.clone();
    let task = tokio::spawn(async move { c.whois("nobody").await });
    let _ = fake.recv().await;
    fake.send(ServerMsg::Notice(t("nobody is not a known user")))
        .await;
    let err = task.await.expect("join").expect_err("refused");
    assert!(matches!(err, Error::Refused(_)), "{err:?}");
    // The notice is still shown to the application.
    let n = event(&mut events, |e| match e {
        NapEvent::Notice(n) => Some(n),
        _ => None,
    })
    .await;
    assert_eq!(n, t("nobody is not a known user"));
}

#[tokio::test]
async fn private_messages_pings_and_lists() {
    let (client, mut events, mut fake, _) = connect(NapClientConfig::new("me").password("x")).await;

    client.send_pm("bob", "hello there").expect("pm");
    assert_eq!(
        fake.recv().await,
        ClientMsg::PrivateMsg {
            nick: t("bob"),
            text: t("hello there"),
        }
    );
    fake.send(ServerMsg::PrivateMsg {
        nick: t("bob"),
        text: t("hi back"),
    })
    .await;
    let (from, text) = event(&mut events, |e| match e {
        NapEvent::PrivateMessage { from, text } => Some((from, text)),
        _ => None,
    })
    .await;
    assert_eq!((from, text), (t("bob"), t("hi back")));

    let c = client.clone();
    let task = tokio::spawn(async move { c.ping("bob").await });
    let ClientMsg::PingUser(p) = fake.recv().await else {
        panic!("expected 751");
    };
    assert_eq!(p.nick, t("bob"));
    fake.send(ServerMsg::Pong(PingMsg {
        nick: t("bob"),
        text: p.text,
    }))
    .await;
    let rtt = task.await.expect("join").expect("ping");
    assert!(rtt < LIMIT);

    client.hotlist_add("carol").expect("207");
    assert_eq!(fake.recv().await, ClientMsg::HotlistAdd(t("carol")));
    fake.send(ServerMsg::UserOnline {
        nick: t("carol"),
        speed: LinkSpeed::T1,
    })
    .await;
    let (nick, speed) = event(&mut events, |e| match e {
        NapEvent::UserOnline { nick, speed } => Some((nick, speed)),
        _ => None,
    })
    .await;
    assert_eq!((nick, speed), (t("carol"), LinkSpeed::T1));

    client.ignore("dave").expect("322");
    assert_eq!(fake.recv().await, ClientMsg::IgnoreAdd(t("dave")));
    let c = client.clone();
    let task = tokio::spawn(async move { c.ignore_list().await });
    assert_eq!(fake.recv().await, ClientMsg::IgnoreList);
    fake.send(ServerMsg::IgnoreEntry(t("dave"))).await;
    fake.send(ServerMsg::IgnoreEntry(t("erin"))).await;
    fake.send(ServerMsg::IgnoreListEnd(2)).await;
    assert_eq!(
        task.await.expect("join").expect("list"),
        vec![t("dave"), t("erin")]
    );
}

fn member(channel: &str, nick: &str) -> ChannelMember {
    ChannelMember {
        channel: t(channel),
        nick: t(nick),
        shared: 3,
        speed: LinkSpeed::Dsl,
    }
}

#[tokio::test]
async fn channels_join_list_users_and_chat() {
    let (client, mut events, mut fake, _) = connect(NapClientConfig::new("me").password("x")).await;

    let c = client.clone();
    let task = tokio::spawn(async move { c.join("#wmxtest").await });
    assert_eq!(fake.recv().await, ClientMsg::Join(t("#wmxtest")));
    fake.send(ServerMsg::ChannelJoinOk(t("#wmxtest"))).await;
    fake.send(ServerMsg::ChannelMember(member("#wmxtest", "alice")))
        .await;
    fake.send(ServerMsg::ChannelMember(member("#wmxtest", "me")))
        .await;
    fake.send(ServerMsg::ChannelMembersEnd(t("#wmxtest"))).await;
    fake.send(ServerMsg::ChannelTopic {
        channel: t("#wmxtest"),
        topic: t("testing"),
    })
    .await;
    let joined = task.await.expect("join").expect("joined");
    assert_eq!(joined.channel, t("#wmxtest"));
    assert_eq!(joined.members.len(), 2);

    fake.send(ServerMsg::ChannelMessage {
        channel: t("#wmxtest"),
        nick: t("alice"),
        text: t("hello all"),
    })
    .await;
    fake.send(ServerMsg::ChannelEmote {
        channel: t("#wmxtest"),
        nick: t("alice"),
        text: t("waves"),
    })
    .await;
    fake.send(ServerMsg::ChannelUserJoined(member("#wmxtest", "carol")))
        .await;
    let mut seen = Vec::new();
    loop {
        let e = event(&mut events, |e| match e {
            NapEvent::Channel(c) => Some(c),
            _ => None,
        })
        .await;
        let last = e == ChannelEvent::UserJoined(member("#wmxtest", "carol"));
        seen.push(e);
        if last {
            break;
        }
    }
    assert!(seen.contains(&ChannelEvent::Topic {
        channel: t("#wmxtest"),
        topic: t("testing"),
    }));
    assert!(seen.contains(&ChannelEvent::Message {
        channel: t("#wmxtest"),
        nick: t("alice"),
        text: t("hello all"),
    }));
    assert!(seen.contains(&ChannelEvent::Emote {
        channel: t("#wmxtest"),
        nick: t("alice"),
        text: t("waves"),
    }));
    assert!(seen.contains(&ChannelEvent::UserJoined(member("#wmxtest", "carol"))));

    client.say("#wmxtest", "my words").expect("402");
    assert_eq!(
        fake.recv().await,
        ClientMsg::Public {
            channel: t("#wmxtest"),
            text: t("my words"),
        }
    );
    client.emote("#wmxtest", "nods").expect("824");
    assert_eq!(
        fake.recv().await,
        ClientMsg::Emote {
            channel: t("#wmxtest"),
            text: t("nods"),
        }
    );
    client.set_topic("#wmxtest", "new").expect("410");
    assert_eq!(
        fake.recv().await,
        ClientMsg::SetTopic {
            channel: t("#wmxtest"),
            topic: t("new"),
        }
    );

    let c = client.clone();
    let task = tokio::spawn(async move { c.list_channels().await });
    assert_eq!(fake.recv().await, ClientMsg::ListChannels);
    fake.send(ServerMsg::ChannelListEntry(ChannelInfo {
        channel: t("#wmxtest"),
        users: 2,
        topic: t("testing"),
    }))
    .await;
    fake.send(ServerMsg::ChannelListEnd).await;
    let list = task.await.expect("join").expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].users, 2);

    let c = client.clone();
    let task = tokio::spawn(async move { c.channel_users("#wmxtest").await });
    assert_eq!(fake.recv().await, ClientMsg::ChannelUsers(t("#wmxtest")));
    fake.send(ServerMsg::ChannelUserEntry(member("#wmxtest", "alice")))
        .await;
    fake.send(ServerMsg::ChannelUsersEnd).await;
    assert_eq!(task.await.expect("join").expect("users").len(), 1);

    client.part("#wmxtest").expect("401");
    assert_eq!(fake.recv().await, ClientMsg::Part(t("#wmxtest")));
    fake.send(ServerMsg::PartEcho(t("#wmxtest"))).await;
    let parted = event(&mut events, |e| match e {
        NapEvent::Channel(ChannelEvent::Parted(c)) => Some(c),
        _ => None,
    })
    .await;
    assert_eq!(parted, t("#wmxtest"));
}

#[tokio::test]
async fn refused_join_is_an_error() {
    let (client, _events, mut fake, _) = connect(NapClientConfig::new("me").password("x")).await;
    let c = client.clone();
    let task = tokio::spawn(async move { c.join("#closed").await });
    let _ = fake.recv().await;
    fake.send(ServerMsg::Notice(t("Channel join failed: channel is full")))
        .await;
    let err = task.await.expect("join").expect_err("refused");
    assert!(matches!(err, Error::Refused(_)), "{err:?}");
}

#[tokio::test]
async fn unanswered_requests_time_out() {
    let mut cfg = NapClientConfig::new("me").password("x");
    cfg.request_timeout = Duration::from_millis(200);
    let (client, _events, mut fake, _) = connect(cfg).await;
    let c = client.clone();
    let task = tokio::spawn(async move { c.whois("bob").await });
    let _ = fake.recv().await;
    let err = task.await.expect("join").expect_err("timeout");
    assert!(matches!(err, Error::Timeout(_)), "{err:?}");
}

#[tokio::test]
async fn oversized_raw_frames_are_rejected_locally() {
    let (client, _events, mut fake, _) = connect(NapClientConfig::new("me").password("x")).await;
    let big = vec![b'a'; 3000];
    let err = client
        .send_frame(opennap::proto::NapFrame::new(ty::CHANNEL_PUBLIC, big))
        .expect_err("too long");
    assert!(matches!(err, Error::FrameTooLong(3000)), "{err:?}");
    fake.quiet(100).await;
}

#[tokio::test]
async fn unknown_messages_surface_as_events() {
    let (_client, mut events, mut fake, _) =
        connect(NapClientConfig::new("me").password("x")).await;
    fake.send_raw(54321, b"whatever").await;
    let m = event(&mut events, |e| match e {
        NapEvent::Message(m) => Some(m),
        _ => None,
    })
    .await;
    assert!(matches!(m, ServerMsg::Unknown(f) if f.ty == 54321));
}

#[tokio::test]
async fn direct_browse_fails_on_the_offline_notice() {
    let (client, _events, mut fake, _) = connect(NapClientConfig::new("me").password("x")).await;
    let c = client.clone();
    let task = tokio::spawn(async move { c.browse_direct("ghost").await });
    assert_eq!(fake.recv().await, ClientMsg::DirectBrowse(t("ghost")));
    fake.send(ServerMsg::Notice(t("User is not currently online.")))
        .await;
    let err = tokio::time::timeout(LIMIT, task)
        .await
        .expect("answered")
        .expect("join")
        .expect_err("refused");
    assert!(matches!(err, Error::Refused(_)), "{err:?}");
}

#[tokio::test]
async fn what_the_server_streams_is_bounded() {
    let mut cfg = NapClientConfig::new("me").password("x");
    cfg.max_list_entries = 3;
    cfg.search_buffer = 2;
    cfg.event_buffer = 4;
    let (client, mut events, mut fake, _) = connect(cfg).await;

    // a list request collects at most max_list_entries
    let c = client.clone();
    let task = tokio::spawn(async move { c.list_channels().await });
    assert_eq!(fake.recv().await, ClientMsg::ListChannels);
    for n in 0..10 {
        fake.send(ServerMsg::ChannelListEntry(ChannelInfo {
            channel: t(&format!("#c{n}")),
            users: 1,
            topic: t(""),
        }))
        .await;
    }
    fake.send(ServerMsg::ChannelListEnd).await;
    assert_eq!(task.await.expect("join").expect("list").len(), 3);

    // a search stream nobody reads keeps search_buffer results
    let s = client.search_words("flood").expect("search");
    assert!(matches!(fake.recv().await, ClientMsg::Search(_)));
    for n in 0..8 {
        fake.send(ServerMsg::SearchResult(hit(
            "alice",
            &format!("C:\\f{n}.mp3"),
        )))
        .await;
    }
    fake.send(ServerMsg::SearchEnd).await;
    fake.quiet(100).await;
    let hits = tokio::time::timeout(LIMIT, s.collect_all())
        .await
        .expect("ends");
    assert_eq!(hits.len(), 2);

    // an event queue nobody reads drops the surplus and says so
    for n in 0..20 {
        fake.send(ServerMsg::Notice(t(&format!("notice {n}"))))
            .await;
    }
    fake.quiet(150).await;
    assert!(events.dropped() > 0);
    let mut got = 0;
    while events.try_recv().is_some() {
        got += 1;
    }
    assert!(got <= 4 + 2, "{got} events queued");

    // the end of the session still arrives
    client.shutdown().await;
    event(&mut events, |e| match e {
        NapEvent::Disconnected(_) => Some(()),
        _ => None,
    })
    .await;
}
