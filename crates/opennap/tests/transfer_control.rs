//! Controlling and observing transfers: upload slots, upload progress, cancelling, bandwidth
//! limits, lag reports on the event stream, and browse streams.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::assert_is_empty,
    clippy::match_wildcard_for_single_variants
)]

mod common;

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use common::{Fake, LIMIT, Shares, connect, content, event, lo, t};
use opennap::client::{
    Download, NapClient, NapClientConfig, NapDownloadRequest, NapEvent, NapEvents,
    NapTransferEvent, NapUploadState,
};
use opennap::proto::{
    AudioInfo, ClientMsg, FileOffer, LinkSpeed, NapShareFile, NapText, NickPath, ServerMsg,
};

const MD5: &str = "00000000000000000000000000000000";

struct Peer {
    client: NapClient,
    events: NapEvents,
    srv: Fake,
}

async fn peer(cfg: NapClientConfig, shares: Option<&Shares>) -> Peer {
    let mut cfg = cfg;
    cfg.data_idle_timeout = Duration::from_secs(5);
    let n = shares.map_or(0, |s| s.index.snapshot().len());
    if let Some(s) = shares {
        cfg = cfg.share(s.index.clone());
    }
    let (client, events, mut srv, _) = connect(cfg).await;
    for _ in 0..n {
        assert!(matches!(srv.recv().await, ClientMsg::ShareAdd(_)));
    }
    Peer {
        client,
        events,
        srv,
    }
}

fn np(nick: &str, path: &NapText) -> NickPath {
    NickPath {
        nick: t(nick),
        path: path.clone(),
    }
}

/// Bob (listening, with `shares`) and alice.
async fn pair(bob_cfg: NapClientConfig, shares: &Shares, name: &str) -> (Peer, Peer, NapText) {
    let bob = peer(bob_cfg.password("x").listen(lo()), Some(shares)).await;
    let alice = peer(NapClientConfig::new("alice").password("x"), None).await;
    (bob, alice, Shares::wire(name))
}

/// The signalling of one download: `203`, then `607`/`608` at the uploader.
async fn start(
    bob: &mut Peer,
    alice: &mut Peer,
    path: &NapText,
    dl_req: NapDownloadRequest,
) -> Download {
    let dl = alice.client.download(dl_req).expect("download");
    assert_eq!(
        alice.srv.recv().await,
        ClientMsg::DownloadRequest(np("bob", path))
    );
    bob.srv
        .send(ServerMsg::UploadRequest {
            nick: t("alice"),
            path: path.clone(),
            speed: None,
        })
        .await;
    assert_eq!(
        bob.srv.recv().await,
        ClientMsg::UploadAccept(np("alice", path))
    );
    dl
}

/// The `204` that lets alice connect to bob.
async fn connect_alice(bob: &Peer, alice: &mut Peer, path: &NapText) {
    alice
        .srv
        .send(ServerMsg::DownloadAck(FileOffer {
            nick: t("bob"),
            ip: Ipv4Addr::LOCALHOST,
            port: bob.client.info().port,
            path: path.clone(),
            md5: t(MD5),
            speed: LinkSpeed::Dsl,
        }))
        .await;
}

async fn until_no_uploads(client: &NapClient) {
    let t0 = Instant::now();
    while !client.uploads().is_empty() {
        assert!(t0.elapsed() < LIMIT, "{:?}", client.uploads());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn an_upload_shows_as_reserved_then_active_with_progress() {
    let data = content(300_000, b"7");
    let shares = Shares::new(&[("slow.mp3", &data)]).await;
    let mut cfg = NapClientConfig::new("bob");
    cfg.max_upload_rate = Some(150_000);
    cfg.progress_interval = Duration::from_millis(100);
    let (mut bob, mut alice, path) = pair(cfg, &shares, "slow.mp3").await;
    let dest = shares.scratch("slow.mp3");
    let dl = start(
        &mut bob,
        &mut alice,
        &path,
        NapDownloadRequest::new("bob", path.clone(), &dest).size(data.len() as u64),
    )
    .await;

    // reserved: the slot is held, nothing flows yet
    let id = event(&mut bob.events, |e| match e {
        NapEvent::Transfer(NapTransferEvent::UploadAccepted { id, nick, .. }) => {
            assert_eq!(nick, t("alice"));
            Some(id)
        }
        _ => None,
    })
    .await;
    let up = bob.client.uploads();
    assert_eq!(up.len(), 1);
    assert_eq!(
        (up[0].id, up[0].state, up[0].sent),
        (id, NapUploadState::Reserved, 0)
    );
    assert_eq!((up[0].nick.clone(), up[0].size), (t("alice"), 300_000));

    connect_alice(&bob, &mut alice, &path).await;
    let started = event(&mut bob.events, |e| match e {
        NapEvent::Transfer(NapTransferEvent::UploadStarted { id, size, .. }) => Some((id, size)),
        _ => None,
    })
    .await;
    assert_eq!(started, (id, 300_000));

    // progress rises while the paced transfer runs
    let mut seen = Vec::new();
    let mut active_seen = false;
    loop {
        let e = tokio::time::timeout(LIMIT, bob.events.recv())
            .await
            .expect("event")
            .expect("open");
        match e {
            NapEvent::Transfer(NapTransferEvent::UploadProgress {
                id: i, sent, size, ..
            }) => {
                assert_eq!((i, size), (id, 300_000));
                seen.push(sent);
                if !active_seen {
                    let up = bob.client.data_server().uploads();
                    assert_eq!(up[0].state, NapUploadState::Active);
                    assert!(up[0].sent > 0 && up[0].sent <= 300_000);
                    active_seen = true;
                }
            }
            NapEvent::Transfer(NapTransferEvent::UploadDone { bytes, .. }) => {
                assert_eq!(bytes, 300_000);
                break;
            }
            _ => {}
        }
    }
    assert!(seen.len() >= 3, "{seen:?}");
    assert!(seen.windows(2).all(|w| w[0] < w[1]), "{seen:?}");
    assert!(active_seen);
    until_no_uploads(&bob.client).await;
    dl.wait().await.expect("download");
    assert_eq!(std::fs::read(&dest).expect("file"), data);
}

#[tokio::test]
async fn a_running_upload_can_be_cancelled() {
    let data = content(300_000, b"7");
    let shares = Shares::new(&[("slow.mp3", &data)]).await;
    let mut cfg = NapClientConfig::new("bob");
    cfg.max_upload_rate = Some(50_000);
    let (mut bob, mut alice, path) = pair(cfg, &shares, "slow.mp3").await;
    let dest = shares.scratch("slow.mp3");
    let dl = start(
        &mut bob,
        &mut alice,
        &path,
        NapDownloadRequest::new("bob", path.clone(), &dest).size(data.len() as u64),
    )
    .await;
    connect_alice(&bob, &mut alice, &path).await;
    let id = event(&mut bob.events, |e| match e {
        NapEvent::Transfer(NapTransferEvent::UploadStarted { id, .. }) => Some(id),
        _ => None,
    })
    .await;
    assert_eq!(bob.srv.recv().await, ClientMsg::UploadBegin);

    assert!(bob.client.cancel_upload(id));
    let reason = event(&mut bob.events, |e| match e {
        NapEvent::Transfer(NapTransferEvent::UploadFailed { id: i, reason, .. }) if i == id => {
            Some(reason)
        }
        _ => None,
    })
    .await;
    assert_eq!(reason, "cancelled");
    // the slot is released at the server and locally
    assert_eq!(bob.srv.recv().await, ClientMsg::UploadEnd);
    until_no_uploads(&bob.client).await;
    assert!(!bob.client.cancel_upload(id), "already gone");
    // the downloader sees the connection end short of the file
    let err = tokio::time::timeout(LIMIT, dl.wait())
        .await
        .expect("ends")
        .expect_err("incomplete");
    assert!(err.to_string().contains("closed after"), "{err}");
}

#[tokio::test]
async fn a_reserved_upload_can_be_withdrawn() {
    let data = content(10_000, b"7");
    let shares = Shares::new(&[("a.mp3", &data)]).await;
    let (mut bob, mut alice, path) = pair(NapClientConfig::new("bob"), &shares, "a.mp3").await;
    let dest = shares.scratch("a.mp3");
    let dl = start(
        &mut bob,
        &mut alice,
        &path,
        NapDownloadRequest::new("bob", path.clone(), &dest),
    )
    .await;
    let id = event(&mut bob.events, |e| match e {
        NapEvent::Transfer(NapTransferEvent::UploadAccepted { id, .. }) => Some(id),
        _ => None,
    })
    .await;
    assert!(bob.client.data_server().cancel_upload(id));
    assert!(bob.client.uploads().is_empty());
    event(&mut bob.events, |e| match e {
        NapEvent::Transfer(NapTransferEvent::UploadFailed { id: i, .. }) if i == id => Some(()),
        _ => None,
    })
    .await;
    assert!(!bob.client.cancel_upload(id));

    // without its reservation the data port closes on the downloader without a word
    connect_alice(&bob, &mut alice, &path).await;
    let err = tokio::time::timeout(LIMIT, dl.wait())
        .await
        .expect("ends")
        .expect_err("no reservation");
    assert!(!err.to_string().is_empty());
}

#[tokio::test]
async fn download_rates_are_paced() {
    let data = content(120_000, b"3");
    let shares = Shares::new(&[("d.mp3", &data)]).await;
    let (mut bob, mut alice, path) = pair(NapClientConfig::new("bob"), &shares, "d.mp3").await;
    let dest = shares.scratch("d.mp3");
    let dl = start(
        &mut bob,
        &mut alice,
        &path,
        NapDownloadRequest::new("bob", path.clone(), &dest).size(data.len() as u64),
    )
    .await;
    dl.set_rate(Some(60_000));
    let t0 = Instant::now();
    connect_alice(&bob, &mut alice, &path).await;
    tokio::time::timeout(Duration::from_secs(20), dl.wait())
        .await
        .expect("ends")
        .expect("download");
    assert!(
        t0.elapsed() >= Duration::from_millis(1200),
        "{:?}",
        t0.elapsed()
    );
    assert_eq!(std::fs::read(&dest).expect("file"), data);

    let d = alice.client.data_server();
    assert_eq!((d.download_limit(), d.upload_limit()), (None, None));
    d.set_download_limit(Some(10_000));
    d.set_upload_limit(Some(20_000));
    assert_eq!(
        (d.download_limit(), d.upload_limit()),
        (Some(10_000), Some(20_000))
    );
    d.set_download_limit(None);
    assert_eq!(d.download_limit(), None);
}

#[tokio::test]
async fn lagging_consumers_are_told_how_many_events_they_missed() {
    let mut cfg = NapClientConfig::new("me").password("x");
    cfg.event_buffer = 4;
    let (client, mut events, mut fake, _) = connect(cfg).await;
    for n in 0..20 {
        fake.send(ServerMsg::Notice(t(&format!("notice {n}"))))
            .await;
    }
    fake.quiet(150).await;
    let dropped = events.dropped();
    assert!(dropped > 0);
    while events.try_recv().is_some() {}

    // the next event that fits is preceded by the count
    fake.send(ServerMsg::Notice(t("after"))).await;
    let n = event(&mut events, |e| match e {
        NapEvent::Lagged(n) => Some(n),
        _ => None,
    })
    .await;
    assert_eq!(n, dropped);
    let next = event(&mut events, Some).await;
    assert!(
        matches!(&next, NapEvent::Notice(x) if *x == t("after")),
        "{next:?}"
    );
    drop(client);
}

fn shared(path: &str, size: u64) -> NapShareFile {
    NapShareFile {
        path: t(path),
        md5: t(MD5),
        size,
        audio: AudioInfo {
            bitrate: 128,
            freq: 44100,
            duration: 200,
        },
    }
}

#[tokio::test]
async fn a_browse_stream_delivers_files_as_they_arrive() {
    let (client, _events, mut fake, _) = connect(NapClientConfig::new("bob").password("x")).await;
    let mut s = client.browse_stream("Alice").expect("stream");
    assert_eq!(
        fake.recv().await,
        ClientMsg::Browse {
            nick: t("Alice"),
            max: None,
        }
    );
    fake.send(ServerMsg::BrowseEntry {
        nick: t("alice"),
        file: shared("C:\\a\\1.mp3", 5),
    })
    .await;
    // the first file is there before the list has ended
    let first = tokio::time::timeout(LIMIT, s.recv())
        .await
        .expect("first")
        .expect("file");
    assert_eq!(first.path, t("C:\\a\\1.mp3"));
    assert!(s.summary().is_none());

    fake.send(ServerMsg::BrowseEntry {
        nick: t("alice"),
        file: shared("C:\\a\\2.mp3", 6),
    })
    .await;
    fake.send(ServerMsg::BrowseEnd {
        nick: t("alice"),
        ip: Some(Ipv4Addr::new(10, 0, 0, 9)),
    })
    .await;
    let second = tokio::time::timeout(LIMIT, s.recv())
        .await
        .expect("second")
        .expect("file");
    assert_eq!(second.size, 6);
    assert!(
        tokio::time::timeout(LIMIT, s.recv())
            .await
            .expect("end")
            .is_none()
    );
    let sum = s.summary().expect("summary");
    assert_eq!(
        (sum.files, sum.ip, sum.online),
        (2, Some(Ipv4Addr::new(10, 0, 0, 9)), true)
    );

    // the whole listing in one go, like `browse`
    let s2 = client.browse_stream("alice").expect("stream");
    let _ = fake.recv().await;
    fake.send(ServerMsg::UserOffline(t("alice"))).await;
    fake.send(ServerMsg::BrowseEnd {
        nick: t("alice"),
        ip: None,
    })
    .await;
    let b = tokio::time::timeout(LIMIT, s2.collect_all())
        .await
        .expect("ends")
        .expect("listing");
    assert!(b.files.is_empty() && !b.online);
}

#[tokio::test]
async fn a_browse_stream_is_capped_and_ends_without_summary_when_the_session_does() {
    let mut cfg = NapClientConfig::new("bob").password("x");
    cfg.max_browse_entries = 2;
    let (client, _events, mut fake, _) = connect(cfg).await;
    let mut s = client.browse_stream("alice").expect("stream");
    let _ = fake.recv().await;
    for n in 0..5 {
        fake.send(ServerMsg::BrowseEntry {
            nick: t("alice"),
            file: shared(&format!("C:\\a\\{n}.mp3"), 1),
        })
        .await;
    }
    fake.quiet(100).await;
    client.shutdown().await;
    let mut n = 0;
    while tokio::time::timeout(LIMIT, s.recv())
        .await
        .expect("ends")
        .is_some()
    {
        n += 1;
    }
    assert_eq!(n, 2);
    assert!(s.summary().is_none());
}

#[tokio::test]
async fn a_direct_browse_stream_delivers_the_list() {
    let shares = Shares::new(&[
        ("one.mp3", &content(4000, b"1")),
        ("two.mp3", &content(6000, b"2")),
    ])
    .await;
    let mut bob = peer(
        NapClientConfig::new("bob").password("x").listen(lo()),
        Some(&shares),
    )
    .await;
    let mut alice = peer(NapClientConfig::new("alice").password("x"), None).await;
    let c = alice.client.clone();
    let task = tokio::spawn(async move { c.browse_direct_stream("bob").await });
    assert_eq!(alice.srv.recv().await, ClientMsg::DirectBrowse(t("bob")));
    bob.srv
        .send(ServerMsg::DirectBrowse {
            browser: t("alice"),
            connect: None,
        })
        .await;
    assert_eq!(
        bob.srv.recv().await,
        ClientMsg::DirectBrowseAccept(t("alice"))
    );
    alice
        .srv
        .send(ServerMsg::DirectBrowseAccepted {
            nick: t("bob"),
            ip: Ipv4Addr::LOCALHOST,
            port: bob.client.info().port,
        })
        .await;
    let s = tokio::time::timeout(LIMIT, task)
        .await
        .expect("setup")
        .expect("join")
        .expect("stream");
    let b = tokio::time::timeout(LIMIT, s.collect_all())
        .await
        .expect("ends")
        .expect("listing");
    assert_eq!(b.nick, t("bob"));
    assert_eq!(b.files.iter().map(|f| f.size).sum::<u64>(), 10_000);
    assert_eq!(b.files.len(), 2);
}
