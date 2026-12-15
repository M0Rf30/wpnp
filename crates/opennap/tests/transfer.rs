//! Direct transfers between two real clients whose fake server relays the signalling:
//! `203`/`607`/`608`/`204` for a GET, `500`/`501` and `SEND` for a firewalled uploader, and the
//! direct browse variants.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::assert_is_empty,
    clippy::match_wildcard_for_single_variants
)]

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use common::{Fake, LIMIT, Shares, connect, connect_with, content, event, lo, t};
use opennap::Error;
use opennap::client::{
    DataServer, NapClient, NapClientConfig, NapDownloadRequest, NapEvent, NapEvents,
    NapTransferEvent,
};
use opennap::proto::{ClientMsg, FileOffer, LinkSpeed, NickPath, ServerMsg};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wpnp_share::names::part_path;

const MD5: &str = "00000000000000000000000000000000";

struct Peer {
    client: NapClient,
    events: NapEvents,
    srv: Fake,
}

/// A peer that shares `shares` and (when `listen`) accepts data connections.
async fn peer(nick: &str, shares: Option<&Shares>, listen: bool) -> Peer {
    let mut cfg = NapClientConfig::new(nick).password("x");
    if listen {
        cfg = cfg.listen(lo());
    }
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

fn offer(nick: &str, port: u16, path: &opennap::proto::NapText) -> FileOffer {
    FileOffer {
        nick: t(nick),
        ip: Ipv4Addr::LOCALHOST,
        port,
        path: path.clone(),
        md5: t(MD5),
        speed: LinkSpeed::Dsl,
    }
}

fn np(nick: &str, path: &opennap::proto::NapText) -> NickPath {
    NickPath {
        nick: t(nick),
        path: path.clone(),
    }
}

fn up(nick: &str, path: &opennap::proto::NapText) -> ServerMsg {
    ServerMsg::UploadRequest {
        nick: t(nick),
        path: path.clone(),
        speed: None,
    }
}

#[tokio::test]
async fn get_download_between_two_clients() {
    // The data starts with digits: the size reply must not swallow them.
    let data = content(300_000, b"99999");
    let shares = Shares::new(&[("song.mp3", &data)]).await;
    let mut bob = peer("bob", Some(&shares), true).await;
    let mut alice = peer("alice", None, false).await;
    let path = Shares::wire("song.mp3");
    let dest = shares.scratch("got.mp3");

    let dl = alice
        .client
        .download(NapDownloadRequest::new("bob", path.clone(), &dest).size(data.len() as u64))
        .expect("download");
    assert_eq!(
        alice.srv.recv().await,
        ClientMsg::DownloadRequest(np("bob", &path))
    );

    // 203 → 607 to the uploader → 608 → 204 to the downloader.
    bob.srv.send(up("alice", &path)).await;
    assert_eq!(
        bob.srv.recv().await,
        ClientMsg::UploadAccept(np("alice", &path))
    );
    alice
        .srv
        .send(ServerMsg::DownloadAck(offer(
            "bob",
            bob.client.info().port,
            &path,
        )))
        .await;

    let out = tokio::time::timeout(LIMIT, dl.wait())
        .await
        .expect("finishes")
        .expect("download");
    assert_eq!(out.size, data.len() as u64);
    assert_eq!(out.resumed_from, 0);
    assert_eq!(std::fs::read(&dest).expect("file"), data);
    assert!(!part_path(&dest).exists(), "the part file is renamed");

    // The counters of 07 §9.5.
    assert_eq!(alice.srv.recv().await, ClientMsg::DownloadBegin);
    assert_eq!(alice.srv.recv().await, ClientMsg::DownloadEnd);
    assert_eq!(bob.srv.recv().await, ClientMsg::UploadBegin);
    assert_eq!(bob.srv.recv().await, ClientMsg::UploadEnd);

    event(&mut alice.events, |e| match e {
        NapEvent::Transfer(NapTransferEvent::DownloadDone { .. }) => Some(()),
        _ => None,
    })
    .await;
    let bytes = event(&mut bob.events, |e| match e {
        NapEvent::Transfer(NapTransferEvent::UploadDone { bytes, .. }) => Some(bytes),
        _ => None,
    })
    .await;
    assert_eq!(bytes, data.len() as u64);
}

#[tokio::test]
async fn unknown_size_download_reads_the_size_greedily() {
    let data = content(50_000, b"\xff\xfe binary head");
    let shares = Shares::new(&[("blob.mp3", &data)]).await;
    let bob = peer("bob", Some(&shares), true).await;
    let mut alice = peer("alice", None, false).await;
    let mut bob = bob;
    let path = Shares::wire("blob.mp3");
    let dest = shares.scratch("blob.mp3");
    let dl = alice
        .client
        .download(NapDownloadRequest::new("bob", path.clone(), &dest))
        .expect("download");
    let _ = alice.srv.recv().await;
    bob.srv.send(up("alice", &path)).await;
    let _ = bob.srv.recv().await;
    alice
        .srv
        .send(ServerMsg::DownloadAck(offer(
            "bob",
            bob.client.info().port,
            &path,
        )))
        .await;
    let out = tokio::time::timeout(LIMIT, dl.wait())
        .await
        .expect("finishes")
        .expect("download");
    assert_eq!(out.size, data.len() as u64);
    assert_eq!(std::fs::read(&dest).expect("file"), data);
}

#[tokio::test]
async fn push_download_from_a_firewalled_uploader_resumes_a_partial_file() {
    let data = content(400_000, b"12345");
    let shares = Shares::new(&[("pushed.mp3", &data)]).await;
    let mut bob = peer("bob", Some(&shares), false).await; // firewalled uploader
    let mut alice = peer("alice", None, true).await;
    assert_eq!(bob.client.info().port, 0);
    let path = Shares::wire("pushed.mp3");
    let dest = shares.scratch("pushed.mp3");
    std::fs::write(part_path(&dest), &data[..150_000]).expect("partial file");

    let dl = alice
        .client
        .download(NapDownloadRequest::new("bob", path.clone(), &dest).size(data.len() as u64))
        .expect("download");
    assert_eq!(
        alice.srv.recv().await,
        ClientMsg::DownloadRequest(np("bob", &path))
    );
    bob.srv.send(up("alice", &path)).await;
    assert_eq!(
        bob.srv.recv().await,
        ClientMsg::UploadAccept(np("alice", &path))
    );

    // The server tells the downloader the uploader cannot accept (port 0); the downloader asks
    // for a push (500), and the server tells the uploader where to connect (501).
    alice
        .srv
        .send(ServerMsg::DownloadAck(offer("bob", 0, &path)))
        .await;
    assert_eq!(
        alice.srv.recv().await,
        ClientMsg::PushRequest(np("bob", &path))
    );
    bob.srv
        .send(ServerMsg::Push(offer(
            "alice",
            alice.client.info().port,
            &path,
        )))
        .await;

    let out = tokio::time::timeout(LIMIT, dl.wait())
        .await
        .expect("finishes")
        .expect("download");
    assert_eq!(out.resumed_from, 150_000);
    assert_eq!(out.size, data.len() as u64);
    assert_eq!(std::fs::read(&dest).expect("file"), data);
    assert_eq!(alice.srv.recv().await, ClientMsg::DownloadBegin);
    assert_eq!(alice.srv.recv().await, ClientMsg::DownloadEnd);
    assert_eq!(bob.srv.recv().await, ClientMsg::UploadBegin);
    assert_eq!(bob.srv.recv().await, ClientMsg::UploadEnd);
}

#[tokio::test]
async fn a_partial_file_that_does_not_match_the_uploaders_data_is_removed() {
    let data = content(400_000, b"12345");
    let shares = Shares::new(&[("pushed.mp3", &data)]).await;
    let mut bob = peer("bob", Some(&shares), false).await;
    let mut alice = peer("alice", None, true).await;
    let path = Shares::wire("pushed.mp3");
    let dest = shares.scratch("pushed.mp3");
    // the part file came from another version of the file: the 4096 bytes before its end are not
    // the ones the uploader sends again (07 §9.4)
    std::fs::write(part_path(&dest), vec![0xAA; 150_000]).expect("partial file");

    let dl = alice
        .client
        .download(NapDownloadRequest::new("bob", path.clone(), &dest).size(data.len() as u64))
        .expect("download");
    assert_eq!(
        alice.srv.recv().await,
        ClientMsg::DownloadRequest(np("bob", &path))
    );
    bob.srv.send(up("alice", &path)).await;
    assert_eq!(
        bob.srv.recv().await,
        ClientMsg::UploadAccept(np("alice", &path))
    );
    alice
        .srv
        .send(ServerMsg::DownloadAck(offer("bob", 0, &path)))
        .await;
    assert_eq!(
        alice.srv.recv().await,
        ClientMsg::PushRequest(np("bob", &path))
    );
    bob.srv
        .send(ServerMsg::Push(offer(
            "alice",
            alice.client.info().port,
            &path,
        )))
        .await;

    let err = tokio::time::timeout(LIMIT, dl.wait())
        .await
        .expect("finishes")
        .expect_err("the data does not continue the part file");
    assert!(err.to_string().contains("differs"), "{err}");
    assert!(!part_path(&dest).exists(), "the part file was kept");
    let mut bad = part_path(&dest).into_os_string();
    bad.push(".bad");
    assert!(
        std::path::Path::new(&bad).exists(),
        "the part file was lost"
    );
    assert!(!dest.exists());
}

#[tokio::test]
async fn upload_requests_are_refused_or_limited() {
    let shares = Shares::new(&[
        ("a.mp3", &content(1000, b"a")),
        ("b.mp3", &content(2000, b"b")),
    ])
    .await;
    let mut cfg = NapClientConfig::new("bob")
        .password("x")
        .listen(lo())
        .share(shares.index.clone());
    cfg.max_uploads_per_user = 1;
    let (_client, mut events, mut srv, _) = connect(cfg).await;
    for _ in 0..2 {
        assert!(matches!(srv.recv().await, ClientMsg::ShareAdd(_)));
    }

    let missing = t("C:\\music\\missing.mp3");
    srv.send(up("alice", &missing)).await;
    assert_eq!(
        srv.recv().await,
        ClientMsg::AcceptFailed(np("alice", &missing))
    );
    let reason = event(&mut events, |e| match e {
        NapEvent::Transfer(NapTransferEvent::UploadRefused { reason, .. }) => Some(reason),
        _ => None,
    })
    .await;
    assert!(!reason.is_empty());

    let a = Shares::wire("a.mp3");
    let b = Shares::wire("b.mp3");
    srv.send(up("alice", &a)).await;
    assert_eq!(srv.recv().await, ClientMsg::UploadAccept(np("alice", &a)));
    srv.send(up("alice", &b)).await;
    assert_eq!(
        srv.recv().await,
        ClientMsg::LimitReached {
            nick: t("alice"),
            path: b,
            limit: 1,
        }
    );
    // Another user is not affected.
    srv.send(up("carol", &a)).await;
    assert_eq!(srv.recv().await, ClientMsg::UploadAccept(np("carol", &a)));
}

#[tokio::test]
async fn upload_limits_change_while_the_client_runs() {
    let shares = Shares::new(&[
        ("a.mp3", &content(1000, b"a")),
        ("b.mp3", &content(2000, b"b")),
    ])
    .await;
    let mut cfg = NapClientConfig::new("bob")
        .password("x")
        .listen(lo())
        .share(shares.index.clone());
    cfg.max_uploads_per_user = 1;
    let (client, _events, mut srv, _) = connect(cfg).await;
    for _ in 0..2 {
        assert!(matches!(srv.recv().await, ClientMsg::ShareAdd(_)));
    }
    let data = client.data_server();
    assert_eq!((data.max_uploads(), data.max_uploads_per_user()), (4, 1));

    let a = Shares::wire("a.mp3");
    let b = Shares::wire("b.mp3");
    srv.send(up("alice", &a)).await;
    assert_eq!(srv.recv().await, ClientMsg::UploadAccept(np("alice", &a)));
    srv.send(up("alice", &b)).await;
    assert!(matches!(
        srv.recv().await,
        ClientMsg::LimitReached { limit: 1, .. }
    ));

    // A higher per-user limit admits the second one; the first keeps its reservation.
    data.set_max_uploads_per_user(2);
    assert_eq!(data.max_uploads_per_user(), 2);
    srv.send(up("alice", &b)).await;
    assert_eq!(srv.recv().await, ClientMsg::UploadAccept(np("alice", &b)));

    // Fewer slots than are in use: nothing is cut, the next request finds no slot.
    data.set_max_uploads(1);
    assert_eq!(data.uploads().len(), 2);
    srv.send(up("carol", &a)).await;
    assert_eq!(srv.recv().await, ClientMsg::AcceptFailed(np("carol", &a)));
}

async fn raw_connect(port: u16) -> TcpStream {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("connect");
    let mut one = [0u8; 1];
    tokio::time::timeout(LIMIT, s.read_exact(&mut one))
        .await
        .expect("greeting")
        .expect("read");
    assert_eq!(one, *b"1", "the data port greets with 1");
    s
}

async fn read_reply(s: &mut TcpStream) -> Vec<u8> {
    let mut reply = Vec::new();
    tokio::time::timeout(LIMIT, s.read_to_end(&mut reply))
        .await
        .expect("closes")
        .expect("read");
    reply
}

#[tokio::test]
async fn data_port_closes_silently_without_a_reservation_or_browse_grant() {
    let shares = Shares::new(&[("song.mp3", &content(5000, b"s"))]).await;
    let mut bob = peer("bob", Some(&shares), true).await;
    let port = bob.client.info().port;

    // no 607/608 happened for this downloader: nothing is answered (07 §18 Q3)
    let mut s = raw_connect(port).await;
    s.write_all(b"GETalice \"C:\\music\\song.mp3\" 0")
        .await
        .expect("write");
    assert_eq!(read_reply(&mut s).await, b"");

    // GETLIST needs an accepted direct browse (641) as well
    let mut s = raw_connect(port).await;
    s.write_all(b"GETLIST").await.expect("write");
    assert_eq!(read_reply(&mut s).await, b"");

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
    let mut s = raw_connect(port).await;
    s.write_all(b"GETLIST").await.expect("write");
    let reply = read_reply(&mut s).await;
    let text = String::from_utf8_lossy(&reply).into_owned();
    assert!(text.starts_with("bob\n"), "{text:?}");
    assert!(text.contains("\"C:\\music\\song.mp3\" "), "{text:?}");
    assert!(text.ends_with("\n\n"), "{text:?}");

    // the grant was for one list only
    let mut s = raw_connect(port).await;
    s.write_all(b"GETLIST").await.expect("write");
    assert_eq!(read_reply(&mut s).await, b"");
}

#[tokio::test]
async fn upload_announces_the_total_and_refuses_an_offset_at_the_end() {
    let data = content(20_000, b"7");
    let shares = Shares::new(&[("whole.mp3", &data)]).await;
    let mut bob = peer("bob", Some(&shares), true).await;
    let port = bob.client.info().port;
    let path = Shares::wire("whole.mp3");
    let line = |nick: &str, offset: u64| {
        let mut l = format!("GET{nick} \"").into_bytes();
        l.extend_from_slice(path.as_bytes());
        l.extend_from_slice(format!("\" {offset}").as_bytes());
        l
    };

    // resume in the middle: the TOTAL is announced, the data starts at the offset
    bob.srv.send(up("alice", &path)).await;
    assert_eq!(
        bob.srv.recv().await,
        ClientMsg::UploadAccept(np("alice", &path))
    );
    let mut s = raw_connect(port).await;
    s.write_all(&line("alice", 15_000)).await.expect("write");
    let reply = read_reply(&mut s).await;
    assert_eq!(&reply[..5], b"20000");
    assert_eq!(&reply[5..], &data[15_000..]);

    // offset == size: refused, as WinMX does
    bob.srv.send(up("alice", &path)).await;
    let _ = bob.srv.recv().await;
    let mut s = raw_connect(port).await;
    s.write_all(&line("alice", 20_000)).await.expect("write");
    assert_eq!(read_reply(&mut s).await, b"INVALID REQUEST");

    // a downloader whose nick is LIST is told from GETLIST by the space after the nick
    bob.srv.send(up("LIST", &path)).await;
    let _ = bob.srv.recv().await;
    let mut s = raw_connect(port).await;
    s.write_all(&line("LIST", 0)).await.expect("write");
    let reply = read_reply(&mut s).await;
    assert_eq!(&reply[..5], b"20000");
    assert_eq!(&reply[5..], &data[..]);
}

#[tokio::test]
async fn direct_browse_of_a_listening_user_uses_getlist() {
    let shares = Shares::new(&[
        ("one.mp3", &content(4000, b"1")),
        ("two.mp3", &content(6000, b"2")),
    ])
    .await;
    let mut bob = peer("bob", Some(&shares), true).await;
    let mut alice = peer("alice", None, false).await;

    let c = alice.client.clone();
    let task = tokio::spawn(async move { c.browse_direct("bob").await });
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
    let b = tokio::time::timeout(LIMIT, task)
        .await
        .expect("finishes")
        .expect("join")
        .expect("browse");
    assert_eq!(b.nick, t("bob"));
    let mut names: Vec<String> = b
        .files
        .iter()
        .map(|f| f.path.to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["C:\\music\\one.mp3", "C:\\music\\two.mp3"]);
    assert_eq!(b.files.iter().map(|f| f.size).sum::<u64>(), 10_000);
}

#[tokio::test]
async fn direct_browse_of_a_firewalled_user_is_pushed_with_sendlist() {
    let shares = Shares::new(&[("only.mp3", &content(3000, b"o"))]).await;
    let mut bob = peer("bob", Some(&shares), false).await; // firewalled
    let mut alice = peer("alice", None, true).await;

    let c = alice.client.clone();
    let task = tokio::spawn(async move { c.browse_direct("bob").await });
    assert_eq!(alice.srv.recv().await, ClientMsg::DirectBrowse(t("bob")));
    bob.srv
        .send(ServerMsg::DirectBrowse {
            browser: t("alice"),
            connect: Some((Ipv4Addr::LOCALHOST, alice.client.info().port)),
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
            port: 0,
        })
        .await;
    let b = tokio::time::timeout(LIMIT, task)
        .await
        .expect("finishes")
        .expect("join")
        .expect("browse");
    assert_eq!(b.files.len(), 1);
    assert_eq!(b.files[0].path, t("C:\\music\\only.mp3"));
}

#[tokio::test]
async fn refused_direct_browse_is_an_error() {
    let mut alice = peer("alice", None, false).await;
    let c = alice.client.clone();
    let task = tokio::spawn(async move { c.browse_direct("bob").await });
    let _ = alice.srv.recv().await;
    alice
        .srv
        .send(ServerMsg::DirectBrowseError {
            nick: t("bob"),
            text: t("bob does not allow it"),
        })
        .await;
    let err = task.await.expect("join").expect_err("refused");
    assert!(matches!(err, Error::Refused(_)), "{err:?}");
}

// ---------------------------------------------------------------------------------------------
// failures
// ---------------------------------------------------------------------------------------------

async fn request(
    alice: &mut Peer,
    path: &opennap::proto::NapText,
    dest: std::path::PathBuf,
) -> opennap::client::Download {
    let dl = alice
        .client
        .download(NapDownloadRequest::new("bob", path.clone(), dest))
        .expect("download");
    assert_eq!(
        alice.srv.recv().await,
        ClientMsg::DownloadRequest(np("bob", path))
    );
    dl
}

#[tokio::test]
async fn download_failures_are_reported() {
    let shares = Shares::new(&[("x.mp3", &content(100, b"x"))]).await;
    let path = Shares::wire("x.mp3");

    // 206: the file is not available.
    let mut alice = peer("alice", None, false).await;
    let dl = request(&mut alice, &path, shares.scratch("1")).await;
    alice
        .srv
        .send(ServerMsg::DownloadError(np("bob", &path)))
        .await;
    let err = dl.wait().await.expect_err("unavailable");
    assert!(matches!(err, Error::Refused(_)), "{err:?}");
    event(&mut alice.events, |e| match e {
        NapEvent::Transfer(NapTransferEvent::DownloadFailed { .. }) => Some(()),
        _ => None,
    })
    .await;

    // 620: the uploader's queue limit.
    let dl = request(&mut alice, &path, shares.scratch("2")).await;
    alice
        .srv
        .send(ServerMsg::LimitNotice {
            nick: t("bob"),
            path: path.clone(),
            size: 100,
            limit: 3,
        })
        .await;
    assert!(dl.wait().await.is_err());

    // Both sides firewalled.
    let dl = request(&mut alice, &path, shares.scratch("3")).await;
    alice
        .srv
        .send(ServerMsg::DownloadAck(offer("bob", 0, &path)))
        .await;
    let err = dl.wait().await.expect_err("both firewalled");
    assert!(matches!(err, Error::Transfer(_)), "{err:?}");

    // Cancelled before the server answered.
    let dl = request(&mut alice, &path, shares.scratch("4")).await;
    dl.cancel();
    assert!(
        tokio::time::timeout(LIMIT, dl.wait())
            .await
            .expect("ends")
            .is_err()
    );

    // The uploader never accepted (no 608): its data port answers INVALID REQUEST.
    let bob = peer("bob", Some(&shares), true).await;
    let dl = request(&mut alice, &path, shares.scratch("5")).await;
    alice
        .srv
        .send(ServerMsg::DownloadAck(offer(
            "bob",
            bob.client.info().port,
            &path,
        )))
        .await;
    assert!(
        tokio::time::timeout(LIMIT, dl.wait())
            .await
            .expect("ends")
            .is_err()
    );
}

#[tokio::test]
async fn download_without_a_server_answer_times_out() {
    let mut cfg = NapClientConfig::new("alice").password("x");
    cfg.offer_timeout = Duration::from_millis(300);
    let (client, _events, mut srv, _) = connect(cfg).await;
    let dl = client
        .download(NapDownloadRequest::new(
            "bob",
            "C:\\x.mp3",
            std::env::temp_dir().join("opennap-never"),
        ))
        .expect("download");
    let _ = srv.recv().await;
    let err = tokio::time::timeout(LIMIT, dl.wait())
        .await
        .expect("ends")
        .expect_err("timeout");
    assert!(matches!(err, Error::Transfer(_)), "{err:?}");
}

#[tokio::test]
async fn an_upload_survives_its_session_and_finishes_through_the_next_one() {
    // far more than the socket buffers hold, so the upload is still running when the session ends
    let data = content(16 << 20, b"ID3 survive");
    let shares = Shares::new(&[("big.mp3", &data)]).await;
    let mut cfg = NapClientConfig::new("bob").password("x").listen(lo());
    cfg.data_idle_timeout = Duration::from_secs(20);
    let cfg = cfg.share(shares.index.clone());
    let server = DataServer::bind(cfg.clone()).await.expect("data server");
    let port = server.port();
    assert_ne!(port, 0);

    let (c1, _ev1, mut srv1, login) = connect_with(cfg.clone(), &server).await;
    assert_eq!(login.port, port);
    assert!(matches!(srv1.recv().await, ClientMsg::ShareAdd(_)));
    let path = Shares::wire("big.mp3");
    srv1.send(up("alice", &path)).await;
    assert_eq!(
        srv1.recv().await,
        ClientMsg::UploadAccept(np("alice", &path))
    );

    // the downloader reads the size and the first bytes, then stalls
    let mut s = raw_connect(port).await;
    let mut line = b"GETalice \"".to_vec();
    line.extend_from_slice(path.as_bytes());
    line.extend_from_slice(b"\" 0");
    s.write_all(&line).await.expect("write");
    let size = data.len().to_string();
    let mut got = vec![0u8; size.len() + 65_536];
    tokio::time::timeout(LIMIT, s.read_exact(&mut got))
        .await
        .expect("first bytes")
        .expect("read");
    assert_eq!(&got[..size.len()], size.as_bytes());

    // the first session goes away mid-transfer
    c1.shutdown().await;
    assert!(c1.is_closed());
    assert!(!server.is_closed());

    // a new session adopts the data side
    let (c2, mut ev2, mut srv2, login2) = connect_with(cfg, &server).await;
    assert_eq!(login2.port, port);
    assert!(matches!(srv2.recv().await, ClientMsg::ShareAdd(_)));
    tokio::time::timeout(LIMIT, s.read_to_end(&mut got))
        .await
        .expect("the upload goes on")
        .expect("read");
    assert_eq!(&got[size.len()..], &data[..], "byte-identical");
    // the transfer started on the old session reports to the current one
    let bytes = event(&mut ev2, |e| match e {
        NapEvent::Transfer(NapTransferEvent::UploadDone { bytes, .. }) => Some(bytes),
        _ => None,
    })
    .await;
    assert_eq!(bytes, data.len() as u64);

    // and the listener serves new uploads for the new session
    srv2.send(up("alice", &path)).await;
    assert_eq!(
        srv2.recv().await,
        ClientMsg::UploadAccept(np("alice", &path))
    );
    let mut s = raw_connect(port).await;
    s.write_all(&line).await.expect("write");
    let mut again = Vec::new();
    tokio::time::timeout(LIMIT, s.read_to_end(&mut again))
        .await
        .expect("second upload")
        .expect("read");
    assert_eq!(&again[size.len()..], &data[..]);

    c2.shutdown().await;
    assert!(
        !server.is_closed(),
        "a shared data side outlives its sessions"
    );
    server.shutdown();
    assert!(server.is_closed());
}

#[tokio::test]
async fn a_one_shot_client_takes_its_data_port_down_with_it() {
    let shares = Shares::new(&[("song.mp3", &content(1000, b"x"))]).await;
    let bob = peer("bob", Some(&shares), true).await;
    let port = bob.client.info().port;
    assert!(
        TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok()
    );
    bob.client.shutdown().await;
    assert!(bob.client.data_server().is_closed());
    let mut refused = false;
    for _ in 0..50 {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_err()
        {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(refused, "the listener is still open");
}

#[tokio::test]
async fn a_part_file_that_is_already_complete_finishes_without_a_request() {
    let data = content(5000, b"done");
    let shares = Shares::new(&[("whole.mp3", &data)]).await;
    let mut alice = peer("alice", None, false).await;
    let path = Shares::wire("whole.mp3");
    let dest = shares.scratch("whole.mp3");
    std::fs::write(part_path(&dest), &data).expect("part file");
    let dl = alice
        .client
        .download(NapDownloadRequest::new("bob", path.clone(), &dest).size(data.len() as u64))
        .expect("download");
    assert_eq!(
        alice.srv.recv().await,
        ClientMsg::DownloadRequest(np("bob", &path))
    );
    // nobody listens at that port: the uploader would only answer INVALID REQUEST anyway
    alice
        .srv
        .send(ServerMsg::DownloadAck(offer("bob", 9, &path)))
        .await;
    let out = tokio::time::timeout(LIMIT, dl.wait())
        .await
        .expect("finishes")
        .expect("download");
    assert_eq!(out.size, data.len() as u64);
    assert_eq!(out.resumed_from, data.len() as u64);
    assert_eq!(std::fs::read(&dest).expect("file"), data);
    assert!(!part_path(&dest).exists());
}

#[tokio::test]
async fn addresses_that_cannot_be_peers_are_not_dialled() {
    let shares = Shares::new(&[("x.mp3", &content(100, b"x"))]).await;
    let path = Shares::wire("x.mp3");
    let mut alice = peer("alice", None, false).await;
    for (n, ip) in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(224, 0, 0, 1),
    ]
    .into_iter()
    .enumerate()
    {
        let dl = request(&mut alice, &path, shares.scratch(&format!("n{n}"))).await;
        let mut o = offer("bob", 6699, &path);
        o.ip = ip;
        alice.srv.send(ServerMsg::DownloadAck(o)).await;
        let err = tokio::time::timeout(LIMIT, dl.wait())
            .await
            .expect("ends")
            .expect_err("not dialled");
        assert!(matches!(err, Error::Io(_)), "{ip}: {err:?}");
        assert_eq!(alice.srv.recv().await, ClientMsg::CantConnect(t("bob")));
    }
}

#[tokio::test]
async fn inbound_data_connections_are_capped() {
    let mut cfg = NapClientConfig::new("bob").password("x").listen(lo());
    cfg.max_data_connections = 2;
    let server = DataServer::bind(cfg).await.expect("data server");
    let port = server.port();
    let a = raw_connect(port).await;
    let b = raw_connect(port).await;
    // the third is closed without the greeting
    let mut c = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("connect");
    let mut one = [0u8; 1];
    let n = tokio::time::timeout(LIMIT, c.read(&mut one))
        .await
        .expect("closed")
        .unwrap_or(0);
    assert_eq!(n, 0);
    // a slot frees up when a connection ends
    drop(a);
    let mut greeted = false;
    for _ in 0..100 {
        let mut d = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect");
        if tokio::time::timeout(LIMIT, d.read(&mut one))
            .await
            .expect("answer")
            .unwrap_or(0)
            == 1
        {
            greeted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(greeted, "the freed slot was never offered again");
    drop(b);
}

#[tokio::test]
async fn a_refusal_notice_ends_the_waiting_download_at_once() {
    let shares = Shares::new(&[("x.mp3", &content(100, b"x"))]).await;
    let path = Shares::wire("x.mp3");
    let mut alice = peer("alice", None, false).await;
    for (n, text) in [
        "Both you and bob are firewalled; you cannot browse or download from them.",
        "permission denied: you are a leech",
        "bob is ignoring you",
        "User is not currently online.",
    ]
    .into_iter()
    .enumerate()
    {
        let dl = request(&mut alice, &path, shares.scratch(&format!("r{n}"))).await;
        alice.srv.send(ServerMsg::Notice(t(text))).await;
        let err = tokio::time::timeout(LIMIT, dl.wait())
            .await
            .expect("fails at once")
            .expect_err("refused");
        assert!(
            matches!(&err, Error::Refused(r) if *r == t(text)),
            "{err:?}"
        );
        event(&mut alice.events, |e| match e {
            NapEvent::Transfer(NapTransferEvent::DownloadFailed { reason, .. }) => Some(reason),
            _ => None,
        })
        .await;
    }

    // a refusal that names someone else's download leaves this one alone
    let dl = request(&mut alice, &path, shares.scratch("other")).await;
    alice
        .srv
        .send(ServerMsg::Notice(t("carol is ignoring you")))
        .await;
    alice
        .srv
        .send(ServerMsg::DownloadError(np("bob", &path)))
        .await;
    let err = dl.wait().await.expect_err("206");
    assert!(
        matches!(&err, Error::Refused(r) if *r == t("the file is not available")),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_refused_push_request_ends_the_wait_for_the_push() {
    let shares = Shares::new(&[("x.mp3", &content(100, b"x"))]).await;
    let path = Shares::wire("x.mp3");
    let mut alice = peer("alice", None, true).await;
    let dl = request(&mut alice, &path, shares.scratch("p")).await;
    alice
        .srv
        .send(ServerMsg::DownloadAck(offer("bob", 0, &path)))
        .await;
    assert_eq!(
        alice.srv.recv().await,
        ClientMsg::PushRequest(np("bob", &path))
    );
    alice
        .srv
        .send(ServerMsg::Notice(t("bob is not firewalled")))
        .await;
    let err = tokio::time::timeout(LIMIT, dl.wait())
        .await
        .expect("fails at once")
        .expect_err("refused");
    assert!(matches!(err, Error::Refused(_)), "{err:?}");
}

#[tokio::test]
async fn both_sides_firewalled_fails_when_the_204_arrives() {
    let shares = Shares::new(&[("x.mp3", &content(100, b"x"))]).await;
    let path = Shares::wire("x.mp3");
    let mut alice = peer("alice", None, false).await; // port 0
    let dl = request(&mut alice, &path, shares.scratch("f")).await;
    alice
        .srv
        .send(ServerMsg::DownloadAck(offer("bob", 0, &path)))
        .await;
    let err = tokio::time::timeout(LIMIT, dl.wait())
        .await
        .expect("fails at once")
        .expect_err("both firewalled");
    assert!(
        matches!(&err, Error::Transfer(m) if m.contains("firewalled")),
        "{err:?}"
    );
}
