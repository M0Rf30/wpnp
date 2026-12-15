//! Signals of the primary are matched to a download by the node they come from, a pushed `SEND`
//! by the address it comes from, and an interrupted download reports its real progress.

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wpnp_net::listener::Incoming;
use wpnp_proto::session::FromPrimary;
use wpnp_proto::transfer::{QueuePosition, StartTransfer, TransferFailure};
use wpnp_proto::types::{FileHash, PeerId, RawString, UserName};
use wpnp_share::share::ShareIndex;
use wpnp_transfer::event::{DownloadEvent, TransferEvent};
use wpnp_transfer::{DownloadError, DownloadRequest, TransferManager};

mod common;
use common::{FakeSignal, TempDir, fast_config, name, pattern, raw};

const SIZE: u32 = 10_000;

fn node(ip: [u8; 4], port: u16) -> PeerId {
    PeerId::new(SocketAddrV4::new(Ipv4Addr::from(ip), port))
}

/// The node the requests go to.
fn asked() -> PeerId {
    node([203, 0, 113, 5], 6257)
}

/// Another node, as an attacker would be.
fn other() -> PeerId {
    node([198, 51, 100, 9], 6257)
}

struct Setup {
    mgr: TransferManager,
    events: wpnp_transfer::TransferEvents,
    out: TempDir,
    user: UserName,
    path: RawString,
}

fn setup(listen: u16, tune: impl FnOnce(&mut wpnp_transfer::manager::TransferConfig)) -> Setup {
    let (sig, _rx) = FakeSignal::new();
    let mut cfg = fast_config(listen);
    cfg.download.request_timeout = Duration::from_millis(400);
    cfg.download.push_timeout = Duration::from_millis(400);
    cfg.download.idle_timeout = Duration::from_millis(300);
    tune(&mut cfg);
    let (mgr, events) = TransferManager::new(cfg, sig, name("bob_2"), ShareIndex::from_files([]));
    Setup {
        mgr,
        events,
        out: TempDir::new("origin"),
        user: name("alice_1"),
        path: raw("Music\\x"),
    }
}

impl Setup {
    fn request(&self) -> DownloadRequest {
        DownloadRequest::new(
            asked(),
            self.user.clone(),
            self.path.clone(),
            FileHash {
                digest: [1; 16],
                size: SIZE,
            },
            self.out.join("x"),
        )
    }

    fn feed(&self, msg: &FromPrimary) {
        self.mgr.handle_frame(&msg.to_frame().unwrap()).unwrap();
    }

    fn failure(&self, from: PeerId, text: &str) -> FromPrimary {
        FromPrimary::TransferFailure(TransferFailure {
            node: from,
            user: self.user.clone(),
            path: self.path.clone(),
            status: raw(text),
        })
    }

    fn start(&self, from: PeerId, ip: Ipv4Addr, port: u16) -> FromPrimary {
        FromPrimary::StartDownload(StartTransfer {
            local: name("bob_2"),
            node: from,
            user: self.user.clone(),
            path: self.path.clone(),
            ip,
            port,
        })
    }
}

#[tokio::test]
async fn a_failure_or_queue_notice_from_another_node_is_ignored() {
    let mut s = setup(0, |_| {});
    let h = s.mgr.download(s.request()).unwrap();
    s.feed(&s.failure(other(), "forged"));
    s.feed(&FromPrimary::QueuePosition(QueuePosition {
        node: other(),
        user: s.user.clone(),
        path: s.path.clone(),
        position: 3,
    }));
    // The same notices from the node that was asked count; the forged ones did not end it.
    s.feed(&s.failure(asked(), "real"));
    assert_eq!(
        h.wait().await.unwrap_err(),
        DownloadError::Refused(raw("real"))
    );
    while let Some(ev) = s.events.try_recv() {
        assert!(
            !matches!(
                ev,
                TransferEvent::Download {
                    event: DownloadEvent::Queued { .. },
                    ..
                }
            ),
            "a queue position of another node was shown"
        );
    }
}

#[tokio::test]
async fn a_start_from_another_node_is_not_connected_to() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let s = setup(0, |_| {});
    let h = s.mgr.download(s.request()).unwrap();
    s.feed(&s.start(other(), Ipv4Addr::LOCALHOST, port));
    assert_eq!(h.wait().await.unwrap_err(), DownloadError::NoAnswer);
    let accepted = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
    assert!(
        accepted.is_err(),
        "the download connected to a forged start"
    );
}

#[tokio::test]
async fn the_check_can_be_turned_off() {
    let s = setup(0, |c| c.download.check_origin = false);
    let h = s.mgr.download(s.request()).unwrap();
    s.feed(&s.failure(other(), "relayed"));
    assert_eq!(
        h.wait().await.unwrap_err(),
        DownloadError::Refused(raw("relayed"))
    );
}

/// The `SEND` line of an uploader that has `size` bytes, on a stream that also lets us read the
/// downloader's answer.
async fn push_stream(s: &Setup, size: u32) -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
    let (mut uploader, downloader) = tokio::io::duplex(1024);
    let line = format!(
        "alice_1 \"{}\" {size}",
        String::from_utf8_lossy(s.path.as_bytes())
    );
    uploader.write_all(line.as_bytes()).await.unwrap();
    (uploader, downloader)
}

#[tokio::test]
async fn a_push_is_accepted_only_from_the_uploaders_address() {
    for (from, accepted) in [
        (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), false),
        (IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)), true),
        // The IP of the primary that was asked: an uploader on its LAN or behind its NAT.
        (IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), true),
    ] {
        let s = setup(4242, |_| {});
        let h = s.mgr.download(s.request()).unwrap();
        // The primary names the uploader but reports no port: the downloader asks for a push.
        s.feed(&s.start(asked(), Ipv4Addr::new(203, 0, 113, 77), 0));
        tokio::time::sleep(Duration::from_millis(50)).await;

        let (mut up, down) = push_stream(&s, SIZE).await;
        let rest = s
            .mgr
            .handle_incoming_from(
                Incoming::Send {
                    stream: down,
                    consumed: "SEND".into(),
                },
                Some(from),
            )
            .await;
        assert!(rest.is_none());
        let err = h.wait().await.unwrap_err();
        let mut answer = Vec::new();
        let _ = tokio::time::timeout(Duration::from_millis(100), up.read_to_end(&mut answer)).await;
        if accepted {
            // The downloader answered the push with its offset (`0`) and went on to wait for
            // data that never comes.
            assert!(answer.starts_with(b"0"), "{answer:?}");
            assert!(matches!(err, DownloadError::Interrupted { .. }), "{err:?}");
        } else {
            assert!(answer.is_empty(), "{answer:?}");
            assert_eq!(err, DownloadError::PushTimeout);
        }
    }
}

#[tokio::test]
async fn the_push_check_has_its_own_switch() {
    // Signals stay checked; a push from any address is accepted.
    let s = setup(4242, |c| c.download.check_push_origin = false);
    let h = s.mgr.download(s.request()).unwrap();
    s.feed(&s.failure(other(), "forged"));
    s.feed(&s.start(asked(), Ipv4Addr::new(203, 0, 113, 77), 0));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (mut up, down) = push_stream(&s, SIZE).await;
    let rest = s
        .mgr
        .handle_incoming_from(
            Incoming::Send {
                stream: down,
                consumed: "SEND".into(),
            },
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))),
        )
        .await;
    assert!(rest.is_none());
    let err = h.wait().await.unwrap_err();
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_millis(100), up.read_to_end(&mut answer)).await;
    assert!(answer.starts_with(b"0"), "{answer:?}");
    assert!(matches!(err, DownloadError::Interrupted { .. }), "{err:?}");
}

#[tokio::test]
async fn a_timeout_reports_the_bytes_already_on_disk() {
    // An uploader that greets, reads the request and never sends the size.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.write_all(b"1").await.unwrap();
        let mut buf = [0u8; 256];
        let _ = sock.read(&mut buf).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
    });
    let s = setup(0, |_| {});
    std::fs::write(s.out.join("x.wpnp-part"), pattern(4000, 9)).unwrap();
    let h = s.mgr.download(s.request()).unwrap();
    s.feed(&s.start(asked(), Ipv4Addr::LOCALHOST, port));
    match h.wait().await.unwrap_err() {
        DownloadError::Interrupted {
            received,
            total,
            reason,
        } => {
            assert_eq!((received, total), (4000, u64::from(SIZE)));
            assert_eq!(reason.kind, std::io::ErrorKind::TimedOut);
        }
        other => panic!("{other:?}"),
    }
}
