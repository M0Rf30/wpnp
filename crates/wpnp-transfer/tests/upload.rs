//! The upload server driven directly: raw GET connections, refusals, path traversal, slots and
//! queue behaviour.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::UnboundedReceiver;
use wpnp_proto::frame::Frame;
use wpnp_proto::session::{FromPrimary, ToPrimary};
use wpnp_proto::transfer::direct::{INVALID_REQUEST, RangeRecord};
use wpnp_proto::transfer::{RefusalStatus, UploadCancelled, UploadRequest};
use wpnp_proto::types::{FileHash, LineType, MediaInfo, PeerId};
use wpnp_share::share::{ShareFile, ShareIndex};
use wpnp_transfer::event::{TransferEvent, UploadEvent};
use wpnp_transfer::{Admission, TransferConfig, TransferManager, UploadConfig};

mod common;
use common::{FakeSignal, TempDir, drain, name, pattern, raw, share_of, wait_event};

struct Solo {
    mgr: TransferManager,
    rx: UnboundedReceiver<Frame>,
    events: wpnp_transfer::TransferEvents,
    port: u16,
    signal: std::sync::Arc<FakeSignal>,
}

impl Solo {
    async fn new(share: ShareIndex, upload: UploadConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (signal, rx) = FakeSignal::new();
        let mut config = TransferConfig::default();
        config.port = port;
        config.upload = upload;
        let (mgr, events) = TransferManager::new(config, signal.clone(), name("alice_1"), share);
        let (other, _r) = tokio::sync::mpsc::channel(8);
        mgr.serve(listener, other);
        Self {
            mgr,
            rx,
            events,
            port,
            signal,
        }
    }

    /// Without a listener, for tests that run on paused time.
    fn bare(share: ShareIndex, upload: UploadConfig) -> Self {
        let (signal, rx) = FakeSignal::new();
        let mut config = TransferConfig::default();
        config.port = 0;
        config.upload = upload;
        let (mgr, events) = TransferManager::new(config, signal.clone(), name("alice_1"), share);
        Self {
            mgr,
            rx,
            events,
            port: 0,
            signal,
        }
    }

    fn request(&self, user: &str, path: &str, queue: bool) {
        self.request_raw(user, path.as_bytes(), queue);
    }

    fn request_raw(&self, user: &str, path: &[u8], queue: bool) {
        self.request_from(Ipv4Addr::LOCALHOST, user, path, queue);
    }

    fn request_from(&self, node: Ipv4Addr, user: &str, path: &[u8], queue: bool) {
        let msg = FromPrimary::UploadRequest(UploadRequest {
            node: PeerId::new(std::net::SocketAddrV4::new(node, 7777)),
            user: name(user),
            path: wpnp_proto::types::RawString::new(path).unwrap(),
            line_type: LineType::Dsl,
            queue,
        });
        self.mgr.handle_frame(&msg.to_frame().unwrap()).unwrap();
    }

    fn cancel(&self, user: &str, path: &str) {
        let msg = FromPrimary::UploadCancelled(UploadCancelled {
            node: PeerId::new(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7777)),
            user: name(user),
            path: raw(path),
        });
        self.mgr.handle_frame(&msg.to_frame().unwrap()).unwrap();
    }

    async fn next(&mut self) -> ToPrimary {
        let f = tokio::time::timeout(Duration::from_secs(5), self.rx.recv())
            .await
            .expect("no message")
            .unwrap();
        ToPrimary::from_frame(&f).unwrap()
    }

    fn pending(&mut self) -> Vec<ToPrimary> {
        std::iter::from_fn(|| self.rx.try_recv().ok())
            .map(|f| ToPrimary::from_frame(&f).unwrap())
            .collect()
    }

    async fn connect(&self) -> TcpStream {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        let mut d = [0u8; 1];
        s.read_exact(&mut d).await.unwrap();
        assert!(d[0].is_ascii_digit());
        s
    }
}

fn expect_ready(m: &ToPrimary, user: &str) {
    match m {
        ToPrimary::UploadReady(r) => assert_eq!(r.user, name(user)),
        other => panic!("expected Ready for {user}, got {other:?}"),
    }
}

fn expect_queued(m: &ToPrimary, user: &str, pos: u32) {
    match m {
        ToPrimary::UploadQueued(q) => assert_eq!((q.user.clone(), q.position), (name(user), pos)),
        other => panic!("expected Queued({user},{pos}), got {other:?}"),
    }
}

fn expect_refused(m: &ToPrimary, status: RefusalStatus) {
    match m {
        ToPrimary::UploadRefused(r) => assert_eq!(r.status, status),
        other => panic!("expected Refused({status:?}), got {other:?}"),
    }
}

async fn shared_song() -> (TempDir, ShareIndex, Vec<u8>) {
    let src = TempDir::new("up");
    let data = pattern(50_000, 5);
    std::fs::write(src.join("song.bin"), &data).unwrap();
    let share = share_of(src.path(), "Music");
    share.rescan().await.unwrap();
    (src, share, data)
}

async fn read_all(mut s: TcpStream) -> Vec<u8> {
    let mut v = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut v))
        .await
        .expect("connection did not close")
        .unwrap();
    v
}

const LINE: &str = "GETbob_2 \"Music\\song.bin\" ";

#[tokio::test]
async fn get_sends_the_size_and_then_the_bytes_from_the_offset() {
    let (_d, share, data) = shared_song().await;
    let mut up = Solo::new(share, UploadConfig::default()).await;
    up.request("bob_2", "Music\\song.bin", true);
    expect_ready(&up.next().await, "bob_2");

    let mut s = up.connect().await;
    s.write_all(format!("{LINE}1000").as_bytes()).await.unwrap();
    let got = read_all(s).await;
    assert_eq!(&got[..5], b"50000");
    assert_eq!(&got[5..], &data[1000..]);

    let ev = wait_event(&mut up.events, |e| {
        matches!(
            e,
            TransferEvent::Upload {
                event: UploadEvent::Completed { .. },
                ..
            }
        )
    })
    .await;
    let TransferEvent::Upload {
        event: UploadEvent::Completed { bytes },
        ..
    } = ev
    else {
        unreachable!()
    };
    assert_eq!(bytes, 49_000);
}

#[tokio::test]
async fn get_without_a_reserved_slot_is_invalid_request() {
    let (_d, share, _) = shared_song().await;
    let up = Solo::new(share, UploadConfig::default()).await;
    let mut s = up.connect().await;
    s.write_all(format!("{LINE}0").as_bytes()).await.unwrap();
    assert_eq!(read_all(s).await, INVALID_REQUEST);
}

#[tokio::test]
async fn get_with_a_wrong_name_or_path_does_not_use_someone_elses_slot() {
    let (_d, share, _) = shared_song().await;
    let mut up = Solo::new(share, UploadConfig::default()).await;
    up.request("bob_2", "Music\\song.bin", true);
    expect_ready(&up.next().await, "bob_2");
    for line in [
        "GETmallory_3 \"Music\\song.bin\" 0",
        "GETbob_2 \"music\\song.bin\" 0",
        "GETbob_2 \"Music\\song.bin \" 0",
    ] {
        let mut s = up.connect().await;
        s.write_all(line.as_bytes()).await.unwrap();
        assert_eq!(read_all(s).await, INVALID_REQUEST, "{line}");
    }
    // The reservation is still there for its owner.
    let mut s = up.connect().await;
    s.write_all(format!("{LINE}49999").as_bytes())
        .await
        .unwrap();
    let got = read_all(s).await;
    assert_eq!(got.len(), 5 + 1);
}

#[tokio::test]
async fn offsets_at_or_beyond_the_end_and_garbage_are_invalid_request() {
    let (_d, share, data) = shared_song().await;
    let mut up = Solo::new(share, UploadConfig::default()).await;
    // A readable request with an impossible offset consumes the reservation.
    for bad in ["50000", "99999999999"] {
        up.request("bob_2", "Music\\song.bin", true);
        expect_ready(&up.next().await, "bob_2");
        let mut s = up.connect().await;
        s.write_all(format!("{LINE}{bad}").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_all(s).await, INVALID_REQUEST, "{bad}");
        wait_event(&mut up.events, |e| {
            matches!(
                e,
                TransferEvent::Upload {
                    event: UploadEvent::Failed { .. },
                    ..
                }
            )
        })
        .await;
    }
    // A line that cannot be read does not: the reservation survives for the real request.
    up.request("bob_2", "Music\\song.bin", true);
    expect_ready(&up.next().await, "bob_2");
    for bad in ["-5", "abc", "1 2"] {
        let mut s = up.connect().await;
        s.write_all(format!("{LINE}{bad}").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_all(s).await, INVALID_REQUEST, "{bad}");
    }
    let mut s = up.connect().await;
    s.write_all(format!("{LINE}49990").as_bytes())
        .await
        .unwrap();
    let got = read_all(s).await;
    assert_eq!(&got[5..], &data[49_990..]);
}

#[tokio::test]
async fn path_traversal_is_never_served() {
    let (d, share, _) = shared_song().await;
    // A secret next to the shared folder, inside its parent.
    let secret = d
        .path()
        .parent()
        .unwrap()
        .join(format!("secret-{}.txt", std::process::id()));
    std::fs::write(&secret, b"TOP SECRET").unwrap();
    let secret_name = secret.file_name().unwrap().to_str().unwrap().to_owned();
    let mut up = Solo::new(share, UploadConfig::default()).await;

    let evil = [
        format!("Music\\..\\{secret_name}"),
        format!("..\\{secret_name}"),
        format!("../{secret_name}"),
        format!("{}", secret.display()),
        "Music\\..\\..\\etc\\passwd".to_owned(),
        "/etc/passwd".to_owned(),
        "C:\\Windows\\win.ini".to_owned(),
        "Music/song.bin".to_owned(),
        "Music\\.\\song.bin".to_owned(),
        "Music\\\\song.bin".to_owned(),
        "\\Music\\song.bin".to_owned(),
    ];
    for path in &evil {
        up.request("bob_2", path, true);
        expect_refused(&up.next().await, RefusalStatus::NOT_SHARED);

        let mut s = up.connect().await;
        s.write_all(format!("GETbob_2 \"{path}\" 0").as_bytes())
            .await
            .unwrap();
        let got = read_all(s).await;
        assert_eq!(got, INVALID_REQUEST, "{path}");
    }
    std::fs::remove_file(&secret).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn a_file_swapped_for_a_symlink_out_of_the_share_is_not_served() {
    let (d, share, _) = shared_song().await;
    let outside = TempDir::new("outside");
    std::fs::write(outside.join("secret.txt"), b"TOP SECRET TOP SECRET").unwrap();
    std::fs::remove_file(d.join("song.bin")).unwrap();
    std::os::unix::fs::symlink(outside.join("secret.txt"), d.join("song.bin")).unwrap();

    let mut up = Solo::new(share, UploadConfig::default()).await;
    up.request("bob_2", "Music\\song.bin", true);
    expect_ready(&up.next().await, "bob_2");
    let mut s = up.connect().await;
    s.write_all(format!("{LINE}0").as_bytes()).await.unwrap();
    assert_eq!(read_all(s).await, INVALID_REQUEST);
}

#[tokio::test]
async fn range_mode_answers_each_request_in_order_and_honours_clear() {
    let (_d, share, data) = shared_song().await;
    let mut up = Solo::new(share, UploadConfig::default()).await;
    up.request("bob_2", "Music\\song.bin", true);
    expect_ready(&up.next().await, "bob_2");

    let mut s = up.connect().await;
    s.write_all(format!("{LINE}M").as_bytes()).await.unwrap();
    let mut size = [0u8; 5];
    s.read_exact(&mut size).await.unwrap();
    assert_eq!(&size, b"50000");

    let mut req = Vec::new();
    for (a, b) in [
        (0u32, 10u32),
        (0, 0),
        (20, 30),
        (u32::MAX - 1, u32::MAX - 1),
        (100, 110),
        (49_995, 60_000),
        (7, 7),
    ] {
        req.extend_from_slice(&RangeRecord { start: a, end: b }.to_bytes());
    }
    s.write_all(&req).await.unwrap();
    // Expected: (0,10) was cleared; (20,30), (100,110), (49995,50000) follow; the ignore marker
    // and the empty range produce nothing.
    for (a, b) in [(20u32, 30u32), (100, 110), (49_995, 50_000)] {
        let mut head = [0u8; 8];
        s.read_exact(&mut head).await.unwrap();
        assert_eq!(
            RangeRecord::from_bytes(head),
            RangeRecord { start: a, end: b }
        );
        let mut body = vec![0u8; (b - a) as usize];
        s.read_exact(&mut body).await.unwrap();
        assert_eq!(body, data[a as usize..b as usize]);
    }
    s.shutdown().await.unwrap();
    assert_eq!(read_all(s).await.len(), 0);
    wait_event(&mut up.events, |e| {
        matches!(
            e,
            TransferEvent::Upload {
                event: UploadEvent::Completed { .. },
                ..
            }
        )
    })
    .await;
}

#[tokio::test]
async fn unknown_and_unshareable_files_are_refused_as_not_shared() {
    let src = TempDir::new("up2");
    std::fs::write(src.join("song.bin"), pattern(100, 1)).unwrap();
    let share = share_of(src.path(), "Music");
    share.rescan().await.unwrap();
    let mut up = Solo::new(share, UploadConfig::default()).await;
    up.request("bob_2", "Music\\missing.bin", true);
    expect_refused(&up.next().await, RefusalStatus::NOT_SHARED);
    let evs = drain(&mut up.events);
    assert!(evs.iter().any(|e| matches!(e, TransferEvent::Upload { event: UploadEvent::Refused(s), .. } if *s == RefusalStatus::NOT_SHARED)));
}

fn synthetic(path: &str, size: u64) -> ShareFile {
    ShareFile::new(
        raw(path),
        "/nonexistent".into(),
        "/nonexistent".into(),
        size,
        FileHash {
            digest: [3; 16],
            size: size as u32,
        },
        MediaInfo::NONE,
    )
}

fn cfg(slots: usize, per_user: usize, queue: usize) -> UploadConfig {
    let mut cfg = UploadConfig::default();
    cfg.slots = slots;
    cfg.per_user_max = per_user;
    cfg.max_queue = queue;
    cfg.per_node_max = usize::MAX;
    cfg.per_node_ready_max = usize::MAX;
    cfg.per_node_queue_max = usize::MAX;
    cfg
}

#[tokio::test(start_paused = true)]
async fn queue_positions_promotion_and_expiry() {
    let share = ShareIndex::from_files([synthetic("S\\big.bin", 1_000_000)]);
    let mut up = Solo::bare(share, cfg(1, 1, 2));
    let p = "S\\big.bin";
    up.pending(); // initial status is not a frame

    up.request("a_1", p, true);
    expect_ready(&up.next().await, "a_1");
    up.request("b_2", p, true);
    expect_queued(&up.next().await, "b_2", 1);
    up.request("c_3", p, true);
    expect_queued(&up.next().await, "c_3", 2);
    // The queue is full: refuse with "Busy (2 in queue)".
    up.request("d_4", p, true);
    expect_refused(&up.next().await, RefusalStatus::busy(2));
    // Without the queue option a busy uploader refuses at once.
    up.request("e_5", p, false);
    expect_refused(&up.next().await, RefusalStatus::busy(2));
    // A repeated request tells the same position again and does not take a second place.
    up.request("b_2", p, true);
    expect_queued(&up.next().await, "b_2", 1);
    // A repeated request for a reserved slot repeats the Ready.
    up.request("a_1", p, true);
    expect_ready(&up.next().await, "a_1");
    assert_eq!(up.mgr.upload_queue_len(), 2);

    // a gives up: b gets the slot, c moves up.
    up.cancel("a_1", p);
    expect_ready(&up.next().await, "b_2");
    expect_queued(&up.next().await, "c_3", 1);

    // b never connects: after 720 s the reservation lapses and c is next.
    tokio::time::advance(Duration::from_secs(719)).await;
    assert_eq!(up.pending().len(), 0);
    tokio::time::advance(Duration::from_secs(3)).await;
    expect_ready(&up.next().await, "c_3");
    assert_eq!(up.mgr.upload_queue_len(), 0);

    let evs = drain(&mut up.events);
    assert!(evs.iter().any(|e| matches!(e, TransferEvent::Upload { user, event: UploadEvent::Expired, .. } if *user == name("b_2"))));
    assert!(evs.iter().any(|e| matches!(e, TransferEvent::Upload { user, event: UploadEvent::Cancelled, .. } if *user == name("a_1"))));
}

#[tokio::test(start_paused = true)]
async fn per_user_limit_and_small_file_slots() {
    let share = ShareIndex::from_files([
        synthetic("S\\one.bin", 1_000_000),
        synthetic("S\\two.bin", 1_000_000),
        synthetic("S\\three.bin", 1_000_000),
        synthetic("S\\tiny.txt", 1_000),
    ]);
    let mut up = Solo::bare(share, cfg(3, 2, 10));
    up.request("a_1", "S\\one.bin", true);
    up.request("a_1", "S\\two.bin", true);
    up.request("a_1", "S\\three.bin", true);
    expect_ready(&up.next().await, "a_1");
    expect_ready(&up.next().await, "a_1");
    // A third transfer for the same user waits although a slot is free.
    expect_queued(&up.next().await, "a_1", 1);
    up.request("b_2", "S\\one.bin", true);
    expect_ready(&up.next().await, "b_2");
    // All three slots are taken: another large file queues, but a small one gets an extra slot.
    up.request("c_3", "S\\two.bin", true);
    expect_queued(&up.next().await, "c_3", 2);
    up.request("d_4", "S\\tiny.txt", true);
    expect_ready(&up.next().await, "d_4");
    assert_eq!(up.pending().len(), 0);
}

#[tokio::test(start_paused = true)]
async fn slot_status_text_follows_the_slots() {
    let share = ShareIndex::from_files([synthetic("S\\big.bin", 1_000_000)]);
    let up = Solo::bare(share, cfg(2, 2, 5));
    let last = |up: &Solo| {
        String::from_utf8_lossy(up.signal.status.lock().unwrap().last().unwrap().as_bytes())
            .into_owned()
    };
    assert_eq!(last(&up), "9002 2 of 2 available");
    up.request("a_1", "S\\big.bin", true);
    assert_eq!(last(&up), "9001 1 of 2 available");
    up.cancel("a_1", "S\\big.bin");
    assert_eq!(last(&up), "9002 2 of 2 available");
}

#[tokio::test(start_paused = true)]
async fn upload_limits_change_at_run_time_without_cutting_uploads() {
    let share = ShareIndex::from_files([synthetic("S\\big.bin", 1_000_000)]);
    let mut up = Solo::bare(share, cfg(1, 1, 5));
    let last = |up: &Solo| {
        String::from_utf8_lossy(up.signal.status.lock().unwrap().last().unwrap().as_bytes())
            .into_owned()
    };
    let limits = up.mgr.upload_limits();
    assert_eq!(
        (limits.slots, limits.per_user_max, limits.max_queue),
        (1, 1, 5)
    );
    up.request("a_1", "S\\big.bin", true);
    expect_ready(&up.next().await, "a_1");
    up.request("b_2", "S\\big.bin", true);
    expect_queued(&up.next().await, "b_2", 1);

    // More slots: the waiting request starts, and the slot text says so.
    up.mgr.set_upload_slots(2);
    expect_ready(&up.next().await, "b_2");
    assert_eq!(last(&up), "9000 0 of 2 available");
    assert_eq!(up.mgr.upload_limits().slots, 2);

    // Fewer slots: both reservations stay; a newcomer waits.
    up.mgr.set_upload_slots(1);
    assert_eq!(up.mgr.uploads().len(), 2);
    assert_eq!(last(&up), "9000 0 of 1 available");
    up.request("c_3", "S\\big.bin", true);
    expect_queued(&up.next().await, "c_3", 1);

    // A smaller queue refuses new requests but keeps c.
    up.mgr.set_upload_queue_max(1);
    up.request("d_4", "S\\big.bin", true);
    expect_refused(&up.next().await, RefusalStatus::busy(1));
    assert_eq!(up.mgr.upload_queue_len(), 1);

    // A user with a second file: the per-user limit applies to the next request.
    up.mgr.set_upload_per_user_max(2);
    assert_eq!(up.mgr.upload_limits().per_user_max, 2);
}

const NODE_A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const NODE_B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

#[tokio::test(start_paused = true)]
async fn a_node_cannot_hold_slots_by_inventing_user_names() {
    let share = ShareIndex::from_files([synthetic("S\\big.bin", 1_000_000)]);
    let mut cfg = cfg(4, 4, 10);
    cfg.per_node_ready_max = 2;
    cfg.per_node_max = 3;
    let mut up = Solo::bare(share, cfg);
    let p = b"S\\big.bin";
    // Three different names from one node: two reservations, the third waits.
    up.request_from(NODE_A, "x1_1", p, true);
    up.request_from(NODE_A, "x2_2", p, true);
    up.request_from(NODE_A, "x3_3", p, true);
    expect_ready(&up.next().await, "x1_1");
    expect_ready(&up.next().await, "x2_2");
    expect_queued(&up.next().await, "x3_3", 1);
    // Another node still gets a slot although three of four are not all taken by A.
    up.request_from(NODE_B, "y1_4", p, true);
    expect_ready(&up.next().await, "y1_4");
    // A's reservation lapses or is cancelled: its waiting name takes the slot.
    up.cancel("x1_1", "S\\big.bin");
    expect_ready(&up.next().await, "x3_3");
}

#[tokio::test(start_paused = true)]
async fn a_node_cannot_fill_the_queue() {
    let share = ShareIndex::from_files([synthetic("S\\big.bin", 1_000_000)]);
    let mut cfg = cfg(1, 1, 10);
    cfg.per_node_queue_max = 2;
    let mut up = Solo::bare(share, cfg);
    let p = b"S\\big.bin";
    up.request_from(NODE_B, "y_9", p, true);
    expect_ready(&up.next().await, "y_9");
    for (i, n) in ["x1_1", "x2_2"].into_iter().enumerate() {
        up.request_from(NODE_A, n, p, true);
        expect_queued(&up.next().await, n, i as u32 + 1);
    }
    up.request_from(NODE_A, "x3_3", p, true);
    expect_refused(&up.next().await, RefusalStatus::busy(2));
    // Other nodes still queue behind them.
    up.request_from(NODE_B, "y2_8", p, true);
    expect_queued(&up.next().await, "y2_8", 3);
}

#[tokio::test]
async fn the_configured_greeting_digit_is_used() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (signal, _rx) = FakeSignal::new();
    let mut cfg = TransferConfig::default();
    cfg.port = port;
    cfg.classify.digit = b'7';
    let (mgr, _events) =
        TransferManager::new(cfg, signal, name("alice_1"), ShareIndex::from_files([]));
    let (other, _r) = tokio::sync::mpsc::channel(8);
    mgr.serve(listener, other);
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut d = [0u8; 1];
    s.read_exact(&mut d).await.unwrap();
    assert_eq!(d[0], b'7');
}

fn expect_busy(m: &ToPrimary) {
    match m {
        ToPrimary::UploadRefused(r) => assert_ne!(r.status, RefusalStatus::NOT_SHARED, "{r:?}"),
        other => panic!("expected a busy refusal, got {other:?}"),
    }
}

fn policy_share() -> ShareIndex {
    ShareIndex::from_files([
        synthetic("S\\allow.bin", 1000),
        synthetic("S\\busy.bin", 1000),
        synthetic("S\\hidden.bin", 1000),
        synthetic("S\\later.bin", 1000),
    ])
}

fn by_name(_: &UploadRequest, f: &ShareFile) -> Admission {
    match f.path.as_bytes() {
        b"S\\busy.bin" => Admission::Busy,
        b"S\\hidden.bin" => Admission::NotShared,
        b"S\\later.bin" => Admission::Queue,
        _ => Admission::Allow,
    }
}

#[tokio::test(start_paused = true)]
async fn the_upload_policy_decides_each_request() {
    let mut config = cfg(4, 4, 10);
    config.policy = Some(Arc::new(by_name));
    let mut up = Solo::bare(policy_share(), config);

    up.request("x_1", "S\\allow.bin", true);
    expect_ready(&up.next().await, "x_1");
    up.request("x_1", "S\\busy.bin", true);
    expect_busy(&up.next().await);
    up.request("x_1", "S\\hidden.bin", true);
    expect_refused(&up.next().await, RefusalStatus::NOT_SHARED);
    // A slot is free, but the policy wants it queued: it waits when the downloader allows that
    // and is refused as busy when not.
    up.request("y_2", "S\\later.bin", true);
    expect_queued(&up.next().await, "y_2", 1);
    up.request("z_3", "S\\later.bin", false);
    expect_busy(&up.next().await);
    // A path that is not shared never reaches the policy.
    up.request("x_1", "S\\absent.bin", true);
    expect_refused(&up.next().await, RefusalStatus::NOT_SHARED);
}

#[tokio::test(start_paused = true)]
async fn the_upload_policy_can_be_replaced_while_running() {
    let mut up = Solo::bare(policy_share(), cfg(4, 4, 10));
    up.request("x_1", "S\\busy.bin", true);
    expect_ready(&up.next().await, "x_1");
    up.cancel("x_1", "S\\busy.bin");

    up.mgr.set_upload_policy(Some(Arc::new(by_name)));
    up.request("x_1", "S\\busy.bin", true);
    expect_busy(&up.next().await);

    up.mgr.set_upload_policy(None);
    up.request("x_1", "S\\busy.bin", true);
    expect_ready(&up.next().await, "x_1");
}

#[tokio::test]
async fn range_records_in_the_same_write_as_the_get_line_are_served() {
    let (_d, share, data) = shared_song().await;
    let mut up = Solo::new(share, UploadConfig::default()).await;
    up.request("bob_2", "Music\\song.bin", true);
    expect_ready(&up.next().await, "bob_2");

    let mut s = up.connect().await;
    // The line, the mode letter and the first request record, with nothing in between that
    // would let the uploader read them apart.
    let mut out = format!("{LINE}M").into_bytes();
    out.extend_from_slice(&RangeRecord { start: 20, end: 30 }.to_bytes());
    s.write_all(&out).await.unwrap();
    let mut size = [0u8; 5];
    s.read_exact(&mut size).await.unwrap();
    assert_eq!(&size, b"50000");
    let mut head = [0u8; 8];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(
        RangeRecord::from_bytes(head),
        RangeRecord { start: 20, end: 30 }
    );
    let mut body = [0u8; 10];
    s.read_exact(&mut body).await.unwrap();
    assert_eq!(body, data[20..30]);
}

#[tokio::test]
async fn connections_beyond_the_cap_are_closed_without_a_greeting() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (signal, _rx) = FakeSignal::new();
    let mut cfg = TransferConfig::default();
    cfg.port = port;
    cfg.max_connections = 1;
    let (mgr, _events) =
        TransferManager::new(cfg, signal, name("alice_1"), ShareIndex::from_files([]));
    let (other, _r) = tokio::sync::mpsc::channel(8);
    mgr.serve(listener, other);

    let mut first = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut d = [0u8; 1];
    first.read_exact(&mut d).await.unwrap();
    assert!(d[0].is_ascii_digit());

    let mut second = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(5), second.read(&mut d))
        .await
        .expect("the excess connection was neither served nor closed");
    assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");
}
