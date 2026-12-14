//! Test harness: temp dirs, an in-process fake session, and a fake primary that relays transfer
//! messages between managers the way 05-transfer §2 describes.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use wpnp_proto::frame::Frame;
use wpnp_proto::secondary::IndexAddFile;
use wpnp_proto::session::{FromPrimary, ToPrimary};
use wpnp_proto::transfer::{StartTransfer, TransferFailure, UploadRequest};
use wpnp_proto::types::{LineType, PeerId, QueueStatus, RawString, UserName};
use wpnp_share::share::{ShareConfig, ShareIndex, ShareRoot};
use wpnp_transfer::manager::{Signal, TransferConfig, TransferManager};
use wpnp_transfer::{RangePolicy, Result, TransferEvent, TransferEvents};

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "wpnp-transfer-test-{}-{tag}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
    pub fn join(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Deterministic, non-repeating test data.
pub fn pattern(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(12345);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 11) as u8
        })
        .collect()
}

pub fn name(s: &str) -> UserName {
    UserName(RawString::try_from(s).unwrap())
}

pub fn raw(s: &str) -> RawString {
    RawString::try_from(s).unwrap()
}

/// A session stand-in: collects the frames, queue statuses and index changes the manager emits.
pub struct FakeSignal {
    tx: UnboundedSender<Frame>,
    pub status: Mutex<Vec<QueueStatus>>,
    pub added: Mutex<Vec<IndexAddFile>>,
    pub removed: Mutex<Vec<RawString>>,
    /// While set, index changes fail like a full send queue.
    pub fail_index: std::sync::atomic::AtomicBool,
}

impl FakeSignal {
    pub fn new() -> (Arc<Self>, UnboundedReceiver<Frame>) {
        let (tx, rx) = unbounded_channel();
        (
            Arc::new(Self {
                tx,
                status: Mutex::default(),
                added: Mutex::default(),
                removed: Mutex::default(),
                fail_index: std::sync::atomic::AtomicBool::new(false),
            }),
            rx,
        )
    }
}

impl Signal for FakeSignal {
    fn send_frame(&self, frame: Frame) -> Result<()> {
        let _ = self.tx.send(frame);
        Ok(())
    }
    fn index_add(&self, entry: &IndexAddFile) -> Result<()> {
        if self.fail_index.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(wpnp_transfer::Error::SessionClosed);
        }
        self.added.lock().unwrap().push(entry.clone());
        Ok(())
    }
    fn index_remove(&self, path: RawString) -> Result<()> {
        if self.fail_index.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(wpnp_transfer::Error::SessionClosed);
        }
        self.removed.lock().unwrap().push(path);
        Ok(())
    }
    fn set_queue_status(&self, status: QueueStatus) -> Result<()> {
        self.status.lock().unwrap().push(status);
        Ok(())
    }
}

pub fn share_of(dir: &Path, name: &str) -> ShareIndex {
    ShareIndex::new(ShareConfig::new(vec![ShareRoot::new(name, dir)])).unwrap()
}

pub fn fast_config(port: u16) -> TransferConfig {
    let mut cfg = TransferConfig::default();
    cfg.port = port;
    cfg.upload.idle_timeout = Duration::from_secs(5);
    cfg.upload.request_timeout = Duration::from_secs(5);
    cfg.upload.connect_timeout = Duration::from_secs(2);
    cfg.upload.greeting_timeout = Duration::from_secs(2);
    cfg.download.request_timeout = Duration::from_secs(5);
    cfg.download.push_timeout = Duration::from_secs(5);
    cfg.download.connect_timeout = Duration::from_secs(2);
    cfg.download.greeting_timeout = Duration::from_secs(2);
    cfg.download.idle_timeout = Duration::from_secs(5);
    cfg.download.ranges = RangePolicy::Never;
    cfg
}

struct Client {
    manager: TransferManager,
    peer: PeerId,
    ip: Ipv4Addr,
    /// The port the primary reports for this client (0 = firewalled).
    port: u16,
}

#[derive(Clone, Default)]
pub struct Relay {
    clients: Arc<Mutex<HashMap<UserName, Client>>>,
}

/// One peer wired to the relay.
pub struct Peer {
    pub name: UserName,
    pub manager: TransferManager,
    pub events: TransferEvents,
    pub signal: Arc<FakeSignal>,
    pub listen_port: u16,
}

impl Relay {
    /// Start a peer with a listening transfer port. `reachable = false` makes the primary report
    /// port 0 for it (a firewalled client) although it does listen.
    pub async fn peer(
        &self,
        user: &str,
        n: u16,
        share: ShareIndex,
        cfg: impl FnOnce(&mut TransferConfig),
        reachable: bool,
    ) -> Peer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut config = fast_config(port);
        cfg(&mut config);
        let (signal, mut rx) = FakeSignal::new();
        let uname = name(user);
        let (manager, events) = TransferManager::new(
            config,
            Arc::clone(&signal) as Arc<dyn Signal>,
            uname.clone(),
            share,
        );
        let (other_tx, _other_rx) = tokio::sync::mpsc::channel(8);
        manager.serve(listener, other_tx);
        self.clients.lock().unwrap().insert(
            uname.clone(),
            Client {
                manager: manager.clone(),
                peer: PeerId::new(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7000 + n)),
                ip: Ipv4Addr::LOCALHOST,
                port: if reachable { port } else { 0 },
            },
        );
        let clients = Arc::clone(&self.clients);
        let from = uname.clone();
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                route(&clients, &from, &frame);
            }
        });
        Peer {
            name: uname,
            manager,
            events,
            signal,
            listen_port: port,
        }
    }

    pub fn peer_id(&self, user: &UserName) -> PeerId {
        self.clients.lock().unwrap()[user].peer.clone()
    }
}

fn deliver(c: &Client, msg: &FromPrimary) {
    c.manager.handle_frame(&msg.to_frame().unwrap()).unwrap();
}

/// What a primary does with the S→P transfer messages (05-transfer §2, simplified to one primary).
fn route(clients: &Mutex<HashMap<UserName, Client>>, from: &UserName, frame: &Frame) {
    let msg = ToPrimary::from_frame(frame).unwrap();
    let clients = clients.lock().unwrap();
    let sender = &clients[from];
    match msg {
        ToPrimary::RequestFile(r) => {
            let Some(target) = clients.get(&r.user) else {
                deliver(
                    sender,
                    &FromPrimary::TransferFailure(TransferFailure {
                        node: r.node,
                        user: r.user,
                        path: r.path,
                        status: raw("User not found"),
                    }),
                );
                return;
            };
            deliver(
                target,
                &FromPrimary::UploadRequest(UploadRequest {
                    node: sender.peer.clone(),
                    user: from.clone(),
                    path: r.path,
                    line_type: LineType::Dsl,
                    queue: r.queue,
                }),
            );
        }
        ToPrimary::RequestPush(r) => {
            let Some(target) = clients.get(&r.user) else {
                return;
            };
            deliver(
                target,
                &FromPrimary::StartUpload(StartTransfer {
                    local: r.user.clone(),
                    node: sender.peer.clone(),
                    user: from.clone(),
                    path: r.path,
                    ip: sender.ip,
                    port: sender.port,
                }),
            );
        }
        ToPrimary::UploadReady(r) => {
            let Some(target) = clients.get(&r.user) else {
                return;
            };
            deliver(
                target,
                &FromPrimary::StartDownload(StartTransfer {
                    local: r.user.clone(),
                    node: sender.peer.clone(),
                    user: from.clone(),
                    path: r.path,
                    ip: sender.ip,
                    port: sender.port,
                }),
            );
        }
        ToPrimary::UploadQueued(q) => {
            let Some(target) = clients.get(&q.user) else {
                return;
            };
            deliver(
                target,
                &FromPrimary::QueuePosition(wpnp_proto::transfer::QueuePosition {
                    node: sender.peer.clone(),
                    user: from.clone(),
                    path: q.path,
                    position: q.position,
                }),
            );
        }
        ToPrimary::UploadRefused(r) => {
            let Some(target) = clients.get(&r.user) else {
                return;
            };
            deliver(
                target,
                &FromPrimary::TransferFailure(TransferFailure {
                    node: sender.peer.clone(),
                    user: from.clone(),
                    path: r.path,
                    status: r.status.text(),
                }),
            );
        }
        // Not a transfer message: a primary would deal with it elsewhere.
        _ => {}
    }
}

/// Collect events until `pred` matches one or the time runs out.
pub async fn wait_event(
    events: &mut TransferEvents,
    mut pred: impl FnMut(&TransferEvent) -> bool,
) -> TransferEvent {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let ev = events.recv().await.expect("event channel closed");
            if pred(&ev) {
                return ev;
            }
        }
    })
    .await
    .expect("timed out waiting for an event")
}

/// All events already queued.
pub fn drain(events: &mut TransferEvents) -> Vec<TransferEvent> {
    std::iter::from_fn(|| events.try_recv()).collect()
}
