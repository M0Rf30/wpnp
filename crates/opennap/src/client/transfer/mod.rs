//! Data connections of the client (07 §9, §5.2): the acceptor, downloads by GET or by receiving
//! a push, uploads by serving a GET or pushing, and direct browse lists.
//!
//! The wire is the plain-text conversation of 05-transfer §4 with the OpenNap differences of
//! 07 §9.4/§9.5: offsets only, the OpenNap nick as the name, no hash. Connecting and sending
//! file bytes reuse the primitives of [`wpnp_share::direct`].

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;
use wpnp_share::direct::{connect_greeted, open_shared, send_from_offset_paced};
use wpnp_share::names::part_path;
use wpnp_share::names::safe_file_name;
use wpnp_share::rate::{Flow, Throttle};
use wpnp_share::share::ShareFile as LocalFile;

use super::events::{Browse, NapEvent, NapTransferEvent};
use super::share::{proto_file, virtual_path};
use super::shared::Data;
use crate::error::{Error, Result};
use crate::proto::{
    ClientMsg, FileOffer, MAX_SIZE_DIGITS, NapShareFile, NapText, NickPath, SearchHit, SizeReply,
    parse_size_reply, parse_u64,
};

/// A data connection: the stream with a read buffer, so that bytes read past a line stay.
pub(crate) type Conn = BufReader<TcpStream>;

/// Longest request line accepted on the data port (05-transfer §4: 2048).
const MAX_REQUEST: usize = 2048;
/// How long to wait for further digits of a request that already parses (the offset or size
/// has no terminator, so its end is only known by silence).
const SETTLE: Duration = Duration::from_millis(40);
const INVALID_REQUEST: &[u8] = b"INVALID REQUEST";

fn timed_out(what: &'static str) -> Error {
    Error::Timeout(what)
}

// ---------------------------------------------------------------------------------------------
// public download types
// ---------------------------------------------------------------------------------------------

/// What to download and where to put it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct NapDownloadRequest {
    /// The uploader.
    pub nick: NapText,
    /// The path exactly as in the search result or browse entry.
    pub path: NapText,
    /// The final file. The data goes to `<dest>.wpnp-part` first.
    pub dest: PathBuf,
    /// The size announced by the search result. When known it is used to tell the size digits
    /// from the first data bytes (the reply carries no terminator, 07 §9.4).
    pub size: Option<u64>,
    /// Continue an existing partial file instead of starting over.
    pub resume: bool,
    /// Send the WinMX queue probe `205 <nick> //WantQueue` before the request (07 §9.7).
    pub queue_probe: bool,
}

impl NapDownloadRequest {
    /// A download of `path` from `nick` into `dest`, resuming, without a probe.
    #[must_use]
    pub fn new(
        nick: impl Into<NapText>,
        path: impl Into<NapText>,
        dest: impl Into<PathBuf>,
    ) -> Self {
        Self {
            nick: nick.into(),
            path: path.into(),
            dest: dest.into(),
            size: None,
            resume: true,
            queue_probe: false,
        }
    }

    /// Download a search result into `dir` under a name made safe by
    /// [`safe_file_name`](wpnp_share::names::safe_file_name).
    #[must_use]
    pub fn from_hit(hit: &SearchHit, dir: impl Into<PathBuf>) -> Self {
        let mut r = Self::new(
            hit.nick.clone(),
            hit.file.path.clone(),
            dir.into().join(safe_file_name(&hit.file.path)),
        );
        r.size = Some(hit.file.size);
        r
    }

    /// Set the expected size.
    #[must_use]
    pub fn size(mut self, size: u64) -> Self {
        self.size = Some(size);
        self
    }

    /// Continue an existing partial file (default) or start over.
    #[must_use]
    pub fn resume(mut self, resume: bool) -> Self {
        self.resume = resume;
        self
    }

    /// Send the WinMX queue probe before the request.
    #[must_use]
    pub fn queue_probe(mut self, probe: bool) -> Self {
        self.queue_probe = probe;
        self
    }
}

/// How far a download got.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NapProgress {
    /// Bytes of the file present, resumed part included.
    pub done: u64,
    /// File size; 0 until the uploader announced it.
    pub total: u64,
}

/// A finished download.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DownloadOutcome {
    /// The file.
    pub path: PathBuf,
    /// Its size.
    pub size: u64,
    /// Bytes that were already there from an earlier try.
    pub resumed_from: u64,
}

/// A running download. Await [`wait`](Self::wait) for the result.
#[derive(Debug)]
pub struct Download {
    pub(crate) id: u64,
    pub(crate) rx: oneshot::Receiver<Result<DownloadOutcome>>,
    pub(crate) progress: watch::Receiver<NapProgress>,
    pub(crate) cancel: CancellationToken,
    pub(crate) flow: Arc<Flow>,
}

impl Download {
    /// The ID used in [`NapTransferEvent`]s.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The current progress.
    #[must_use]
    pub fn progress(&self) -> NapProgress {
        *self.progress.borrow()
    }

    /// Limit this download to `rate` bytes per second (on top of the shared
    /// [download limit](super::DataServer::set_download_limit)); `None` removes its own limit.
    pub fn set_rate(&self, rate: Option<u64>) {
        self.flow.set_rate(rate);
    }

    /// Stop the download; a partial file stays for a later resume.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Wait until the download ended.
    pub async fn wait(self) -> Result<DownloadOutcome> {
        self.rx.await.unwrap_or(Err(Error::Closed))
    }
}

/// A download that waits for the server's `204`.
pub(crate) struct PendingDownload {
    pub id: u64,
    pub req: NapDownloadRequest,
    pub reply: oneshot::Sender<Result<DownloadOutcome>>,
    pub progress: watch::Sender<NapProgress>,
    pub cancel: CancellationToken,
    pub flow: Arc<Flow>,
    pub deadline: Instant,
}

/// Where the data of a download comes from.
pub(crate) enum Source {
    /// Connect to this data port and send `GET`.
    Direct(SocketAddr),
    /// Wait for the uploader's `SEND` connection.
    Push(PushWait),
}

// ---------------------------------------------------------------------------------------------
// rendezvous tables
// ---------------------------------------------------------------------------------------------

/// Where an upload stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NapUploadState {
    /// Accepted (`608`): the slot is held until the downloader connects or the reservation
    /// expires. There is no waiting line; without a free slot a request is refused.
    Reserved,
    /// Data is flowing.
    Active,
}

/// One upload, reserved or running ([`DataServer::uploads`](super::DataServer::uploads)).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NapUploadInfo {
    /// The ID of its events and of [`DataServer::cancel_upload`](super::DataServer::cancel_upload).
    pub id: u64,
    /// The downloader.
    pub nick: NapText,
    /// The shared path.
    pub path: NapText,
    /// File size.
    pub size: u64,
    /// Bytes of the file the downloader has: the resume offset plus what was sent; 0 while only
    /// reserved.
    pub sent: u64,
    /// Reserved or running.
    pub state: NapUploadState,
}

/// The control of one running upload.
pub(crate) struct UploadCtl {
    pub token: CancellationToken,
    pub flow: Flow,
    /// The resume offset, set when the data starts.
    offset: AtomicU64,
    size: AtomicU64,
}

impl UploadCtl {
    pub fn start(&self, offset: u64, size: u64) {
        self.offset.store(offset, Ordering::Relaxed);
        self.size.store(size, Ordering::Relaxed);
    }

    pub fn size(&self) -> u64 {
        self.size.load(Ordering::Relaxed)
    }

    /// Bytes of the file the downloader has.
    pub fn sent(&self) -> u64 {
        self.offset.load(Ordering::Relaxed) + self.flow.bytes()
    }
}

struct ActiveUpload {
    id: u64,
    /// Lower-cased nick, for the limits.
    key: Vec<u8>,
    nick: NapText,
    path: NapText,
    ctl: Arc<UploadCtl>,
}

struct Reservation {
    id: u64,
    nick: Vec<u8>,
    nick_text: NapText,
    path: Vec<u8>,
    file: Arc<LocalFile>,
    expires: Instant,
}

struct PushWaiter {
    id: u64,
    nick: Vec<u8>,
    path: Vec<u8>,
    tx: oneshot::Sender<PushResult>,
}

/// What a push waiter gets: the uploader's connection, or the server's refusal text.
type PushResult = std::result::Result<PushConn, NapText>;

struct ListWaiter {
    id: u64,
    nick: Vec<u8>,
    tx: oneshot::Sender<Conn>,
}

#[derive(Default)]
struct Tables {
    reservations: Vec<Reservation>,
    /// The running uploads.
    active: Vec<ActiveUpload>,
    pushes: Vec<PushWaiter>,
    lists: Vec<ListWaiter>,
    /// Expiry of each accepted direct browse (`641` sent) that has not connected yet. `GETLIST`
    /// carries no nick, so a grant is anonymous.
    list_grants: Vec<Instant>,
    next: u64,
}

/// Why a `607` is declined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The path is not in the share.
    NotShared,
    /// Every upload slot is taken.
    Busy,
    /// The downloader already has its allowed number of uploads (the limit is carried).
    UserLimit(u32),
}

/// A connection that arrived for a download that waits for a push.
pub(crate) struct PushConn {
    conn: Conn,
    size: u64,
}

/// The tables that let the acceptor hand connections to the tasks that expect them.
pub(crate) struct Transfers {
    t: Mutex<Tables>,
    /// The limit shared by every upload.
    pub upload_limit: Arc<Throttle>,
    /// The limit shared by every download.
    pub download_limit: Arc<Throttle>,
}

/// What cancelling an upload found.
pub(crate) enum Cancelled {
    /// A reservation that was withdrawn.
    Reserved { nick: NapText, path: NapText },
    /// A running upload that was told to stop; it reports its own end.
    Active,
}

fn key(t: &[u8]) -> Vec<u8> {
    t.to_ascii_lowercase()
}

impl Transfers {
    pub fn new(upload: Option<u64>, download: Option<u64>) -> Self {
        Self {
            t: Mutex::default(),
            upload_limit: Arc::new(Throttle::new(upload)),
            download_limit: Arc::new(Throttle::new(download)),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Tables> {
        self.t.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Accept an upload to `nick` (`608`): it gets a slot until the downloader arrives or the
    /// reservation expires. A repeated request for the same file refreshes the reservation.
    /// Returns the upload ID: `id`, or that of the reservation that was refreshed.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve(
        &self,
        id: u64,
        nick: &[u8],
        path: &[u8],
        file: Arc<LocalFile>,
        ttl: Duration,
        max_total: usize,
        per_user: u32,
    ) -> Result<u64, Refusal> {
        let nick_text = NapText::copy(nick);
        let nick = key(nick);
        let mut t = self.lock();
        let now = Instant::now();
        t.reservations.retain(|r| r.expires > now);
        if let Some(r) = t
            .reservations
            .iter_mut()
            .find(|r| r.nick == nick && r.path == path)
        {
            r.expires = now + ttl;
            return Ok(r.id);
        }
        let mine = t.reservations.iter().filter(|r| r.nick == nick).count()
            + t.active.iter().filter(|a| a.key == nick).count();
        if u32::try_from(mine).unwrap_or(u32::MAX) >= per_user {
            return Err(Refusal::UserLimit(per_user));
        }
        if t.reservations.len() + t.active.len() >= max_total {
            return Err(Refusal::Busy);
        }
        t.reservations.push(Reservation {
            id,
            nick,
            nick_text,
            path: path.to_vec(),
            file,
            expires: now + ttl,
        });
        Ok(id)
    }

    /// Consume the reservation of `nick` for `path`; the slot becomes an active upload that
    /// the returned guard releases.
    pub fn take_reservation(
        self: &Arc<Self>,
        nick: &[u8],
        path: &[u8],
    ) -> Option<(Arc<LocalFile>, ActiveGuard)> {
        let nick = key(nick);
        let mut t = self.lock();
        let now = Instant::now();
        let i = t
            .reservations
            .iter()
            .position(|r| r.nick == nick && r.path == path && r.expires > now)?;
        let r = t.reservations.swap_remove(i);
        let ctl = Arc::new(UploadCtl {
            token: CancellationToken::new(),
            flow: Flow::new(Arc::clone(&self.upload_limit)),
            offset: AtomicU64::new(0),
            size: AtomicU64::new(r.file.size),
        });
        t.active.push(ActiveUpload {
            id: r.id,
            key: nick,
            nick: r.nick_text,
            path: NapText::copy(&r.path),
            ctl: Arc::clone(&ctl),
        });
        Some((
            r.file,
            ActiveGuard {
                transfers: Arc::clone(self),
                id: r.id,
                ctl,
            },
        ))
    }

    /// Every upload that holds a slot, reserved first.
    pub fn uploads(&self) -> Vec<NapUploadInfo> {
        let mut t = self.lock();
        let now = Instant::now();
        t.reservations.retain(|r| r.expires > now);
        let reserved = t.reservations.iter().map(|r| NapUploadInfo {
            id: r.id,
            nick: r.nick_text.clone(),
            path: NapText::copy(&r.path),
            size: r.file.size,
            sent: 0,
            state: NapUploadState::Reserved,
        });
        let active = t.active.iter().map(|a| NapUploadInfo {
            id: a.id,
            nick: a.nick.clone(),
            path: a.path.clone(),
            size: a.ctl.size(),
            sent: a.ctl.sent(),
            state: NapUploadState::Active,
        });
        reserved.chain(active).collect()
    }

    /// Withdraw the reservation `id` or stop the running upload `id`.
    pub fn cancel(&self, id: u64) -> Option<Cancelled> {
        let mut t = self.lock();
        if let Some(i) = t.reservations.iter().position(|r| r.id == id) {
            let r = t.reservations.swap_remove(i);
            return Some(Cancelled::Reserved {
                nick: r.nick_text,
                path: NapText::copy(&r.path),
            });
        }
        let a = t.active.iter().find(|a| a.id == id)?;
        a.ctl.token.cancel();
        Some(Cancelled::Active)
    }

    /// Set the own limit of the running upload `id`; `false` for an unknown one.
    pub fn set_upload_rate(&self, id: u64, rate: Option<u64>) -> bool {
        let t = self.lock();
        t.active.iter().find(|a| a.id == id).is_some_and(|a| {
            a.ctl.flow.set_rate(rate);
            true
        })
    }

    /// Allow one `GETLIST` (a direct browse was accepted with `641`).
    pub fn grant_list(&self, ttl: Duration) {
        const MAX_GRANTS: usize = 64;
        let now = Instant::now();
        let mut t = self.lock();
        t.list_grants.retain(|e| *e > now);
        if t.list_grants.len() < MAX_GRANTS {
            t.list_grants.push(now + ttl);
        }
    }

    /// Use up a grant of [`Transfers::grant_list`].
    pub fn take_list_grant(&self) -> bool {
        let now = Instant::now();
        let mut t = self.lock();
        t.list_grants.retain(|e| *e > now);
        if t.list_grants.is_empty() {
            return false;
        }
        t.list_grants.swap_remove(0);
        true
    }

    /// Drop reservations whose downloader never came.
    pub fn expire(&self) {
        let now = Instant::now();
        let mut t = self.lock();
        t.reservations.retain(|r| r.expires > now);
        t.list_grants.retain(|e| *e > now);
    }

    /// Expect the uploader `nick` to push `path` to us.
    pub fn expect_push(self: &Arc<Self>, nick: &[u8], path: &[u8]) -> PushWait {
        let (tx, rx) = oneshot::channel();
        let mut t = self.lock();
        t.next += 1;
        let id = t.next;
        t.pushes.push(PushWaiter {
            id,
            nick: key(nick),
            path: path.to_vec(),
            tx,
        });
        PushWait {
            transfers: Arc::clone(self),
            id,
            rx,
        }
    }

    /// The server refused the push of `nick` (any pending push when `None`): tell the waiting
    /// download. `true` when there was one.
    pub fn refuse_push(&self, nick: Option<&[u8]>, text: &NapText) -> bool {
        let mut t = self.lock();
        let Some(i) = t
            .pushes
            .iter()
            .position(|p| !p.tx.is_closed() && nick.is_none_or(|n| p.nick == key(n)))
        else {
            return false;
        };
        let _ = t.pushes.remove(i).tx.send(Err(text.clone()));
        true
    }

    fn take_push(&self, nick: &[u8], path: &[u8]) -> Option<oneshot::Sender<PushResult>> {
        let nick = key(nick);
        let mut t = self.lock();
        let i = t
            .pushes
            .iter()
            .position(|p| p.nick == nick && p.path == path && !p.tx.is_closed())?;
        Some(t.pushes.swap_remove(i).tx)
    }

    /// Expect `nick` to connect with `SENDLIST` (a firewalled target of a direct browse).
    pub fn expect_list(self: &Arc<Self>, nick: &[u8]) -> ListWait {
        let (tx, rx) = oneshot::channel();
        let mut t = self.lock();
        t.next += 1;
        let id = t.next;
        t.lists.push(ListWaiter {
            id,
            nick: key(nick),
            tx,
        });
        ListWait {
            transfers: Arc::clone(self),
            id,
            rx,
        }
    }

    fn take_list(&self, nick: &[u8]) -> Option<oneshot::Sender<Conn>> {
        let nick = key(nick);
        let mut t = self.lock();
        let i = t
            .lists
            .iter()
            .position(|l| l.nick == nick && !l.tx.is_closed())?;
        Some(t.lists.swap_remove(i).tx)
    }
}

/// An upload slot in use.
pub(crate) struct ActiveGuard {
    transfers: Arc<Transfers>,
    pub id: u64,
    pub ctl: Arc<UploadCtl>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        let mut t = self.transfers.lock();
        if let Some(i) = t.active.iter().position(|a| a.id == self.id) {
            t.active.swap_remove(i);
        }
    }
}

/// A registered expectation of a push; dropping it withdraws the registration.
pub(crate) struct PushWait {
    transfers: Arc<Transfers>,
    id: u64,
    rx: oneshot::Receiver<PushResult>,
}

impl Drop for PushWait {
    fn drop(&mut self) {
        self.transfers.lock().pushes.retain(|p| p.id != self.id);
    }
}

/// A registered expectation of a `SENDLIST` connection.
pub(crate) struct ListWait {
    transfers: Arc<Transfers>,
    id: u64,
    pub rx: oneshot::Receiver<Conn>,
}

impl Drop for ListWait {
    fn drop(&mut self) {
        self.transfers.lock().lists.retain(|l| l.id != self.id);
    }
}

// ---------------------------------------------------------------------------------------------
// small wire helpers
// ---------------------------------------------------------------------------------------------

mod download;
mod upload;

pub(crate) use download::*;
pub(crate) use upload::*;
