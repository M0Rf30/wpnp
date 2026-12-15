//! Downloads (05-transfer §2, §4): request through the primary, wait for the uploader's slot,
//! connect (or accept the uploader's push), resume a partial file, verify the hash.
//!
//! Flow of one download:
//!
//! 1. Send `0x1F41` (option 1 = please queue). The primary answers with `0x1FA4` (busy / refused
//!    / failed), `0x1FCC` (queued at a position) or `0x1FC2` (start; ip and port of the uploader).
//! 2. With a port: connect, read the greeting digit, send `GET "<path>" <offset>` (or `M`), read
//!    the size text and receive. Without a port, or when the connection fails, and when we accept
//!    connections ourselves: send `0x1F4A` and wait for the uploader's `SEND` on our listener; we
//!    answer it with the offset (or `M`) and receive the same way.
//! 3. The data goes to `<dest>.wpnp-part`; when it is complete and its hash matches the expected
//!    one, the file is renamed to `<dest>`.
//!
//! Resuming: an existing part file is continued. The request starts [`DownloadConfig::resume_overlap`]
//! bytes before the end of what is on disk and the first bytes received are compared with the
//! file's tail, so a partial file that does not belong to this content is discarded rather than
//! extended with garbage (the protocol has no other way to tell).

use std::collections::{HashMap, VecDeque};
use std::io::SeekFrom;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout};
use wpnp_proto::secondary::SearchResult;
use wpnp_proto::session::ToPrimary;
use wpnp_proto::transfer::direct::{
    GetRequest, INVALID_REQUEST, Mode, PushReply, RangeRecord, SendRequest, size_text,
};
use wpnp_proto::transfer::{
    FailureKind, QueuePosition, RequestFile, RequestPush, StartTransfer, TransferFailure,
};
use wpnp_proto::types::{FileHash, PeerId, RawString, UserName};
use wpnp_share::hash::file_hash;
use wpnp_share::names::{part_path, safe_file_name};
use wpnp_share::rate::{Flow, Flows};
use wpnp_share::stream::{BoxedStream, Duplex, connect_and_greet};

use crate::error::{DownloadError, Error, IoFailure, Result};
use crate::event::{DownloadEvent, EventSink};
use crate::manager::Signal;

const PROGRESS_STEP: u64 = 64 * 1024;
const BUF: usize = 32 * 1024;
/// The uploader keeps at most this many request records.
const MAX_OUTSTANDING: usize = 512;

/// Timers and options of the downloader.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct DownloadConfig {
    /// How long to wait for the primary's first answer to a request (a request the uploader's
    /// primary never answers ends with this).
    pub request_timeout: Duration,
    /// How long a download may wait in the uploader's queue once it was queued; `None` (the
    /// default) waits as long as the uploader keeps it queued. The wait ends with
    /// [`DownloadError::NoAnswer`].
    pub queue_timeout: Option<Duration>,
    /// How long to wait for the uploader's push connection.
    pub push_timeout: Duration,
    /// Connect timeout of the direct connection.
    pub connect_timeout: Duration,
    /// Time to wait for the greeting digit.
    pub greeting_timeout: Duration,
    /// A connection that delivers nothing for this long is given up (the part file is kept).
    pub idle_timeout: Duration,
    /// Bytes re-fetched and compared when resuming.
    pub resume_overlap: u64,
    /// What to do when the destination already exists (an existing file is never overwritten).
    pub on_exists: ExistsPolicy,
    /// When to use range mode (`M`) instead of offset mode.
    pub ranges: RangePolicy,
    /// Bytes each range request advances past the previous one (the original uses 2040).
    pub range_step: u32,
    /// Bytes each range after the first re-requests from the end of the previous one (32); the
    /// overlap is compared with what was already received.
    pub range_overlap: u32,
    /// Range requests kept outstanding (the uploader keeps at most 512).
    pub range_window: usize,
    /// Accept a failure, queue position or start notice only when it comes from the primary the
    /// request was sent to (compared by IP address, not port). The default is `true`: anyone who
    /// knows a downloader's user name and the requested path could otherwise abort the download
    /// or send it to an address of their choosing. A primary that answers from an address other
    /// than the one asked needs this turned off. See also
    /// [`check_push_origin`](Self::check_push_origin).
    pub check_origin: bool,
    /// Accept a pushed `SEND` only from the address the primary named for the uploader in its
    /// start notice, or from the IP of the primary that was asked (an uploader on the primary's
    /// LAN or behind the same NAT shows up there), or from this host. The default is `true`.
    /// Turn it off when uploaders reach this host from addresses that are neither, such as a
    /// dual-WAN uploader.
    pub check_push_origin: bool,
}

/// What a finished download does when its destination exists. Existing files are never replaced.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub enum ExistsPolicy {
    /// Store under `name (1).ext`, `name (2).ext`, … (the first free name).
    #[default]
    Rename,
    /// Fail with [`DownloadError::DestinationExists`]; checked before anything is requested and
    /// again when the file is complete.
    Fail,
}

/// When the downloader asks for range mode (05-transfer §4.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub enum RangePolicy {
    /// Range mode when the expected content hash is known, offset mode otherwise (the original
    /// client's behaviour).
    #[default]
    WhenHashKnown,
    /// Always range mode.
    Always,
    /// Always offset mode.
    Never,
}

impl Default for DownloadConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(90),
            queue_timeout: None,
            push_timeout: Duration::from_secs(60),
            connect_timeout: Duration::from_secs(5),
            greeting_timeout: Duration::from_secs(8),
            idle_timeout: Duration::from_secs(150),
            resume_overlap: 4096,
            on_exists: ExistsPolicy::default(),
            ranges: RangePolicy::WhenHashKnown,
            range_step: 2040,
            range_overlap: 32,
            range_window: 100,
            check_origin: true,
            check_push_origin: true,
        }
    }
}

/// What to download. Build it with [`new`](Self::new), [`from_result`](Self::from_result) or
/// [`from_result_in`](Self::from_result_in), and set `queue` if the default does not fit.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct DownloadRequest {
    /// The uploader's primary (from the search result).
    pub peer: PeerId,
    /// The uploader.
    pub user: UserName,
    /// The uploader's path of the file.
    pub path: RawString,
    /// Expected digest and size. The size must be known; an all-zero digest turns the final hash
    /// check off.
    pub hash: FileHash,
    /// Where the finished file goes.
    pub dest: PathBuf,
    /// Ask the uploader to queue the request when it has no free slot.
    pub queue: bool,
}

impl DownloadRequest {
    /// Download `path` of `user` (whose primary is `peer`) with the expected `hash` into `dest`,
    /// queueing if the uploader is busy.
    #[must_use]
    pub fn new(
        peer: PeerId,
        user: UserName,
        path: RawString,
        hash: FileHash,
        dest: impl Into<PathBuf>,
    ) -> Self {
        Self {
            peer,
            user,
            path,
            hash,
            dest: dest.into(),
            queue: true,
        }
    }

    /// Download the file of a search result into `dir`, under a name derived from the remote path
    /// by [`safe_file_name`], queueing if the uploader is busy.
    #[must_use]
    pub fn from_result_in(r: &SearchResult, dir: &Path) -> Self {
        Self::from_result(r, dir.join(safe_file_name(r.file.path.as_bytes())))
    }

    /// Download the file of a search result to `dest`, queueing if the uploader is busy.
    #[must_use]
    pub fn from_result(r: &SearchResult, dest: impl Into<PathBuf>) -> Self {
        Self {
            peer: PeerId::new(SocketAddrV4::new(r.primary_ip, r.primary_udp_port)),
            user: r.user.clone(),
            path: r.file.path.clone(),
            hash: r.file.hash,
            dest: dest.into(),
            queue: true,
        }
    }
}

/// Where a running download stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DownloadState {
    /// The request is out; nothing came back yet.
    Requested,
    /// The uploader queued us at this 1-based position.
    Queued {
        /// Position in the uploader's queue.
        position: u32,
    },
    /// The uploader is ready; connecting to it.
    Connecting,
    /// The uploader cannot be reached; we asked it to connect to us.
    WaitingForPush,
    /// Data is flowing.
    Receiving,
}

/// One running download, as returned by
/// [`TransferManager::downloads`](crate::TransferManager::downloads).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DownloadInfo {
    /// The id used in the events of this download.
    pub id: u64,
    /// The uploader.
    pub user: UserName,
    /// The uploader's primary.
    pub node: PeerId,
    /// The uploader's path of the file.
    pub path: RawString,
    /// Bytes on disk so far (including a resumed part); 0 until data flows.
    pub received: u64,
    /// Expected file size.
    pub total: u64,
    /// Where it stands.
    pub state: DownloadState,
}

/// What the events of a running download say, kept for [`DownloadInfo`].
#[derive(Debug)]
struct Live {
    node: PeerId,
    now: Mutex<(DownloadState, u64)>,
}

impl Live {
    fn new(node: PeerId) -> Arc<Self> {
        Arc::new(Self {
            node,
            now: Mutex::new((DownloadState::Requested, 0)),
        })
    }

    fn update(&self, ev: &DownloadEvent) {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        match ev {
            DownloadEvent::Requested => now.0 = DownloadState::Requested,
            DownloadEvent::Queued { position } => {
                now.0 = DownloadState::Queued {
                    position: *position,
                };
            }
            DownloadEvent::Connecting => now.0 = DownloadState::Connecting,
            DownloadEvent::WaitingForPush => now.0 = DownloadState::WaitingForPush,
            DownloadEvent::Started { offset, .. } => *now = (DownloadState::Receiving, *offset),
            DownloadEvent::Progress { received, .. } => now.1 = *received,
            _ => {}
        }
    }
}

/// A running download.
#[derive(Debug)]
pub struct DownloadHandle {
    id: u64,
    ctl: Arc<Control>,
    task: JoinHandle<std::result::Result<PathBuf, DownloadError>>,
}

impl DownloadHandle {
    /// The id used in the events of this download.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Stop the download. The part file is kept. The uploader is not told (the protocol has no
    /// message for it); a reserved slot there lapses by itself.
    pub fn cancel(&self) {
        self.ctl.stop(false);
    }

    /// Stop the download without giving it up: the part file is kept, the end is reported as
    /// [`DownloadError::Paused`] and the manager keeps the request, so
    /// [`TransferManager::resume_download`](crate::TransferManager::resume_download) continues
    /// it from the part file under the same id. The protocol has no way to suspend a transfer in
    /// place, so a resumed download asks the uploader again (and may queue again).
    pub fn pause(&self) {
        self.ctl.stop(true);
    }

    /// Wait for the end; the path of the finished file on success.
    pub async fn wait(self) -> std::result::Result<PathBuf, DownloadError> {
        self.task
            .await
            .unwrap_or_else(|e| Err(DownloadError::Task(e.to_string())))
    }
}

/// The stop switch of a running download.
#[derive(Debug, Default)]
struct Control {
    notify: Notify,
    pause: AtomicBool,
}

impl Control {
    fn stop(&self, pause: bool) {
        self.pause.store(pause, Ordering::Relaxed);
        self.notify.notify_one();
    }
}

/// A message of the primary for a running download.
#[derive(Debug)]
enum DlSignal {
    Failure(FailureKind),
    Position(u32),
    Start(StartTransfer),
}

type Key = (UserName, RawString);

struct Entry {
    id: u64,
    /// The IP address of the primary the request went to; `None` when the request's node id is
    /// not an address (nothing to compare with).
    node_ip: Option<Ipv4Addr>,
    /// The uploader's own address, once the primary has named it (`0x1FC2`).
    uploader_ip: Option<Ipv4Addr>,
    /// The part file this download writes.
    part: PathBuf,
    ctl: Arc<Control>,
    total: u64,
    live: Arc<Live>,
    tx: mpsc::UnboundedSender<DlSignal>,
    push: Option<oneshot::Sender<BoxedStream>>,
}

pub(crate) struct DownloadHub {
    cfg: DownloadConfig,
    signal: Arc<dyn Signal>,
    events: EventSink,
    listen_port: u16,
    next_id: AtomicU64,
    active: Mutex<HashMap<Key, Entry>>,
    /// Paused downloads by id, with what is needed to start them again.
    paused: Mutex<HashMap<u64, DownloadRequest>>,
    flows: Flows,
}

impl DownloadHub {
    pub(crate) fn new(
        cfg: DownloadConfig,
        signal: Arc<dyn Signal>,
        events: EventSink,
        listen_port: u16,
    ) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            signal,
            events,
            listen_port,
            next_id: AtomicU64::new(1),
            active: Mutex::new(HashMap::new()),
            paused: Mutex::new(HashMap::new()),
            flows: Flows::new(),
        })
    }

    pub(crate) fn flows(&self) -> &Flows {
        &self.flows
    }

    fn lock_paused(&self) -> std::sync::MutexGuard<'_, HashMap<u64, DownloadRequest>> {
        self.paused.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Limit the speed of running or paused download `id`; `false` when there is none. The tables
    /// stay locked, so the download cannot end (and drop its flow) between the check and the
    /// change.
    pub(crate) fn set_rate(&self, id: u64, rate: Option<u64>) -> bool {
        let active = self.lock();
        let paused = self.lock_paused();
        if active.values().any(|e| e.id == id) || paused.contains_key(&id) {
            self.flows.set_rate(id, rate);
            true
        } else {
            false
        }
    }

    /// Cancel running or paused download `id`; `false` when there is none.
    pub(crate) fn cancel(&self, id: u64) -> bool {
        if let Some(e) = self.lock().values().find(|e| e.id == id) {
            e.ctl.stop(false);
            return true;
        }
        let Some(req) = self.lock_paused().remove(&id) else {
            return false;
        };
        self.flows.remove(id);
        self.events.download(
            id,
            &req.user,
            &req.path,
            DownloadEvent::Failed(DownloadError::Cancelled),
        );
        true
    }

    /// The running downloads (not the paused ones), by id.
    pub(crate) fn infos(&self) -> Vec<DownloadInfo> {
        let mut v: Vec<_> = self
            .lock()
            .iter()
            .map(|((user, path), e)| {
                let (state, received) = *e.live.now.lock().unwrap_or_else(PoisonError::into_inner);
                DownloadInfo {
                    id: e.id,
                    user: user.clone(),
                    node: e.live.node.clone(),
                    path: path.clone(),
                    received,
                    total: e.total,
                    state,
                }
            })
            .collect();
        v.sort_by_key(|i| i.id);
        v
    }

    /// Pause running download `id`; `false` when it is not running.
    pub(crate) fn pause(&self, id: u64) -> bool {
        match self.lock().values().find(|e| e.id == id) {
            Some(e) => {
                e.ctl.stop(true);
                true
            }
            None => false,
        }
    }

    /// Start paused download `id` again.
    pub(crate) fn resume(self: &Arc<Self>, id: u64) -> Result<DownloadHandle> {
        // The request stays parked until the restart has succeeded: a failure (the same file is
        // being fetched under another id) leaves it there for a later resume or a cancel.
        let req = self
            .lock_paused()
            .get(&id)
            .cloned()
            .ok_or(Error::InvalidRequest("download is not paused"))?;
        self.start_inner(Some(id), req, true)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Key, Entry>> {
        self.active.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a running or paused download other than `except` writes the part file `part`. Two
    /// downloads must not share one (the same file offered by two users, or the same destination
    /// chosen twice): each would compare and extend what the other writes. A paused download
    /// counts, it is resumed into that file.
    fn part_in_use(&self, active: &HashMap<Key, Entry>, part: &Path, except: Option<u64>) -> bool {
        active.values().any(|e| e.part == part)
            || self
                .lock_paused()
                .iter()
                .any(|(id, r)| Some(*id) != except && part_path(&r.dest) == part)
    }

    /// Start a download under `id`, or under the next free automatic id.
    pub(crate) fn start_with(
        self: &Arc<Self>,
        id: Option<u64>,
        req: DownloadRequest,
    ) -> Result<DownloadHandle> {
        self.start_inner(id, req, false)
    }

    /// [`start_with`](Self::start_with); `resuming` says that `id` is a parked paused download
    /// whose request this is, which is unparked once the download is registered as running.
    fn start_inner(
        self: &Arc<Self>,
        id: Option<u64>,
        req: DownloadRequest,
        resuming: bool,
    ) -> Result<DownloadHandle> {
        if req.hash.size == 0 {
            return Err(Error::InvalidRequest("file size is 0"));
        }
        if req.dest.file_name().is_none() {
            return Err(Error::InvalidRequest("destination has no file name"));
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let key = (req.user.clone(), req.path.clone());
        let part = part_path(&req.dest);
        let ctl = Arc::new(Control::default());
        let live = Live::new(req.peer.clone());
        let id = {
            let mut active = self.lock();
            if active.contains_key(&key) {
                return Err(Error::AlreadyDownloading);
            }
            if self.part_in_use(&active, &part, if resuming { id } else { None }) {
                return Err(Error::DestinationInUse);
            }
            let id = match id {
                Some(id) => {
                    if active.values().any(|e| e.id == id)
                        || (!resuming && self.lock_paused().contains_key(&id))
                    {
                        return Err(Error::InvalidRequest("download id is in use"));
                    }
                    self.next_id
                        .fetch_max(id.saturating_add(1), Ordering::Relaxed);
                    id
                }
                None => loop {
                    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                    if !active.values().any(|e| e.id == id) && !self.lock_paused().contains_key(&id)
                    {
                        break id;
                    }
                },
            };
            active.insert(
                key.clone(),
                Entry {
                    id,
                    node_ip: req.peer.addr().map(|a| *a.ip()),
                    uploader_ip: None,
                    part,
                    ctl: Arc::clone(&ctl),
                    total: u64::from(req.hash.size),
                    live: Arc::clone(&live),
                    tx,
                    push: None,
                },
            );
            if resuming {
                self.lock_paused().remove(&id);
            }
            id
        };
        let task = tokio::spawn(Arc::clone(self).run_job(id, key, req, rx, Arc::clone(&ctl), live));
        Ok(DownloadHandle { id, ctl, task })
    }

    /// Run download `id` to its end and book the result: parked when paused, removed from the
    /// active table otherwise, then reported.
    async fn run_job(
        self: Arc<Self>,
        id: u64,
        key: Key,
        req: DownloadRequest,
        rx: mpsc::UnboundedReceiver<DlSignal>,
        ctl: Arc<Control>,
        live: Arc<Live>,
    ) -> std::result::Result<PathBuf, DownloadError> {
        let job = Job {
            hub: Arc::clone(&self),
            id,
            flow: self.flows.flow(id),
            req,
            rx,
            live,
            landed: None,
        };
        let user = job.req.user.clone();
        let path = job.req.path.clone();
        let again = job.req.clone();
        let result = tokio::select! {
            r = job.run() => r,
            () = ctl.notify.notified() => Err(if ctl.pause.load(Ordering::Relaxed) {
                DownloadError::Paused
            } else {
                DownloadError::Cancelled
            }),
        };
        // The request is parked before the download leaves the active table, so a resume
        // that follows the event always finds it.
        let paused = result == Err(DownloadError::Paused);
        if paused {
            self.lock_paused().insert(id, again);
        }
        {
            let mut active = self.lock();
            if active.get(&key).is_some_and(|e| e.id == id) {
                active.remove(&key);
            }
        }
        // After the download left the table: `set_rate` only acts on known downloads, so
        // nothing can create the flow again. A paused download keeps its limit.
        if !paused {
            self.flows.remove(id);
        }
        match &result {
            Ok(path_done) => self.events.download(
                id,
                &user,
                &path,
                DownloadEvent::Completed {
                    path: path_done.clone(),
                },
            ),
            Err(e) => self
                .events
                .download(id, &user, &path, DownloadEvent::Failed(e.clone())),
        }
        result
    }

    /// Pass `sig` to the download of `key`, if the primary it came from (`node`) is the one the
    /// request was sent to. Only the IP address is compared: the UDP port of a node may change
    /// with its mapping, and the datagram source the primary reports is what it saw.
    fn send_signal(&self, key: &Key, node: &PeerId, sig: DlSignal) {
        let mut active = self.lock();
        let Some(e) = active.get_mut(key) else { return };
        if self.cfg.check_origin
            && let Some(want) = e.node_ip
            && node.addr().map(|a| *a.ip()) != Some(want)
        {
            tracing::debug!(user = %key.0, path = %key.1, "transfer message from a node that was not asked, ignored");
            return;
        }
        if let DlSignal::Start(st) = &sig {
            e.uploader_ip = Some(st.ip);
        }
        let _ = e.tx.send(sig);
    }

    /// `0x1FA4`.
    pub(crate) fn on_failure(&self, f: &TransferFailure) {
        self.send_signal(
            &(f.user.clone(), f.path.clone()),
            &f.node,
            DlSignal::Failure(f.kind()),
        );
    }

    /// `0x1FCC`.
    pub(crate) fn on_position(&self, p: &QueuePosition) {
        self.send_signal(
            &(p.user.clone(), p.path.clone()),
            &p.node,
            DlSignal::Position(p.position),
        );
    }

    /// `0x1FC2`.
    pub(crate) fn on_start(&self, st: &StartTransfer) {
        self.send_signal(
            &(st.user.clone(), st.path.clone()),
            &st.node,
            DlSignal::Start(st.clone()),
        );
    }

    /// The session ended: downloads still waiting for the primary fail; connections in progress
    /// run on.
    pub(crate) fn on_disconnect(&self) {
        let mut active = self.lock();
        for e in active.values_mut() {
            // Dropping the sender ends the wait for the primary.
            let (dead, _) = mpsc::unbounded_channel();
            e.tx = dead;
        }
    }

    /// A connection that started with `SEND` from `remote` (when known): hand it to the download
    /// that asked for it, byte-exact on name and path, with the expected size and, once the
    /// primary has named the uploader's address, from that address. Anything else is closed.
    pub(crate) fn on_send<S: Duplex + 'static>(
        &self,
        stream: S,
        req: &SendRequest,
        remote: Option<IpAddr>,
    ) {
        let sender = {
            let mut active = self.lock();
            match active.get_mut(&(req.name.clone(), req.path.clone())) {
                Some(e) if e.total == req.size && self.origin_ok(e, remote) => e.push.take(),
                _ => None,
            }
        };
        if let Some(tx) = sender {
            if tx.send(Box::new(stream)).is_err() {
                tracing::debug!("push arrived after the download gave up");
            }
        } else {
            tracing::debug!(user = %req.name, path = %req.path, "unexpected SEND");
        }
    }

    /// Whether a push from `remote` may serve `e`: always when the origin is not checked, the
    /// source is unknown or the uploader's address is not known yet; otherwise from the address
    /// the primary named, the primary that was asked, or this host (loopback).
    fn origin_ok(&self, e: &Entry, remote: Option<IpAddr>) -> bool {
        if !self.cfg.check_push_origin {
            return true;
        }
        match (e.uploader_ip, remote) {
            (Some(named), Some(got)) => {
                let got = got.to_canonical();
                got == IpAddr::V4(named)
                    || e.node_ip.is_some_and(|n| got == IpAddr::V4(n))
                    || got.is_loopback()
            }
            _ => true,
        }
    }

    fn arm_push(&self, key: &Key) -> oneshot::Receiver<BoxedStream> {
        let (tx, rx) = oneshot::channel();
        if let Some(e) = self.lock().get_mut(key) {
            e.push = Some(tx);
        }
        rx
    }

    fn send(&self, msg: &ToPrimary) {
        match msg.to_frame() {
            Ok(f) => {
                if let Err(e) = self.signal.send_frame(f) {
                    tracing::debug!(error = %e, "cannot send transfer message");
                }
            }
            Err(e) => tracing::warn!(error = %e, "cannot encode transfer message"),
        }
    }
}

/// How the data connection starts.
enum Opening {
    /// We connected: send `GET`, then read the size text.
    Get(UserName),
    /// The uploader connected and sent `SEND`: answer with the mode.
    Pushed,
}

struct Job {
    hub: Arc<DownloadHub>,
    id: u64,
    flow: Arc<Flow>,
    req: DownloadRequest,
    rx: mpsc::UnboundedReceiver<DlSignal>,
    live: Arc<Live>,
    /// Where the finished file went (differs from `req.dest` when that name was taken).
    landed: Option<PathBuf>,
}

fn io_err(e: &std::io::Error) -> DownloadError {
    DownloadError::File(e.into())
}

impl Job {
    fn emit(&self, ev: DownloadEvent) {
        self.live.update(&ev);
        self.hub
            .events
            .download(self.id, &self.req.user, &self.req.path, ev);
    }

    fn total(&self) -> u64 {
        u64::from(self.req.hash.size)
    }

    async fn run(mut self) -> std::result::Result<PathBuf, DownloadError> {
        let part = part_path(&self.req.dest);
        if self.hub.cfg.on_exists == ExistsPolicy::Fail
            && tokio::fs::symlink_metadata(&self.req.dest).await.is_ok()
        {
            return Err(DownloadError::DestinationExists);
        }
        let existing = self.inspect_part(&part).await?;
        if existing == self.total() {
            return Ok(self.landed());
        }

        self.hub.send(&ToPrimary::RequestFile(RequestFile {
            node: self.req.peer.clone(),
            user: self.req.user.clone(),
            path: self.req.path.clone(),
            queue: self.req.queue,
        }));
        self.emit(DownloadEvent::Requested);
        let start = self.wait_for_start().await?;

        let (stream, opening) = self.open_connection(&start).await?;
        self.transfer(stream, opening, &part, existing).await?;
        self.finalize(&part).await?;
        Ok(self.landed())
    }

    fn landed(&mut self) -> PathBuf {
        self.landed.take().unwrap_or_else(|| self.req.dest.clone())
    }

    /// Look at an existing part file. Returns the number of bytes to resume from. A part file that
    /// is already complete is verified and moved into place here (the returned length is then
    /// the total).
    async fn inspect_part(&mut self, part: &Path) -> std::result::Result<u64, DownloadError> {
        let len = match tokio::fs::metadata(part).await {
            Ok(m) if m.is_file() => m.len(),
            Ok(_) => {
                return Err(DownloadError::File(IoFailure::new(
                    std::io::ErrorKind::InvalidInput,
                    "part path is not a file",
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(io_err(&e)),
        };
        let total = self.total();
        if len > total {
            let _ = tokio::fs::remove_file(part).await;
            return Ok(0);
        }
        if len == total {
            match self.finalize(part).await {
                Ok(()) => return Ok(total),
                Err(DownloadError::HashMismatch) => return Ok(0),
                Err(e) => return Err(e),
            }
        }
        Ok(len)
    }

    /// Wait for `0x1FC2`; queue notices are reported, failures end the download.
    async fn wait_for_start(&mut self) -> std::result::Result<StartTransfer, DownloadError> {
        let mut deadline = Some(Instant::now() + self.hub.cfg.request_timeout);
        let mut queued = false;
        loop {
            let timer = async {
                match deadline {
                    Some(d) => sleep_until(d).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                sig = self.rx.recv() => match sig {
                    None => return Err(DownloadError::SessionClosed),
                    Some(DlSignal::Start(st)) => return Ok(st),
                    Some(DlSignal::Failure(kind)) => return Err(failure(kind)),
                    Some(DlSignal::Position(0)) => return Err(DownloadError::Busy { queue: None }),
                    Some(DlSignal::Position(position)) => {
                        // Queued: the uploader decides when to start us. The first notice
                        // starts the queue timer, the following ones do not restart it.
                        if !queued {
                            queued = true;
                            deadline = self.hub.cfg.queue_timeout.map(|t| Instant::now() + t);
                        }
                        self.emit(DownloadEvent::Queued { position });
                    }
                },
                () = timer => return Err(DownloadError::NoAnswer),
            }
        }
    }

    async fn open_connection(
        &mut self,
        st: &StartTransfer,
    ) -> std::result::Result<(BoxedStream, Opening), DownloadError> {
        let cfg = &self.hub.cfg;
        let mut why = IoFailure::new(
            std::io::ErrorKind::HostUnreachable,
            "uploader is not reachable",
        );
        if st.port != 0 {
            self.emit(DownloadEvent::Connecting);
            let addr = SocketAddrV4::new(st.ip, st.port);
            match connect_and_greet(addr, cfg.connect_timeout, cfg.greeting_timeout).await {
                Ok(s) => return Ok((Box::new(s), Opening::Get(st.local.clone()))),
                Err(e) => why = (&e).into(),
            }
        }
        if self.hub.listen_port == 0 {
            return Err(if st.port == 0 {
                DownloadError::BothFirewalled
            } else {
                DownloadError::Connect(why)
            });
        }
        // Ask the uploader to connect to us.
        let key = (self.req.user.clone(), self.req.path.clone());
        let mut pushed = self.hub.arm_push(&key);
        self.hub.send(&ToPrimary::RequestPush(RequestPush {
            node: self.req.peer.clone(),
            user: self.req.user.clone(),
            path: self.req.path.clone(),
        }));
        self.emit(DownloadEvent::WaitingForPush);
        let deadline = Instant::now() + cfg.push_timeout;
        loop {
            tokio::select! {
                s = &mut pushed => {
                    return s.map(|s| (s, Opening::Pushed)).map_err(|_| DownloadError::PushTimeout);
                }
                sig = self.rx.recv() => match sig {
                    None => return Err(DownloadError::SessionClosed),
                    Some(DlSignal::Failure(kind)) => return Err(failure(kind)),
                    Some(_) => {}
                },
                () = sleep_until(deadline) => return Err(DownloadError::PushTimeout),
            }
        }
    }

    async fn transfer(
        &self,
        mut stream: BoxedStream,
        opening: Opening,
        part: &Path,
        existing: u64,
    ) -> std::result::Result<(), DownloadError> {
        let cfg = &self.hub.cfg;
        let total = self.total();
        let overlap = existing.min(cfg.resume_overlap);
        let from = existing - overlap;
        let hash_known = self.req.hash.digest.iter().any(|&b| b != 0);
        let mode = match cfg.ranges {
            RangePolicy::Always => Mode::Ranges,
            RangePolicy::WhenHashKnown if hash_known => Mode::Ranges,
            _ => Mode::Offset(from),
        };

        // Open the part file and load the bytes that will be compared.
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(part)
            .await
            .map_err(|e| io_err(&e))?;
        let mut tail = vec![0u8; overlap as usize];
        if overlap > 0 {
            file.seek(SeekFrom::Start(from))
                .await
                .map_err(|e| io_err(&e))?;
            file.read_exact(&mut tail).await.map_err(|e| io_err(&e))?;
        }
        file.seek(SeekFrom::Start(existing))
            .await
            .map_err(|e| io_err(&e))?;

        let idle = cfg.idle_timeout;
        match opening {
            Opening::Get(local) => {
                let line = GetRequest {
                    name: local,
                    path: self.req.path.clone(),
                    mode,
                }
                .to_wire()
                .map_err(|e| {
                    DownloadError::Connect(IoFailure::new(
                        std::io::ErrorKind::InvalidInput,
                        e.to_string(),
                    ))
                })?;
                write(&mut stream, &line, idle, (existing, total)).await?;
                self.read_size_text(&mut stream, existing).await?;
            }
            Opening::Pushed => {
                write(
                    &mut stream,
                    &PushReply(mode).to_wire(),
                    idle,
                    (existing, total),
                )
                .await?;
            }
        }
        self.emit(DownloadEvent::Started {
            offset: existing,
            total,
        });

        let mut sink = Sink {
            file,
            pos: from,
            existing,
            tail,
            tail_start: from,
            total,
            reported: existing,
            recent: Vec::new(),
            keep: if mode == Mode::Ranges {
                cfg.range_overlap as usize
            } else {
                0
            },
        };
        let result = match mode {
            Mode::Offset(_) => self.receive_offset(&mut stream, &mut sink).await,
            // `Ranges`; the mode is the one this downloader chose, never a peer's.
            _ => self.receive_ranges(&mut stream, &mut sink, from).await,
        };
        let flushed = sink.file.flush().await.map_err(|e| io_err(&e));
        drop(stream);
        match result {
            // What is on disk is not what the uploader has: the part file belongs to other
            // content and is discarded. (A mismatch among the bytes received in this very
            // session is reported as `Interrupted` and keeps the file.)
            Err(DownloadError::ResumeMismatch) => {
                drop(sink);
                let _ = tokio::fs::remove_file(part).await;
                return Err(DownloadError::ResumeMismatch);
            }
            Err(e) => return Err(e),
            Ok(()) => {}
        }
        flushed
    }

    /// Read the size text of a GET answer: it must be the expected size in decimal. A prefix of
    /// `INVALID REQUEST` is a refusal.
    async fn read_size_text<S: AsyncRead + Unpin>(
        &self,
        stream: &mut S,
        existing: u64,
    ) -> std::result::Result<(), DownloadError> {
        let expected = size_text(self.total());
        let mut got = vec![0u8; expected.len()];
        let mut n = 0;
        while n < got.len() {
            let r = timeout(self.hub.cfg.idle_timeout, stream.read(&mut got[n..]))
                .await
                .map_err(|_| io_timeout("size text", existing, self.total()))?
                .map_err(|e| interrupted(existing, self.total(), &e))?;
            if r == 0 {
                break;
            }
            n += r;
            if got[..n] != expected.as_bytes()[..n] {
                break;
            }
        }
        if n == got.len() && got == expected.as_bytes() {
            return Ok(());
        }
        if INVALID_REQUEST.starts_with(&got[..n]) {
            Err(DownloadError::InvalidRequest)
        } else if n == 0 {
            Err(DownloadError::Interrupted {
                received: existing,
                total: self.total(),
                reason: IoFailure::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "connection closed before the size",
                ),
            })
        } else {
            Err(DownloadError::SizeMismatch)
        }
    }

    async fn receive_offset<S: AsyncRead + Unpin>(
        &self,
        stream: &mut S,
        sink: &mut Sink,
    ) -> std::result::Result<(), DownloadError> {
        let mut buf = vec![0u8; BUF];
        while sink.pos < sink.total {
            let want = (sink.total - sink.pos).min(BUF as u64) as usize;
            let n = self.read_some(stream, &mut buf[..want], sink).await?;
            sink.push(&buf[..n]).await?;
            self.progress(sink);
        }
        Ok(())
    }

    /// Range mode: keep `range_window` requests outstanding, read the answers in request order,
    /// then tell the uploader we are done with two ignored markers and close (§4.2).
    async fn receive_ranges<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        sink: &mut Sink,
        from: u64,
    ) -> std::result::Result<(), DownloadError> {
        let cfg = &self.hub.cfg;
        let idle = cfg.idle_timeout;
        let mut plan = RangePlan::new(cfg, from, sink.total);
        let mut pending: VecDeque<(u64, u64)> = VecDeque::new();
        let mut buf = vec![0u8; BUF];
        loop {
            let mut batch = Vec::new();
            while pending.len() < cfg.range_window.clamp(1, MAX_OUTSTANDING) {
                let Some((s, e)) = plan.next() else { break };
                let rec = RangeRecord {
                    start: s as u32,
                    end: e as u32,
                };
                batch.extend_from_slice(&rec.to_bytes());
                pending.push_back((s, e));
            }
            if !batch.is_empty() {
                write(
                    stream,
                    &batch,
                    idle,
                    (sink.pos.max(sink.existing), sink.total),
                )
                .await?;
            }
            let Some(&(s, e)) = pending.front() else {
                break;
            };
            let mut head = [0u8; RangeRecord::LEN];
            let mut got = 0;
            while got < head.len() {
                got += self.read_some(stream, &mut head[got..], sink).await?;
            }
            let rec = RangeRecord::from_bytes(head);
            if u64::from(rec.start) != s || u64::from(rec.end) != e {
                return Err(DownloadError::SizeMismatch);
            }
            let (mut at, mut left) = (s, e - s);
            while left > 0 {
                let want = left.min(BUF as u64) as usize;
                let n = self.read_some(stream, &mut buf[..want], sink).await?;
                sink.push_at(at, &buf[..n]).await?;
                at += n as u64;
                left -= n as u64;
                self.progress(sink);
            }
            pending.pop_front();
        }
        // Best effort: the file is complete whether or not the uploader hears the markers.
        let mut end = [0u8; 2 * RangeRecord::LEN];
        end[..8].copy_from_slice(&RangeRecord::IGNORED.to_bytes());
        end[8..].copy_from_slice(&RangeRecord::IGNORED.to_bytes());
        let _ = write(stream, &end, idle, (sink.total, sink.total)).await;
        Ok(())
    }

    async fn read_some<S: AsyncRead + Unpin>(
        &self,
        stream: &mut S,
        buf: &mut [u8],
        sink: &Sink,
    ) -> std::result::Result<usize, DownloadError> {
        let gone = |reason: IoFailure| DownloadError::Interrupted {
            received: sink.pos.max(sink.existing),
            total: sink.total,
            reason,
        };
        let want = self.flow.chunk(buf.len());
        match timeout(self.hub.cfg.idle_timeout, stream.read(&mut buf[..want])).await {
            Err(_) => Err(gone(IoFailure::new(
                std::io::ErrorKind::TimedOut,
                "no data",
            ))),
            Ok(Err(e)) => Err(gone((&e).into())),
            Ok(Ok(0)) => Err(gone(IoFailure::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed",
            ))),
            Ok(Ok(n)) => {
                self.flow.pass(n).await;
                Ok(n)
            }
        }
    }

    fn progress(&self, sink: &mut Sink) {
        let received = sink.pos.max(sink.existing);
        if received - sink.reported >= PROGRESS_STEP || received == sink.total {
            sink.reported = received;
            self.emit(DownloadEvent::Progress {
                received,
                total: sink.total,
            });
        }
    }

    /// Check the hash of the complete part file and move it to its destination.
    async fn finalize(&mut self, part: &Path) -> std::result::Result<(), DownloadError> {
        let total = self.total();
        if self.req.hash.digest.iter().any(|&b| b != 0) {
            let h = file_hash(part, total).await.map_err(|e| io_err(&e))?;
            if h.digest != self.req.hash.digest {
                let _ = tokio::fs::remove_file(part).await;
                return Err(DownloadError::HashMismatch);
            }
        }
        let target = self.claim_destination().await?;
        if let Err(e) = tokio::fs::rename(part, &target).await {
            let _ = tokio::fs::remove_file(&target).await;
            return Err(io_err(&e));
        }
        self.landed = Some(target);
        Ok(())
    }

    /// Reserve the final name without replacing anything: the name is created empty with
    /// `create_new` (atomic), and the finished part file is then renamed over our own placeholder.
    async fn claim_destination(&self) -> std::result::Result<PathBuf, DownloadError> {
        let dest = &self.req.dest;
        let mut candidate = dest.clone();
        for n in 0..=MAX_RENAMES {
            if n > 0 {
                if self.hub.cfg.on_exists == ExistsPolicy::Fail {
                    break;
                }
                candidate = numbered(dest, n);
            }
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
                .await
            {
                Ok(_) => return Ok(candidate),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(io_err(&e)),
            }
        }
        Err(DownloadError::DestinationExists)
    }
}

/// How many alternative names are tried before giving up.
const MAX_RENAMES: u32 = 999;

/// `dir/name (n).ext` for `dir/name.ext`.
fn numbered(dest: &Path, n: u32) -> PathBuf {
    let stem = dest.file_stem().unwrap_or_default().to_string_lossy();
    let name = match dest.extension() {
        Some(ext) => format!("{stem} ({n}).{}", ext.to_string_lossy()),
        None => format!("{stem} ({n})"),
    };
    dest.with_file_name(name)
}

/// The request schedule of range mode: the first range is `step` bytes, every later one starts
/// `overlap` bytes before the end of the previous and reaches `step` bytes past it.
struct RangePlan {
    step: u64,
    overlap: u64,
    from: u64,
    total: u64,
    prev_end: Option<u64>,
}

impl RangePlan {
    fn new(cfg: &DownloadConfig, from: u64, total: u64) -> Self {
        Self {
            step: u64::from(cfg.range_step.max(1)),
            overlap: u64::from(cfg.range_overlap),
            from,
            total,
            prev_end: None,
        }
    }

    fn next(&mut self) -> Option<(u64, u64)> {
        let (start, end) = match self.prev_end {
            None => (self.from, (self.from + self.step).min(self.total)),
            Some(p) => (
                p.saturating_sub(self.overlap).max(self.from),
                (p + self.step).min(self.total),
            ),
        };
        if self.prev_end.is_some_and(|p| p >= self.total) || start >= end {
            return None;
        }
        self.prev_end = Some(end);
        Some((start, end))
    }
}

/// The part file being written. `pos` is the absolute offset of the next incoming byte; bytes
/// below `existing` are compared with `tail` instead of written (resume check).
struct Sink {
    file: File,
    pos: u64,
    existing: u64,
    tail: Vec<u8>,
    tail_start: u64,
    total: u64,
    reported: u64,
    /// The last `keep` bytes received, to check the overlap of the next range against.
    recent: Vec<u8>,
    keep: usize,
}

impl Sink {
    /// Accept `data` that belongs at absolute offset `at`. Bytes below the write position were
    /// already received (range overlap) and must be identical.
    async fn push_at(
        &mut self,
        mut at: u64,
        mut data: &[u8],
    ) -> std::result::Result<(), DownloadError> {
        if at > self.pos {
            return Err(DownloadError::SizeMismatch);
        }
        if at < self.pos {
            let back = (self.pos - at) as usize;
            let k = back.min(data.len());
            let Some(from) = self.recent.len().checked_sub(back) else {
                return Err(DownloadError::SizeMismatch);
            };
            if self.recent[from..from + k] != data[..k] {
                // The uploader contradicts itself within one transfer; what is on disk is
                // not in question, so the part file stays for a retry from another source.
                return Err(DownloadError::Interrupted {
                    received: self.pos.max(self.existing),
                    total: self.total,
                    reason: IoFailure::new(
                        std::io::ErrorKind::InvalidData,
                        "range overlap differs from the data received before",
                    ),
                });
            }
            at += k as u64;
            data = &data[k..];
            debug_assert!(data.is_empty() || at == self.pos);
        }
        self.push(data).await
    }

    async fn push(&mut self, data: &[u8]) -> std::result::Result<(), DownloadError> {
        let all = data;
        self.accept(data).await?;
        if self.keep > 0 {
            self.recent.extend_from_slice(all);
            let excess = self.recent.len().saturating_sub(self.keep);
            self.recent.drain(..excess);
        }
        Ok(())
    }

    async fn accept(&mut self, mut data: &[u8]) -> std::result::Result<(), DownloadError> {
        if self.pos < self.existing {
            let k = ((self.existing - self.pos) as usize).min(data.len());
            let at = (self.pos - self.tail_start) as usize;
            if self.tail[at..at + k] != data[..k] {
                return Err(DownloadError::ResumeMismatch);
            }
            self.pos += k as u64;
            data = &data[k..];
        }
        if !data.is_empty() {
            self.file.write_all(data).await.map_err(|e| io_err(&e))?;
            self.pos += data.len() as u64;
        }
        Ok(())
    }
}

fn failure(kind: FailureKind) -> DownloadError {
    match kind {
        FailureKind::Busy { queue } => DownloadError::Busy { queue },
        FailureKind::Failed(text) => DownloadError::Refused(text),
        // A kind this version does not know: it is a refusal all the same.
        _ => DownloadError::Refused(RawString::default()),
    }
}

fn io_timeout(what: &str, received: u64, total: u64) -> DownloadError {
    DownloadError::Interrupted {
        received,
        total,
        reason: IoFailure::new(std::io::ErrorKind::TimedOut, format!("timed out: {what}")),
    }
}

fn interrupted(received: u64, total: u64, e: &std::io::Error) -> DownloadError {
    DownloadError::Interrupted {
        received,
        total,
        reason: e.into(),
    }
}

/// Write `data` within `limit`. A failure is reported as [`DownloadError::Interrupted`] with
/// `progress` (bytes received so far and the total).
async fn write<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
    limit: Duration,
    progress: (u64, u64),
) -> std::result::Result<(), DownloadError> {
    timeout(limit, async {
        w.write_all(data).await?;
        w.flush().await
    })
    .await
    .map_err(|_| io_timeout("write", progress.0, progress.1))?
    .map_err(|e| interrupted(progress.0, progress.1, &e))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn the_listing_follows_the_events() {
        let live = Live::new(PeerId::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1)));
        let now = || *live.now.lock().unwrap();
        assert_eq!(now(), (DownloadState::Requested, 0));
        live.update(&DownloadEvent::Queued { position: 3 });
        assert_eq!(now(), (DownloadState::Queued { position: 3 }, 0));
        live.update(&DownloadEvent::Connecting);
        assert_eq!(now(), (DownloadState::Connecting, 0));
        live.update(&DownloadEvent::Started {
            offset: 4096,
            total: 10_000,
        });
        assert_eq!(now(), (DownloadState::Receiving, 4096));
        live.update(&DownloadEvent::Progress {
            received: 9000,
            total: 10_000,
        });
        assert_eq!(now(), (DownloadState::Receiving, 9000));
    }
}
