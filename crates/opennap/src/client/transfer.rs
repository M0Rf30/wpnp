//! Data connections of the client (07 §9, §5.2): the acceptor, downloads by GET or by receiving
//! a push, uploads by serving a GET or pushing, and direct browse lists.
//!
//! The wire is the plain-text conversation of 05-transfer §4 with the OpenNap differences of
//! 07 §9.4/§9.5: offsets only, the OpenNap nick as the name, no hash. Connecting and sending
//! file bytes reuse the primitives of [`wpnp_transfer::direct`].

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;
use wpnp_transfer::direct::{connect_greeted, open_shared, send_from_offset_paced};
use wpnp_transfer::download::part_path;
use wpnp_transfer::names::safe_file_name;
use wpnp_transfer::rate::{Flow, Throttle};
use wpnp_transfer::share::ShareFile as LocalFile;

use super::events::{Browse, Event, TransferEvent};
use super::share::{proto_file, virtual_path};
use super::shared::Data;
use crate::error::{Error, Result};
use crate::proto::{
    ClientMsg, FileOffer, MAX_SIZE_DIGITS, NickPath, SearchHit, ShareFile, SizeReply, Text,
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
pub struct DownloadRequest {
    /// The uploader.
    pub nick: Text,
    /// The path exactly as in the search result or browse entry.
    pub path: Text,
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

impl DownloadRequest {
    /// A download of `path` from `nick` into `dest`, resuming, without a probe.
    #[must_use]
    pub fn new(nick: impl Into<Text>, path: impl Into<Text>, dest: impl Into<PathBuf>) -> Self {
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
    /// [`safe_file_name`](wpnp_transfer::names::safe_file_name).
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
}

/// How far a download got.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    /// Bytes of the file present, resumed part included.
    pub done: u64,
    /// File size; 0 until the uploader announced it.
    pub total: u64,
}

/// A finished download.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    pub(crate) progress: watch::Receiver<Progress>,
    pub(crate) cancel: CancellationToken,
    pub(crate) flow: Arc<Flow>,
}

impl Download {
    /// The ID used in [`TransferEvent`]s.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The current progress.
    #[must_use]
    pub fn progress(&self) -> Progress {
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
    pub req: DownloadRequest,
    pub reply: oneshot::Sender<Result<DownloadOutcome>>,
    pub progress: watch::Sender<Progress>,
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
pub enum UploadState {
    /// Accepted (`608`): the slot is held until the downloader connects or the reservation
    /// expires. There is no waiting line; without a free slot a request is refused.
    Reserved,
    /// Data is flowing.
    Active,
}

/// One upload, reserved or running ([`DataServer::uploads`](super::DataServer::uploads)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadInfo {
    /// The ID of its events and of [`DataServer::cancel_upload`](super::DataServer::cancel_upload).
    pub id: u64,
    /// The downloader.
    pub nick: Text,
    /// The shared path.
    pub path: Text,
    /// File size.
    pub size: u64,
    /// Bytes of the file the downloader has: the resume offset plus what was sent; 0 while only
    /// reserved.
    pub sent: u64,
    /// Reserved or running.
    pub state: UploadState,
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
    nick: Text,
    path: Text,
    ctl: Arc<UploadCtl>,
}

struct Reservation {
    id: u64,
    nick: Vec<u8>,
    nick_text: Text,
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
type PushResult = std::result::Result<PushConn, Text>;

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
    Reserved { nick: Text, path: Text },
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
        let nick_text = Text::copy(nick);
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
            path: Text::copy(&r.path),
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
    pub fn uploads(&self) -> Vec<UploadInfo> {
        let mut t = self.lock();
        let now = Instant::now();
        t.reservations.retain(|r| r.expires > now);
        let reserved = t.reservations.iter().map(|r| UploadInfo {
            id: r.id,
            nick: r.nick_text.clone(),
            path: Text::copy(&r.path),
            size: r.file.size,
            sent: 0,
            state: UploadState::Reserved,
        });
        let active = t.active.iter().map(|a| UploadInfo {
            id: a.id,
            nick: a.nick.clone(),
            path: a.path.clone(),
            size: a.ctl.size(),
            sent: a.ctl.sent(),
            state: UploadState::Active,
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
                path: Text::copy(&r.path),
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
    pub fn refuse_push(&self, nick: Option<&[u8]>, text: &Text) -> bool {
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

/// The bytes available on the connection, consumed. Empty at end of stream.
async fn take_available(conn: &mut Conn, limit: Duration) -> Result<Vec<u8>> {
    let buf = tokio::time::timeout(limit, conn.fill_buf())
        .await
        .map_err(|_| timed_out("data connection"))??;
    let v = buf.to_vec();
    conn.consume(v.len());
    Ok(v)
}

fn trim_end(mut b: &[u8]) -> &[u8] {
    while let [rest @ .., b'\r' | b'\n' | 0 | b' '] = b {
        b = rest;
    }
    b
}

/// `<nick> "<path>" <number>`; `None` while incomplete or malformed.
fn parse_line(buf: &[u8]) -> Option<(Text, Text, u64)> {
    let mut a = crate::proto::Args::new(trim_end(buf));
    let nick = a.word()?;
    let path = a.quoted()?;
    let n = a.number()?;
    a.is_empty()
        .then(|| (Text::copy(nick), Text::copy(path), n))
}

/// Read a request line that has no terminator: parse what arrived, and keep reading while it
/// does not parse or the number may continue.
async fn read_request(
    conn: &mut Conn,
    mut buf: Vec<u8>,
    limit: Duration,
) -> Result<Option<(Text, Text, u64)>> {
    loop {
        if buf.len() > MAX_REQUEST {
            return Ok(None);
        }
        if let Some(t) = parse_line(&buf) {
            match tokio::time::timeout(SETTLE, take_available(conn, SETTLE)).await {
                Ok(Ok(more)) if !more.is_empty() => {
                    buf.extend_from_slice(&more);
                    continue;
                }
                _ => return Ok(Some(t)),
            }
        }
        let more = take_available(conn, limit).await?;
        if more.is_empty() {
            return Ok(None);
        }
        buf.extend_from_slice(&more);
    }
}

// ---------------------------------------------------------------------------------------------
// the acceptor
// ---------------------------------------------------------------------------------------------

/// Accept data connections until the session ends.
/// Whether a server-supplied data address is worth dialling: a real unicast host and a port.
fn sane_peer(addr: SocketAddr) -> bool {
    let ip = addr.ip();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(v4) => !v4.is_broadcast(),
            IpAddr::V6(_) => true,
        }
}

/// Open a data connection to an address the server (or another user) supplied and wait for the
/// greeting. Refuses addresses that cannot be a peer (`0.0.0.0`, broadcast, multicast, port 0).
pub(crate) async fn dial(addr: SocketAddr, limit: Duration) -> std::io::Result<TcpStream> {
    if !sane_peer(addr) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("not a usable peer address: {addr}"),
        ));
    }
    connect_greeted(addr, limit, limit).await
}

pub(crate) async fn accept_loop(sh: Arc<Data>, listener: TcpListener) {
    let slots = Arc::new(tokio::sync::Semaphore::new(
        sh.cfg.max_data_connections.max(1),
    ));
    loop {
        tokio::select! {
            () = sh.token.cancelled() => break,
            r = listener.accept() => match r {
                Ok((stream, peer)) => {
                    let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
                        tracing::debug!(%peer, "too many data connections; closing");
                        continue;
                    };
                    let sh = Arc::clone(&sh);
                    tokio::spawn(async move {
                        let _slot = slot;
                        if let Err(e) = serve_conn(&sh, stream).await {
                            tracing::debug!(%peer, "data connection ended: {e}");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

async fn serve_conn(sh: &Arc<Data>, stream: TcpStream) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let limit = sh.cfg.data_connect_timeout;
    let mut conn = BufReader::new(stream);
    conn.write_all(b"1").await?;
    conn.flush().await?;
    let mut kw = [0u8; 3];
    tokio::time::timeout(limit, conn.read_exact(&mut kw))
        .await
        .map_err(|_| timed_out("request keyword"))??;
    match &kw {
        b"GET" => serve_get(sh, conn).await,
        b"SEN" => {
            let mut d = [0u8; 1];
            tokio::time::timeout(limit, conn.read_exact(&mut d))
                .await
                .map_err(|_| timed_out("request keyword"))??;
            if d[0] == b'D' {
                serve_send(sh, conn).await
            } else {
                Ok(())
            }
        }
        _ => Ok(()),
    }
}

/// How long to wait for the rest of the line when only `LIST` has arrived after `GET`.
const LIST_GRACE: Duration = Duration::from_millis(250);

/// After `GET`: `LIST` (the rest of `GETLIST`, nothing may follow it) or a download request. A
/// nick called `LIST` is followed by a space (07 §18 Q8). Without a reservation the connection is
/// closed without a word, as WinMX does (07 §18 Q3).
async fn serve_get(sh: &Arc<Data>, mut conn: Conn) -> Result<()> {
    let limit = sh.cfg.data_connect_timeout;
    let mut first = tokio::time::timeout(limit, conn.fill_buf())
        .await
        .map_err(|_| timed_out("request line"))??
        .to_vec();
    conn.consume(first.len());
    if first == b"LIST"
        && let Ok(Ok(more)) = tokio::time::timeout(LIST_GRACE, conn.fill_buf()).await
    {
        let more = more.to_vec();
        conn.consume(more.len());
        first.extend_from_slice(&more);
    }
    if first.starts_with(b"LIST") && first.get(4) != Some(&b' ') {
        if !sh.transfers.take_list_grant() {
            return Ok(());
        }
        return serve_list(sh, conn).await;
    }
    let Some((nick, path, offset)) = read_request(&mut conn, first, limit).await? else {
        conn.write_all(INVALID_REQUEST).await?;
        return Ok(());
    };
    let Some((file, guard)) = sh.transfers.take_reservation(&nick, &path) else {
        return Ok(());
    };
    upload_get(sh, conn, nick, path, offset, &file, guard).await
}

/// After `SEND`: `LIST <nick>` (a firewalled browse target) or a push of a file to a download.
async fn serve_send(sh: &Arc<Data>, mut conn: Conn) -> Result<()> {
    let limit = sh.cfg.data_connect_timeout;
    let first = tokio::time::timeout(limit, conn.fill_buf())
        .await
        .map_err(|_| timed_out("request line"))??
        .to_vec();
    if first.starts_with(b"LIST ") && first.get(5) != Some(&b'"') {
        conn.consume(5);
        let mut line = Vec::new();
        (&mut conn)
            .take(MAX_REQUEST as u64)
            .read_until(b'\n', &mut line)
            .await?;
        let nick = trim_end(&line).to_vec();
        if let Some(tx) = sh.transfers.take_list(&nick) {
            let _ = tx.send(conn);
        }
        return Ok(());
    }
    conn.consume(first.len());
    let Some((nick, path, size)) = read_request(&mut conn, first, limit).await? else {
        conn.write_all(INVALID_REQUEST).await?;
        return Ok(());
    };
    match sh.transfers.take_push(&nick, &path) {
        Some(tx) => {
            let _ = tx.send(Ok(PushConn { conn, size }));
        }
        None => conn.write_all(INVALID_REQUEST).await?,
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// uploads
// ---------------------------------------------------------------------------------------------

/// Run a transfer future until it ends, the user cancels it or the data side is shut down.
async fn interruptible<T>(
    token: &CancellationToken,
    cancel: &CancellationToken,
    f: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        r = f => r,
        () = cancel.cancelled() => Err(Error::Cancelled),
        () = token.cancelled() => Err(Error::Closed),
    }
}

/// Send the file as an upload: paced by the upload limits, reporting progress.
#[allow(clippy::too_many_arguments)]
async fn send_file(
    sh: &Data,
    conn: &mut Conn,
    f: &mut tokio::fs::File,
    guard: &ActiveGuard,
    nick: &Text,
    path: &Text,
    offset: u64,
    size: u64,
) -> Result<u64> {
    let ctl = &guard.ctl;
    ctl.start(offset, size);
    let every = sh.cfg.progress_interval;
    let mut last = Instant::now();
    let n = send_from_offset_paced(
        conn,
        f,
        offset,
        size,
        sh.cfg.data_idle_timeout,
        &ctl.flow,
        |_| {
            if !every.is_zero() && last.elapsed() >= every {
                last = Instant::now();
                sh.emit(Event::Transfer(TransferEvent::UploadProgress {
                    id: guard.id,
                    nick: nick.clone(),
                    path: path.clone(),
                    sent: ctl.sent(),
                    size,
                }));
            }
        },
    )
    .await?;
    let _ = conn.shutdown().await;
    Ok(n)
}

fn upload_end(sh: &Data, generation: u64, id: u64, nick: Text, path: Text, r: &Result<u64>) {
    sh.send_in(generation, ClientMsg::UploadEnd);
    sh.emit(Event::Transfer(match r {
        Ok(bytes) => TransferEvent::UploadDone {
            id,
            nick,
            path,
            bytes: *bytes,
        },
        Err(e) => TransferEvent::UploadFailed {
            id,
            nick,
            path,
            reason: e.to_string(),
        },
    }));
}

/// Serve a downloader that connected to us.
async fn upload_get(
    sh: &Arc<Data>,
    mut conn: Conn,
    nick: Text,
    path: Text,
    offset: u64,
    file: &LocalFile,
    guard: ActiveGuard,
) -> Result<()> {
    let id = guard.id;
    let (mut f, size) = match open_shared(file).await {
        Ok(x) => x,
        Err(e) => {
            conn.write_all(b"FILE NOT FOUND").await?;
            sh.emit(Event::Transfer(TransferEvent::UploadFailed {
                id,
                nick,
                path,
                reason: e.to_string(),
            }));
            return Ok(());
        }
    };
    // `size` is the total; a resume offset must lie inside it (07 §18 Q2).
    if offset > size || (offset == size && size > 0) {
        conn.write_all(INVALID_REQUEST).await?;
        return Ok(());
    }
    conn.write_all(size.to_string().as_bytes()).await?;
    let generation = sh.generation();
    sh.send(ClientMsg::UploadBegin);
    sh.emit(Event::Transfer(TransferEvent::UploadStarted {
        id,
        nick: nick.clone(),
        path: path.clone(),
        size,
        offset,
    }));
    let r = interruptible(
        &sh.token,
        &guard.ctl.token,
        send_file(sh, &mut conn, &mut f, &guard, &nick, &path, offset, size),
    )
    .await;
    upload_end(sh, generation, id, nick, path, &r);
    Ok(())
}

/// Connect to the downloader of a `501` and push the file (07 §9.5).
pub(crate) async fn push_upload(
    sh: Arc<Data>,
    offer: FileOffer,
    file: Arc<LocalFile>,
    guard: ActiveGuard,
) {
    let id = guard.id;
    let (nick, path) = (offer.nick.clone(), offer.path.clone());
    // 0 until the upload starts, then the attached session's generation + 1
    let started = Arc::new(AtomicU64::new(0));
    let r = interruptible(
        &sh.token,
        &guard.ctl.token,
        push_inner(&sh, &guard, &offer, &file, Arc::clone(&started)),
    )
    .await;
    let began = started.load(Ordering::Relaxed);
    if began > 0 {
        upload_end(&sh, began - 1, id, nick, path, &r);
    } else if let Err(e) = r {
        sh.emit(Event::Transfer(TransferEvent::UploadFailed {
            id,
            nick,
            path,
            reason: e.to_string(),
        }));
    }
}

async fn push_inner(
    sh: &Arc<Data>,
    guard: &ActiveGuard,
    offer: &FileOffer,
    file: &LocalFile,
    started: Arc<AtomicU64>,
) -> Result<u64> {
    if offer.port == 0 {
        return Err(Error::Transfer(
            "the downloader announced no data port".into(),
        ));
    }
    let limit = sh.cfg.data_connect_timeout;
    let addr = SocketAddr::new(IpAddr::V4(offer.ip), offer.port);
    let stream = match dial(addr, limit).await {
        Ok(s) => s,
        Err(e) => {
            sh.send(ClientMsg::CantConnect(offer.nick.clone()));
            return Err(e.into());
        }
    };
    let _ = stream.set_nodelay(true);
    let mut conn = BufReader::new(stream);
    let (mut f, size) = open_shared(file).await?;
    let mut line = Vec::with_capacity(offer.path.len() + sh.nick.len() + 32);
    line.extend_from_slice(b"SEND");
    line.extend_from_slice(&sh.nick);
    line.extend_from_slice(b" \"");
    line.extend_from_slice(&offer.path);
    line.extend_from_slice(b"\" ");
    line.extend_from_slice(size.to_string().as_bytes());
    conn.write_all(&line).await?;
    conn.flush().await?;
    let reply = take_available(&mut conn, sh.cfg.data_idle_timeout).await?;
    let offset = parse_u64(trim_end(&reply))
        .filter(|&o| o <= size)
        .ok_or_else(|| Error::Transfer("the downloader did not answer with an offset".into()))?;
    started.store(sh.generation() + 1, Ordering::Relaxed);
    sh.send(ClientMsg::UploadBegin);
    sh.emit(Event::Transfer(TransferEvent::UploadStarted {
        id: guard.id,
        nick: offer.nick.clone(),
        path: offer.path.clone(),
        size,
        offset,
    }));
    send_file(
        sh,
        &mut conn,
        &mut f,
        guard,
        &offer.nick,
        &offer.path,
        offset,
        size,
    )
    .await
}

/// Decide a `607`: reserve a slot and tell the server (`608`), or decline (`609`/`619`).
pub(crate) fn answer_upload_request(sh: &Data, req: &NickPath) {
    let snapshot = sh.snapshot();
    let verdict = match snapshot.get(virtual_path(&req.path)) {
        None => Err(Refusal::NotShared),
        Some(file) => sh.transfers.reserve(
            sh.id(),
            &req.nick,
            &req.path,
            Arc::clone(file),
            sh.cfg.reservation_timeout,
            sh.cfg.max_uploads,
            sh.cfg.max_uploads_per_user,
        ),
    };
    match verdict {
        Ok(id) => {
            sh.send(ClientMsg::UploadAccept(req.clone()));
            sh.emit(Event::Transfer(TransferEvent::UploadAccepted {
                id,
                nick: req.nick.clone(),
                path: req.path.clone(),
            }));
        }
        Err(why) => {
            let (msg, reason) = match why {
                Refusal::NotShared => (ClientMsg::AcceptFailed(req.clone()), "not shared"),
                Refusal::Busy => (ClientMsg::AcceptFailed(req.clone()), "no free upload slot"),
                Refusal::UserLimit(limit) => (
                    ClientMsg::LimitReached {
                        nick: req.nick.clone(),
                        path: req.path.clone(),
                        limit,
                    },
                    "per-user limit",
                ),
            };
            sh.send(msg);
            sh.emit(Event::Transfer(TransferEvent::UploadRefused {
                nick: req.nick.clone(),
                path: req.path.clone(),
                reason,
            }));
        }
    }
}

/// A `501`: connect to the downloader and push the file we accepted earlier.
pub(crate) fn start_push(sh: &Arc<Data>, offer: FileOffer) {
    let Some((file, guard)) = sh.transfers.take_reservation(&offer.nick, &offer.path) else {
        tracing::debug!(nick = %offer.nick, "501 without an accepted request");
        return;
    };
    tokio::spawn(push_upload(Arc::clone(sh), offer, file, guard));
}

// ---------------------------------------------------------------------------------------------
// downloads
// ---------------------------------------------------------------------------------------------

/// Run a download whose source is known and report the result to its handle.
pub(crate) async fn run_download(sh: Arc<Data>, job: PendingDownload, source: Source) {
    let PendingDownload {
        id,
        req,
        reply,
        progress,
        cancel,
        flow,
        ..
    } = job;
    let r = tokio::select! {
        r = download_inner(&sh, id, &req, source, &progress, &flow) => r,
        () = cancel.cancelled() => Err(Error::Cancelled),
        () = sh.token.cancelled() => Err(Error::Closed),
    };
    sh.emit(Event::Transfer(match &r {
        Ok(_) => TransferEvent::DownloadDone {
            id,
            nick: req.nick.clone(),
            path: req.path.clone(),
            dest: req.dest.clone(),
        },
        Err(e) => TransferEvent::DownloadFailed {
            id,
            nick: req.nick.clone(),
            path: req.path.clone(),
            reason: e.to_string(),
        },
    }));
    let _ = reply.send(r);
}

async fn download_inner(
    sh: &Arc<Data>,
    id: u64,
    req: &DownloadRequest,
    source: Source,
    progress: &watch::Sender<Progress>,
    flow: &Flow,
) -> Result<DownloadOutcome> {
    let part = part_path(&req.dest);
    let idle = sh.cfg.data_idle_timeout;
    if let Some(dir) = req.dest.parent().filter(|d| !d.as_os_str().is_empty()) {
        tokio::fs::create_dir_all(dir).await?;
    }
    let have = match tokio::fs::metadata(&part).await {
        Ok(m) if req.resume => m.len(),
        Ok(_) => {
            tokio::fs::remove_file(&part).await?;
            0
        }
        Err(_) => 0,
    };

    if let Some(size) = req.size.filter(|&s| s == have) {
        // the part file is already complete: an uploader would answer `INVALID REQUEST` to an
        // offset at the end, so there is nothing to ask for
        return finish_complete(req, &part, size, progress).await;
    }

    let (mut conn, size) = match source {
        Source::Direct(addr) => {
            let limit = sh.cfg.data_connect_timeout;
            let stream = match dial(addr, limit).await {
                Ok(s) => s,
                Err(e) => {
                    sh.send(ClientMsg::CantConnect(req.nick.clone()));
                    return Err(e.into());
                }
            };
            let _ = stream.set_nodelay(true);
            let mut conn = BufReader::new(stream);
            let mut line = Vec::with_capacity(req.path.len() + sh.nick.len() + 32);
            line.extend_from_slice(b"GET");
            line.extend_from_slice(&sh.nick);
            line.extend_from_slice(b" \"");
            line.extend_from_slice(&req.path);
            line.extend_from_slice(b"\" ");
            line.extend_from_slice(have.to_string().as_bytes());
            conn.write_all(&line).await?;
            conn.flush().await?;
            let size = read_size(&mut conn, req.size, idle).await?;
            (conn, size)
        }
        Source::Push(mut wait) => {
            let pc = tokio::time::timeout(sh.cfg.push_timeout, &mut wait.rx)
                .await
                .map_err(|_| timed_out("push from the uploader"))?
                .map_err(|_| Error::Closed)?
                .map_err(Error::Refused)?;
            let PushConn { mut conn, size } = pc;
            if req.size.is_some_and(|e| e != size) {
                let _ = conn.write_all(INVALID_REQUEST).await;
                return Err(Error::Transfer(format!(
                    "the uploader announced {size} bytes, expected {}",
                    req.size.unwrap_or_default()
                )));
            }
            if have > size {
                let _ = conn.write_all(INVALID_REQUEST).await;
            } else {
                conn.write_all(have.to_string().as_bytes()).await?;
                conn.flush().await?;
            }
            (conn, size)
        }
    };
    if have > size {
        let _ = tokio::fs::remove_file(&part).await;
        return Err(Error::Transfer(
            "the partial file is larger than the file; it was removed".into(),
        ));
    }
    let _ = progress.send(Progress {
        done: have,
        total: size,
    });
    let generation = sh.generation();
    sh.send(ClientMsg::DownloadBegin);
    sh.emit(Event::Transfer(TransferEvent::DownloadStarted {
        id,
        nick: req.nick.clone(),
        path: req.path.clone(),
        size,
        offset: have,
    }));
    let r = receive(&mut conn, &part, have, size, idle, progress, flow).await;
    sh.send_in(generation, ClientMsg::DownloadEnd);
    r?;
    let _ = tokio::fs::remove_file(&req.dest).await;
    tokio::fs::rename(&part, &req.dest).await?;
    Ok(DownloadOutcome {
        path: req.dest.clone(),
        size,
        resumed_from: have,
    })
}

/// Turn a part file that already holds the whole file into the result.
async fn finish_complete(
    req: &DownloadRequest,
    part: &std::path::Path,
    size: u64,
    progress: &watch::Sender<Progress>,
) -> Result<DownloadOutcome> {
    tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(part)
        .await?;
    let _ = tokio::fs::remove_file(&req.dest).await;
    tokio::fs::rename(part, &req.dest).await?;
    let _ = progress.send(Progress {
        done: size,
        total: size,
    });
    Ok(DownloadOutcome {
        path: req.dest.clone(),
        size,
        resumed_from: size,
    })
}

/// Append the data to the partial file until `size` bytes are there.
async fn receive(
    conn: &mut Conn,
    part: &std::path::Path,
    have: u64,
    size: u64,
    idle: Duration,
    progress: &watch::Sender<Progress>,
    flow: &Flow,
) -> Result<()> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.create(true);
    if have == 0 {
        opts.write(true).truncate(true);
    } else {
        opts.append(true);
    }
    let mut out = opts.open(part).await?;
    let mut done = have;
    let mut buf = vec![0u8; 32 * 1024];
    while done < size {
        let want = usize::try_from(size - done)
            .map_or(buf.len(), |w| w.min(buf.len()))
            .min(flow.chunk(buf.len()));
        let n = tokio::time::timeout(idle, conn.read(&mut buf[..want]))
            .await
            .map_err(|_| timed_out("data"))??;
        if n == 0 {
            out.flush().await?;
            return Err(Error::Transfer(format!(
                "connection closed after {done} of {size} bytes"
            )));
        }
        out.write_all(&buf[..n]).await?;
        done += n as u64;
        let _ = progress.send(Progress { done, total: size });
        flow.pass(n).await;
    }
    out.flush().await?;
    Ok(())
}

/// Read the size the uploader announces in answer to `GET` (07 §9.4): decimal digits with no
/// terminator, directly followed by the data. A reply that does not start with a digit is the
/// uploader's refusal in words.
///
/// With the size known from the search result exactly as many digits as it has are read (07 §18
/// Q1), so data that starts with a digit is not mistaken for more size; otherwise the digits are
/// read greedily, which is wrong only when the first data byte is a digit.
async fn read_size(conn: &mut Conn, expected: Option<u64>, idle: Duration) -> Result<u64> {
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let buf = tokio::time::timeout(idle, conn.fill_buf())
            .await
            .map_err(|_| timed_out("size reply"))??;
        if buf.is_empty() {
            return Err(Error::Transfer(if pending.is_empty() {
                "the uploader closed without answering".into()
            } else {
                "the uploader closed inside the size reply".into()
            }));
        }
        let take = buf.len().min(MAX_SIZE_DIGITS + 1);
        let mut head = pending.clone();
        head.extend_from_slice(&buf[..take]);
        match parse_size_reply(&head, expected) {
            SizeReply::Size { total, digits } => {
                conn.consume(digits - pending.len());
                return Ok(total);
            }
            SizeReply::NeedMore => {
                conn.consume(take);
                pending = head;
            }
            SizeReply::NotSize => {
                let mut text = buf.to_vec();
                text.truncate(64);
                let n = text.len();
                conn.consume(n);
                return Err(Error::Refused(Text::from(trim_end(&text).to_vec())));
            }
            SizeReply::Mismatch => {
                return Err(Error::Transfer(
                    "the announced size differs from the one in the search result".into(),
                ));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// direct browse
// ---------------------------------------------------------------------------------------------

/// Answer `GETLIST` / push the list after `SENDLIST` (07 §5.2): the nick and a line feed in one
/// write, one share line and line feed per file, a final line feed.
async fn write_list(sh: &Data, conn: &mut Conn) -> Result<()> {
    let snapshot = sh.snapshot();
    let mut out = Vec::with_capacity(sh.nick.len() + 2 + snapshot.len() * 96);
    out.extend_from_slice(&sh.nick);
    out.push(b'\n');
    for f in snapshot.files() {
        out.extend_from_slice(&proto_file(f).to_list_line());
        out.push(b'\n');
    }
    out.push(b'\n');
    conn.write_all(&out).await?;
    conn.flush().await?;
    let _ = conn.shutdown().await;
    Ok(())
}

async fn serve_list(sh: &Arc<Data>, mut conn: Conn) -> Result<()> {
    if sh.cfg.serve_browse {
        write_list(sh, &mut conn).await?;
    }
    Ok(())
}

/// The browser asked the server to let it browse us (`640`) and we are firewalled: connect to
/// its data port and push the list.
pub(crate) fn push_list(sh: &Arc<Data>, ip: std::net::Ipv4Addr, port: u16) {
    let sh = Arc::clone(sh);
    tokio::spawn(async move {
        let limit = sh.cfg.data_connect_timeout;
        let r: Result<()> = async {
            let stream = dial(SocketAddr::new(IpAddr::V4(ip), port), limit).await?;
            let mut conn = BufReader::new(stream);
            let mut hello = b"SENDLIST ".to_vec();
            hello.extend_from_slice(&sh.nick);
            hello.push(b'\n');
            conn.write_all(&hello).await?;
            write_list(&sh, &mut conn).await
        }
        .await;
        if let Err(e) = r {
            tracing::debug!("pushing the share list failed: {e}");
        }
    });
}

/// One line (at most twice the request limit) of a share list into `line`; 0 at end of stream.
async fn read_list_line(conn: &mut Conn, line: &mut Vec<u8>, idle: Duration) -> Result<usize> {
    line.clear();
    let n = tokio::time::timeout(
        idle,
        conn.take(MAX_REQUEST as u64 * 2).read_until(b'\n', line),
    )
    .await
    .map_err(|_| timed_out("share list"))??;
    Ok(n)
}

/// Read a share list from a connection that is about to send it: the sender's nick, share lines,
/// an empty line or end of stream. Each file goes to `sink`, at most `max` of them; returns the
/// sender's nick.
pub(crate) async fn read_list_into(
    mut conn: Conn,
    expected_nick: Text,
    max: usize,
    idle: Duration,
    mut sink: impl FnMut(ShareFile),
) -> Result<Text> {
    let mut line = Vec::new();
    let n = read_list_line(&mut conn, &mut line, idle).await?;
    let nick = if n == 0 {
        expected_nick.clone()
    } else {
        Text::copy(trim_end(&line))
    };
    let mut count = 0;
    loop {
        let n = read_list_line(&mut conn, &mut line, idle).await?;
        let l = trim_end(&line);
        if n == 0 || l.is_empty() {
            break;
        }
        if let Ok(f) = ShareFile::parse_list_line(l) {
            sink(f);
            count += 1;
            if count >= max {
                break;
            }
        }
    }
    Ok(if nick.is_empty() { expected_nick } else { nick })
}

/// [`read_list_into`] collected into a [`Browse`].
pub(crate) async fn read_list(
    conn: Conn,
    expected_nick: Text,
    max: usize,
    idle: Duration,
) -> Result<Browse> {
    let mut files: Vec<ShareFile> = Vec::new();
    let nick = read_list_into(conn, expected_nick, max, idle, |f| files.push(f)).await?;
    Ok(Browse {
        nick,
        files,
        ip: None,
        online: true,
    })
}
