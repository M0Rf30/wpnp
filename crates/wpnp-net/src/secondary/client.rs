//! The secondary client: connecting, login and the request API.

use std::collections::{HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout, timeout_at};
use wpnp_cipher::HandshakePair;
use wpnp_proto::Payload;
use wpnp_proto::cache::{NodeRecord, sanitize_nodes};
use wpnp_proto::frame::Frame;
use wpnp_proto::search::parse_hash_query;
use wpnp_proto::secondary::{
    AnnounceName, BrowseEnd, BrowseRequest, ClientId, HashSearch, IndexRemoveFile, KeywordSearch,
    Login, PmAck, RenameQueued, SecondaryWhoisReply, SendPm, SetQueueStatus, Whois, id,
};
use wpnp_proto::session::ToPrimary;
use wpnp_proto::types::{PeerId, QueueStatus, RawString, SharedFile, UserName};

use super::actor::route_key;
use super::actor::{Actor, BrowseSink, Command, EventSink, SearchSink, Timers};
use super::browse::SecondaryBrowseStream;
use super::config::{SecondaryConfig, ShareEntry};
use super::events::{PrivateMessage, SecondaryEvents, UserRef};
use super::search::{SearchLimiter, SearchLimits, SearchOptions, SecondarySearchStream};
use crate::cache::{CACHE_TIMEOUT, CacheClient, read_node_list};
use crate::conn::{ConnectOutcome, Connection, connect, enable_keepalive};
use crate::error::{Error, Result};

/// What is known about a logged-in session.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SecondarySessionInfo {
    /// The client ID the primary assigned (`0x0460`).
    pub client_id: u16,
    /// The base name that was sent in `0x03E9`, after the client-side digit fix-up.
    pub base_name: RawString,
    /// The full user name, `base_<client ID>`, as other users see it (03-secondary §4).
    pub user_name: UserName,
    /// Address of the primary, when connected over TCP.
    pub primary_addr: Option<SocketAddrV4>,
    /// The node record the session was opened from, when there was one.
    pub primary: Option<NodeRecord>,
    /// The peer ID string of the primary (from `primary`'s IP and UDP port), for addressing
    /// users on the same primary, for instance for a whois of oneself.
    pub primary_peer: Option<PeerId>,
    /// Share entries that could not be uploaded because they violate a limit of the protocol.
    pub skipped_index_entries: usize,
}

#[derive(Debug)]
pub(crate) struct Shared {
    info: SecondarySessionInfo,
    cmd: mpsc::Sender<Command>,
    index_pending: Arc<AtomicUsize>,
    index_cap: usize,
    /// Searches halted to make room for a newer one, until their streams notice.
    displaced: Mutex<HashSet<u32>>,
    result_queue: usize,
    limiter: Mutex<SearchLimiter>,
    next_search_id: AtomicU32,
    search_limits: SearchLimits,
    pending_whois: AtomicUsize,
    request_timeout: std::time::Duration,
    browse_timeout: std::time::Duration,
    max_browse_entries: usize,
    max_browse_bytes: usize,
}

impl Shared {
    /// Queue a request without waiting: a full queue is an error, not a stall.
    fn send(&self, cmd: Command) -> Result<()> {
        self.cmd.try_send(cmd).map_err(|e| match e {
            TrySendError::Full(_) => Error::QueueFull("request"),
            TrySendError::Closed(_) => Error::SessionClosed,
        })
    }

    /// Queue an index upload frame, within the bound on frames waiting for the upload.
    fn send_index(&self, frame: Frame) -> Result<()> {
        if self.index_pending.fetch_add(1, Ordering::AcqRel) >= self.index_cap {
            self.index_pending.fetch_sub(1, Ordering::AcqRel);
            return Err(Error::QueueFull("index upload"));
        }
        self.send(Command::Index(frame)).inspect_err(|_| {
            self.index_pending.fetch_sub(1, Ordering::AcqRel);
        })
    }

    /// Note that `id` was halted for a newer search, so its stream can say so.
    fn mark_displaced(&self, id: u32) {
        self.displaced
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id);
    }

    /// Whether `id` was displaced; forgets the mark.
    pub(crate) fn take_displaced(&self, id: u32) -> bool {
        self.displaced
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id)
    }

    fn limiter(&self) -> std::sync::MutexGuard<'_, SearchLimiter> {
        self.limiter.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forget a browse that gave up and tell the primary to stop sending (`0x1B5A`).
    pub(crate) fn abort_browse(&self, key: &[u8], overflow: &Arc<AtomicBool>, end: Frame) {
        let _ = self.send(Command::AbortBrowse {
            key: key.to_vec(),
            owner: Arc::clone(overflow),
            end,
        });
    }

    /// Release a search slot and tell the actor to stop routing (and the primary to stop).
    pub(crate) fn finish_search(&self, id: u32) {
        self.limiter().finish(id);
        // If the queue is full the request is lost; the actor then notices the closed result
        // channel with the next result, and halts the search itself.
        let _ = self.cmd.try_send(Command::StopSearch(id));
    }
}

/// A logged-in secondary session on one primary.
///
/// A cheap handle: clone it to use the session from several tasks. The session runs in a
/// background task and ends when [`shutdown`](Self::shutdown) is called, when every handle and
/// search stream is dropped, or when the connection fails (see [`SecondaryEvents`]).
#[derive(Clone, Debug)]
pub struct Secondary {
    shared: Arc<Shared>,
}

/// The base name of the login: the primary builds the final name and tells us only the client
/// ID, so the digits that the primary would append at random are appended here instead
/// (03-secondary §4).
fn login_base_name(name: &RawString) -> Result<RawString> {
    let mut b = name.as_bytes()[..name.len().min(40)].to_vec();
    let keeps = b.len() >= 5 && b[b.len() - 3..].iter().all(u8::is_ascii_digit);
    if !keeps {
        b.truncate(37);
        while b.len() < 2 {
            b.push(b'x');
        }
        let digits: u32 = rand::rng().random_range(105..=956);
        b.extend_from_slice(digits.to_string().as_bytes());
    }
    Ok(RawString::new(b)?)
}

fn check_queue_status(status: &QueueStatus) -> Result<()> {
    if status.is_valid() {
        Ok(())
    } else {
        Err(wpnp_proto::Error::Invalid {
            msg: "SetQueueStatus",
            field: "status",
            reason: "must be at least 12 bytes long and end with `available`",
        }
        .into())
    }
}

/// Whois limits of the primary (03-secondary §9.1): peer ID at most 64 bytes, user name at most
/// 61 bytes; it ignores a 129th outstanding request.
/// How long after a private message arrives [`Secondary::ack_pm`] still sends the acknowledgement.
/// The primary keeps the transaction about 30 s (04-primary §11.3).
pub const PM_ACK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(25);
const MAX_PEER_ID: usize = 64;
const MAX_USER_NAME: usize = 61;
const MAX_PENDING_WHOIS: usize = 128;

fn check_target(user: &UserRef) -> Result<()> {
    let invalid = |field, reason| {
        Err(wpnp_proto::Error::Invalid {
            msg: "request",
            field,
            reason,
        }
        .into())
    };
    if user.peer.len() > MAX_PEER_ID {
        return invalid("peer ID", "longer than 64 bytes");
    }
    if user.user.len() > MAX_USER_NAME {
        return invalid("user name", "longer than 61 bytes");
    }
    Ok(())
}

/// One of a bounded number of outstanding requests; released on drop.
struct PendingSlot<'a>(&'a AtomicUsize);

impl<'a> PendingSlot<'a> {
    fn take(counter: &'a AtomicUsize, max: usize) -> Option<Self> {
        if counter.fetch_add(1, Ordering::AcqRel) >= max {
            counter.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self(counter))
    }
}

impl Drop for PendingSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Encoded index upload; entries violating a protocol limit are skipped and counted.
struct ShareFrames {
    frames: Vec<Frame>,
    skipped: usize,
}

fn encode_share(entries: &[ShareEntry]) -> ShareFrames {
    let mut frames = Vec::with_capacity(entries.len());
    let mut skipped = 0;
    for e in entries {
        match e.to_bytes().map(|p| Frame::new(id::INDEX_ADD_FILE, p)) {
            Ok(f) => frames.push(f),
            Err(err) => {
                tracing::warn!(path = %e.path, error = %err, "skipping share entry");
                skipped += 1;
            }
        }
    }
    ShareFrames { frames, skipped }
}

impl Secondary {
    /// Run the handshake and the login over an already open `stream` to a primary.
    ///
    /// Fails with [`Error::CacheMode`] when the node answers as a cache (no free slot).
    pub async fn connect_stream<S>(
        stream: S,
        cfg: SecondaryConfig,
        primary: Option<NodeRecord>,
    ) -> Result<(Self, SecondaryEvents)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let share = encode_share(&cfg.share);
        establish(stream, &cfg, &share, primary, None).await
    }

    /// Open TCP to `addr` and log in.
    pub async fn connect_addr(
        addr: SocketAddrV4,
        cfg: SecondaryConfig,
    ) -> Result<(Self, SecondaryEvents)> {
        let share = encode_share(&cfg.share);
        establish_tcp(addr, &cfg, &share, None).await
    }

    /// Log in to the first of `nodes` that accepts, trying them in order on their TCP ports.
    ///
    /// A node without a free slot answers with a node list instead of a session; its nodes are
    /// appended to the candidates (02-peer-cache §5). At most
    /// [`max_attempts`](SecondaryConfig::max_attempts) nodes are tried, and the whole call is
    /// bounded by [`connect_deadline`](SecondaryConfig::connect_deadline).
    pub async fn connect_nodes(
        nodes: Vec<NodeRecord>,
        cfg: SecondaryConfig,
    ) -> Result<(Self, SecondaryEvents)> {
        let end = Instant::now() + cfg.connect_deadline;
        let share = encode_share(&cfg.share);
        let mut queue: VecDeque<NodeRecord> = sanitize_nodes(nodes).into();
        let mut seen: HashSet<Ipv4Addr> = queue.iter().map(|n| n.ip).collect();
        let mut tried = 0;
        let mut last: Option<Box<Error>> = None;
        while tried < cfg.max_attempts {
            let Some(node) = queue.pop_front() else {
                break;
            };
            tried += 1;
            let addr = SocketAddrV4::new(node.ip, node.tcp_port);
            let attempt = timeout_at(end, establish_tcp(addr, &cfg, &share, Some(node)))
                .await
                .unwrap_or(Err(Error::Timeout("connect deadline")));
            match attempt {
                Ok(session) => return Ok(session),
                Err(Error::Timeout("connect deadline")) => {
                    last = Some(Box::new(Error::Timeout("connect deadline")));
                    break;
                }
                Err(Error::CacheMode(more)) => {
                    tracing::debug!(%addr, nodes = more.len(), "node answered as a cache");
                    for r in sanitize_nodes(more) {
                        if seen.insert(r.ip) {
                            queue.push_back(r);
                        }
                    }
                    last = Some(Box::new(Error::CacheMode(Vec::new())));
                }
                Err(e) => {
                    tracing::debug!(%addr, error = %e, "primary connection failed");
                    last = Some(Box::new(e));
                }
            }
        }
        Err(Error::NoPrimary { tried, last })
    }

    /// Ask the peer caches for nodes, then [`connect_nodes`](Self::connect_nodes).
    pub async fn connect_via_caches(
        caches: &CacheClient,
        cfg: SecondaryConfig,
    ) -> Result<(Self, SecondaryEvents)> {
        let nodes = caches.fetch_nodes().await?;
        Self::connect_nodes(nodes, cfg).await
    }

    /// Facts about the session.
    #[must_use]
    pub fn info(&self) -> &SecondarySessionInfo {
        &self.shared.info
    }

    /// True once the session task has ended.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared.cmd.is_closed()
    }

    /// Flush what is queued, close the connection and wait until the session task has ended.
    /// Does nothing when the session already ended.
    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        // Waits for room in the queue rather than failing: a shutdown must get through.
        if self.shared.cmd.send(Command::Shutdown(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }

    /// Answer a private message that arrived with
    /// [`auto_ack_pm`](SecondaryConfig::auto_ack_pm) off (`0x144F`). `status` is what the sender
    /// is shown: `SENT` for delivered, anything else for a refusal (the original client uses
    /// `Message not allowed due to privacy settings.`, 03-secondary §10.4). A message
    /// acknowledged already by the client needs no answer.
    ///
    /// The primary drops the transaction about 30 s after delivering the message, so an
    /// acknowledgement later than [`PM_ACK_DEADLINE`] (25 s) is pointless and is refused.
    ///
    /// # Errors
    /// [`Error::AckExpired`] past the deadline, or any error of [`send`](Self::send).
    pub fn ack_pm(&self, msg: &PrivateMessage, status: RawString) -> Result<()> {
        if msg.received.elapsed() > PM_ACK_DEADLINE {
            return Err(Error::AckExpired);
        }
        self.send(&ToPrimary::PmAck(PmAck {
            peer: msg.from.peer.clone(),
            user: msg.from.user.clone(),
            message_id: msg.message_id,
            status,
        }))
    }

    /// Send any message of a secondary.
    pub fn send(&self, msg: &ToPrimary) -> Result<()> {
        self.send_frame(msg.to_frame()?)
    }

    /// Send a raw frame, for message families this crate does not model (transfer, chat).
    pub fn send_frame(&self, frame: Frame) -> Result<()> {
        self.shared.send(Command::Send(frame))
    }

    /// Publish a new queue status text (`0x0384`).
    pub fn set_queue_status(&self, status: QueueStatus) -> Result<()> {
        check_queue_status(&status)?;
        self.send(&ToPrimary::QueueStatus(SetQueueStatus { status }))
    }

    /// Tell the primary that this user, queued for upload on another primary, now has a new
    /// name (`0x038E`). `previous` is the full name the user had there, including `_<client ID>`
    /// (the primary sends no notice otherwise); `primary_ip`/`primary_udp_port` identify the
    /// secondary's current primary. Set [`announce_name`](SecondaryConfig::announce_name) to
    /// have the primary store the matching `0x038D` text.
    pub fn rename_queued(
        &self,
        previous: RawString,
        primary_ip: Ipv4Addr,
        primary_udp_port: u16,
    ) -> Result<()> {
        if UserName(previous.clone()).client_id().is_none() {
            return Err(wpnp_proto::Error::Invalid {
                msg: "RenameQueued",
                field: "previous name",
                reason: "must end with `_` and the decimal client ID",
            }
            .into());
        }
        self.send(&ToPrimary::RenameQueued(RenameQueued {
            previous_name: previous,
            ip: primary_ip,
            udp_port: primary_udp_port,
        }))
    }

    /// Add a file to the shared index through the throttled upload queue (`0x0FA1`).
    pub fn index_add(&self, entry: &ShareEntry) -> Result<()> {
        let frame = Frame::new(id::INDEX_ADD_FILE, entry.to_bytes()?);
        self.shared.send_index(frame)
    }

    /// Remove a file from the shared index (`0x0FA2`). Fails with [`Error::QueueFull`] while
    /// [`index_queue`](SecondaryConfig::index_queue) entries wait for the upload.
    pub fn index_remove(&self, path: RawString) -> Result<()> {
        let frame = ToPrimary::IndexRemoveFile(IndexRemoveFile { path }).to_frame()?;
        self.shared.send_index(frame)
    }

    fn start_search(
        &self,
        opts: &SearchOptions,
        build: impl FnOnce(u32) -> Result<ToPrimary>,
    ) -> Result<SecondarySearchStream> {
        let search_id = self.shared.next_search_id.fetch_add(1, Ordering::Relaxed);
        let frame = build(search_id)?.to_frame()?;
        let displaced =
            self.shared
                .limiter()
                .start(search_id, &frame, self.shared.search_limits)?;
        if let Some(old) = displaced {
            // The primary tracks only a few searches per connection: halt the oldest first.
            tracing::debug!(
                search = old,
                "halting the oldest search to stay within the limit"
            );
            self.shared.mark_displaced(old);
            self.shared.finish_search(old);
        }
        let (tx, rx) = mpsc::channel(self.shared.result_queue);
        let dropped = Arc::new(AtomicU64::new(0));
        let cmd = Command::StartSearch {
            id: search_id,
            frame,
            sink: SearchSink {
                tx,
                dropped: Arc::clone(&dropped),
            },
        };
        if let Err(e) = self.shared.send(cmd) {
            self.shared.limiter().finish(search_id);
            return Err(e);
        }
        Ok(SecondarySearchStream::new(
            search_id,
            rx,
            dropped,
            opts.timeout,
            Arc::clone(&self.shared),
        ))
    }

    /// Start a keyword search (`0x1771`). A query of the form `HASH>` + 32 hex digits becomes a
    /// hash search, as in the original client.
    ///
    /// Fails with [`Error::RateLimited`] or [`Error::RepeatedSearch`] when the per-minute limits
    /// of the configuration are used up. Starting a search while the maximum number of searches
    /// run (8 by default, the most the primary tracks) halts the oldest one: its stream ends.
    pub fn search(
        &self,
        query: impl AsRef<[u8]>,
        opts: SearchOptions,
    ) -> Result<SecondarySearchStream> {
        let query = query.as_ref();
        if let Some(digest) = parse_hash_query(query) {
            return self.search_hash(digest, opts);
        }
        let keywords = RawString::new(query)?;
        self.start_search(&opts, |search_id| {
            Ok(ToPrimary::KeywordSearch(
                KeywordSearch::new(search_id, keywords)
                    .with_min_line_type(opts.min_line_type)
                    .with_media(opts.media),
            ))
        })
    }

    /// Start a hash search (`0x1772`) for the 16-byte digest of a file.
    pub fn search_hash(
        &self,
        digest: [u8; 16],
        opts: SearchOptions,
    ) -> Result<SecondarySearchStream> {
        self.start_search(&opts, |search_id| {
            let filter = wpnp_proto::search::SearchFilter {
                min_line_type: opts.min_line_type,
                ..Default::default()
            };
            Ok(ToPrimary::HashSearch(HashSearch {
                search_id,
                filter,
                digest,
            }))
        })
    }

    /// List the files a user shares (`0x1B59` … `0x1BC6`/`0x1BD0`). Fails with
    /// [`Error::Timeout`] when the browse does not finish within the configured browse timeout
    /// and with [`Error::TooLarge`] past `max_browse_entries`. [`browse_stream`](Self::browse_stream)
    /// yields the entries as they arrive instead.
    pub async fn browse(&self, user: &UserRef) -> Result<Vec<SharedFile>> {
        self.browse_stream(user)?.collect_all().await
    }

    /// Start browsing a user and return the entries as a stream (see [`SecondaryBrowseStream`]).
    /// Fails at once only when the target is invalid or the session is closed.
    pub fn browse_stream(&self, user: &UserRef) -> Result<SecondaryBrowseStream> {
        check_target(user)?;
        let key = route_key(&user.peer, &user.user);
        let frame = ToPrimary::BrowseRequest(BrowseRequest {
            peer: user.peer.clone(),
            user: user.user.clone(),
        })
        .to_frame()?;
        let end = ToPrimary::BrowseEnd(BrowseEnd {
            peer: user.peer.clone(),
            user: user.user.clone(),
        })
        .to_frame()?;
        // One slot beyond the entries is kept for the end marker.
        let (tx, rx) = mpsc::channel(self.shared.result_queue + 1);
        let overflow = Arc::new(AtomicBool::new(false));
        self.shared.send(Command::Browse {
            key: key.clone(),
            frame,
            sink: BrowseSink {
                tx,
                overflow: Arc::clone(&overflow),
            },
        })?;
        Ok(SecondaryBrowseStream::new(
            rx,
            overflow,
            self.shared.browse_timeout,
            (self.shared.max_browse_entries, self.shared.max_browse_bytes),
            key,
            end,
            Arc::clone(&self.shared),
        ))
    }

    /// Ask for a user's details (`0x1389`). A `0x138B` answer becomes [`Error::WhoisFailed`].
    ///
    /// At most 128 requests may wait at once (the primary ignores more).
    pub async fn whois(&self, user: &UserRef) -> Result<SecondaryWhoisReply> {
        check_target(user)?;
        let _slot = PendingSlot::take(&self.shared.pending_whois, MAX_PENDING_WHOIS)
            .ok_or(Error::TooManyPending("whois"))?;
        let frame = ToPrimary::Whois(Whois {
            peer: user.peer.clone(),
            user: user.user.clone(),
        })
        .to_frame()?;
        let (tx, rx) = oneshot::channel();
        self.shared.send(Command::Whois {
            key: route_key(&user.peer, &user.user),
            frame,
            reply: tx,
        })?;
        match timeout(self.shared.request_timeout, rx).await {
            Err(_) => Err(Error::Timeout("whois")),
            Ok(Err(_)) => Err(Error::SessionClosed),
            Ok(Ok(reply)) => reply,
        }
    }

    /// Send a private message (`0x13EC`) and wait for its delivery status (`0x13ED`). Any status
    /// other than `SENT` is an [`Error::PmRejected`].
    pub async fn send_pm(&self, to: &UserRef, text: impl AsRef<[u8]>) -> Result<()> {
        check_target(to)?;
        let frame = ToPrimary::SendPm(SendPm {
            peer: to.peer.clone(),
            user: to.user.clone(),
            text: RawString::new(text)?,
        })
        .to_frame()?;
        let (tx, rx) = oneshot::channel();
        self.shared.send(Command::Pm {
            key: route_key(&to.peer, &to.user),
            frame,
            reply: tx,
        })?;
        let status = match timeout(self.shared.request_timeout, rx).await {
            Err(_) => return Err(Error::Timeout("private message status")),
            Ok(Err(_)) => return Err(Error::SessionClosed),
            Ok(Ok(status)) => status,
        };
        if status.as_bytes() == b"SENT" {
            Ok(())
        } else {
            Err(Error::PmRejected(status))
        }
    }
}

async fn establish_tcp(
    addr: SocketAddrV4,
    cfg: &SecondaryConfig,
    share: &ShareFrames,
    primary: Option<NodeRecord>,
) -> Result<(Secondary, SecondaryEvents)> {
    let stream = timeout(cfg.handshake.connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout("tcp connect"))??;
    stream.set_nodelay(true)?;
    enable_keepalive(&stream)?;
    establish(stream, cfg, share, primary, Some(addr)).await
}

/// Log in on a fresh connection: send the login, wait for the client ID, report the queue status
/// and (optionally) the full name. Returns the base name, the client ID and the full user name.
async fn log_in<S>(
    conn: &mut Connection<S>,
    cfg: &SecondaryConfig,
) -> Result<(RawString, u16, UserName)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    check_queue_status(&cfg.queue_status)?;
    let base_name = login_base_name(&cfg.name)?;
    let login = ToPrimary::Login(Login {
        name: base_name.clone(),
        line_type: cfg.line_type,
        port: cfg.port,
    })
    .to_frame()?;
    conn.send(login).await?;

    let client_id = timeout(cfg.login_timeout, async {
        loop {
            let Some(frame) = conn.recv().await? else {
                return Err(Error::LoginFailed("connection closed before the client ID"));
            };
            if frame.id == id::CLIENT_ID
                && let Ok(c) = ClientId::decode(&frame.payload)
            {
                return Ok(c.client_id);
            }
        }
    })
    .await
    .map_err(|_| Error::LoginFailed("no client ID received"))??;

    // The base name is already a valid one, so the primary appends nothing but the ID.
    let user_name = UserName::assign(&base_name, client_id, |lo, _| lo);
    conn.send(
        ToPrimary::QueueStatus(SetQueueStatus {
            status: cfg.queue_status.clone(),
        })
        .to_frame()?,
    )
    .await?;
    if cfg.announce_name {
        conn.send(
            ToPrimary::AnnounceName(AnnounceName {
                name: user_name.clone(),
            })
            .to_frame()?,
        )
        .await?;
    }

    Ok((base_name, client_id, user_name))
}

async fn establish<S>(
    stream: S,
    cfg: &SecondaryConfig,
    share: &ShareFrames,
    primary: Option<NodeRecord>,
    addr: Option<SocketAddrV4>,
) -> Result<(Secondary, SecondaryEvents)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut conn = match connect(stream, HandshakePair::Secondary, cfg.handshake.clone()).await? {
        ConnectOutcome::Session(c) => c,
        ConnectOutcome::Cache(mut s) => {
            let list = read_node_list(&mut s, CACHE_TIMEOUT).await?;
            return Err(Error::CacheMode(list));
        }
    };

    let (base_name, client_id, user_name) = log_in(&mut conn, cfg).await?;

    let (_, reader, writer) = conn.into_split();
    let (cmd_tx, commands) = mpsc::channel(cfg.command_queue.max(1));
    // One slot is kept back for the final `Disconnected`.
    let (event_tx, event_rx) = mpsc::channel(cfg.event_queue.max(1) + 1);
    let lagged = Arc::new(AtomicU64::new(0));
    let index_pending = Arc::new(AtomicUsize::new(share.frames.len()));
    let info = SecondarySessionInfo {
        client_id,
        base_name,
        user_name,
        primary_addr: addr,
        primary_peer: primary.map(|n| PeerId::new(n.udp_addr())),
        primary,
        skipped_index_entries: share.skipped,
    };
    let shared = Arc::new(Shared {
        info,
        cmd: cmd_tx,
        index_pending: Arc::clone(&index_pending),
        index_cap: cfg.index_queue,
        displaced: Mutex::new(HashSet::new()),
        result_queue: cfg.result_queue.max(1),
        limiter: Mutex::new(SearchLimiter::default()),
        next_search_id: AtomicU32::new(1),
        search_limits: SearchLimits {
            per_minute: cfg.max_searches_per_minute,
            identical_per_minute: cfg.max_identical_searches_per_minute,
            active: cfg.max_active_searches,
        },
        pending_whois: AtomicUsize::new(0),
        request_timeout: cfg.request_timeout,
        browse_timeout: cfg.browse_timeout,
        max_browse_entries: cfg.max_browse_entries,
        max_browse_bytes: cfg.max_browse_bytes,
    });
    let actor = Actor {
        reader,
        writer,
        commands,
        events: EventSink {
            tx: event_tx,
            lagged: Arc::clone(&lagged),
        },
        timers: Timers {
            keepalive: cfg.keepalive_interval,
            idle: cfg.idle_timeout,
            write: cfg.write_timeout,
            index_batch: cfg.index_batch,
            index_interval: cfg.index_interval,
        },
        index_queue: share.frames.iter().cloned().collect(),
        index_pending,
        auto_ack_pm: cfg.auto_ack_pm,
    };
    tokio::spawn(actor.run());
    Ok((Secondary { shared }, SecondaryEvents::new(event_rx, lagged)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(name: &str) -> Vec<u8> {
        login_base_name(&RawString::new(name).unwrap())
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    fn digits_ok(sent: &[u8], keeps: &[u8]) {
        let (head, tail) = sent.split_at(sent.len() - 3);
        assert_eq!(head, keeps);
        let n: u32 = std::str::from_utf8(tail).unwrap().parse().unwrap();
        assert!((105..=956).contains(&n), "{n}");
    }

    #[test]
    fn the_login_name_is_shaped_as_documented_on_the_config() {
        assert_eq!(base("alice123"), b"alice123");
        digits_ok(&base("bob"), b"bob");
        digits_ok(&base("a"), b"ax");
        // Five bytes but no digits at the end.
        digits_ok(&base("alice"), b"alice");
        // 40 bytes without digits: cut to 37, then three digits.
        digits_ok(&base(&"n".repeat(60)), "n".repeat(37).as_bytes());
        // The digits are looked for after the cut to 40 bytes: here they survive it, ...
        let long = format!("{}123{}", "n".repeat(37), "z".repeat(20));
        assert_eq!(base(&long), long.as_bytes()[..40]);
        // ... and here they do not.
        let lost = format!("{}123", "n".repeat(57));
        digits_ok(&base(&lost), "n".repeat(37).as_bytes());
    }
}
