//! The secondary client: connecting, login and the request API.

use std::collections::{HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use wpnp_crypto::HandshakePair;
use wpnp_proto::Payload;
use wpnp_proto::cache::{NodeRecord, sanitize_nodes};
use wpnp_proto::frame::Frame;
use wpnp_proto::search::parse_hash_query;
use wpnp_proto::secondary::{
    AnnounceName, BrowseEnd, BrowseRequest, ClientId, HashSearch, IndexRemoveFile, KeywordSearch,
    Login, RenameQueued, SecondaryMessage, SendPm, SetQueueStatus, Whois, WhoisReply, id,
};
use wpnp_proto::types::{PeerId, QueueStatus, RawString, SharedFile, UserName};

use super::actor::route_key;
use super::actor::{Actor, BrowseMsg, Command, Timers};
use super::config::{SecondaryConfig, ShareEntry};
use super::events::{Events, UserRef};
use super::search::{SearchLimiter, SearchLimits, SearchOptions, SearchStream};
use crate::cache::{CACHE_TIMEOUT, CacheClient, read_node_list};
use crate::conn::{ConnectOutcome, connect};
use crate::error::{Error, Result};

/// What is known about a logged-in session.
#[derive(Clone, Debug)]
pub struct SessionInfo {
    /// The client ID the primary assigned (`0x0460`).
    pub client_id: u16,
    /// The base name that was sent in `0x03E9`, after the client-side digit fix-up.
    pub base_name: RawString,
    /// The full user name, `base_<client ID>`, as other users see it (03-secondary §4).
    pub user_name: UserName,
    /// Address of the primary, when connected over TCP.
    pub primary_addr: Option<SocketAddr>,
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
    info: SessionInfo,
    cmd: mpsc::UnboundedSender<Command>,
    limiter: Mutex<SearchLimiter>,
    next_search_id: AtomicU32,
    search_limits: SearchLimits,
    pending_whois: AtomicUsize,
    request_timeout: std::time::Duration,
    browse_timeout: std::time::Duration,
    max_browse_entries: usize,
}

impl Shared {
    fn send(&self, cmd: Command) -> Result<()> {
        self.cmd.send(cmd).map_err(|_| Error::SessionClosed)
    }

    fn limiter(&self) -> std::sync::MutexGuard<'_, SearchLimiter> {
        self.limiter.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Release a search slot and tell the actor to stop routing (and the primary to stop).
    pub(crate) fn finish_search(&self, id: u32) {
        self.limiter().finish(id);
        let _ = self.cmd.send(Command::StopSearch(id));
    }
}

/// A logged-in secondary session on one primary.
///
/// A cheap handle: clone it to use the session from several tasks. The session runs in a
/// background task and ends when [`shutdown`](Self::shutdown) is called, when every handle and
/// search stream is dropped, or when the connection fails (see [`Events`]).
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
        cfg: &SecondaryConfig,
        primary: Option<NodeRecord>,
    ) -> Result<(Self, Events)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let share = encode_share(&cfg.share);
        establish(stream, cfg, &share, primary, None).await
    }

    /// Open TCP to `addr` and log in.
    pub async fn connect_addr(addr: SocketAddr, cfg: &SecondaryConfig) -> Result<(Self, Events)> {
        let share = encode_share(&cfg.share);
        establish_tcp(addr, cfg, &share, None).await
    }

    /// Log in to the first of `nodes` that accepts, trying them in order on their TCP ports.
    ///
    /// A node without a free slot answers with a node list instead of a session; its nodes are
    /// appended to the candidates (02-peer-cache §5). At most
    /// [`max_attempts`](SecondaryConfig::max_attempts) nodes are tried.
    pub async fn connect_nodes(
        nodes: Vec<NodeRecord>,
        cfg: &SecondaryConfig,
    ) -> Result<(Self, Events)> {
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
            let addr = SocketAddr::new(node.ip.into(), node.tcp_port);
            match establish_tcp(addr, cfg, &share, Some(node)).await {
                Ok(session) => return Ok(session),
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
        cfg: &SecondaryConfig,
    ) -> Result<(Self, Events)> {
        let nodes = caches.fetch_nodes().await?;
        Self::connect_nodes(nodes, cfg).await
    }

    /// Facts about the session.
    #[must_use]
    pub fn info(&self) -> &SessionInfo {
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
        if self.shared.send(Command::Shutdown(tx)).is_ok() {
            let _ = rx.await;
        }
    }

    /// Send any message of a secondary.
    pub fn send(&self, msg: &SecondaryMessage) -> Result<()> {
        self.send_frame(msg.to_frame()?)
    }

    /// Send a raw frame, for message families this crate does not model (transfer, chat).
    pub fn send_frame(&self, frame: Frame) -> Result<()> {
        self.shared.send(Command::Send(frame))
    }

    /// Publish a new queue status text (`0x0384`).
    pub fn set_queue_status(&self, status: QueueStatus) -> Result<()> {
        check_queue_status(&status)?;
        self.send(&SecondaryMessage::QueueStatus(SetQueueStatus { status }))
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
        self.send(&SecondaryMessage::RenameQueued(RenameQueued {
            previous_name: previous,
            ip: primary_ip,
            udp_port: primary_udp_port,
        }))
    }

    /// Add a file to the shared index through the throttled upload queue (`0x0FA1`).
    pub fn index_add(&self, entry: &ShareEntry) -> Result<()> {
        let frame = Frame::new(id::INDEX_ADD_FILE, entry.to_bytes()?);
        self.shared.send(Command::Index(frame))
    }

    /// Remove a file from the shared index (`0x0FA2`).
    pub fn index_remove(&self, path: RawString) -> Result<()> {
        let frame = SecondaryMessage::IndexRemoveFile(IndexRemoveFile { path }).to_frame()?;
        self.shared.send(Command::Index(frame))
    }

    fn start_search(
        &self,
        opts: &SearchOptions,
        build: impl FnOnce(u32) -> Result<SecondaryMessage>,
    ) -> Result<SearchStream> {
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
            self.shared.finish_search(old);
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let cmd = Command::StartSearch {
            id: search_id,
            frame,
            tx,
        };
        if let Err(e) = self.shared.send(cmd) {
            self.shared.limiter().finish(search_id);
            return Err(e);
        }
        Ok(SearchStream::new(
            search_id,
            rx,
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
    pub fn search(&self, query: impl AsRef<[u8]>, opts: SearchOptions) -> Result<SearchStream> {
        let query = query.as_ref();
        if let Some(digest) = parse_hash_query(query) {
            return self.search_hash(digest, opts);
        }
        let keywords = RawString::new(query)?;
        self.start_search(&opts, |search_id| {
            Ok(SecondaryMessage::KeywordSearch(
                KeywordSearch::new(search_id, keywords)
                    .with_min_line_type(opts.min_line_type)
                    .with_media(opts.media),
            ))
        })
    }

    /// Start a hash search (`0x1772`) for the 16-byte digest of a file.
    pub fn search_hash(&self, digest: [u8; 16], opts: SearchOptions) -> Result<SearchStream> {
        self.start_search(&opts, |search_id| {
            let filter = wpnp_proto::search::SearchFilter {
                min_line_type: opts.min_line_type,
                ..Default::default()
            };
            Ok(SecondaryMessage::HashSearch(HashSearch {
                search_id,
                filter,
                digest,
            }))
        })
    }

    /// List the files a user shares (`0x1B59` … `0x1BC6`/`0x1BD0`). Fails with
    /// [`Error::Timeout`] when the primary stays silent for the configured browse timeout.
    pub async fn browse(&self, user: &UserRef) -> Result<Vec<SharedFile>> {
        check_target(user)?;
        let key = route_key(&user.peer, &user.user);
        let frame = SecondaryMessage::BrowseRequest(BrowseRequest {
            peer: user.peer.clone(),
            user: user.user.clone(),
        })
        .to_frame()?;
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.shared.send(Command::Browse {
            key: key.clone(),
            frame,
            tx,
        })?;
        let deadline = tokio::time::Instant::now() + self.shared.browse_timeout;
        let mut files = Vec::new();
        let failure = loop {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Err(_) => break Error::Timeout("browse"),
                Ok(None) => return Err(Error::SessionClosed),
                Ok(Some(BrowseMsg::Entry(f))) => {
                    if files.len() >= self.shared.max_browse_entries {
                        break Error::TooLarge {
                            len: files.len() + 1,
                            max: self.shared.max_browse_entries,
                        };
                    }
                    files.push(*f);
                }
                Ok(Some(BrowseMsg::Done)) => return Ok(files),
                Ok(Some(BrowseMsg::Busy)) => return Err(Error::AlreadyBrowsing),
            }
        };
        // Give up: forget the browse and tell the primary to stop sending.
        let end = SecondaryMessage::BrowseEnd(BrowseEnd {
            peer: user.peer.clone(),
            user: user.user.clone(),
        })
        .to_frame()?;
        let _ = self.shared.send(Command::AbortBrowse { key, end });
        Err(failure)
    }

    /// Ask for a user's details (`0x1389`). A `0x138B` answer becomes [`Error::WhoisFailed`].
    ///
    /// At most [`MAX_PENDING_WHOIS`] requests may wait at once (the primary ignores more).
    pub async fn whois(&self, user: &UserRef) -> Result<WhoisReply> {
        check_target(user)?;
        let _slot = PendingSlot::take(&self.shared.pending_whois, MAX_PENDING_WHOIS)
            .ok_or(Error::TooManyPending("whois"))?;
        let frame = SecondaryMessage::Whois(Whois {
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
        let frame = SecondaryMessage::SendPm(SendPm {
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
    addr: SocketAddr,
    cfg: &SecondaryConfig,
    share: &ShareFrames,
    primary: Option<NodeRecord>,
) -> Result<(Secondary, Events)> {
    let stream = timeout(cfg.handshake.connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout("tcp connect"))??;
    stream.set_nodelay(true)?;
    establish(stream, cfg, share, primary, Some(addr)).await
}

async fn establish<S>(
    stream: S,
    cfg: &SecondaryConfig,
    share: &ShareFrames,
    primary: Option<NodeRecord>,
    addr: Option<SocketAddr>,
) -> Result<(Secondary, Events)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut conn = match connect(stream, HandshakePair::Secondary, &cfg.handshake).await? {
        ConnectOutcome::Session(c) => c,
        ConnectOutcome::Cache(mut s) => {
            let list = read_node_list(&mut s, CACHE_TIMEOUT).await?;
            return Err(Error::CacheMode(list));
        }
    };

    check_queue_status(&cfg.queue_status)?;
    let base_name = login_base_name(&cfg.name)?;
    let login = SecondaryMessage::Login(Login {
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
        SecondaryMessage::QueueStatus(SetQueueStatus {
            status: cfg.queue_status.clone(),
        })
        .to_frame()?,
    )
    .await?;
    if cfg.announce_name {
        conn.send(
            SecondaryMessage::AnnounceName(AnnounceName {
                name: user_name.clone(),
            })
            .to_frame()?,
        )
        .await?;
    }

    let (_, reader, writer) = conn.into_split();
    let (cmd_tx, commands) = mpsc::unbounded_channel();
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let info = SessionInfo {
        client_id,
        base_name,
        user_name,
        primary_addr: addr,
        primary_peer: primary.map(|n| PeerId::new(n.ip, n.udp_port)),
        primary,
        skipped_index_entries: share.skipped,
    };
    let shared = Arc::new(Shared {
        info,
        cmd: cmd_tx,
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
    });
    let actor = Actor {
        reader,
        writer,
        commands,
        events: event_tx,
        timers: Timers {
            keepalive: cfg.keepalive_interval,
            idle: cfg.idle_timeout,
            write: cfg.write_timeout,
            index_batch: cfg.index_batch,
            index_interval: cfg.index_interval,
        },
        index_queue: share.frames.iter().cloned().collect(),
    };
    tokio::spawn(actor.run());
    Ok((Secondary { shared }, Events::new(event_rx)))
}
