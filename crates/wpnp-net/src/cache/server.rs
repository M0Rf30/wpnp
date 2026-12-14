//! Cache server (02-peer-cache §6).

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use rand::RngExt;
use rand::seq::IndexedRandom;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use wpnp_cipher::{CACHE_ANSWER_ID, ChainEncoder, KeyBlock};
use wpnp_proto::cache::NodeRecord;

use super::udp::{SEED_UDP_PORTS, SeedLimits, SeedResponder, SeedStep};
use crate::conn::{GREETING_DIGIT, random_block};
use crate::error::{Error, Result};

/// Where a cache gets the nodes it serves. Called once per session.
pub trait NodeSource: Send + Sync + 'static {
    /// The current pool of nodes.
    fn nodes(&self) -> Vec<NodeRecord>;

    /// Up to `n` random nodes of the pool, none with the address `exclude`. The default copies
    /// the pool through [`nodes`](Self::nodes); sources holding a slice override it to avoid
    /// that per-session copy.
    fn pick(&self, n: usize, exclude: Option<Ipv4Addr>) -> Vec<NodeRecord> {
        sample_nodes(&self.nodes(), n, exclude)
    }
}

/// `n` random records of `pool` whose address differs from `exclude`.
fn sample_nodes(pool: &[NodeRecord], n: usize, exclude: Option<Ipv4Addr>) -> Vec<NodeRecord> {
    let mut rng = rand::rng();
    if exclude.is_none() {
        return pool.sample(&mut rng, n).copied().collect();
    }
    let eligible: Vec<&NodeRecord> = pool.iter().filter(|r| Some(r.ip) != exclude).collect();
    eligible.sample(&mut rng, n).map(|r| **r).collect()
}

impl NodeSource for Vec<NodeRecord> {
    fn nodes(&self) -> Vec<NodeRecord> {
        self.clone()
    }

    fn pick(&self, n: usize, exclude: Option<Ipv4Addr>) -> Vec<NodeRecord> {
        sample_nodes(self, n, exclude)
    }
}

impl<F> NodeSource for F
where
    F: Fn() -> Vec<NodeRecord> + Send + Sync + 'static,
{
    fn nodes(&self) -> Vec<NodeRecord> {
        self()
    }
}

impl<T: NodeSource + ?Sized> NodeSource for Arc<T> {
    fn nodes(&self) -> Vec<NodeRecord> {
        (**self).nodes()
    }

    fn pick(&self, n: usize, exclude: Option<Ipv4Addr>) -> Vec<NodeRecord> {
        (**self).pick(n, exclude)
    }
}

/// A random 12-byte IV followed by `records` encoded with the chain cipher (01-crypto §7).
#[must_use]
pub fn encode_node_list(iv: [u8; 12], records: &[NodeRecord]) -> Bytes {
    let mut out = BytesMut::with_capacity(12 * (records.len() + 1));
    out.put_slice(&iv);
    let mut enc = ChainEncoder::new(iv);
    for r in records {
        out.put_slice(&enc.encode_record(&r.to_array()));
    }
    out.freeze()
}

fn random_iv() -> [u8; 12] {
    let mut iv = [0u8; 12];
    rand::rng().fill(&mut iv);
    iv
}

/// Most records a WinMX primary sends in cache mode (02-peer-cache §6.2).
const CACHE_MODE_MAX_RECORDS: usize = 20;

/// The tail of a primary's cache-mode answer (02-peer-cache §6.2), for a primary without a free
/// slot that has already sent the greeting digit and read a `0x52` block: the `0x54` block, a
/// fresh IV and up to 20 encoded records, written in one write. Only nodes with `c2 > 0` are
/// eligible; they are chosen at random. The caller has read the connector's 16-byte block first
/// and ends the connection with [`close_gracefully`], never a plain drop.
pub async fn answer_cache_mode<W>(stream: &mut W, nodes: &[NodeRecord]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let eligible: Vec<NodeRecord> = nodes
        .iter()
        .copied()
        .filter(|r| r.spare_secondary > 0)
        .collect();
    let chosen: Vec<NodeRecord> = eligible
        .sample(&mut rand::rng(), CACHE_MODE_MAX_RECORDS)
        .copied()
        .collect();
    let mut out = BytesMut::new();
    out.put_slice(&random_block(CACHE_ANSWER_ID).0);
    out.put_slice(&encode_node_list(random_iv(), &chosen));
    stream.write_all(&out).await?;
    stream.flush().await?;
    Ok(())
}

/// Most bytes [`close_gracefully`] discards before it gives up on the peer.
const MAX_DRAIN_BYTES: usize = 4096;

/// Bytes a [`CacheServer`] session drains: the client's 16-byte `0x52` block. Once it has
/// arrived the slot is released instead of waiting out the drain timeout.
const SESSION_DRAIN_BYTES: usize = 16;

/// Default of [`CacheServer::max_per_ip`].
const DEFAULT_MAX_PER_IP: usize = 16;

/// Concurrent sessions per client IP; a [`SessionGuard`] holds one entry.
#[derive(Default)]
struct PerIp(std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>);

struct SessionGuard {
    table: Arc<PerIp>,
    ip: std::net::IpAddr,
}

impl PerIp {
    fn enter(self: &Arc<Self>, ip: std::net::IpAddr, max: usize) -> Option<SessionGuard> {
        let mut map = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = map.entry(ip).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(SessionGuard {
            table: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut map = self
            .table
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

/// End a connection after the last reply byte without provoking a reset: shut down the write
/// side (the peer sees the end of the reply), then read and discard whatever the peer still
/// sends until it closes, `drain_timeout` has passed, or 4096 bytes arrived.
///
/// Closing a socket that has unread input, or whose peer writes after the close, makes the
/// TCP stack answer with a reset that can destroy a reply the peer has not read yet; the
/// original client sends its `0x52` block after the greeting and so hits this
/// (02-peer-cache §6.2).
pub async fn close_gracefully<S>(stream: &mut S, drain_timeout: Duration) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    drain(stream, drain_timeout, MAX_DRAIN_BYTES).await
}

/// [`close_gracefully`] with a byte budget of `max` instead of 4096.
async fn drain<S>(stream: &mut S, drain_timeout: Duration, max: usize) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.shutdown().await?;
    let deadline = Instant::now() + drain_timeout;
    let mut buf = [0u8; 256];
    let mut seen = 0;
    while seen < max {
        match timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => seen += n,
            // Closed by the peer, reset, or out of time: nothing more to wait for.
            _ => break,
        }
    }
    Ok(())
}

/// Counters of a [`CacheServer`], shared by its clones; see [`CacheServer::stats`]. Counted by
/// [`serve`](CacheServer::serve)/[`run`](CacheServer::run) and
/// [`serve_udp`](CacheServer::serve_udp).
#[derive(Debug, Default)]
pub struct CacheStats {
    sessions: AtomicU64,
    session_errors: AtomicU64,
    seed_probes: AtomicU64,
    seed_answers: AtomicU64,
    seed_records: AtomicU64,
    seed_dropped: AtomicU64,
}

/// Plain copy of [`CacheStats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CacheStatsSnapshot {
    /// TCP sessions served completely.
    pub sessions: u64,
    /// TCP sessions that failed (write or close error, timeout).
    pub session_errors: u64,
    /// Seed `'5'` datagrams answered with `'2'`.
    pub seed_probes: u64,
    /// Seed `'3'` datagrams answered with `'4'`.
    pub seed_answers: u64,
    /// Node records sent in those answers.
    pub seed_records: u64,
    /// Seed datagrams dropped: over budget, malformed or unmatched.
    pub seed_dropped: u64,
}

impl CacheStats {
    /// Read all counters.
    #[must_use]
    pub fn snapshot(&self) -> CacheStatsSnapshot {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        CacheStatsSnapshot {
            sessions: g(&self.sessions),
            session_errors: g(&self.session_errors),
            seed_probes: g(&self.seed_probes),
            seed_answers: g(&self.seed_answers),
            seed_records: g(&self.seed_records),
            seed_dropped: g(&self.seed_dropped),
        }
    }
}

/// Something a [`CacheServer`] did, for [`CacheServer::observer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CacheEvent {
    /// A TCP session ended.
    Session {
        /// The client.
        peer: SocketAddr,
        /// `false` when the session failed.
        ok: bool,
    },
    /// A seed `'5'` was answered with `'2'` (the start of a UDP bootstrap).
    SeedProbe {
        /// The client.
        from: SocketAddrV4,
    },
    /// A seed `'3'` was answered with `'4'`, the node list.
    SeedNodes {
        /// The client.
        from: SocketAddrV4,
        /// Records sent.
        records: usize,
    },
    /// A seed datagram was dropped.
    SeedDropped {
        /// The sender.
        from: SocketAddrV4,
        /// Dropped for the per-source budget rather than for being invalid.
        rate_limited: bool,
    },
}

type Observer = Arc<dyn Fn(&CacheEvent) + Send + Sync>;

/// A community-style peer cache: for every connection it sends the greeting digit, a `0x54`
/// block, an IV and encoded node records in one write, then shuts down its write side and
/// drains the client's input (the original client sends a 16-byte `0x52` block, possibly late)
/// before closing, see [`close_gracefully`]. It never waits for the client before replying.
///
/// Original primaries also bootstrap over UDP on ports 7940 and 7941 of a cache host
/// (02-peer-cache §7.1); [`bind_udp`](Self::bind_udp) and [`serve_udp`](Self::serve_udp) answer
/// that exchange and [`run`](Self::run) serves both. The UDP ports default to
/// [`SEED_UDP_PORTS`] and can be changed or emptied with [`udp_ports`](Self::udp_ports).
#[derive(Clone)]
pub struct CacheServer {
    source: Arc<dyn NodeSource>,
    block: KeyBlock,
    digit: u8,
    records: usize,
    write_timeout: Duration,
    drain_timeout: Duration,
    udp_ports: Vec<u16>,
    udp_limits: SeedLimits,
    max_connections: usize,
    max_per_ip: usize,
    per_ip: Arc<PerIp>,
    slots: Arc<Semaphore>,
    stats: Arc<CacheStats>,
    observer: Option<Observer>,
}

impl std::fmt::Debug for CacheServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheServer")
            .field("digit", &self.digit)
            .field("records", &self.records)
            .field("max_connections", &self.max_connections)
            .finish_non_exhaustive()
    }
}

impl CacheServer {
    /// Records per session on live caches.
    pub const LIVE_RECORDS: usize = 10;

    /// Default bound of [`max_connections`](Self::max_connections).
    pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;

    /// A cache serving [`LIVE_RECORDS`](Self::LIVE_RECORDS) random nodes of `source` per
    /// session. The `0x54` block is generated once and reused, as live caches do.
    #[must_use]
    pub fn new(source: impl NodeSource) -> Self {
        Self {
            source: Arc::new(source),
            block: random_block(CACHE_ANSWER_ID),
            digit: b'8',
            records: Self::LIVE_RECORDS,
            write_timeout: Duration::from_secs(5),
            drain_timeout: Duration::from_secs(5),
            udp_ports: SEED_UDP_PORTS.to_vec(),
            udp_limits: SeedLimits::default(),
            max_connections: Self::DEFAULT_MAX_CONNECTIONS,
            max_per_ip: DEFAULT_MAX_PER_IP,
            per_ip: Arc::new(PerIp::default()),
            slots: Arc::new(Semaphore::new(Self::DEFAULT_MAX_CONNECTIONS)),
            stats: Arc::new(CacheStats::default()),
            observer: None,
        }
    }

    /// The counters of this server and its clones.
    #[must_use]
    pub fn stats(&self) -> Arc<CacheStats> {
        Arc::clone(&self.stats)
    }

    /// Call `f` for every TCP session and seed datagram handled, on the serving task. Keep it
    /// quick and non-blocking; one call per datagram, including dropped ones.
    #[must_use]
    pub fn observer(mut self, f: impl Fn(&CacheEvent) + Send + Sync + 'static) -> Self {
        self.observer = Some(Arc::new(f));
        self
    }

    fn note(&self, counter: &AtomicU64, event: CacheEvent) {
        counter.fetch_add(1, Ordering::Relaxed);
        if let Some(f) = &self.observer {
            f(&event);
        }
    }

    /// Most TCP sessions served at the same time (default
    /// [`DEFAULT_MAX_CONNECTIONS`](Self::DEFAULT_MAX_CONNECTIONS)). While all slots are busy the
    /// server stops accepting; the kernel queues or refuses further connections. A session
    /// holds its slot for at most the write and drain timeouts. Clones made after this call
    /// share the slots.
    #[must_use]
    pub fn max_connections(mut self, n: usize) -> Self {
        let n = n.max(1);
        self.max_connections = n;
        self.slots = Arc::new(Semaphore::new(n));
        self
    }

    /// Most TCP sessions served at the same time for one client IP (default 16). A connection
    /// over the limit is closed without a reply. Clones share the counts.
    #[must_use]
    pub fn max_per_ip(mut self, n: usize) -> Self {
        self.max_per_ip = n.max(1);
        self
    }

    /// Number of records per session (default 10).
    #[must_use]
    pub fn records(mut self, n: usize) -> Self {
        self.records = n;
        self
    }

    /// Greeting digit (default `'8'`, as live caches; WinMX sends `'1'`).
    #[must_use]
    pub fn digit(mut self, digit: u8) -> Self {
        self.digit = if digit.is_ascii_digit() {
            digit
        } else {
            GREETING_DIGIT
        };
        self
    }

    /// How long [`serve`](Self::serve) keeps a connection open after the reply to swallow the
    /// client's input (default 5 s).
    #[must_use]
    pub fn drain_timeout(mut self, drain_timeout: Duration) -> Self {
        self.drain_timeout = drain_timeout;
        self
    }

    /// UDP ports of the seed exchange (default [`SEED_UDP_PORTS`]); an empty list turns the UDP
    /// responder off. Port 0 picks a free port.
    #[must_use]
    pub fn udp_ports(mut self, ports: impl Into<Vec<u16>>) -> Self {
        self.udp_ports = ports.into();
        self
    }

    /// Limits of the UDP responder (default [`SeedLimits::default`]).
    #[must_use]
    pub fn udp_limits(mut self, limits: SeedLimits) -> Self {
        self.udp_limits = limits;
        self
    }

    /// The configured UDP ports.
    #[must_use]
    pub fn configured_udp_ports(&self) -> &[u16] {
        &self.udp_ports
    }

    /// Bind one UDP socket per configured port on `ip`. Empty when UDP is off.
    ///
    /// # Errors
    /// Any bind failure (for example a port already in use); sockets bound before it are closed.
    pub async fn bind_udp(&self, ip: Ipv4Addr) -> io::Result<Vec<UdpSocket>> {
        let mut sockets = Vec::with_capacity(self.udp_ports.len());
        for &port in &self.udp_ports {
            sockets.push(UdpSocket::bind(SocketAddrV4::new(ip, port)).await?);
        }
        Ok(sockets)
    }

    /// Answer the seed exchange (`'5'` → `'2'`, `'3'` → `'4'`, 02-peer-cache §7.1) on `socket`
    /// until it fails. Each socket keeps its own exchange state, as a client finishes an
    /// exchange on the port it started it on.
    ///
    /// # Errors
    /// A receive error other than a connection reset reported for an earlier send.
    pub async fn serve_udp(&self, socket: UdpSocket) -> io::Result<()> {
        let mut responder =
            SeedResponder::new(Arc::clone(&self.source), self.records, self.udp_limits);
        let mut buf = [0u8; wpnp_proto::udp::MAX_DATAGRAM];
        loop {
            let (n, from) = match socket.recv_from(&mut buf).await {
                Ok(r) => r,
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e),
            };
            let SocketAddr::V4(from) = from else {
                // The exchange is IPv4-only (02-peer-cache §7.1).
                continue;
            };
            let (reply, step) = responder.respond_traced(Instant::now(), from, &mut buf[..n]);
            match step {
                SeedStep::Probe => {
                    self.note(&self.stats.seed_probes, CacheEvent::SeedProbe { from });
                }
                SeedStep::Nodes { records } => {
                    self.stats
                        .seed_records
                        .fetch_add(records as u64, Ordering::Relaxed);
                    self.note(
                        &self.stats.seed_answers,
                        CacheEvent::SeedNodes { from, records },
                    );
                }
                SeedStep::RateLimited | SeedStep::Ignored => self.note(
                    &self.stats.seed_dropped,
                    CacheEvent::SeedDropped {
                        from,
                        rate_limited: step == SeedStep::RateLimited,
                    },
                ),
            }
            if let Some(reply) = reply
                && let Err(e) = socket.send_to(&reply, from).await
            {
                tracing::debug!(%from, error = %e, "seed reply failed");
            }
        }
    }

    /// Serve the TCP sessions on `listener` and the UDP seed exchange on the configured ports of
    /// the listener's IPv4 address (all IPv4 interfaces when it is unspecified or IPv6), until
    /// a UDP socket fails. TCP accept errors do not end it, see [`serve`](Self::serve).
    ///
    /// # Errors
    /// A UDP bind failure, or the failure of a UDP socket.
    pub async fn run(self, listener: TcpListener) -> io::Result<()> {
        let ip = match listener.local_addr()? {
            SocketAddr::V4(a) => *a.ip(),
            SocketAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        };
        let sockets = self.bind_udp(ip).await?;
        let this = Arc::new(self);
        let mut udp = tokio::task::JoinSet::new();
        for socket in sockets {
            let this = Arc::clone(&this);
            udp.spawn(async move { this.serve_udp(socket).await });
        }
        let tcp = (*this).clone().serve(listener);
        tokio::pin!(tcp);
        loop {
            tokio::select! {
                r = &mut tcp => return r,
                Some(r) = udp.join_next(), if !udp.is_empty() => match r {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(e),
                    Err(e) => return Err(io::Error::other(e)),
                },
            }
        }
    }

    /// The bytes of one session: digit, block, IV, records.
    #[must_use]
    pub fn session_bytes(&self) -> Bytes {
        let chosen = self.source.pick(self.records, None);
        let list = encode_node_list(random_iv(), &chosen);
        let mut out = BytesMut::with_capacity(1 + 16 + list.len());
        out.put_u8(self.digit);
        out.put_slice(&self.block.0);
        out.put_slice(&list);
        out.freeze()
    }

    /// Serve one session on `stream` (any `AsyncWrite`): a single write, then a shutdown of the
    /// write side.
    pub async fn serve_stream<W>(&self, stream: &mut W) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let bytes = self.session_bytes();
        timeout(self.write_timeout, async {
            stream.write_all(&bytes).await?;
            stream.shutdown().await
        })
        .await
        .map_err(|_| Error::Timeout("cache write"))??;
        Ok(())
    }

    /// Serve one session on a duplex stream: the reply, then [`close_gracefully`].
    pub async fn serve_session<S>(&self, stream: &mut S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let bytes = self.session_bytes();
        timeout(self.write_timeout, stream.write_all(&bytes))
            .await
            .map_err(|_| Error::Timeout("cache write"))??;
        timeout(
            self.write_timeout + self.drain_timeout,
            drain(stream, self.drain_timeout, SESSION_DRAIN_BYTES),
        )
        .await
        .map_err(|_| Error::Timeout("cache close"))??;
        Ok(())
    }

    /// Accept connections on `listener`, serving each in its own task, at most
    /// [`max_connections`](Self::max_connections) at a time. Runs until the future is dropped,
    /// which also ends the sessions in progress.
    ///
    /// A failed `accept` (a peer that reset before it was accepted, or the process out of file
    /// descriptors) is logged and retried after a short pause; it never ends the server.
    ///
    /// # Errors
    /// None in practice: the result type is kept for a stable signature.
    pub async fn serve(self, listener: TcpListener) -> io::Result<()> {
        self.serve_accepting(|| listener.accept()).await
    }

    /// The accept loop of [`serve`](Self::serve), over any source of connections.
    async fn serve_accepting<F, Fut>(self, mut accept: F) -> io::Result<()>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = io::Result<(TcpStream, SocketAddr)>>,
    {
        let this = Arc::new(self);
        let mut sessions = JoinSet::new();
        loop {
            // The permit is taken before accepting so a flood waits in the kernel's backlog.
            let Ok(permit) = Arc::clone(&this.slots).acquire_owned().await else {
                return Ok(());
            };
            let next = accept();
            tokio::pin!(next);
            let accepted = loop {
                tokio::select! {
                    r = &mut next => break r,
                    // Reap finished sessions while waiting.
                    Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
                }
            };
            let (mut stream, peer) = match accepted {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "cache accept failed");
                    tokio::time::sleep(ACCEPT_RETRY).await;
                    continue;
                }
            };
            let Some(guard) = this.per_ip.enter(peer.ip(), this.max_per_ip) else {
                tracing::debug!(%peer, "cache session refused: per-IP limit");
                continue;
            };
            let this = Arc::clone(&this);
            sessions.spawn(async move {
                let result = this.serve_session(&mut stream).await;
                drop(permit);
                drop(guard);
                if let Err(e) = &result {
                    tracing::debug!(%peer, error = %e, "cache session failed");
                }
                let ok = result.is_ok();
                this.note(
                    if ok {
                        &this.stats.sessions
                    } else {
                        &this.stats.session_errors
                    },
                    CacheEvent::Session { peer, ok },
                );
            });
        }
    }
}

/// Pause after a failed `accept`, so a persistent error does not spin.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use super::*;

    /// A failing `accept` (here: a scripted `EMFILE`-like error) must not end the server: the
    /// next connection is still served.
    #[tokio::test]
    async fn accept_errors_do_not_end_serve() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let addr = listener.local_addr().unwrap();
        let script = Mutex::new(VecDeque::from([
            io::Error::from(io::ErrorKind::ConnectionAborted),
            io::Error::other("too many open files"),
        ]));
        let server = CacheServer::new(Vec::<NodeRecord>::new());
        let task = tokio::spawn(server.serve_accepting(move || {
            let fail = script.lock().unwrap().pop_front();
            let listener = Arc::clone(&listener);
            async move {
                match fail {
                    Some(e) => Err(e),
                    None => listener.accept().await,
                }
            }
        }));
        let mut s = TcpStream::connect(addr).await.unwrap();
        let mut digit = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut digit))
            .await
            .expect("served after accept errors")
            .unwrap();
        assert!(digit[0].is_ascii_digit());
        assert!(!task.is_finished());
        task.abort();
    }
}
