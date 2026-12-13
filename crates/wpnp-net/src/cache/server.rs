//! Cache server (02-peer-cache §6).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use rand::Rng;
use rand::seq::IndexedRandom;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{Instant, timeout, timeout_at};
use wpnp_crypto::{CACHE_ANSWER_ID, ChainEncoder, KeyBlock};
use wpnp_proto::cache::NodeRecord;

use super::udp::{SEED_UDP_PORTS, SeedLimits, SeedResponder};
use crate::conn::{GREETING_DIGIT, random_block};
use crate::error::{Error, Result};

/// Where a cache gets the nodes it serves. Called once per session.
pub trait NodeSource: Send + Sync + 'static {
    /// The current pool of nodes.
    fn nodes(&self) -> Vec<NodeRecord>;
}

impl NodeSource for Vec<NodeRecord> {
    fn nodes(&self) -> Vec<NodeRecord> {
        self.clone()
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
    let eligible: Vec<NodeRecord> = nodes.iter().copied().filter(|r| r.c2 > 0).collect();
    let chosen: Vec<NodeRecord> = eligible
        .choose_multiple(&mut rand::rng(), CACHE_MODE_MAX_RECORDS)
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

/// End a connection after the last reply byte without provoking a reset: shut down the write
/// side (the peer sees the end of the reply), then read and discard whatever the peer still
/// sends until it closes, `drain_timeout` has passed, or [`MAX_DRAIN_BYTES`] arrived.
///
/// Closing a socket that has unread input, or whose peer writes after the close, makes the
/// TCP stack answer with a reset that can destroy a reply the peer has not read yet; the
/// original client sends its `0x52` block after the greeting and so hits this
/// (02-peer-cache §6.2).
pub async fn close_gracefully<S>(stream: &mut S, drain_timeout: Duration) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.shutdown().await?;
    let deadline = Instant::now() + drain_timeout;
    let mut buf = [0u8; 256];
    let mut seen = 0;
    while seen < MAX_DRAIN_BYTES {
        match timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => seen += n,
            // Closed by the peer, reset, or out of time: nothing more to wait for.
            _ => break,
        }
    }
    Ok(())
}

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
}

impl std::fmt::Debug for CacheServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheServer")
            .field("digit", &self.digit)
            .field("records", &self.records)
            .finish_non_exhaustive()
    }
}

impl CacheServer {
    /// Records per session on live caches.
    pub const LIVE_RECORDS: usize = 10;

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
        }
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
    pub async fn bind_udp(&self, ip: IpAddr) -> io::Result<Vec<UdpSocket>> {
        let mut sockets = Vec::with_capacity(self.udp_ports.len());
        for &port in &self.udp_ports {
            sockets.push(UdpSocket::bind(SocketAddr::new(ip, port)).await?);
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
            if let Some(reply) = responder.respond(Instant::now(), from, &mut buf[..n])
                && let Err(e) = socket.send_to(&reply, from).await
            {
                tracing::debug!(%from, error = %e, "seed reply failed");
            }
        }
    }

    /// Serve the TCP sessions on `listener` and the UDP seed exchange on the configured ports of
    /// the listener's address (all interfaces when it is unspecified), until one fails.
    ///
    /// # Errors
    /// A UDP bind failure, or the failure of the TCP accept loop or a UDP socket.
    pub async fn run(self, listener: TcpListener) -> io::Result<()> {
        let ip = listener.local_addr()?.ip();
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
        let pool = self.source.nodes();
        let chosen: Vec<NodeRecord> = pool
            .choose_multiple(&mut rand::rng(), self.records)
            .copied()
            .collect();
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
            close_gracefully(stream, self.drain_timeout),
        )
        .await
        .map_err(|_| Error::Timeout("cache close"))??;
        Ok(())
    }

    /// Accept connections on `listener` forever, serving each in its own task.
    pub async fn serve(self, listener: TcpListener) -> io::Result<()> {
        let this = Arc::new(self);
        loop {
            let (mut stream, peer): (TcpStream, _) = listener.accept().await?;
            let this = Arc::clone(&this);
            tokio::spawn(async move {
                if let Err(e) = this.serve_session(&mut stream).await {
                    tracing::debug!(%peer, error = %e, "cache session failed");
                }
            });
        }
    }
}
