//! Network tasks: the TCP accept loop, link and session I/O, the UDP receive loop. They only
//! move bytes; every decision belongs to the core.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, warn};
use wpnp_cipher::{HandshakePair, KeyBlock, udp_decode_in_place};
use wpnp_net::cache::{answer_cache_mode, close_gracefully};
use wpnp_net::conn::{self, ConnectOutcome, Connection, HandshakeOptions, enable_keepalive};
use wpnp_net::listener::{ClassifyOptions, Incoming, classify};
use wpnp_proto::cache::Blocklist;
use wpnp_proto::frame::Frame;
use wpnp_proto::plink::{PFrame, PFrameCodec};
use wpnp_proto::udp::MAX_DATAGRAM;

use crate::core::{Admission, LinkId, Msg, SessionId};
use crate::events::NodeMetrics;
use crate::hooks::ConnectionHandler;
use crate::queue::LinkQueue;

/// Frames a secondary's outgoing queue holds before the secondary counts as too slow.
pub(crate) const SESSION_QUEUE: usize = 4096;
/// Longest a single write to a peer may take.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// A spawned task that is aborted when this guard drops, so tasks cannot outlive what owns them.
#[derive(Debug)]
pub(crate) struct AbortOnDrop(pub(crate) JoinHandle<()>);

impl AbortOnDrop {
    /// Abort the task and wait until it has really ended (its sockets are closed then).
    pub(crate) async fn stop(&mut self) {
        self.0.abort();
        let _ = (&mut self.0).await;
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Connections that were accepted but are not admitted yet: a global count and one per IP
/// address, so idle sockets cannot starve real logins.
#[derive(Debug)]
pub(crate) struct Pending {
    slots: Arc<Semaphore>,
    per_ip: Mutex<HashMap<Ipv4Addr, usize>>,
    per_ip_max: usize,
}

impl Pending {
    pub(crate) fn new(max: usize, per_ip_max: usize) -> Arc<Self> {
        Arc::new(Self {
            slots: Arc::new(Semaphore::new(max)),
            per_ip: Mutex::new(HashMap::new()),
            per_ip_max,
        })
    }

    /// Take a slot for a connection from `ip`; `None` when the global or the per-address limit
    /// is reached.
    fn enter(self: &Arc<Self>, ip: Ipv4Addr) -> Option<PendingGuard> {
        {
            let mut map = self.per_ip.lock().unwrap_or_else(PoisonError::into_inner);
            let n = map.entry(ip).or_insert(0);
            if *n >= self.per_ip_max {
                return None;
            }
            *n += 1;
        }
        // Taken after the per-IP count, which is given back when the global limit refuses.
        let Ok(permit) = Arc::clone(&self.slots).try_acquire_owned() else {
            self.leave(ip);
            return None;
        };
        Some(PendingGuard {
            _permit: permit,
            pending: Arc::clone(self),
            ip,
        })
    }

    fn leave(&self, ip: Ipv4Addr) {
        let mut map = self.per_ip.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = map.get_mut(&ip) {
            *n -= 1;
            if *n == 0 {
                map.remove(&ip);
            }
        }
    }
}

/// A slot of [`Pending`], given back on drop.
#[derive(Debug)]
pub(crate) struct PendingGuard {
    _permit: OwnedSemaphorePermit,
    pending: Arc<Pending>,
    ip: Ipv4Addr,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.pending.leave(self.ip);
    }
}

/// What the accept tasks need.
pub(crate) struct AcceptCtx {
    pub(crate) tx: mpsc::Sender<Msg>,
    pub(crate) handler: Option<Arc<dyn ConnectionHandler>>,
    pub(crate) handshake: HandshakeOptions,
    pub(crate) classify: ClassifyOptions,
    pub(crate) blocklist: Option<watch::Receiver<Arc<Blocklist>>>,
    pub(crate) pending: Arc<Pending>,
    pub(crate) metrics: Arc<NodeMetrics>,
}

impl AcceptCtx {
    fn blocked(&self, ip: Ipv4Addr) -> bool {
        self.blocklist
            .as_ref()
            .is_some_and(|b| b.borrow().is_blocked(ip))
    }
}

/// Accept connections until the core is gone. Connection tasks live in a `JoinSet`, so ending
/// (or aborting) this task ends them all.
pub(crate) async fn accept_loop(listener: TcpListener, ctx: Arc<AcceptCtx>) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    tasks.spawn(serve(stream, peer, Arc::clone(&ctx)));
                }
                Err(e) => {
                    warn!(error = %e, "accept failed");
                    sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            () = ctx.tx.closed() => break,
        }
    }
}

async fn serve(stream: TcpStream, peer: SocketAddr, ctx: Arc<AcceptCtx>) {
    let SocketAddr::V4(peer4) = peer else {
        return;
    };
    // Before anything is said to the connector: a blocklisted address gets not even the greeting
    // digit, and a connection over the pending limits is dropped unanswered.
    if ctx.blocked(*peer4.ip()) {
        NodeMetrics::inc(&ctx.metrics.refused_blocked);
        return;
    }
    let Some(guard) = ctx.pending.enter(*peer4.ip()) else {
        NodeMetrics::inc(&ctx.metrics.refused_pending);
        return;
    };
    let _ = stream.set_nodelay(true);
    let _ = enable_keepalive(&stream);
    let incoming = match classify(stream, ctx.classify).await {
        Ok(i) => i,
        Err(e) => {
            debug!(%peer, error = %e, "classify failed");
            return;
        }
    };
    match incoming {
        Incoming::KeyBlock {
            stream,
            block,
            id: 0x50,
            ..
        } => serve_link(stream, block, peer4, guard, &ctx).await,
        Incoming::KeyBlock {
            stream,
            block,
            id: 0x52,
            ..
        } => serve_session(stream, block, peer4, guard, &ctx).await,
        i
        @ (Incoming::Get { .. } | Incoming::Send { .. } | Incoming::KeyBlock { id: 0x57, .. }) => {
            drop(guard);
            if let Some(h) = &ctx.handler {
                h.handle(i, peer4);
            }
        }
        Incoming::KeyBlock { id, .. } => debug!(%peer, id, "unsupported key block id"),
        Incoming::Unrecognized { .. } => debug!(%peer, "unrecognized connection"),
        // `Incoming` may grow variants; none of them is something to serve.
        _ => debug!(%peer, "unsupported connection"),
    }
}

async fn serve_link(
    stream: TcpStream,
    block: KeyBlock,
    peer: SocketAddrV4,
    guard: PendingGuard,
    ctx: &AcceptCtx,
) {
    let queue = LinkQueue::new();
    let (reply, answer) = oneshot::channel();
    if ctx
        .tx
        .send(Msg::AdmitLink {
            peer,
            queue: queue.clone(),
            reply,
        })
        .await
        .is_err()
    {
        return;
    }
    let Ok(Admission::Accept(id)) = answer.await else {
        return;
    };
    let accepted = conn::accept_block(
        stream,
        block,
        &[HandshakePair::Primary],
        ctx.handshake.clone(),
    );
    match accepted.await {
        Ok(c) => {
            drop(guard);
            run_link(id, c, queue, ctx.tx.clone()).await;
        }
        Err(e) => {
            debug!(%peer, error = %e, "link handshake failed");
            queue.close();
            let _ = ctx.tx.send(Msg::LinkClosed(id)).await;
        }
    }
}

async fn serve_session(
    mut stream: TcpStream,
    block: KeyBlock,
    peer: SocketAddrV4,
    guard: PendingGuard,
    ctx: &AcceptCtx,
) {
    let (out, out_rx) = mpsc::channel::<Frame>(SESSION_QUEUE);
    let (reply, answer) = oneshot::channel();
    if ctx
        .tx
        .send(Msg::AdmitSession {
            peer,
            out,
            local: false,
            reply,
        })
        .await
        .is_err()
    {
        return;
    }
    let id = match answer.await {
        Ok(Admission::Accept(id)) => id,
        Ok(Admission::Cache(records)) => {
            // Full: answer like a peer cache (04-primary §8.4).
            let _ = timeout(
                ctx.handshake.timeout,
                answer_cache_mode(&mut stream, &records),
            )
            .await;
            // Not a bare close: the secondary may still be sending (the original client writes
            // after the greeting), and a close with unread input resets the connection and can
            // destroy the list before the client has read it (02-peer-cache §6.2).
            let _ = close_gracefully(&mut stream, ctx.handshake.timeout).await;
            return;
        }
        _ => return,
    };
    let conn = match conn::accept_block(
        stream,
        block,
        &[HandshakePair::Secondary],
        ctx.handshake.clone(),
    )
    .await
    {
        Ok(c) => c,
        Err(e) => {
            debug!(%peer, error = %e, "session handshake failed");
            let _ = ctx.tx.send(Msg::SessionClosed(id)).await;
            return;
        }
    };
    drop(guard);
    run_session(id, conn, out_rx, ctx.tx.clone()).await;
}

/// Serve the node's own user over an in-process stream: the other end of the stream is a
/// [`Secondary`](wpnp_net::secondary::Secondary) that logs in like any remote one. The session
/// was admitted already (`id`).
pub(crate) async fn serve_local<S>(
    id: SessionId,
    stream: S,
    out_rx: mpsc::Receiver<Frame>,
    handshake: HandshakeOptions,
    tx: mpsc::Sender<Msg>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match conn::accept(stream, &[HandshakePair::Secondary], handshake).await {
        Ok(c) => run_session(id, c, out_rx, tx).await,
        Err(e) => {
            debug!(error = %e, "local session handshake failed");
            let _ = tx.send(Msg::SessionClosed(id)).await;
        }
    }
}

/// Run an established P-link until either side ends it.
pub(crate) async fn run_link<S>(
    id: LinkId,
    conn: Connection<S>,
    queue: Arc<LinkQueue>,
    tx: mpsc::Sender<Msg>,
) where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (_, reader, writer) = conn.into_split();
    let mut frames = FramedRead::new(reader.into_inner(), PFrameCodec);
    let mut sink = FramedWrite::new(writer.into_inner(), PFrameCodec);
    // The core must know the link before any frame arrives from it.
    if tx.send(Msg::LinkEstablished(id)).await.is_err() {
        return;
    }
    let _reader_task = AbortOnDrop(tokio::spawn({
        let (tx, queue) = (tx.clone(), queue.clone());
        async move {
            while let Some(item) = frames.next().await {
                match item {
                    Ok(frame) => {
                        if tx.send(Msg::LinkFrame { id, frame }).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(id, error = %e, "link read ended");
                        break;
                    }
                }
            }
            queue.close();
        }
    }));
    while let Some(frame) = queue.pop().await {
        if !matches!(
            timeout(WRITE_TIMEOUT, send_pframe(&mut sink, frame)).await,
            Ok(Ok(()))
        ) {
            break;
        }
        // A completed write is link activity, so a peer that never sends keeps the link up
        // as long as we keep writing keepalives (04-primary §5.2).
        queue.mark_written();
    }
    let _ = SinkExt::<PFrame>::close(&mut sink).await;
    queue.close();
    let _ = tx.send(Msg::LinkClosed(id)).await;
}

async fn send_pframe<W>(sink: &mut FramedWrite<W, PFrameCodec>, frame: PFrame) -> Result<(), ()>
where
    W: AsyncWrite + Unpin,
{
    SinkExt::<PFrame>::send(sink, frame).await.map_err(|_| ())
}

/// Run an established secondary session.
async fn run_session<S>(
    id: SessionId,
    conn: Connection<S>,
    mut out: mpsc::Receiver<Frame>,
    tx: mpsc::Sender<Msg>,
) where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (_, mut reader, mut writer) = conn.into_split();
    if tx.send(Msg::SessionOpen(id)).await.is_err() {
        return;
    }
    let _reader_task = AbortOnDrop(tokio::spawn({
        let tx = tx.clone();
        async move {
            while let Some(Ok(frame)) = reader.next().await {
                if tx.send(Msg::SessionFrame { id, frame }).await.is_err() {
                    return;
                }
            }
            let _ = tx.send(Msg::SessionClosed(id)).await;
        }
    }));
    while let Some(frame) = out.recv().await {
        if !matches!(timeout(WRITE_TIMEOUT, writer.send(frame)).await, Ok(Ok(()))) {
            break;
        }
    }
    let _ = writer.close().await;
    let _ = tx.send(Msg::SessionClosed(id)).await;
}

/// Open a P-link to `target`.
pub(crate) async fn connect_link(
    id: LinkId,
    target: SocketAddrV4,
    bind: Option<Ipv4Addr>,
    queue: Arc<LinkQueue>,
    tx: mpsc::Sender<Msg>,
    limit: Duration,
) {
    let flow = connect_flow(target, bind, limit);
    let result = tokio::select! {
        r = flow => r,
        () = queue.closed() => return,
    };
    match result {
        Ok(conn) => run_link(id, conn, queue, tx).await,
        Err(e) => {
            debug!(%target, error = %e, "link connect failed");
            queue.close();
            let _ = tx.send(Msg::LinkClosed(id)).await;
        }
    }
}

async fn connect_flow(
    target: SocketAddrV4,
    bind: Option<Ipv4Addr>,
    limit: Duration,
) -> wpnp_net::Result<Connection<TcpStream>> {
    let sock = TcpSocket::new_v4()?;
    if let Some(ip) = bind {
        sock.bind(SocketAddr::new(ip.into(), 0))?;
    }
    let stream = timeout(limit, sock.connect(SocketAddr::V4(target)))
        .await
        .map_err(|_| wpnp_net::Error::Timeout("tcp connect"))??;
    stream.set_nodelay(true)?;
    enable_keepalive(&stream)?;
    let opts = HandshakeOptions::default().with_timeout(limit);
    match conn::connect(stream, HandshakePair::Primary, opts).await? {
        ConnectOutcome::Session(c) => Ok(c),
        _ => Err(wpnp_net::Error::MalformedBlock),
    }
}

/// Receive datagrams, decrypt them and hand them to the core. UDP is lossy: a full core queue
/// drops the datagram. Ends when the core is gone.
pub(crate) async fn udp_loop(
    sock: Arc<UdpSocket>,
    tx: mpsc::Sender<Msg>,
    metrics: Arc<NodeMetrics>,
) {
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, from) = tokio::select! {
            r = sock.recv_from(&mut buf) => match r {
                Ok(x) => x,
                Err(e) => {
                    debug!(error = %e, "udp receive failed");
                    sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            () = tx.closed() => return,
        };
        let SocketAddr::V4(from) = from else {
            continue;
        };
        if n > MAX_DATAGRAM {
            continue;
        }
        let Ok(payload) = udp_decode_in_place(&mut buf[..n]) else {
            continue;
        };
        NodeMetrics::inc(&metrics.udp_in);
        let data = Bytes::copy_from_slice(payload);
        if let Err(TrySendError::Closed(_)) = tx.try_send(Msg::Udp { from, data }) {
            return;
        }
    }
}
