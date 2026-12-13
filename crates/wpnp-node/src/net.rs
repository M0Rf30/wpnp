//! Network tasks: the TCP accept loop, link and session I/O, the UDP receive loop. They only
//! move bytes; every decision belongs to the core.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, warn};
use wpnp_crypto::{HandshakePair, KeyBlock, udp_decode_in_place};
use wpnp_net::cache::{answer_cache_mode, close_gracefully};
use wpnp_net::conn::{self, ConnectOutcome, Connection, HandshakeOptions};
use wpnp_net::listener::{ClassifyOptions, Incoming, classify};
use wpnp_proto::frame::Frame;
use wpnp_proto::plink::{PFrame, PFrameCodec};
use wpnp_proto::udp::MAX_DATAGRAM;

use crate::core::{Admission, LinkId, Msg, SessionId};
use crate::events::Metrics;
use crate::hooks::ConnectionHandler;
use crate::queue::LinkQueue;

/// Frames a secondary's outgoing queue holds before the secondary counts as too slow.
pub(crate) const SESSION_QUEUE: usize = 4096;
/// Longest a single write to a peer may take.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// What the accept tasks need.
pub(crate) struct AcceptCtx {
    pub(crate) tx: mpsc::Sender<Msg>,
    pub(crate) handler: Option<Arc<dyn ConnectionHandler>>,
    pub(crate) handshake: HandshakeOptions,
    pub(crate) classify: ClassifyOptions,
}

pub(crate) async fn accept_loop(listener: TcpListener, ctx: Arc<AcceptCtx>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                tokio::spawn(serve(stream, peer, ctx.clone()));
            }
            Err(e) => {
                warn!(error = %e, "accept failed");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn serve(stream: TcpStream, peer: SocketAddr, ctx: Arc<AcceptCtx>) {
    let _ = stream.set_nodelay(true);
    let SocketAddr::V4(peer4) = peer else {
        return;
    };
    let incoming = match classify(stream, &ctx.classify).await {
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
        } => serve_link(stream, block, peer4, &ctx).await,
        Incoming::KeyBlock {
            stream,
            block,
            id: 0x52,
            ..
        } => serve_session(stream, block, peer4, &ctx).await,
        i
        @ (Incoming::Get { .. } | Incoming::Send { .. } | Incoming::KeyBlock { id: 0x57, .. }) => {
            if let Some(h) = &ctx.handler {
                h.handle(i, peer);
            }
        }
        Incoming::KeyBlock { id, .. } => debug!(%peer, id, "unsupported key block id"),
        Incoming::Unrecognized { .. } => debug!(%peer, "unrecognized connection"),
    }
}

async fn serve_link(stream: TcpStream, block: KeyBlock, peer: SocketAddrV4, ctx: &AcceptCtx) {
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
    match conn::accept_block(stream, block, &[HandshakePair::Primary], &ctx.handshake).await {
        Ok(c) => run_link(id, c, queue, ctx.tx.clone()).await,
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
    ctx: &AcceptCtx,
) {
    let (out, out_rx) = mpsc::channel::<Frame>(SESSION_QUEUE);
    let (reply, answer) = oneshot::channel();
    if ctx
        .tx
        .send(Msg::AdmitSession { peer, out, reply })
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
    let conn = match conn::accept_block(stream, block, &[HandshakePair::Secondary], &ctx.handshake)
        .await
    {
        Ok(c) => c,
        Err(e) => {
            debug!(%peer, error = %e, "session handshake failed");
            let _ = ctx.tx.send(Msg::SessionClosed(id)).await;
            return;
        }
    };
    run_session(id, conn, out_rx, ctx.tx.clone()).await;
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
    let reader_task = tokio::spawn({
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
    });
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
    reader_task.abort();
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
    let reader_task = tokio::spawn({
        let tx = tx.clone();
        async move {
            while let Some(Ok(frame)) = reader.next().await {
                if tx.send(Msg::SessionFrame { id, frame }).await.is_err() {
                    return;
                }
            }
            let _ = tx.send(Msg::SessionClosed(id)).await;
        }
    });
    while let Some(frame) = out.recv().await {
        if !matches!(timeout(WRITE_TIMEOUT, writer.send(frame)).await, Ok(Ok(()))) {
            break;
        }
    }
    reader_task.abort();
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
    let opts = HandshakeOptions {
        timeout: limit,
        ..HandshakeOptions::default()
    };
    match conn::connect(stream, HandshakePair::Primary, &opts).await? {
        ConnectOutcome::Session(c) => Ok(c),
        ConnectOutcome::Cache(_) => Err(wpnp_net::Error::MalformedBlock),
    }
}

/// Receive datagrams, decrypt them and hand them to the core. UDP is lossy: a full core queue
/// drops the datagram.
pub(crate) async fn udp_loop(sock: Arc<UdpSocket>, tx: mpsc::Sender<Msg>, metrics: Arc<Metrics>) {
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, from) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                debug!(error = %e, "udp receive failed");
                sleep(Duration::from_millis(50)).await;
                continue;
            }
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
        Metrics::inc(&metrics.udp_in);
        let data = Bytes::copy_from_slice(payload);
        let _ = tx.try_send(Msg::Udp { from, data });
    }
}
