//! Encrypted framed connections (01-crypto §4, 03-secondary §2–§3).
//!
//! [`connect`] and [`accept`] run the key-block handshake over any `AsyncRead + AsyncWrite`
//! stream and return a [`Connection`]: a `Stream` of incoming [`Frame`]s and a `Sink` of outgoing
//! ones, with the continuous per-direction stream cipher applied below the frame coding. The
//! handshake is generic over [`HandshakePair`], so secondary sessions (`0x52`/`0x53`), primary
//! links (`0x50`/`0x51`) and chat (`0x57`/`0x58`) share this code.
//!
//! [`Connection::into_split`] yields reader and writer halves that live in separate tasks.

use std::io;
use std::net::SocketAddrV4;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::BytesMut;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::codec::{Decoder, Encoder, FramedRead, FramedWrite};
use wpnp_cipher::{CACHE_ANSWER_ID, HandshakePair, KeyBlock, SessionKeys, StreamCipher};
use wpnp_proto::frame::{Frame, FrameCodec};

use crate::error::{Error, Result};

/// The handshake must complete within this time of connecting (03-secondary §2).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);

/// TCP connect timeout used by [`connect_tcp`] (the cache client's value, 02-peer-cache §3).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The greeting digit an acceptor sends (`'1'`, 01-crypto §4.1).
pub const GREETING_DIGIT: u8 = b'1';

/// Which side of the handshake a connection is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Role {
    /// Opened the TCP connection; sent the first key block.
    Connector,
    /// Accepted the TCP connection; sent the greeting digit and the answer block.
    Acceptor,
}

/// Facts about an established connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnInfo {
    /// This side's role.
    pub role: Role,
    /// The handshake pair that was negotiated.
    pub pair: HandshakePair,
    /// The acceptor's block as transmitted; the session keys derive from it.
    pub acceptor_block: KeyBlock,
}

impl ConnInfo {
    /// Facts of a handshake that completed with `acceptor_block` as the acceptor's block.
    #[must_use]
    pub fn new(role: Role, pair: HandshakePair, acceptor_block: KeyBlock) -> Self {
        Self {
            role,
            pair,
            acceptor_block,
        }
    }
}

/// Parameters of [`connect`], [`accept`] and [`accept_block`].
///
/// Start from [`Default`] and assign the fields to change.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct HandshakeOptions {
    /// Limit for the handshake bytes exchange (default [`HANDSHAKE_TIMEOUT`]).
    pub timeout: Duration,
    /// Limit for the TCP connect of [`connect_tcp`] (default [`CONNECT_TIMEOUT`]).
    pub connect_timeout: Duration,
    /// Greeting digit an acceptor sends (default [`GREETING_DIGIT`]).
    pub digit: u8,
    /// Use this block instead of a random one for this side's block. A fixed block makes the
    /// session keys predictable: only for test vectors, hence the `test-vectors` feature.
    #[cfg(feature = "test-vectors")]
    pub local_block: Option<KeyBlock>,
}

impl HandshakeOptions {
    /// The fixed local block when one is set, else a fresh one from `random`.
    fn block_or(&self, random: impl FnOnce() -> KeyBlock) -> KeyBlock {
        #[cfg(feature = "test-vectors")]
        if let Some(b) = self.local_block {
            return b;
        }
        random()
    }

    /// These options with another limit for the handshake bytes exchange.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl Default for HandshakeOptions {
    fn default() -> Self {
        Self {
            timeout: HANDSHAKE_TIMEOUT,
            connect_timeout: CONNECT_TIMEOUT,
            digit: GREETING_DIGIT,
            #[cfg(feature = "test-vectors")]
            local_block: None,
        }
    }
}

/// A fresh random block announcing `id`.
#[must_use]
pub fn random_block(id: u16) -> KeyBlock {
    let mut random = [0u8; 16];
    rand::rng().fill(&mut random);
    KeyBlock::generate(id, random)
}

// ---------------------------------------------------------------------------------------------
// Stream cipher adapters
// ---------------------------------------------------------------------------------------------

/// `AsyncRead` adapter that decrypts everything read from `R`.
#[derive(Debug)]
pub struct DecryptRead<R> {
    inner: R,
    cipher: StreamCipher,
}

impl<R> DecryptRead<R> {
    /// Wrap `inner`; `cipher` is the receive-direction state.
    pub fn new(inner: R, cipher: StreamCipher) -> Self {
        Self { inner, cipher }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for DecryptRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        this.cipher
            .decrypt_in_place(&mut buf.filled_mut()[before..]);
        Poll::Ready(Ok(()))
    }
}

/// `AsyncWrite` adapter that encrypts everything before writing it to `W`.
///
/// The cipher state advances when bytes are accepted, so the ciphertext of an accepted write is
/// kept in an internal buffer until the inner writer has taken all of it.
#[derive(Debug)]
pub struct EncryptWrite<W> {
    inner: W,
    cipher: StreamCipher,
    pending: Vec<u8>,
    sent: usize,
}

impl<W> EncryptWrite<W> {
    /// Wrap `inner`; `cipher` is the send-direction state.
    pub fn new(inner: W, cipher: StreamCipher) -> Self {
        Self {
            inner,
            cipher,
            pending: Vec::new(),
            sent: 0,
        }
    }
}

impl<W: AsyncWrite + Unpin> EncryptWrite<W> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.pending.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.pending.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for EncryptWrite<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.pending.extend_from_slice(buf);
        this.cipher.encrypt_in_place(&mut this.pending);
        // Push what the socket takes now; the rest is drained by later calls.
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------------------------
// Frame codec and halves
// ---------------------------------------------------------------------------------------------

/// `tokio-util` codec for [`Frame`]s with this crate's [`Error`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Codec;

impl Decoder for Codec {
    type Item = Frame;
    type Error = Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Frame>> {
        Ok(FrameCodec.decode(src)?)
    }
}

impl Encoder<Frame> for Codec {
    type Error = Error;

    fn encode(&mut self, item: Frame, dst: &mut BytesMut) -> Result<()> {
        Ok(FrameCodec.encode(item, dst)?)
    }
}

/// Receiving half of a [`Connection`]: a `Stream` of decrypted frames. Ends with `None` when the
/// peer closes cleanly between frames.
pub type FrameReader<S> = FramedRead<DecryptRead<ReadHalf<S>>, Codec>;

/// Sending half of a [`Connection`]: a `Sink` that encrypts and writes frames.
pub type FrameWriter<S> = FramedWrite<EncryptWrite<WriteHalf<S>>, Codec>;

/// An established session: the handshake is done and the stream ciphers are running.
///
/// Implements `Stream<Item = Result<Frame>>` and `Sink<Frame>`; use
/// [`into_split`](Self::into_split) to read and write from different tasks.
#[derive(Debug)]
pub struct Connection<S> {
    info: ConnInfo,
    reader: FrameReader<S>,
    writer: FrameWriter<S>,
}

impl<S: AsyncRead + AsyncWrite> Connection<S> {
    /// Start the ciphers of an already completed handshake on `stream`.
    ///
    /// # Errors
    /// [`Error::NoStreamCipher`] when `info.pair` has no stream cipher (the cache pair).
    pub fn new(stream: S, info: ConnInfo) -> Result<Self> {
        let keys = match info.role {
            Role::Connector => SessionKeys::for_connector(info.pair, &info.acceptor_block),
            Role::Acceptor => SessionKeys::for_acceptor(info.pair, &info.acceptor_block),
        }
        .ok_or(Error::NoStreamCipher(info.pair))?;
        let (r, w) = tokio::io::split(stream);
        Ok(Self {
            info,
            reader: FramedRead::new(DecryptRead::new(r, keys.recv), Codec),
            writer: FramedWrite::new(EncryptWrite::new(w, keys.send), Codec),
        })
    }

    /// Handshake facts.
    #[must_use]
    pub fn info(&self) -> &ConnInfo {
        &self.info
    }

    /// Separate reader and writer, usable from different tasks.
    #[must_use]
    pub fn into_split(self) -> (ConnInfo, FrameReader<S>, FrameWriter<S>) {
        (self.info, self.reader, self.writer)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    /// Next frame; `None` when the peer closed the connection cleanly.
    pub async fn recv(&mut self) -> Result<Option<Frame>> {
        self.reader.next().await.transpose()
    }

    /// Encrypt and send one frame, flushing it.
    pub async fn send(&mut self, frame: Frame) -> Result<()> {
        SinkExt::send(&mut self.writer, frame).await
    }

    /// Flush, then shut down the write direction.
    pub async fn close(&mut self) -> Result<()> {
        SinkExt::close(&mut self.writer).await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Stream for Connection<S> {
    type Item = Result<Frame>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.reader).poll_next(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Sink<Frame> for Connection<S> {
    type Error = Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.writer).poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Frame) -> Result<()> {
        Pin::new(&mut self.writer).start_send(item)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.writer).poll_close(cx)
    }
}

// ---------------------------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------------------------

/// Read exactly `buf.len()` bytes; end of stream becomes [`Error::Closed`].
pub(crate) async fn read_exact<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> Result<()> {
    r.read_exact(buf)
        .await
        .map(|_| ())
        .map_err(Error::from_read)
}

async fn read_block<R: AsyncRead + Unpin>(r: &mut R) -> Result<KeyBlock> {
    let mut b = [0u8; 16];
    read_exact(r, &mut b).await?;
    Ok(KeyBlock(b))
}

/// Result of a connector handshake.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConnectOutcome<S> {
    /// The acceptor answered with its pair's block: an encrypted session follows.
    Session(Connection<S>),
    /// A `0x52` connector was answered with a `0x54` block ("I am a cache", 02-peer-cache §3):
    /// the stream is positioned right after that block; read the node list with
    /// [`crate::cache::read_node_list`].
    Cache(S),
}

impl<S> ConnectOutcome<S> {
    /// The session, or [`Error::UnexpectedBlockId`] with `0x54` when the node answered as a cache.
    pub fn into_session(self) -> Result<Connection<S>> {
        match self {
            Self::Session(c) => Ok(c),
            Self::Cache(_) => Err(Error::UnexpectedBlockId(CACHE_ANSWER_ID)),
        }
    }
}

/// Connector side of the handshake (01-crypto §4.1): read the acceptor's digit, send a block with
/// `pair`'s connector ID, read the acceptor's block and check its ID.
pub async fn connect<S>(
    mut stream: S,
    pair: HandshakePair,
    opts: HandshakeOptions,
) -> Result<ConnectOutcome<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let local = opts.block_or(|| random_block(pair.connector_id()));
    let remote = timeout(opts.timeout, async {
        let mut digit = [0u8; 1];
        read_exact(&mut stream, &mut digit).await?;
        if !digit[0].is_ascii_digit() {
            return Err(Error::BadGreeting(digit[0]));
        }
        stream.write_all(&local.0).await?;
        stream.flush().await?;
        read_block(&mut stream).await
    })
    .await
    .map_err(|_| Error::Timeout("handshake"))??;

    match remote.id() {
        Some(id) if id == pair.acceptor_id() => Ok(ConnectOutcome::Session(Connection::new(
            stream,
            ConnInfo::new(Role::Connector, pair, remote),
        )?)),
        Some(CACHE_ANSWER_ID) if pair == HandshakePair::Secondary => {
            Ok(ConnectOutcome::Cache(stream))
        }
        Some(id) => Err(Error::UnexpectedBlockId(id)),
        None => Err(Error::MalformedBlock),
    }
}

/// Turn on `SO_KEEPALIVE` so the kernel probes a peer that went silent (idle 60 s, then every
/// 15 s), and a vanished peer is noticed even on a connection that never sends.
///
/// # Errors
/// The socket option cannot be set.
pub fn enable_keepalive(stream: &TcpStream) -> io::Result<()> {
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    socket2::SockRef::from(stream).set_tcp_keepalive(&ka)
}

/// Open a TCP connection (with `opts.connect_timeout`, `TCP_NODELAY` and `SO_KEEPALIVE`) and run
/// [`connect`].
pub async fn connect_tcp(
    addr: SocketAddrV4,
    pair: HandshakePair,
    opts: HandshakeOptions,
) -> Result<ConnectOutcome<TcpStream>> {
    let stream = timeout(opts.connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout("tcp connect"))??;
    stream.set_nodelay(true)?;
    enable_keepalive(&stream)?;
    connect(stream, pair, opts).await
}

/// Acceptor side (01-crypto §4.1): send the greeting digit, read the connector's block and
/// answer it with [`accept_block`]. Only connectors whose pair is in `allowed` are served.
pub async fn accept<S>(
    mut stream: S,
    allowed: &[HandshakePair],
    opts: HandshakeOptions,
) -> Result<Connection<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let block = timeout(opts.timeout, async {
        stream.write_all(&[opts.digit]).await?;
        stream.flush().await?;
        read_block(&mut stream).await
    })
    .await
    .map_err(|_| Error::Timeout("handshake"))??;
    accept_block(stream, block, allowed, opts).await
}

/// Second half of the acceptor side, for a connector block that has already been read (for
/// instance by [`crate::listener::classify`]): validate its ID against `allowed`, send the paired
/// answer block and start the ciphers.
pub async fn accept_block<S>(
    mut stream: S,
    connector_block: KeyBlock,
    allowed: &[HandshakePair],
    opts: HandshakeOptions,
) -> Result<Connection<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let id = connector_block.id().ok_or(Error::MalformedBlock)?;
    let pair = HandshakePair::from_connector_id(id)
        .filter(|p| allowed.contains(p))
        .ok_or(Error::UnexpectedBlockId(id))?;
    let local = opts.block_or(|| random_block(pair.acceptor_id()));
    timeout(opts.timeout, async {
        stream.write_all(&local.0).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| Error::Timeout("handshake"))??;
    Connection::new(stream, ConnInfo::new(Role::Acceptor, pair, local))
}
