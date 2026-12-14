//! Port sharing: classify an accepted TCP stream by its first bytes (04-primary §4,
//! 05-transfer §4.1).
//!
//! One TCP port serves WPN sessions (a 16-byte key block), file downloads (`GET`) and pushed
//! deliveries (`SEND`). [`classify`] sends the greeting digit, reads just enough bytes to decide
//! and returns an [`Incoming`] that carries the stream together with the bytes it consumed, so
//! the code that takes over (transfer, chat, primary) loses nothing.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::timeout;
use wpnp_cipher::KeyBlock;

use crate::conn::{GREETING_DIGIT, HANDSHAKE_TIMEOUT, read_exact};
use crate::error::{Error, Result};

/// Parameters of [`classify`].
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ClassifyOptions {
    /// Time allowed for the connector to send its first bytes after the digit.
    pub timeout: Duration,
    /// Greeting digit (default `'1'`).
    pub digit: u8,
}

impl ClassifyOptions {
    /// These options with another limit for the connector's first bytes.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl Default for ClassifyOptions {
    fn default() -> Self {
        Self {
            timeout: HANDSHAKE_TIMEOUT,
            digit: GREETING_DIGIT,
        }
    }
}

/// What an accepted connection turned out to be. `consumed` always holds exactly the bytes read
/// from the stream so far; see [`Prefixed`] to hand the stream on as if nothing had been read.
#[derive(Debug)]
#[non_exhaustive]
pub enum Incoming<S> {
    /// A download request: the first three bytes were `GET` (05-transfer §4.2). The request line
    /// follows on the stream.
    Get {
        /// The connection.
        stream: S,
        /// The bytes consumed: `GET`.
        consumed: Bytes,
    },
    /// A push delivery: the first four bytes were `SEND` (05-transfer §4.3).
    Send {
        /// The connection.
        stream: S,
        /// The bytes consumed: `SEND`.
        consumed: Bytes,
    },
    /// A WPN key block with a well-formed ID. Pass it to [`crate::conn::accept_block`] (or the
    /// chat/primary equivalents), which answers with the paired block.
    KeyBlock {
        /// The connection.
        stream: S,
        /// The connector's block.
        block: KeyBlock,
        /// The ID announced by the block (01-crypto §3.3).
        id: u16,
        /// The 16 bytes consumed.
        consumed: Bytes,
    },
    /// Sixteen bytes that are neither a request keyword nor a well-formed block; the acceptor
    /// closes the connection.
    Unrecognized {
        /// The connection.
        stream: S,
        /// The 16 bytes consumed.
        consumed: Bytes,
    },
}

impl<S> Incoming<S> {
    /// The bytes read from the stream while classifying.
    #[must_use]
    pub fn consumed(&self) -> &Bytes {
        match self {
            Self::Get { consumed, .. }
            | Self::Send { consumed, .. }
            | Self::KeyBlock { consumed, .. }
            | Self::Unrecognized { consumed, .. } => consumed,
        }
    }

    /// The stream and the consumed bytes, whatever the class.
    #[must_use]
    pub fn into_parts(self) -> (S, Bytes) {
        match self {
            Self::Get { stream, consumed }
            | Self::Send { stream, consumed }
            | Self::KeyBlock {
                stream, consumed, ..
            }
            | Self::Unrecognized { stream, consumed } => (stream, consumed),
        }
    }

    /// The stream with the consumed bytes put back in front, as if nothing had been read.
    #[must_use]
    pub fn into_prefixed(self) -> Prefixed<S> {
        let (stream, consumed) = self.into_parts();
        Prefixed::new(consumed, stream)
    }
}

/// Send the greeting digit, then classify the connection by its first bytes: read 3 bytes and
/// compare with `GET`; otherwise read one more and compare the four with `SEND`; otherwise read
/// 12 more and treat the 16 bytes as a key block (05-transfer §4.1).
pub async fn classify<S>(mut stream: S, opts: &ClassifyOptions) -> Result<Incoming<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = [0u8; 16];
    let n = timeout(opts.timeout, async {
        stream.write_all(&[opts.digit]).await?;
        stream.flush().await?;
        read_exact(&mut stream, &mut buf[..3]).await?;
        if &buf[..3] == b"GET" {
            return Ok(3);
        }
        read_exact(&mut stream, &mut buf[3..4]).await?;
        if &buf[..4] == b"SEND" {
            return Ok(4);
        }
        read_exact(&mut stream, &mut buf[4..]).await?;
        Ok::<_, Error>(16)
    })
    .await
    .map_err(|_| Error::Timeout("connection classification"))??;

    let consumed = Bytes::copy_from_slice(&buf[..n]);
    Ok(match n {
        3 => Incoming::Get { stream, consumed },
        4 => Incoming::Send { stream, consumed },
        _ => {
            let block = KeyBlock(buf);
            match block.id() {
                Some(id) => Incoming::KeyBlock {
                    stream,
                    block,
                    id,
                    consumed,
                },
                None => Incoming::Unrecognized { stream, consumed },
            }
        }
    })
}

/// A stream that yields `prefix` first and then the bytes of `inner`; writes go to `inner`.
#[derive(Debug)]
pub struct Prefixed<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> Prefixed<S> {
    /// Put `prefix` in front of `inner`.
    pub fn new(prefix: Bytes, inner: S) -> Self {
        Self { prefix, inner }
    }

    /// Bytes of the prefix not read yet.
    #[must_use]
    pub fn pending_prefix(&self) -> &Bytes {
        &self.prefix
    }

    /// Give back the underlying stream and whatever prefix was not read.
    #[must_use]
    pub fn into_parts(self) -> (S, Bytes) {
        (self.inner, self.prefix)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.prefix.is_empty() {
            let n = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix[..n]);
            this.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
