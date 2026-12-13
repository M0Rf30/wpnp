//! The zlib layer of a server link (07 §12.3): after the handshake each direction is one
//! continuous zlib stream, sync-flushed after every batch of frames.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::BytesMut;
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const CHUNK: usize = 8192;

fn bad(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// Inflates what `inner` delivers; `pending` holds compressed bytes already read from the socket.
pub(super) struct ZlibReader<R> {
    inner: R,
    zin: Decompress,
    pending: BytesMut,
    scratch: Box<[u8; CHUNK]>,
    done: bool,
}

impl<R> ZlibReader<R> {
    pub(super) fn new(inner: R, pending: BytesMut) -> Self {
        Self {
            inner,
            zin: Decompress::new(true),
            pending,
            scratch: Box::new([0; CHUNK]),
            done: false,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ZlibReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.done && buf.remaining() > 0 {
            if this.pending.is_empty() {
                let mut rb = ReadBuf::new(&mut this.scratch[..]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                if rb.filled().is_empty() {
                    this.done = true;
                    break;
                }
                this.pending.extend_from_slice(rb.filled());
            }
            let (in0, out0) = (this.zin.total_in(), this.zin.total_out());
            let out = buf.initialize_unfilled();
            let status = this
                .zin
                .decompress(&this.pending, out, FlushDecompress::None)
                .map_err(bad)?;
            let used = usize::try_from(this.zin.total_in() - in0).map_err(bad)?;
            let made = usize::try_from(this.zin.total_out() - out0).map_err(bad)?;
            let _ = this.pending.split_to(used);
            buf.advance(made);
            if status == Status::StreamEnd {
                this.done = true;
            }
            if made > 0 {
                return Poll::Ready(Ok(()));
            }
            if used == 0 && !this.pending.is_empty() {
                // no progress with input available and room to write: corrupt stream
                return Poll::Ready(Err(bad("stalled zlib stream")));
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Deflates what is written; every flush ends the batch with a sync flush.
pub(super) struct ZlibWriter<W> {
    inner: W,
    zout: Compress,
    out: Vec<u8>,
    sent: usize,
    dirty: bool,
}

impl<W> ZlibWriter<W> {
    pub(super) fn new(inner: W, level: u32) -> Self {
        Self {
            inner,
            zout: Compress::new(Compression::new(level.min(9)), true),
            out: Vec::with_capacity(CHUNK),
            sent: 0,
            dirty: false,
        }
    }
}

impl<W: AsyncWrite + Unpin> ZlibWriter<W> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.out.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.out.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }

    fn deflate(&mut self, mut input: &[u8], flush: FlushCompress) -> io::Result<()> {
        loop {
            self.out.reserve(CHUNK);
            let (in0, out0) = (self.zout.total_in(), self.zout.total_out());
            self.zout
                .compress_vec(input, &mut self.out, flush)
                .map_err(bad)?;
            let used = usize::try_from(self.zout.total_in() - in0).map_err(bad)?;
            let made = usize::try_from(self.zout.total_out() - out0).map_err(bad)?;
            input = &input[used..];
            // finished once all input is taken and the output buffer was not filled
            if input.is_empty() && self.out.len() < self.out.capacity() {
                return Ok(());
            }
            if used == 0 && made == 0 {
                return Err(bad("zlib compressor stalled"));
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ZlibWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        this.deflate(buf, FlushCompress::None)?;
        this.dirty = true;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.dirty {
            this.deflate(&[], FlushCompress::Sync)?;
            this.dirty = false;
        }
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
