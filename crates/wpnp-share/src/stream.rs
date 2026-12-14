//! Small helpers for the plain-text direct connection.

use std::io;
use std::net::SocketAddrV4;
use std::task::Poll;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use wpnp_proto::transfer::direct::MAX_REQUEST_LINE;

/// Anything a transfer can run over.
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

/// A type-erased connection.
pub type BoxedStream = Box<dyn Duplex>;

/// An [`io::ErrorKind::TimedOut`] error naming what timed out.
#[must_use]
pub fn timed_out(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, format!("timed out: {what}"))
}

/// Open TCP to `addr`, wait for the acceptor's greeting digit (05-transfer §4.1) and return the
/// stream, ready for the keyword and request line.
pub async fn connect_and_greet(
    addr: SocketAddrV4,
    connect_timeout: Duration,
    greeting_timeout: Duration,
) -> io::Result<TcpStream> {
    let mut stream = timeout(connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| timed_out("connect"))??;
    stream.set_nodelay(true)?;
    let mut digit = [0u8; 1];
    timeout(greeting_timeout, stream.read_exact(&mut digit))
        .await
        .map_err(|_| timed_out("greeting"))??;
    if !digit[0].is_ascii_digit() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "greeting byte is not an ASCII digit",
        ));
    }
    Ok(stream)
}

/// Why a request line could not be read.
#[derive(Debug)]
#[non_exhaustive]
pub enum LineError {
    /// The connection failed or closed before a line arrived.
    Io(io::Error),
    /// The bytes read are not a valid line, or no line fits in the limit.
    Invalid,
}

/// Read bytes until `parse` accepts them. The acceptor does one read after the keyword, so a
/// complete line normally arrives at once; a line that stops early (`Truncated`) is completed by
/// further reads, up to 2048 bytes and the given time limit. Bytes that arrive after the line
/// are dropped; see [`read_line_prefix`] to keep them.
pub async fn read_line<S, T>(
    stream: &mut S,
    limit: Duration,
    parse: impl Fn(&[u8]) -> wpnp_proto::Result<T>,
) -> Result<T, LineError>
where
    S: AsyncRead + Unpin,
{
    read_line_prefix(stream, limit, |b| parse(b).map(|v| (v, b.len())))
        .await
        .map(|(v, _)| v)
}

/// [`read_line`] for a parser that reports how many bytes the line took: what was read beyond
/// that (the start of what follows the line, in the same read) is returned with the value, in
/// order, for the caller to process before it reads from the stream again.
pub async fn read_line_prefix<S, T>(
    stream: &mut S,
    limit: Duration,
    parse: impl Fn(&[u8]) -> wpnp_proto::Result<(T, usize)>,
) -> Result<(T, Vec<u8>), LineError>
where
    S: AsyncRead + Unpin,
{
    let work = async {
        let mut buf = vec![0u8; MAX_REQUEST_LINE];
        let mut len = 0;
        loop {
            let n = stream.read(&mut buf[len..]).await.map_err(LineError::Io)?;
            len += n;
            match parse(&buf[..len]) {
                Ok((v, used)) => return Ok((v, buf[used.min(len)..len].to_vec())),
                Err(wpnp_proto::Error::Truncated { .. }) if n != 0 && len < buf.len() => {}
                Err(_) => return Err(LineError::Invalid),
            }
        }
    };
    timeout(limit, work)
        .await
        .map_err(|_| LineError::Io(timed_out("request line")))?
}

/// Read once from `r` if data is available right now; `None` when the read would block.
pub async fn try_read_now<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut [u8],
) -> io::Result<Option<usize>> {
    let fut = r.read(buf);
    let mut fut = std::pin::pin!(fut);
    std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
        Poll::Ready(v) => Poll::Ready(v.map(Some)),
        Poll::Pending => Poll::Ready(Ok(None)),
    })
    .await
}
