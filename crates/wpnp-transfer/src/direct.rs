//! Primitives of the plain-text direct connection (05-transfer §4) that do not depend on WPN
//! signalling, for other front ends that speak the same data connection (the OpenNap client uses
//! them for its GET and SEND transfers).

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::fs::File;
use tokio::io::AsyncWrite;
use tokio::net::TcpStream;

use crate::share::ShareFile;

pub use crate::stream::{BoxedStream, Duplex};

/// Open TCP to `addr` and wait for the acceptor's greeting digit (05-transfer §4.1); the stream
/// is then ready for the keyword and request line.
pub async fn connect_greeted(
    addr: SocketAddr,
    connect_timeout: Duration,
    greeting_timeout: Duration,
) -> io::Result<TcpStream> {
    crate::stream::connect_and_greet(addr, connect_timeout, greeting_timeout).await
}

/// Open a shared file for sending, returning it with its current size. The real path must still
/// lie inside the share folder it was indexed under and be a regular, shareable file.
pub async fn open_shared(file: &ShareFile) -> io::Result<(File, u64)> {
    crate::upload::serve::open_shared(file).await
}

/// Send `file[offset..len]` raw (offset mode, 05-transfer §4.2) and flush. Returns the bytes sent;
/// `on_bytes` is told after each chunk and `idle` limits a single stalled write.
pub async fn send_from_offset<W: AsyncWrite + Unpin>(
    w: &mut W,
    file: &mut File,
    offset: u64,
    len: u64,
    idle: Duration,
    on_bytes: impl FnMut(u64),
) -> io::Result<u64> {
    let flow = crate::rate::Flow::unlimited();
    crate::upload::serve::send_from_offset(w, file, offset, len, idle, &flow, on_bytes).await
}

/// [`send_from_offset`] held to the limits of `flow` (its own and the shared one it was made
/// with), which also counts the bytes sent.
pub async fn send_from_offset_paced<W: AsyncWrite + Unpin>(
    w: &mut W,
    file: &mut File,
    offset: u64,
    len: u64,
    idle: Duration,
    flow: &crate::rate::Flow,
    on_bytes: impl FnMut(u64),
) -> io::Result<u64> {
    crate::upload::serve::send_from_offset(w, file, offset, len, idle, flow, on_bytes).await
}
