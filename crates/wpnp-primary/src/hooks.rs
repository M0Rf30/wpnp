//! Extension points: file-transfer and chat connections, and the hosted channel.

use std::net::SocketAddr;

use tokio::net::TcpStream;
use wpnp_net::listener::Incoming;

/// Receives the connections the node does not serve itself (04-primary §4): `GET` and `SEND`
/// transfers and `0x57` chat key blocks. The `Incoming` keeps the bytes already read, see
/// [`Incoming::into_prefixed`]. The node closes such connections when no handler is set. The
/// handler must not block; spawn a task for long work.
pub trait ConnectionHandler: Send + Sync + 'static {
    /// Take over an accepted connection.
    fn handle(&self, incoming: Incoming<TcpStream>, peer: SocketAddr);
}

impl<F> ConnectionHandler for F
where
    F: Fn(Incoming<TcpStream>, SocketAddr) + Send + Sync + 'static,
{
    fn handle(&self, incoming: Incoming<TcpStream>, peer: SocketAddr) {
        self(incoming, peer);
    }
}

pub use wpnp_proto::chat::ChannelAnnouncer;
