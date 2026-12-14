//! Extension points: file-transfer and chat connections, and the hosted channel.

use std::net::SocketAddrV4;

use tokio::net::TcpStream;
use wpnp_net::listener::Incoming;

/// Receives the connections the node does not serve itself (04-primary §4): `GET` and `SEND`
/// transfers and `0x57` chat key blocks. The `Incoming` keeps the bytes already read, see
/// [`Incoming::into_prefixed`]. The node closes such connections when no handler is set. The
/// handler must not block; spawn a task for long work.
///
/// Connections from addresses on the node's blocklist never get here: they are closed before the
/// greeting. The handler is called once the connection has been classified, so a flood of idle
/// sockets is bounded by [`NodeConfig::max_pending_connections`](crate::NodeConfig) and does not
/// reach it either.
///
/// Once handed over, a connection no longer counts against those limits: the node does not
/// bound how many it passes on or how long they live. A handler that serves files or chat must
/// apply its own limits (per address and in total) and time-outs.
pub trait ConnectionHandler: Send + Sync + 'static {
    /// Take over an accepted connection from `peer`.
    fn handle(&self, incoming: Incoming<TcpStream>, peer: SocketAddrV4);
}

impl<F> ConnectionHandler for F
where
    F: Fn(Incoming<TcpStream>, SocketAddrV4) + Send + Sync + 'static,
{
    fn handle(&self, incoming: Incoming<TcpStream>, peer: SocketAddrV4) {
        self(incoming, peer);
    }
}

pub use wpnp_proto::chat::ChannelAnnouncer;
