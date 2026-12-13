//! The data side of a client, with a lifetime of its own.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;

use super::config::ClientConfig;
use super::shared::Data;
use super::transfer::accept_loop;
use crate::error::Result;

struct Inner {
    data: Arc<Data>,
    local_addr: Option<SocketAddr>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.data.token.cancel();
    }
}

/// The data listener and the transfers it serves and starts (07 §9).
///
/// A [`Client`](super::Client) made with [`Client::connect_addr`](super::Client::connect_addr)
/// creates one and ends it with the session. A `DataServer` made with [`DataServer::bind`] and
/// given to [`Client::connect_addr_with`](super::Client::connect_addr_with) (or the `_stream` /
/// `_retry` forms) outlives the sessions that use it: when a session ends the listener keeps
/// accepting and running uploads and downloads continue; the next session that is connected
/// with the same `DataServer` adopts them. Messages and events of a transfer go to the session
/// attached at that moment, and are dropped while there is none.
///
/// The transfers end when [`DataServer::shutdown`] is called or the last handle is dropped.
#[derive(Clone)]
pub struct DataServer {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for DataServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataServer")
            .field("local_addr", &self.inner.local_addr)
            .field("port", &self.inner.data.port)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl DataServer {
    /// Bind `cfg.listen` (if set) and start accepting data connections.
    ///
    /// `cfg` supplies what the data side runs with: the share index, upload limits, the
    /// reservation and data timeouts, and the nick of list greetings. The port announced at login
    /// is `cfg.advertise_port` or the bound port; 0 (no `listen`) means firewalled.
    pub async fn bind(cfg: ClientConfig) -> Result<Self> {
        let listener = match cfg.listen {
            Some(addr) => Some(TcpListener::bind(addr).await?),
            None => None,
        };
        let local_addr = listener.as_ref().map(TcpListener::local_addr).transpose()?;
        let port = cfg
            .advertise_port
            .unwrap_or_else(|| local_addr.map_or(0, |a| a.port()));
        let data = Arc::new(Data::new(cfg, port));
        if let Some(l) = listener {
            tokio::spawn(accept_loop(Arc::clone(&data), l));
        }
        Ok(Self {
            inner: Arc::new(Inner { data, local_addr }),
        })
    }

    pub(super) fn data(&self) -> &Arc<Data> {
        &self.inner.data
    }

    /// The address the listener is bound to.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr
    }

    /// The data port a session announces (0 = firewalled).
    #[must_use]
    pub fn port(&self) -> u16 {
        self.inner.data.port
    }

    /// Stop the listener and cancel every running transfer.
    pub fn shutdown(&self) {
        self.inner.data.token.cancel();
    }

    /// `true` after [`DataServer::shutdown`].
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.data.token.is_cancelled()
    }
}
