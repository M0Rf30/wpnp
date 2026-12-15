//! The data side of a client, with a lifetime of its own.

use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::net::TcpListener;

use super::config::NapClientConfig;
use super::events::{NapEvent, NapTransferEvent};
use super::shared::Data;
use super::transfer::{Cancelled, NapUploadInfo, accept_loop};
use crate::error::Result;

struct Inner {
    data: Arc<Data>,
    local_addr: Option<SocketAddrV4>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.data.token.cancel();
    }
}

/// The data listener and the transfers it serves and starts (07 §9).
///
/// A [`NapClient`](super::NapClient) made with [`NapClient::connect_addr`](super::NapClient::connect_addr)
/// creates one and ends it with the session. A `DataServer` made with [`DataServer::bind`] and
/// given to [`NapClient::connect_addr_with`](super::NapClient::connect_addr_with) (or the `_stream` /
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
    pub async fn bind(cfg: NapClientConfig) -> Result<Self> {
        let listener = match cfg.listen {
            Some(addr) => Some(TcpListener::bind(addr).await?),
            None => None,
        };
        let local_addr = match listener.as_ref().map(TcpListener::local_addr).transpose()? {
            Some(SocketAddr::V4(a)) => Some(a),
            _ => None,
        };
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
    pub fn local_addr(&self) -> Option<SocketAddrV4> {
        self.inner.local_addr
    }

    /// The data port a session announces (0 = firewalled).
    #[must_use]
    pub fn port(&self) -> u16 {
        self.inner.data.port
    }

    /// The uploads that hold a slot: reserved ones (accepted, the downloader has not connected
    /// yet) and running ones with their progress. There is no waiting line in the protocol.
    #[must_use]
    pub fn uploads(&self) -> Vec<NapUploadInfo> {
        self.inner.data.transfers.uploads()
    }

    /// Withdraw the reservation or stop the running upload `id` (the ID of
    /// [`NapTransferEvent::UploadAccepted`] and [`NapTransferEvent::UploadStarted`]). A running upload
    /// reports [`NapTransferEvent::UploadFailed`] with the reason `cancelled` and releases its slot
    /// at the server; a reservation reports the same at once. `false` for an unknown ID.
    #[allow(clippy::must_use_candidate)]
    pub fn cancel_upload(&self, id: u64) -> bool {
        let d = &self.inner.data;
        match d.transfers.cancel(id) {
            Some(Cancelled::Reserved { nick, path }) => {
                d.emit(NapEvent::Transfer(NapTransferEvent::UploadFailed {
                    id,
                    nick,
                    path,
                    reason: "cancelled".into(),
                }));
                true
            }
            Some(Cancelled::Active) => true,
            None => false,
        }
    }

    /// Limit the running upload `id` to `rate` bytes per second (on top of the shared
    /// [upload limit](Self::set_upload_limit)); `None` removes its own limit. `false` for an ID
    /// that is not a running upload.
    #[allow(clippy::must_use_candidate)]
    pub fn set_upload_rate(&self, id: u64, rate: Option<u64>) -> bool {
        self.inner.data.transfers.set_upload_rate(id, rate)
    }

    /// Limit all uploads together to `rate` bytes per second; `None` removes the limit. Takes
    /// effect on running uploads.
    pub fn set_upload_limit(&self, rate: Option<u64>) {
        self.inner.data.transfers.upload_limit.set(rate);
    }

    /// The shared upload limit.
    #[must_use]
    pub fn upload_limit(&self) -> Option<u64> {
        self.inner.data.transfers.upload_limit.rate()
    }

    /// Limit all downloads together to `rate` bytes per second; `None` removes the limit. Takes
    /// effect on running downloads.
    pub fn set_download_limit(&self, rate: Option<u64>) {
        self.inner.data.transfers.download_limit.set(rate);
    }

    /// The shared download limit.
    #[must_use]
    pub fn download_limit(&self) -> Option<u64> {
        self.inner.data.transfers.download_limit.rate()
    }

    /// Change how many uploads may run or wait at the same time
    /// ([`NapClientConfig::max_uploads`]). Uploads that hold a slot are never cut: a lower number
    /// only makes later requests answer "no free upload slot" until enough slots are free.
    pub fn set_max_uploads(&self, max: usize) {
        self.inner.data.max_uploads.store(max, Ordering::Relaxed);
    }

    /// The number of upload slots in force.
    #[must_use]
    pub fn max_uploads(&self) -> usize {
        self.inner.data.max_uploads.load(Ordering::Relaxed)
    }

    /// Change how many uploads one downloader may have
    /// ([`NapClientConfig::max_uploads_per_user`]); more are answered `619`. Like
    /// [`set_max_uploads`](Self::set_max_uploads), it only affects requests that come later.
    pub fn set_max_uploads_per_user(&self, max: u32) {
        self.inner
            .data
            .max_uploads_per_user
            .store(max, Ordering::Relaxed);
    }

    /// The per-downloader upload limit in force.
    #[must_use]
    pub fn max_uploads_per_user(&self) -> u32 {
        self.inner.data.max_uploads_per_user.load(Ordering::Relaxed)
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
