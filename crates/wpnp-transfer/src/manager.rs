//! [`TransferManager`]: ties the share index, the upload server and the downloader to a primary
//! session and to the TCP port peers connect to.
//!
//! Wiring:
//!
//! * Session events: pass every [`Event`](wpnp_net::secondary::Event) of the session to
//!   [`TransferManager::handle_event`] (or let [`spawn_event_pump`](TransferManager::spawn_event_pump)
//!   do it); transfer messages are consumed, the rest is handed back.
//! * Listener: [`serve`](TransferManager::serve) runs the accept loop with the port-sharing
//!   classifier; `GET` and `SEND` connections are handled here, anything else (key blocks) is
//!   forwarded to the channel you give.
//! * [`download`](TransferManager::download) starts a download; [`rescan`](TransferManager::rescan)
//!   refreshes the share index and tells the primary what changed.

use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use wpnp_net::listener::{ClassifyOptions, Incoming, classify};
use wpnp_net::secondary::{Event, Events, Secondary};
use wpnp_proto::frame::Frame;
use wpnp_proto::secondary::{IndexAddFile, PrimaryMessage as SecondaryReply};
use wpnp_proto::transfer::direct::SendRequest;
use wpnp_proto::transfer::{self, PrimaryMessage};
use wpnp_proto::types::{QueueStatus, RawString, UserName};

use crate::download::{DownloadConfig, DownloadHandle, DownloadHub, DownloadRequest};
use crate::error::Result;
use crate::event::{Direction, EventSink, ScanSummary, TransferEvent, TransferEvents};
use crate::share::{ScanDiff, ShareIndex};
use crate::stream::{Duplex, LineError, read_line};
use crate::upload::{UploadConfig, UploadHub, UploadInfo};

/// What the transfer code needs from the primary session. Implemented for
/// [`Secondary`]; tests implement it with an in-process fake.
pub trait Signal: Send + Sync + 'static {
    /// Send a raw frame (the `0x1Fxx` transfer messages).
    fn send_frame(&self, frame: Frame) -> Result<()>;
    /// Add a file to the shared index of the primary (`0x0FA1`).
    fn index_add(&self, entry: &IndexAddFile) -> Result<()>;
    /// Remove a file from the shared index (`0x0FA2`).
    fn index_remove(&self, path: RawString) -> Result<()>;
    /// Publish the upload-slot text (`0x0384`).
    fn set_queue_status(&self, status: QueueStatus) -> Result<()>;
}

impl Signal for Secondary {
    fn send_frame(&self, frame: Frame) -> Result<()> {
        Ok(Secondary::send_frame(self, frame)?)
    }
    fn index_add(&self, entry: &IndexAddFile) -> Result<()> {
        Ok(Secondary::index_add(self, entry)?)
    }
    fn index_remove(&self, path: RawString) -> Result<()> {
        Ok(Secondary::index_remove(self, path)?)
    }
    fn set_queue_status(&self, status: QueueStatus) -> Result<()> {
        Ok(Secondary::set_queue_status(self, status)?)
    }
}

/// The session the hubs talk to, replaceable while they run.
struct SwitchSignal(RwLock<Option<Arc<dyn Signal>>>);

impl SwitchSignal {
    fn current(&self) -> Result<Arc<dyn Signal>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(crate::Error::SessionClosed)
    }

    fn set(&self, signal: Option<Arc<dyn Signal>>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = signal;
    }
}

impl Signal for SwitchSignal {
    fn send_frame(&self, frame: Frame) -> Result<()> {
        self.current()?.send_frame(frame)
    }
    fn index_add(&self, entry: &IndexAddFile) -> Result<()> {
        self.current()?.index_add(entry)
    }
    fn index_remove(&self, path: RawString) -> Result<()> {
        self.current()?.index_remove(path)
    }
    fn set_queue_status(&self, status: QueueStatus) -> Result<()> {
        self.current()?.set_queue_status(status)
    }
}

/// Configuration of the manager.
#[derive(Clone, Debug)]
pub struct TransferConfig {
    /// The TCP port peers connect to for transfers (the one given at login); 0 when this host
    /// cannot accept connections. With 0, firewalled downloads need the uploader to be reachable.
    pub port: u16,
    /// Upload limits and timers.
    pub upload: UploadConfig,
    /// Download timers and options.
    pub download: DownloadConfig,
    /// Rescan the shares this often; `None` rescans only on request.
    pub rescan_interval: Option<Duration>,
    /// Period of the housekeeping tick (expiring reserved slots).
    pub tick_interval: Duration,
    /// How connections to the listener are classified.
    pub classify: ClassifyOptions,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            port: 0,
            upload: UploadConfig::default(),
            download: DownloadConfig::default(),
            rescan_interval: None,
            tick_interval: Duration::from_secs(1),
            classify: ClassifyOptions::default(),
        }
    }
}

struct Inner {
    uploads: Arc<UploadHub>,
    downloads: Arc<DownloadHub>,
    share: ShareIndex,
    signal: Arc<SwitchSignal>,
    events: EventSink,
    classify: ClassifyOptions,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

/// Uploads, downloads and the share index of one session. A cheap handle: clones share the state.
#[derive(Clone)]
pub struct TransferManager {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for TransferManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferManager").finish_non_exhaustive()
    }
}

impl Inner {
    /// One speed event per transfer that moved data since the last report (about once a second).
    fn report_speeds(&self) {
        let now = tokio::time::Instant::now();
        for (id, bytes_per_sec) in self.uploads.flows().speeds(now) {
            self.events.emit(TransferEvent::Rate {
                direction: Direction::Upload,
                id,
                bytes_per_sec,
            });
        }
        for (id, bytes_per_sec) in self.downloads.flows().speeds(now) {
            self.events.emit(TransferEvent::Rate {
                direction: Direction::Download,
                id,
                bytes_per_sec,
            });
        }
    }
}

impl TransferManager {
    /// Create a manager for the user `local_name` (the full name the primary assigned) and start
    /// its background tasks (slot expiry, periodic rescan). Publishes the slot text at once.
    pub fn new(
        cfg: TransferConfig,
        signal: Arc<dyn Signal>,
        local_name: UserName,
        share: ShareIndex,
    ) -> (Self, TransferEvents) {
        Self::build(cfg, Some(signal), local_name, share)
    }

    /// A manager with no session yet: uploads wait for requests, downloads are refused with
    /// [`SessionClosed`](crate::Error::SessionClosed), and the listener, the share index and the
    /// limits work. Give it a session with [`reattach`](Self::reattach).
    pub fn detached(
        cfg: TransferConfig,
        local_name: UserName,
        share: ShareIndex,
    ) -> (Self, TransferEvents) {
        Self::build(cfg, None, local_name, share)
    }

    fn build(
        cfg: TransferConfig,
        signal: Option<Arc<dyn Signal>>,
        local_name: UserName,
        share: ShareIndex,
    ) -> (Self, TransferEvents) {
        let signal = Arc::new(SwitchSignal(RwLock::new(signal)));
        let TransferConfig {
            port,
            upload,
            download,
            rescan_interval,
            tick_interval,
            classify,
        } = cfg;
        let (sink, events) = EventSink::channel();
        let uploads = UploadHub::new(
            upload,
            Arc::clone(&signal) as Arc<dyn Signal>,
            sink.clone(),
            share.clone(),
            local_name,
        );
        let downloads = DownloadHub::new(
            download,
            Arc::clone(&signal) as Arc<dyn Signal>,
            sink.clone(),
            port,
        );
        let inner = Arc::new(Inner {
            uploads,
            downloads,
            share,
            signal,
            events: sink,
            classify,
            tasks: Mutex::new(Vec::new()),
        });
        let mgr = Self { inner };
        mgr.inner.uploads.publish_current();
        mgr.spawn_ticker(tick_interval, rescan_interval);
        (mgr, events)
    }

    /// [`new`](Self::new) for a live session: uses the user name the primary assigned.
    #[must_use]
    pub fn attach(
        cfg: TransferConfig,
        session: &Secondary,
        share: ShareIndex,
    ) -> (Self, TransferEvents) {
        let name = session.info().user_name.clone();
        Self::new(cfg, Arc::new(session.clone()), name, share)
    }

    fn track(&self, h: JoinHandle<()>) {
        let mut t = self
            .inner
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        t.retain(|h| !h.is_finished());
        t.push(h);
    }

    fn spawn_ticker(&self, tick: Duration, rescan: Option<Duration>) {
        let weak: Weak<Inner> = Arc::downgrade(&self.inner);
        let h = tokio::spawn(async move {
            let mut tick_timer = tokio::time::interval(tick.max(Duration::from_millis(1)));
            tick_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_rescan = tokio::time::Instant::now();
            loop {
                tick_timer.tick().await;
                let Some(inner) = weak.upgrade() else { return };
                inner.uploads.tick();
                inner.report_speeds();
                if let Some(every) = rescan
                    && last_rescan.elapsed() >= every
                {
                    last_rescan = tokio::time::Instant::now();
                    let mgr = Self { inner };
                    if let Err(e) = mgr.rescan().await {
                        tracing::warn!(error = %e, "periodic rescan failed");
                    }
                }
            }
        });
        self.track(h);
    }

    /// Move the manager to a new session after a reconnect. The listener, the share index, the
    /// limits, the paused downloads and the running data connections stay; what belonged to the
    /// old session goes: queued and reserved uploads are reported as cancelled (the old primary
    /// forgot them with the session) and the slot text is published again.
    ///
    /// `local_name` is the user name the new primary assigned. Handle the old session's
    /// [`Disconnected`](Event::Disconnected) event (through its event pump) before this call: it
    /// ends the downloads still waiting for the old primary, and one that arrives later would end
    /// the downloads of the new session as well. The share index is not sent to the new primary
    /// here; a login carries it ([`Snapshot::index_entries`](crate::share::Snapshot::index_entries)).
    pub fn reattach(&self, signal: Arc<dyn Signal>, local_name: UserName) {
        self.inner.signal.set(Some(signal));
        self.inner.uploads.set_local(local_name);
        self.inner.uploads.reset_session();
        self.inner.uploads.publish_current();
    }

    /// [`reattach`](Self::reattach) to a live [`Secondary`], under the user name its primary
    /// assigned.
    pub fn reattach_session(&self, session: &Secondary) {
        self.reattach(Arc::new(session.clone()), session.info().user_name.clone());
    }

    /// Drop the session without a replacement (it is gone). Same effect on the uploads as
    /// [`reattach`](Self::reattach); new downloads are refused until the next one.
    pub fn detach(&self) {
        self.inner.signal.set(None);
        self.inner.downloads.on_disconnect();
        self.inner.uploads.reset_session();
    }

    /// The share index.
    #[must_use]
    pub fn share(&self) -> &ShareIndex {
        &self.inner.share
    }

    /// Requests currently waiting for an upload slot.
    #[must_use]
    pub fn upload_queue_len(&self) -> usize {
        self.inner.uploads.queue_len()
    }

    /// Start a download. The returned handle reports the end; progress arrives as events.
    pub fn download(&self, req: DownloadRequest) -> Result<DownloadHandle> {
        self.inner.signal.current()?;
        self.inner.downloads.start_with(None, req)
    }

    /// [`download`](Self::download) under an id of the caller's: the id of the events and of
    /// every by-id call below, kept through pause and resume. Fails when the id belongs to
    /// another running or paused download.
    pub fn download_with_id(&self, id: u64, req: DownloadRequest) -> Result<DownloadHandle> {
        self.inner.signal.current()?;
        self.inner.downloads.start_with(Some(id), req)
    }

    /// Pause download `id`: it ends with `Failed(DownloadError::Paused)` and keeps its part file
    /// and request. `false` when no such download is running.
    #[allow(clippy::must_use_candidate)]
    pub fn pause_download(&self, id: u64) -> bool {
        self.inner.downloads.pause(id)
    }

    /// Start paused download `id` again from its part file, under the same id and rate limit. The
    /// handle is the new run's.
    pub fn resume_download(&self, id: u64) -> Result<DownloadHandle> {
        self.inner.signal.current()?;
        self.inner.downloads.resume(id)
    }

    /// Cancel running or paused download `id` (the part file stays). `false` when it is unknown.
    #[allow(clippy::must_use_candidate)]
    pub fn cancel_download(&self, id: u64) -> bool {
        self.inner.downloads.cancel(id)
    }

    /// Cancel upload `id`: a queued or reserved one is dropped and its downloader told we are
    /// busy, a running one is cut. `false` when it is unknown.
    #[allow(clippy::must_use_candidate)]
    pub fn cancel_upload(&self, id: u64) -> bool {
        self.inner.uploads.cancel(id)
    }

    /// Every upload the scheduler holds (queued, reserved, running), queued ones in queue order.
    #[must_use]
    pub fn uploads(&self) -> Vec<UploadInfo> {
        self.inner.uploads.infos()
    }

    /// Hold (`true`) or release the upload queue. While held no upload starts: new requests wait
    /// in the queue (and are refused as busy when they did not ask to queue), the queue is not
    /// promoted, and the slot text shows no free slot. Uploads already running are not touched.
    pub fn hold_uploads(&self, held: bool) {
        self.inner.uploads.set_held(held);
    }

    /// Whether the upload queue is held.
    #[must_use]
    pub fn uploads_held(&self) -> bool {
        self.inner.uploads.held()
    }

    /// Limit the total upload speed in bytes per second; `None` removes the limit.
    pub fn set_upload_limit(&self, rate: Option<u64>) {
        self.inner.uploads.flows().set_global(rate);
    }

    /// Limit the total download speed in bytes per second; `None` removes the limit.
    pub fn set_download_limit(&self, rate: Option<u64>) {
        self.inner.downloads.flows().set_global(rate);
    }

    /// The total upload limit.
    #[must_use]
    pub fn upload_limit(&self) -> Option<u64> {
        self.inner.uploads.flows().global()
    }

    /// The total download limit.
    #[must_use]
    pub fn download_limit(&self) -> Option<u64> {
        self.inner.downloads.flows().global()
    }

    /// Limit the speed of upload `id` (bytes per second; `None` removes it), on top of the total
    /// limit. `false` when there is no such upload. The limit ends with the upload.
    #[allow(clippy::must_use_candidate)]
    pub fn set_upload_rate(&self, id: u64, rate: Option<u64>) -> bool {
        if !self.inner.uploads.knows(id) {
            return false;
        }
        self.inner.uploads.flows().set_rate(id, rate);
        true
    }

    /// Limit the speed of download `id` (running or paused), on top of the total limit. `false`
    /// when there is no such download. A paused download keeps its limit for the resume.
    #[allow(clippy::must_use_candidate)]
    pub fn set_download_rate(&self, id: u64, rate: Option<u64>) -> bool {
        if !self.inner.downloads.knows(id) {
            return false;
        }
        self.inner.downloads.flows().set_rate(id, rate);
        true
    }

    /// Rescan the shared folders and send the changes to the primary (`0x0FA1`/`0x0FA2`).
    pub async fn rescan(&self) -> Result<ScanDiff> {
        let diff = self.inner.share.rescan().await?;
        let sig = &*self.inner.signal;
        for path in &diff.removed {
            sig.index_remove(path.clone())?;
        }
        for f in &diff.changed {
            sig.index_remove(f.path.clone())?;
        }
        for f in diff.added.iter().chain(&diff.changed) {
            sig.index_add(&f.index_entry())?;
        }
        self.inner.events.emit(TransferEvent::Scan(ScanSummary {
            added: diff.added.len(),
            changed: diff.changed.len(),
            removed: diff.removed.len(),
            skipped: diff.skipped,
            cache_hits: diff.cache_hits,
            total: self.inner.share.snapshot().len(),
        }));
        Ok(diff)
    }

    /// Handle a transfer frame of the primary. `Ok(false)` when the frame is not a transfer
    /// message; an error when it is one but malformed.
    pub fn handle_frame(&self, frame: &Frame) -> Result<bool> {
        let Some(msg) = PrimaryMessage::from_frame(frame)? else {
            return Ok(false);
        };
        match msg {
            PrimaryMessage::Failure(f) => self.inner.downloads.on_failure(&f),
            PrimaryMessage::QueuePosition(p) => self.inner.downloads.on_position(&p),
            PrimaryMessage::StartDownload(s) => self.inner.downloads.on_start(&s),
            PrimaryMessage::UploadRequest(r) => self.inner.uploads.on_request(&r),
            PrimaryMessage::Cancelled(c) => self.inner.uploads.on_cancel(&c),
            PrimaryMessage::StartUpload(s) => self.inner.uploads.on_start_upload(s),
        }
        Ok(true)
    }

    /// Consume an event of the session if it concerns transfers; hand every other event back.
    /// A malformed transfer message is logged and dropped. The end of the session fails the
    /// downloads that still wait for the primary.
    pub fn handle_event(&self, ev: Event) -> Option<Event> {
        match ev {
            Event::Message(SecondaryReply::Unknown(frame))
                if transfer::id::is_transfer(frame.id) =>
            {
                if let Err(e) = self.handle_frame(&frame) {
                    tracing::warn!(id = frame.id, error = %e, "malformed transfer message");
                }
                None
            }
            Event::Disconnected(d) => {
                self.inner.downloads.on_disconnect();
                Some(Event::Disconnected(d))
            }
            other => Some(other),
        }
    }

    /// Run [`handle_event`](Self::handle_event) over a session's events in a task and forward
    /// the events that are not about transfers.
    #[must_use]
    pub fn spawn_event_pump(&self, mut events: Events) -> mpsc::UnboundedReceiver<Event> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mgr = self.clone();
        let h = tokio::spawn(async move {
            while let Some(ev) = events.recv().await {
                if let Some(rest) = mgr.handle_event(ev)
                    && tx.send(rest).is_err()
                {
                    // Nobody listens to the remaining events; keep consuming transfer ones.
                }
            }
        });
        self.track(h);
        rx
    }

    /// Handle a classified incoming connection: `GET` is served as an upload, `SEND` is matched
    /// against the downloads waiting for a push. Other classes are returned to the caller.
    pub async fn handle_incoming<S>(&self, incoming: Incoming<S>) -> Option<Incoming<S>>
    where
        S: Duplex + 'static,
    {
        match incoming {
            Incoming::Get { stream, .. } => {
                self.inner.uploads.serve_get(stream).await;
                None
            }
            Incoming::Send { mut stream, .. } => {
                match read_line(&mut stream, Duration::from_secs(30), SendRequest::parse).await {
                    Ok(req) => self.inner.downloads.on_send(stream, &req),
                    Err(LineError::Invalid) => tracing::debug!("malformed SEND line"),
                    Err(LineError::Io(e)) => tracing::debug!(error = %e, "SEND: no request line"),
                }
                None
            }
            other => Some(other),
        }
    }

    /// Accept connections on `listener` until the manager is shut down. Connections that are
    /// neither `GET` nor `SEND` are sent to `other`.
    pub fn serve(&self, listener: TcpListener, other: mpsc::UnboundedSender<Incoming<TcpStream>>) {
        let weak = Arc::downgrade(&self.inner);
        let opts = self.inner.classify;
        let h = tokio::spawn(async move {
            loop {
                let (sock, peer) = match listener.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let Some(inner) = weak.upgrade() else { return };
                let mgr = Self { inner };
                let other = other.clone();
                tokio::spawn(async move {
                    let _ = sock.set_nodelay(true);
                    match classify(sock, &opts).await {
                        Ok(incoming) => {
                            if let Some(rest) = mgr.handle_incoming(incoming).await {
                                let _ = other.send(rest);
                            }
                        }
                        Err(e) => tracing::debug!(%peer, error = %e, "connection not classified"),
                    }
                });
            }
        });
        self.track(h);
    }

    /// Stop the background tasks (accept loop, ticker, event pump). Transfers in progress run to
    /// their end.
    pub fn shutdown(&self) {
        let tasks = std::mem::take(
            &mut *self
                .inner
                .tasks
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for t in tasks {
            t.abort();
        }
    }
}
