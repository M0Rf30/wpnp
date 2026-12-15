//! [`TransferManager`]: ties the share index, the upload server and the downloader to a primary
//! session and to the TCP port peers connect to.
//!
//! Wiring:
//!
//! * Session events: pass every [`SecondaryEvent`](wpnp_net::secondary::SecondaryEvent) of the session to
//!   [`TransferManager::handle_event`] (or let [`spawn_event_pump`](TransferManager::spawn_event_pump)
//!   do it); transfer messages are consumed, the rest is handed back.
//! * Listener: [`serve`](TransferManager::serve) runs the accept loop with the port-sharing
//!   classifier; `GET` and `SEND` connections are handled here, anything else (key blocks) is
//!   forwarded to the channel you give.
//! * [`download`](TransferManager::download) starts a download; [`rescan`](TransferManager::rescan)
//!   refreshes the share index and tells the primary what changed.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;
use wpnp_net::listener::{ClassifyOptions, Incoming, classify};
use wpnp_net::secondary::{
    Secondary, SecondaryEvent as SessionEvent, SecondaryEvents as SessionEvents,
};
use wpnp_proto::frame::Frame;
use wpnp_proto::secondary::IndexAddFile;
use wpnp_proto::session::FromPrimary;
use wpnp_proto::transfer;
use wpnp_proto::transfer::direct::SendRequest;
use wpnp_proto::types::{QueueStatus, RawString, UserName};
use wpnp_share::share::{ScanDiff, ShareFile, ShareIndex};
use wpnp_share::stream::{Duplex, LineError, read_line};

use crate::download::{DownloadConfig, DownloadHandle, DownloadHub, DownloadInfo, DownloadRequest};
use crate::error::Result;
use crate::event::{Direction, EventSink, ScanSummary, TransferEvent, TransferEvents};
use crate::upload::{UploadConfig, UploadHub, UploadInfo, UploadLimits, UploadPolicy};

/// How long the event pump waits for room in the queue of the consumer for the last event.
const LAST_EVENT_WAIT: Duration = Duration::from_secs(10);

/// The body of the event pump: pass `events` through `handle` and forward what it hands back to
/// `tx`. See [`TransferManager::spawn_event_pump`] for the rules.
async fn forward_events(
    mut events: impl Stream<Item = SessionEvent> + Unpin,
    handle: impl Fn(SessionEvent) -> Option<SessionEvent>,
    tx: mpsc::Sender<SessionEvent>,
    last_wait: Duration,
) {
    // Events dropped (here or by the session) that the consumer has not been told about.
    let mut lost = 0u64;
    // The report of losses ends the stream: it goes out before the last event and at the end of
    // the stream, waiting for room like the last event does.
    let flush = |lost: u64| {
        let tx = tx.clone();
        async move {
            if lost > 0 {
                let _ = tokio::time::timeout(last_wait, tx.send(SessionEvent::Lagged(lost))).await;
            }
        }
    };
    while let Some(ev) = events.next().await {
        let Some(ev) = handle(ev) else { continue };
        match ev {
            SessionEvent::Lagged(n) => lost = lost.saturating_add(n),
            SessionEvent::Disconnected(_) => {
                // The last event: wait for room instead of dropping it. A closed queue (the
                // consumer is gone) answers at once.
                flush(lost).await;
                let _ = tokio::time::timeout(last_wait, tx.send(ev)).await;
                return;
            }
            ev => {
                if lost > 0 && tx.try_send(SessionEvent::Lagged(lost)).is_ok() {
                    lost = 0;
                }
                if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(ev) {
                    tracing::warn!("event pump: the consumer is too slow, an event was dropped");
                    lost = lost.saturating_add(1);
                }
            }
        }
    }
    flush(lost).await;
}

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
#[non_exhaustive]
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
    /// Size of the event queue of [`TransferEvents`]; see there for what happens when it is full.
    pub event_capacity: usize,
    /// Connections [`serve`](TransferManager::serve) handles at the same time (from accept until
    /// the transfer ends); further ones are closed at once.
    pub max_connections: usize,
    /// The same for one remote address. Loopback addresses are exempt.
    pub max_connections_per_ip: usize,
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
            event_capacity: 1024,
            max_connections: 512,
            max_connections_per_ip: 8,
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
    request_timeout: Duration,
    event_capacity: usize,
    limits: Arc<ConnLimits>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Index changes of rescans that the primary has not been told yet (a send failed).
    pending_index: Mutex<HashMap<RawString, IndexOp>>,
}

/// What the primary's index still needs for one path.
enum IndexOp {
    /// The file is gone.
    Remove,
    /// The file is new to the primary.
    Add(Arc<ShareFile>),
    /// The primary has an older entry: remove it, then add this one.
    Replace(Arc<ShareFile>),
}

impl IndexOp {
    /// Send this change. A `Replace` whose removal went through becomes an `Add`, so a retry does
    /// not repeat what the primary already has.
    fn send(&mut self, sig: &dyn Signal, path: &RawString) -> Result<()> {
        match self {
            Self::Remove => sig.index_remove(path.clone()),
            Self::Add(f) => sig.index_add(&f.index_entry()),
            Self::Replace(f) => {
                let f = Arc::clone(f);
                sig.index_remove(path.clone())?;
                *self = Self::Add(Arc::clone(&f));
                sig.index_add(&f.index_entry())
            }
        }
    }
}

/// The cap on connections [`TransferManager::serve`] handles at once, in total and per address.
struct ConnLimits {
    total: Arc<Semaphore>,
    per_ip: usize,
    by_ip: Mutex<HashMap<IpAddr, usize>>,
}

/// A connection's place under the caps; dropping it frees the place.
struct ConnPermit {
    _total: OwnedSemaphorePermit,
    counted: Option<IpAddr>,
    limits: Arc<ConnLimits>,
}

impl ConnLimits {
    fn new(total: usize, per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            total: Arc::new(Semaphore::new(total.min(Semaphore::MAX_PERMITS))),
            per_ip,
            by_ip: Mutex::new(HashMap::new()),
        })
    }

    fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<ConnPermit> {
        let total = Arc::clone(&self.total).try_acquire_owned().ok()?;
        let counted = if ip.is_loopback() {
            None
        } else {
            let mut by_ip = self.by_ip.lock().unwrap_or_else(PoisonError::into_inner);
            let n = by_ip.entry(ip).or_insert(0);
            if *n >= self.per_ip {
                return None;
            }
            *n += 1;
            Some(ip)
        };
        Some(ConnPermit {
            _total: total,
            counted,
            limits: Arc::clone(self),
        })
    }
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let Some(ip) = self.counted else { return };
        let mut by_ip = self
            .limits
            .by_ip
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = by_ip.get_mut(&ip) {
            *n -= 1;
            if *n == 0 {
                by_ip.remove(&ip);
            }
        }
    }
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
            event_capacity,
            max_connections,
            max_connections_per_ip,
        } = cfg;
        let request_timeout = upload.request_timeout;
        let (sink, events) = EventSink::channel(event_capacity);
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
            request_timeout,
            event_capacity,
            limits: ConnLimits::new(max_connections, max_connections_per_ip),
            tasks: Mutex::new(Vec::new()),
            pending_index: Mutex::new(HashMap::new()),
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
    /// [`Disconnected`](wpnp_net::secondary::SecondaryEvent::Disconnected) event (through its event pump) before this call: it
    /// ends the downloads still waiting for the old primary, and one that arrives later would end
    /// the downloads of the new session as well. The share index is not sent to the new primary
    /// here; a login carries it ([`Snapshot::index_entries`](wpnp_share::share::Snapshot::index_entries)).
    pub fn reattach(&self, signal: Arc<dyn Signal>, local_name: UserName) {
        self.inner.signal.set(Some(signal));
        // The login of the new session carries the whole index.
        self.clear_pending_index();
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
        self.clear_pending_index();
        self.inner.downloads.on_disconnect();
        self.inner.uploads.reset_session();
    }

    /// Replace the upload policy of [`UploadConfig::policy`] (`None` serves every request for a
    /// shared file by the scheduler's rules). It applies to requests that arrive from now on.
    pub fn set_upload_policy(&self, policy: Option<Arc<dyn UploadPolicy>>) {
        self.inner.uploads.set_policy(policy);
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

    /// The running downloads with their progress, by id. Paused downloads are not listed (they
    /// have no connection; [`resume_download`](Self::resume_download) takes their id).
    #[must_use]
    pub fn downloads(&self) -> Vec<DownloadInfo> {
        self.inner.downloads.infos()
    }

    /// The upload limits in force: those of [`UploadConfig`] or what the setters below made of
    /// them.
    #[must_use]
    pub fn upload_limits(&self) -> UploadLimits {
        self.inner.uploads.limits()
    }

    /// Change the number of simultaneous uploads ([`UploadConfig::slots`]; it is also the count
    /// in the queue status text, which is sent again). Uploads that are running or hold a
    /// reserved slot are never cut: a lower number only stops new ones from starting until
    /// enough have ended. A higher number starts queued requests at once.
    pub fn set_upload_slots(&self, slots: usize) {
        self.inner.uploads.update_limits(|l| l.slots = slots);
    }

    /// Change the uploads one remote user may have at once ([`UploadConfig::per_user_max`]),
    /// with the semantics of [`set_upload_slots`](Self::set_upload_slots).
    pub fn set_upload_per_user_max(&self, max: usize) {
        self.inner.uploads.update_limits(|l| l.per_user_max = max);
    }

    /// Change the number of requests that may wait in the queue ([`UploadConfig::max_queue`]).
    /// Requests already queued stay, even above the new size; only new ones are refused as busy
    /// until the queue is below it.
    pub fn set_upload_queue_max(&self, max: usize) {
        self.inner.uploads.update_limits(|l| l.max_queue = max);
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
        self.inner.uploads.set_rate(id, rate)
    }

    /// Limit the speed of download `id` (running or paused), on top of the total limit. `false`
    /// when there is no such download. A paused download keeps its limit for the resume.
    #[allow(clippy::must_use_candidate)]
    pub fn set_download_rate(&self, id: u64, rate: Option<u64>) -> bool {
        self.inner.downloads.set_rate(id, rate)
    }

    /// Rescan the shared folders and send the changes to the primary (`0x0FA1`/`0x0FA2`).
    ///
    /// The local index is updated first. When a change cannot be sent (the send queue is full, the
    /// session is gone) the call fails, the [`TransferEvent::Scan`] event is still emitted, and
    /// the unsent changes are kept and sent by the next rescan, even one that finds nothing new.
    /// They are dropped by [`detach`](Self::detach) and [`reattach`](Self::reattach): a new
    /// login carries the whole index.
    pub async fn rescan(&self) -> Result<ScanDiff> {
        let diff = self.inner.share.rescan().await?;
        let pushed = self.push_index(&diff);
        self.inner.events.emit(TransferEvent::Scan(ScanSummary {
            added: diff.added.len(),
            changed: diff.changed.len(),
            removed: diff.removed.len(),
            skipped: diff.skipped_count(),
            failed_dirs: diff.failed_dirs.len(),
            cache_hits: diff.cache_hits,
            total: self.inner.share.snapshot().len(),
        }));
        pushed?;
        Ok(diff)
    }

    fn clear_pending_index(&self) {
        self.inner
            .pending_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Add `diff` to the changes the primary has not got yet and send them all. What fails to go
    /// stays for the next call.
    fn push_index(&self, diff: &ScanDiff) -> Result<()> {
        // Held to the end (nothing here waits): two rescans cannot interleave their sends.
        let mut pending = self
            .inner
            .pending_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for path in &diff.removed {
            pending.insert(path.clone(), IndexOp::Remove);
        }
        for f in &diff.added {
            // A path whose removal was not sent yet is still in the primary's index.
            let op = match pending.get(&f.path) {
                Some(_) => IndexOp::Replace(Arc::clone(f)),
                None => IndexOp::Add(Arc::clone(f)),
            };
            pending.insert(f.path.clone(), op);
        }
        for f in &diff.changed {
            // An unsent addition means the primary has no older entry to remove.
            let op = match pending.get(&f.path) {
                Some(IndexOp::Add(_)) => IndexOp::Add(Arc::clone(f)),
                _ => IndexOp::Replace(Arc::clone(f)),
            };
            pending.insert(f.path.clone(), op);
        }
        let sig = &*self.inner.signal;
        let mut todo = pending.drain().collect::<Vec<_>>().into_iter();
        while let Some((path, mut op)) = todo.next() {
            if let Err(e) = op.send(sig, &path) {
                pending.insert(path, op);
                pending.extend(todo);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Handle a transfer frame of the primary. `Ok(false)` when the frame is not a transfer
    /// message; an error when it is one but malformed.
    pub fn handle_frame(&self, frame: &Frame) -> Result<bool> {
        if !transfer::id::is_transfer(frame.id) {
            return Ok(false);
        }
        Ok(self.dispatch(&FromPrimary::from_frame(frame)?))
    }

    /// Act on a decoded message of the primary; false when it is not a transfer message.
    fn dispatch(&self, msg: &FromPrimary) -> bool {
        match msg {
            FromPrimary::TransferFailure(f) => self.inner.downloads.on_failure(f),
            FromPrimary::QueuePosition(p) => self.inner.downloads.on_position(p),
            FromPrimary::StartDownload(s) => self.inner.downloads.on_start(s),
            FromPrimary::UploadRequest(r) => self.inner.uploads.on_request(r),
            FromPrimary::UploadCancelled(c) => self.inner.uploads.on_cancel(c),
            FromPrimary::StartUpload(s) => self.inner.uploads.on_start_upload(s.clone()),
            _ => return false,
        }
        true
    }

    /// Consume an event of the session if it concerns transfers; hand every other event back.
    /// A malformed transfer message is logged and dropped. The end of the session fails the
    /// downloads that still wait for the primary.
    pub fn handle_event(&self, ev: SessionEvent) -> Option<SessionEvent> {
        match ev {
            SessionEvent::Message(msg) => {
                if self.dispatch(&msg) {
                    None
                } else {
                    match msg {
                        // An ID of the transfer range that this version does not define.
                        FromPrimary::Unknown(f) if transfer::id::is_transfer(f.id) => None,
                        other => Some(SessionEvent::Message(other)),
                    }
                }
            }
            SessionEvent::Disconnected(d) => {
                self.inner.downloads.on_disconnect();
                Some(SessionEvent::Disconnected(d))
            }
            other => Some(other),
        }
    }

    /// Run [`handle_event`](Self::handle_event) over a session's events in a task and forward
    /// the events that are not about transfers.
    ///
    /// The forwarding queue holds [`TransferConfig::event_capacity`] events. The pump never waits
    /// for the consumer for an ordinary event (that would hold up the transfer messages behind
    /// it): an event that finds the queue full is dropped, and the drop is counted and reported
    /// as [`SessionEvent::Lagged`] before the next event that fits. The final
    /// [`SessionEvent::Disconnected`] is never dropped: the pump waits for room for it (at most
    /// ten seconds, for a consumer that is still alive). Read the receiver promptly, or call
    /// [`handle_event`](Self::handle_event) yourself, which loses nothing.
    #[must_use]
    pub fn spawn_event_pump(&self, events: SessionEvents) -> mpsc::Receiver<SessionEvent> {
        let (tx, rx) = mpsc::channel(self.inner.event_capacity.max(4));
        let mgr = self.clone();
        let h = tokio::spawn(forward_events(
            events,
            move |ev| mgr.handle_event(ev),
            tx,
            LAST_EVENT_WAIT,
        ));
        self.track(h);
        rx
    }

    /// Handle a classified incoming connection: `GET` is served as an upload, `SEND` is matched
    /// against the downloads waiting for a push. Other classes are returned to the caller.
    ///
    /// The remote address is not known here, so a `SEND` is not checked against the address the
    /// primary named for the uploader; use [`handle_incoming_from`](Self::handle_incoming_from)
    /// when you accept the connections yourself.
    pub async fn handle_incoming<S>(&self, incoming: Incoming<S>) -> Option<Incoming<S>>
    where
        S: Duplex + 'static,
    {
        self.handle_incoming_from(incoming, None).await
    }

    /// [`handle_incoming`](Self::handle_incoming) for a connection from `remote`: a `SEND` is
    /// accepted only from the address the primary named for the uploader or the primary asked
    /// ([`DownloadConfig::check_push_origin`](crate::DownloadConfig::check_push_origin)).
    pub async fn handle_incoming_from<S>(
        &self,
        incoming: Incoming<S>,
        remote: Option<IpAddr>,
    ) -> Option<Incoming<S>>
    where
        S: Duplex + 'static,
    {
        match incoming {
            Incoming::Get { stream, .. } => {
                self.inner.uploads.serve_get(stream).await;
                None
            }
            Incoming::Send { mut stream, .. } => {
                match read_line(&mut stream, self.inner.request_timeout, SendRequest::parse).await {
                    Ok(req) => self.inner.downloads.on_send(stream, &req, remote),
                    Err(LineError::Invalid) => tracing::debug!("malformed SEND line"),
                    Err(LineError::Io(e)) => tracing::debug!(error = %e, "SEND: no request line"),
                    Err(_) => tracing::debug!("SEND: request line refused"),
                }
                None
            }
            other => Some(other),
        }
    }

    /// Accept connections on `listener` until the manager is shut down. Connections that are
    /// neither `GET` nor `SEND` are sent to `other`; when that queue is full or closed the
    /// connection is dropped.
    ///
    /// At most [`TransferConfig::max_connections`] connections are handled at once, and
    /// [`TransferConfig::max_connections_per_ip`] per remote address (loopback exempt); the
    /// excess is closed without a word.
    pub fn serve(&self, listener: TcpListener, other: mpsc::Sender<Incoming<TcpStream>>) {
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
                let Some(permit) = inner.limits.admit(peer.ip()) else {
                    tracing::debug!(%peer, "too many connections, closing");
                    continue;
                };
                let mgr = Self { inner };
                let other = other.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = sock.set_nodelay(true);
                    match classify(sock, opts).await {
                        Ok(incoming) => {
                            if let Some(rest) =
                                mgr.handle_incoming_from(incoming, Some(peer.ip())).await
                                && other.try_send(rest).is_err()
                            {
                                tracing::debug!(%peer, "forwarding queue full or closed, connection dropped");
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

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

    #[test]
    fn one_address_cannot_use_more_than_its_share_of_the_connections() {
        let limits = ConnLimits::new(10, 2);
        let a1 = limits.admit(A).expect("first");
        let _a2 = limits.admit(A).expect("second");
        assert!(limits.admit(A).is_none(), "third from the same address");
        assert!(limits.admit(B).is_some(), "another address is not affected");
        drop(a1);
        assert!(
            limits.admit(A).is_some(),
            "a closed connection frees its place"
        );
    }

    #[test]
    fn the_total_cap_holds_and_loopback_is_exempt_from_the_per_address_one() {
        let limits = ConnLimits::new(3, 1);
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let _a = limits.admit(lo).expect("loopback 1");
        let _b = limits.admit(lo).expect("loopback 2: no per-address cap");
        let _c = limits.admit(A).expect("remote");
        assert!(limits.admit(B).is_none(), "total of 3 reached");
    }

    fn plain(id: u16) -> SessionEvent {
        SessionEvent::Message(FromPrimary::Unknown(Frame::new(id, Vec::new())))
    }

    fn id_of(ev: &SessionEvent) -> u16 {
        match ev {
            SessionEvent::Message(FromPrimary::Unknown(f)) => f.id,
            other => panic!("unexpected event {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_pump_reports_what_it_dropped_and_never_drops_the_disconnect() {
        // Ten events for a queue of two that nobody reads, then the end of the session.
        let mut events: Vec<SessionEvent> = (1..=10).map(plain).collect();
        events.push(SessionEvent::Disconnected(
            wpnp_net::secondary::SecondaryDisconnect::PeerClosed,
        ));
        let (tx, mut rx) = mpsc::channel(2);
        let pump = tokio::spawn(forward_events(
            futures_util::stream::iter(events),
            Some,
            tx,
            Duration::from_secs(5),
        ));
        // The consumer starts reading only now; the pump is waiting for room for the last event.
        let mut got = Vec::new();
        while let Some(ev) = rx.recv().await {
            got.push(ev);
        }
        pump.await.unwrap();
        assert!(
            matches!(
                got.last(),
                Some(SessionEvent::Disconnected(
                    wpnp_net::secondary::SecondaryDisconnect::PeerClosed
                ))
            ),
            "the last event is the disconnect: {got:?}"
        );
        // The first two fit; the rest were lost.
        assert_eq!(id_of(&got[0]), 1);
        assert_eq!(id_of(&got[1]), 2);
    }

    #[tokio::test]
    async fn lost_events_are_announced_before_the_next_one_that_fits() {
        let (tx, mut rx) = mpsc::channel(2);
        let (feed, events) = mpsc::unbounded_channel();
        let pump = tokio::spawn(forward_events(
            tokio_stream_of(events),
            Some,
            tx,
            Duration::from_secs(5),
        ));
        for id in 1..=4 {
            feed.send(plain(id)).unwrap();
        }
        // The pump runs on this thread: once we yield it has seen all four (two fit, two were
        // lost) and waits for more.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(id_of(&rx.recv().await.unwrap()), 1);
        assert_eq!(id_of(&rx.recv().await.unwrap()), 2);
        feed.send(plain(5)).unwrap();
        assert!(matches!(rx.recv().await, Some(SessionEvent::Lagged(2))));
        assert_eq!(id_of(&rx.recv().await.unwrap()), 5);
        drop(feed);
        pump.await.unwrap();
    }

    #[tokio::test]
    async fn a_pending_loss_report_goes_out_before_the_disconnect_and_at_the_end() {
        let disc =
            || SessionEvent::Disconnected(wpnp_net::secondary::SecondaryDisconnect::PeerClosed);
        // Three events for a queue of one nobody reads yet, then the disconnect.
        let (tx, mut rx) = mpsc::channel(1);
        let events = vec![plain(1), plain(2), plain(3), disc()];
        let pump = tokio::spawn(forward_events(
            futures_util::stream::iter(events),
            Some,
            tx,
            Duration::from_secs(5),
        ));
        let mut got = Vec::new();
        while let Some(ev) = rx.recv().await {
            got.push(ev);
        }
        pump.await.unwrap();
        assert_eq!(id_of(&got[0]), 1);
        assert!(matches!(got[1], SessionEvent::Lagged(2)), "{got:?}");
        assert!(matches!(got[2], SessionEvent::Disconnected(_)), "{got:?}");

        // The same when the stream just ends.
        let (tx, mut rx) = mpsc::channel(1);
        let pump = tokio::spawn(forward_events(
            futures_util::stream::iter(vec![plain(1), plain(2), plain(3)]),
            Some,
            tx,
            Duration::from_secs(5),
        ));
        let mut got = Vec::new();
        while let Some(ev) = rx.recv().await {
            got.push(ev);
        }
        pump.await.unwrap();
        assert_eq!(id_of(&got[0]), 1);
        assert!(matches!(got[1], SessionEvent::Lagged(2)), "{got:?}");
        assert_eq!(got.len(), 2);
    }

    fn tokio_stream_of(
        mut rx: mpsc::UnboundedReceiver<SessionEvent>,
    ) -> std::pin::Pin<Box<dyn Stream<Item = SessionEvent> + Send>> {
        Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)))
    }
}
