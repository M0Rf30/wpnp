//! The task that owns a session's connection.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::oneshot;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until, timeout};
use wpnp_proto::frame::Frame;
use wpnp_proto::secondary::{
    BrowseEnd, BrowseEntry, Keepalive, PmAck, SearchResult, SecondaryWhoisReply, StopSearch,
};
use wpnp_proto::session::{FromPrimary, ToPrimary};
use wpnp_proto::types::{PeerId, RawString, SharedFile, UserName};

use super::events::{PrivateMessage, SecondaryDisconnect, SecondaryEvent, UserRef};
use crate::conn::{FrameReader, FrameWriter};
use crate::error::{Error, Result};

/// Progress of a browse, as the actor reports it to the caller.
#[derive(Debug)]
pub(crate) enum BrowseMsg {
    Entry(Box<SharedFile>),
    Done,
    Busy,
}

/// Where the results of one search go: a bounded queue; a result that finds it full is dropped
/// and counted.
#[derive(Debug)]
pub(crate) struct SearchSink {
    pub tx: Sender<SearchResult>,
    pub dropped: Arc<AtomicU64>,
}

/// Where the entries of one browse go. The queue has one slot more than the entries may use:
/// the end marker always fits.
#[derive(Debug)]
pub(crate) struct BrowseSink {
    pub tx: Sender<BrowseMsg>,
    /// Set by the actor when the reader fell too far behind and the browse was cut off.
    pub overflow: Arc<AtomicBool>,
}

/// The bounded queue of [`SecondaryEvent`]s. One slot is kept back for the final
/// `Disconnected`, and events that find the rest full are counted instead of queued.
#[derive(Debug)]
pub(crate) struct EventSink {
    pub tx: Sender<SecondaryEvent>,
    pub lagged: Arc<AtomicU64>,
}

impl EventSink {
    /// Queue `event`; `false` when the queue had no room and the event was only counted.
    fn emit(&self, event: SecondaryEvent) -> bool {
        if self.tx.capacity() > 1 {
            // A dropped receiver is fine: nobody is interested.
            let _ = self.tx.try_send(event);
            true
        } else {
            self.lagged.fetch_add(1, Ordering::AcqRel);
            false
        }
    }

    fn finish(&self, reason: SecondaryDisconnect) {
        let _ = self.tx.try_send(SecondaryEvent::Disconnected(reason));
    }
}

/// Pending-waiter maps above this many keys are swept for waiters whose caller gave up.
const PRUNE_KEYS: usize = 64;

/// Queue a waiter under `key`. Waiters whose caller gave up (timeout or dropped future) are
/// removed on the way, so unanswered requests cannot pile up for the life of the session.
fn push_waiter<T>(
    map: &mut HashMap<Vec<u8>, VecDeque<oneshot::Sender<T>>>,
    key: Vec<u8>,
    waiter: oneshot::Sender<T>,
) {
    let queue = map.entry(key).or_default();
    queue.retain(|w| !w.is_closed());
    queue.push_back(waiter);
    if map.len() > PRUNE_KEYS {
        map.retain(|_, q| {
            q.retain(|w| !w.is_closed());
            !q.is_empty()
        });
    }
}

/// Requests from the handle to the actor.
#[derive(Debug)]
pub(crate) enum Command {
    /// Send a frame now.
    Send(Frame),
    /// Queue a frame in the throttled index upload.
    Index(Frame),
    StartSearch {
        id: u32,
        frame: Frame,
        sink: SearchSink,
    },
    StopSearch(u32),
    Whois {
        key: Vec<u8>,
        frame: Frame,
        reply: oneshot::Sender<Result<SecondaryWhoisReply>>,
    },
    Pm {
        key: Vec<u8>,
        frame: Frame,
        reply: oneshot::Sender<RawString>,
    },
    Browse {
        key: Vec<u8>,
        frame: Frame,
        sink: BrowseSink,
    },
    /// A browse gave up waiting: forget it and tell the primary (`0x1B5A`).
    AbortBrowse {
        key: Vec<u8>,
        /// The `overflow` flag of the aborting stream's sink: the browse is forgotten only if
        /// it is still that stream's, not a later one under the same key.
        owner: Arc<AtomicBool>,
        end: Frame,
    },
    Shutdown(oneshot::Sender<()>),
}

/// Timers and sizes the actor runs with.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timers {
    pub keepalive: Duration,
    pub idle: Duration,
    pub write: Duration,
    pub index_batch: usize,
    pub index_interval: Duration,
}

pub(crate) struct Actor<S> {
    pub reader: FrameReader<S>,
    pub writer: FrameWriter<S>,
    pub commands: Receiver<Command>,
    pub events: EventSink,
    pub timers: Timers,
    pub index_queue: VecDeque<Frame>,
    /// Index frames queued by the handle or the initial share and not sent yet.
    pub index_pending: Arc<AtomicUsize>,
    /// Acknowledge private messages as they arrive.
    pub auto_ack_pm: bool,
}

#[derive(Default)]
struct Pending {
    searches: HashMap<u32, SearchSink>,
    whois: HashMap<Vec<u8>, VecDeque<oneshot::Sender<Result<SecondaryWhoisReply>>>>,
    pms: HashMap<Vec<u8>, VecDeque<oneshot::Sender<RawString>>>,
    browses: HashMap<Vec<u8>, BrowseSink>,
}

/// The key that pairs a reply with its request: the primary's canonical peer ID (the primary
/// regenerates it from the address it contacted, so the text of the query may differ; 03-secondary
/// §9.1) and the user name. Client IDs are unique only per primary, so the name alone is not
/// enough.
pub(crate) fn route_key(peer: &PeerId, user: &UserName) -> Vec<u8> {
    let mut key = match peer.addr() {
        Some(addr) => PeerId::new(addr).as_bytes().to_vec(),
        None => peer.as_bytes().to_vec(),
    };
    key.push(0);
    key.extend_from_slice(user.as_bytes());
    key
}

/// Deliver `value` to the oldest live waiter under `key`; waiters whose caller gave up are
/// skipped. Returns the value when nobody takes it.
fn deliver<T>(
    map: &mut HashMap<Vec<u8>, VecDeque<oneshot::Sender<T>>>,
    key: &[u8],
    mut value: T,
) -> Option<T> {
    let Some(queue) = map.get_mut(key) else {
        return Some(value);
    };
    let leftover = loop {
        let Some(waiter) = queue.pop_front() else {
            break Some(value);
        };
        match waiter.send(value) {
            Ok(()) => break None,
            Err(back) => value = back,
        }
    };
    if queue.is_empty() {
        map.remove(key);
    }
    leftover
}

impl<S> Actor<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pub(crate) async fn run(mut self) {
        let mut pending = Pending::default();
        let mut shutdown_ack: Option<oneshot::Sender<()>> = None;
        let mut last_sent = Instant::now();
        let mut last_recv = last_sent;
        let mut index_tick = interval(self.timers.index_interval.max(Duration::from_millis(1)));
        index_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let reason = loop {
            let keepalive_at = last_sent + self.timers.keepalive;
            let idle_at = last_recv + self.timers.idle;
            let step: Result<Option<SecondaryDisconnect>> = tokio::select! {
                cmd = self.commands.recv() => match cmd {
                    None => Ok(Some(SecondaryDisconnect::Shutdown)),
                    Some(Command::Shutdown(ack)) => {
                        shutdown_ack = Some(ack);
                        Ok(Some(SecondaryDisconnect::Shutdown))
                    }
                    Some(cmd) => self.command(cmd, &mut pending, &mut last_sent).await.map(|()| None),
                },
                frame = self.reader.next() => match frame {
                    None => Ok(Some(SecondaryDisconnect::PeerClosed)),
                    Some(Err(e)) => Err(e),
                    Some(Ok(frame)) => {
                        last_recv = Instant::now();
                        self.incoming(&frame, &mut pending, &mut last_sent).await.map(|()| None)
                    }
                },
                () = sleep_until(keepalive_at) => {
                    self.keepalive(&mut last_sent).await.map(|()| None)
                }
                () = sleep_until(idle_at) => Err(Error::IdleTimeout(self.timers.idle)),
                _ = index_tick.tick(), if !self.index_queue.is_empty() => {
                    self.index_batch(&mut last_sent).await.map(|()| None)
                }
            };
            match step {
                Ok(None) => {}
                Ok(Some(reason)) => break reason,
                Err(e) => break SecondaryDisconnect::Error(e),
            }
        };

        // Politely flush and close the write direction; ignore errors on a dead socket.
        let _ = timeout(self.timers.write, self.writer.close()).await;
        // Pending requests fail when their senders drop here.
        drop(pending);
        self.events.finish(reason);
        if let Some(ack) = shutdown_ack {
            let _ = ack.send(());
        }
    }

    async fn write(&mut self, frame: Frame, last_sent: &mut Instant) -> Result<()> {
        timeout(self.timers.write, self.writer.send(frame))
            .await
            .map_err(|_| Error::Timeout("write"))??;
        *last_sent = Instant::now();
        Ok(())
    }

    async fn keepalive(&mut self, last_sent: &mut Instant) -> Result<()> {
        let frame = ToPrimary::Keepalive(Keepalive).to_frame()?;
        self.write(frame, last_sent).await
    }

    async fn index_batch(&mut self, last_sent: &mut Instant) -> Result<()> {
        let n = self.index_queue.len().min(self.timers.index_batch.max(1));
        for frame in self.index_queue.drain(..n) {
            self.index_pending.fetch_sub(1, Ordering::AcqRel);
            timeout(self.timers.write, self.writer.feed(frame))
                .await
                .map_err(|_| Error::Timeout("write"))??;
        }
        timeout(self.timers.write, self.writer.flush())
            .await
            .map_err(|_| Error::Timeout("write"))??;
        *last_sent = Instant::now();
        Ok(())
    }

    async fn command(
        &mut self,
        cmd: Command,
        pending: &mut Pending,
        last_sent: &mut Instant,
    ) -> Result<()> {
        match cmd {
            Command::Send(frame) => self.write(frame, last_sent).await,
            Command::Index(frame) => {
                // Counted in `index_pending` by the handle when it queued the command.
                self.index_queue.push_back(frame);
                Ok(())
            }
            Command::StartSearch { id, frame, sink } => {
                pending.searches.insert(id, sink);
                self.write(frame, last_sent).await
            }
            Command::StopSearch(id) => {
                if pending.searches.remove(&id).is_some() {
                    let frame = ToPrimary::StopSearch(StopSearch { search_id: id }).to_frame()?;
                    self.write(frame, last_sent).await?;
                }
                Ok(())
            }
            Command::Whois { key, frame, reply } => {
                push_waiter(&mut pending.whois, key, reply);
                self.write(frame, last_sent).await
            }
            Command::Pm { key, frame, reply } => {
                push_waiter(&mut pending.pms, key, reply);
                self.write(frame, last_sent).await
            }
            Command::Browse { key, frame, sink } => {
                if pending.browses.get(&key).is_some_and(|b| !b.tx.is_closed()) {
                    let _ = sink.tx.try_send(BrowseMsg::Busy);
                    return Ok(());
                }
                pending.browses.insert(key, sink);
                self.write(frame, last_sent).await
            }
            Command::AbortBrowse { key, owner, end } => {
                if pending
                    .browses
                    .get(&key)
                    .is_some_and(|b| Arc::ptr_eq(&b.overflow, &owner))
                {
                    pending.browses.remove(&key);
                    self.write(end, last_sent).await?;
                }
                Ok(())
            }
            Command::Shutdown(_) => Ok(()),
        }
    }

    fn emit(&self, event: SecondaryEvent) {
        self.events.emit(event);
    }

    /// A browse entry for the waiting reader; a reader that is gone, or too slow, ends the browse.
    async fn browse_entry(
        &mut self,
        e: BrowseEntry,
        pending: &mut Pending,
        last_sent: &mut Instant,
    ) -> Result<()> {
        let key = route_key(&e.peer, &e.user);
        if let Some(sink) = pending.browses.get(&key) {
            // The last slot is for the end marker.
            let gone = if sink.tx.capacity() > 1 {
                sink.tx
                    .try_send(BrowseMsg::Entry(Box::new(e.file)))
                    .is_err()
            } else {
                sink.overflow.store(true, Ordering::Release);
                true
            };
            if !gone {
                return Ok(());
            }
            // The receiver is gone (dropped, given up or too slow): stop the primary,
            // whether or not its own abort command has been processed yet. Dropping
            // the sink tells the reader.
            pending.browses.remove(&key);
            let end = ToPrimary::BrowseEnd(BrowseEnd {
                peer: e.peer,
                user: e.user,
            })
            .to_frame()?;
            self.write(end, last_sent).await?;
        }
        Ok(())
    }

    async fn incoming(
        &mut self,
        frame: &Frame,
        pending: &mut Pending,
        last_sent: &mut Instant,
    ) -> Result<()> {
        let msg = match FromPrimary::from_frame(frame) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(id = format_args!("{:#06x}", frame.id), error = %e, "ignoring malformed message");
                return Ok(());
            }
        };
        match msg {
            FromPrimary::SearchResult(r) => {
                let id = r.search_id;
                let Some(sink) = pending.searches.get(&id) else {
                    return Ok(());
                };
                match sink.tx.try_send(r) {
                    Ok(()) => {}
                    // A reader that cannot keep up loses results, not the session.
                    Err(TrySendError::Full(_)) => {
                        sink.dropped.fetch_add(1, Ordering::AcqRel);
                    }
                    Err(TrySendError::Closed(_)) => {
                        // The stream is gone and its halt request is queued behind us.
                        pending.searches.remove(&id);
                        let stop =
                            ToPrimary::StopSearch(StopSearch { search_id: id }).to_frame()?;
                        self.write(stop, last_sent).await?;
                    }
                }
            }
            FromPrimary::WhoisReply(r) => {
                let key = route_key(&r.peer, &r.user);
                if let Some(Ok(r)) = deliver(&mut pending.whois, &key, Ok(r)) {
                    self.emit(SecondaryEvent::Message(FromPrimary::WhoisReply(r)));
                }
            }
            FromPrimary::WhoisFailed(f) => {
                let key = route_key(&f.peer, &f.user);
                let err = Err(Error::WhoisFailed(f.message.clone()));
                if deliver(&mut pending.whois, &key, err).is_some() {
                    self.emit(SecondaryEvent::Message(FromPrimary::WhoisFailed(f)));
                }
            }
            FromPrimary::PmStatus(s) => {
                let key = route_key(&s.peer, &s.user);
                if deliver(&mut pending.pms, &key, s.status.clone()).is_some() {
                    self.emit(SecondaryEvent::PmStatus(s));
                }
            }
            FromPrimary::PmDelivery(d) => {
                let ack = if self.auto_ack_pm {
                    Some(
                        ToPrimary::PmAck(PmAck {
                            peer: d.peer.clone(),
                            user: d.user.clone(),
                            message_id: d.message_id,
                            status: RawString::try_from("SENT")?,
                        })
                        .to_frame()?,
                    )
                } else {
                    None
                };
                let queued = self
                    .events
                    .emit(SecondaryEvent::PrivateMessage(PrivateMessage {
                        from: UserRef::new(d.peer, d.user),
                        text: d.text,
                        message_id: d.message_id,
                        auto_acked: self.auto_ack_pm,
                        received: tokio::time::Instant::now(),
                    }));
                // Tell the sender "SENT" only for a message the application can still see.
                if let (Some(ack), true) = (ack, queued) {
                    self.write(ack, last_sent).await?;
                }
            }
            FromPrimary::BrowseEntry(e) => self.browse_entry(e, pending, last_sent).await?,
            FromPrimary::BrowseFinished(d) | FromPrimary::BrowseFinishedAlt(d) => {
                if let Some(sink) = pending.browses.remove(&route_key(&d.peer, &d.user)) {
                    let _ = sink.tx.try_send(BrowseMsg::Done);
                    let end = ToPrimary::BrowseEnd(BrowseEnd {
                        peer: d.peer,
                        user: d.user,
                    })
                    .to_frame()?;
                    self.write(end, last_sent).await?;
                }
            }
            FromPrimary::AltPrimaries(a) => self.emit(SecondaryEvent::AltPrimaries(a.nodes)),
            FromPrimary::PrimaryRenamed(r) => self.emit(SecondaryEvent::PrimaryRenamed(r)),
            FromPrimary::Keepalive(_) | FromPrimary::ClientId(_) => {}
            // Transfer signalling, channel list entries and IDs nobody defines: the application
            // decides what they mean.
            m => self.emit(SecondaryEvent::Message(m)),
        }
        Ok(())
    }
}
