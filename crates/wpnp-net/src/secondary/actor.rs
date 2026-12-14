//! The task that owns a session's connection.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until, timeout};
use wpnp_proto::frame::Frame;
use wpnp_proto::secondary::{
    BrowseEnd, Keepalive, PmAck, PrimaryMessage, SearchResult, SecondaryMessage, StopSearch,
    WhoisReply,
};
use wpnp_proto::types::{PeerId, RawString, SharedFile, UserName};

use super::events::{Disconnect, Event, PrivateMessage, UserRef};
use crate::conn::{FrameReader, FrameWriter};
use crate::error::{Error, Result};

/// Progress of a browse, as the actor reports it to the caller.
#[derive(Debug)]
pub(crate) enum BrowseMsg {
    Entry(Box<SharedFile>),
    Done,
    Busy,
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
        tx: UnboundedSender<SearchResult>,
    },
    StopSearch(u32),
    Whois {
        key: Vec<u8>,
        frame: Frame,
        reply: oneshot::Sender<Result<WhoisReply>>,
    },
    Pm {
        key: Vec<u8>,
        frame: Frame,
        reply: oneshot::Sender<RawString>,
    },
    Browse {
        key: Vec<u8>,
        frame: Frame,
        tx: UnboundedSender<BrowseMsg>,
    },
    /// A browse gave up waiting: forget it and tell the primary (`0x1B5A`).
    AbortBrowse {
        key: Vec<u8>,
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
    pub commands: UnboundedReceiver<Command>,
    pub events: UnboundedSender<Event>,
    pub timers: Timers,
    pub index_queue: VecDeque<Frame>,
}

#[derive(Default)]
struct Pending {
    searches: HashMap<u32, UnboundedSender<SearchResult>>,
    whois: HashMap<Vec<u8>, VecDeque<oneshot::Sender<Result<WhoisReply>>>>,
    pms: HashMap<Vec<u8>, VecDeque<oneshot::Sender<RawString>>>,
    browses: HashMap<Vec<u8>, UnboundedSender<BrowseMsg>>,
}

/// The key that pairs a reply with its request: the primary's canonical peer ID (the primary
/// regenerates it from the address it contacted, so the text of the query may differ; 03-secondary
/// §9.1) and the user name. Client IDs are unique only per primary, so the name alone is not
/// enough.
pub(crate) fn route_key(peer: &PeerId, user: &UserName) -> Vec<u8> {
    let mut key = match peer.addr() {
        Some((ip, port)) => PeerId::new(ip, port).as_bytes().to_vec(),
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
        let mut index_tick = interval(self.timers.index_interval);
        index_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let reason = loop {
            let keepalive_at = last_sent + self.timers.keepalive;
            let idle_at = last_recv + self.timers.idle;
            let step: Result<Option<Disconnect>> = tokio::select! {
                cmd = self.commands.recv() => match cmd {
                    None => Ok(Some(Disconnect::Shutdown)),
                    Some(Command::Shutdown(ack)) => {
                        shutdown_ack = Some(ack);
                        Ok(Some(Disconnect::Shutdown))
                    }
                    Some(cmd) => self.command(cmd, &mut pending, &mut last_sent).await.map(|()| None),
                },
                frame = self.reader.next() => match frame {
                    None => Ok(Some(Disconnect::PeerClosed)),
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
                Err(e) => break Disconnect::Error(e),
            }
        };

        // Politely flush and close the write direction; ignore errors on a dead socket.
        let _ = timeout(self.timers.write, self.writer.close()).await;
        // Pending requests fail when their senders drop here.
        drop(pending);
        let _ = self.events.send(Event::Disconnected(reason));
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
        let frame = SecondaryMessage::Keepalive(Keepalive).to_frame()?;
        self.write(frame, last_sent).await
    }

    async fn index_batch(&mut self, last_sent: &mut Instant) -> Result<()> {
        let n = self.index_queue.len().min(self.timers.index_batch.max(1));
        for frame in self.index_queue.drain(..n) {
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
                self.index_queue.push_back(frame);
                Ok(())
            }
            Command::StartSearch { id, frame, tx } => {
                pending.searches.insert(id, tx);
                self.write(frame, last_sent).await
            }
            Command::StopSearch(id) => {
                if pending.searches.remove(&id).is_some() {
                    let frame =
                        SecondaryMessage::StopSearch(StopSearch { search_id: id }).to_frame()?;
                    self.write(frame, last_sent).await?;
                }
                Ok(())
            }
            Command::Whois { key, frame, reply } => {
                pending.whois.entry(key).or_default().push_back(reply);
                self.write(frame, last_sent).await
            }
            Command::Pm { key, frame, reply } => {
                pending.pms.entry(key).or_default().push_back(reply);
                self.write(frame, last_sent).await
            }
            Command::Browse { key, frame, tx } => {
                if pending.browses.get(&key).is_some_and(|t| !t.is_closed()) {
                    let _ = tx.send(BrowseMsg::Busy);
                    return Ok(());
                }
                pending.browses.insert(key, tx);
                self.write(frame, last_sent).await
            }
            Command::AbortBrowse { key, end } => {
                if pending.browses.remove(&key).is_some() {
                    self.write(end, last_sent).await?;
                }
                Ok(())
            }
            Command::Shutdown(_) => Ok(()),
        }
    }

    fn emit(&self, event: Event) {
        // A dropped `Events` is fine: nobody is interested.
        let _ = self.events.send(event);
    }

    async fn incoming(
        &mut self,
        frame: &Frame,
        pending: &mut Pending,
        last_sent: &mut Instant,
    ) -> Result<()> {
        let msg = match PrimaryMessage::from_frame(frame) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(id = format_args!("{:#06x}", frame.id), error = %e, "ignoring malformed message");
                return Ok(());
            }
        };
        match msg {
            PrimaryMessage::SearchResult(r) => {
                let id = r.search_id;
                let Some(tx) = pending.searches.get(&id) else {
                    return Ok(());
                };
                if tx.send(r).is_err() {
                    // The stream is gone and its halt request is queued behind us.
                    pending.searches.remove(&id);
                    let stop =
                        SecondaryMessage::StopSearch(StopSearch { search_id: id }).to_frame()?;
                    self.write(stop, last_sent).await?;
                }
            }
            PrimaryMessage::WhoisReply(r) => {
                let key = route_key(&r.peer, &r.user);
                if let Some(Ok(r)) = deliver(&mut pending.whois, &key, Ok(r)) {
                    self.emit(Event::Message(PrimaryMessage::WhoisReply(r)));
                }
            }
            PrimaryMessage::WhoisFailed(f) => {
                let key = route_key(&f.peer, &f.user);
                let err = Err(Error::WhoisFailed(f.message.clone()));
                if deliver(&mut pending.whois, &key, err).is_some() {
                    self.emit(Event::Message(PrimaryMessage::WhoisFailed(f)));
                }
            }
            PrimaryMessage::PmStatus(s) => {
                let key = route_key(&s.peer, &s.user);
                if deliver(&mut pending.pms, &key, s.status.clone()).is_some() {
                    self.emit(Event::PmStatus(s));
                }
            }
            PrimaryMessage::PmDelivery(d) => {
                let ack = SecondaryMessage::PmAck(PmAck {
                    peer: d.peer.clone(),
                    user: d.user.clone(),
                    message_id: d.message_id,
                    status: RawString::try_from("SENT")?,
                })
                .to_frame()?;
                self.write(ack, last_sent).await?;
                self.emit(Event::PrivateMessage(PrivateMessage {
                    from: UserRef::new(d.peer, d.user),
                    text: d.text,
                    message_id: d.message_id,
                }));
            }
            PrimaryMessage::BrowseEntry(e) => {
                let key = route_key(&e.peer, &e.user);
                if let Some(tx) = pending.browses.get(&key)
                    && tx.send(BrowseMsg::Entry(Box::new(e.file))).is_err()
                {
                    // The receiver is gone (dropped or given up): stop the primary, whether or
                    // not its own abort command has been processed yet.
                    pending.browses.remove(&key);
                    let end = SecondaryMessage::BrowseEnd(BrowseEnd {
                        peer: e.peer,
                        user: e.user,
                    })
                    .to_frame()?;
                    self.write(end, last_sent).await?;
                }
            }
            PrimaryMessage::BrowseFinished(d) | PrimaryMessage::BrowseFinishedAlt(d) => {
                if let Some(tx) = pending.browses.remove(&route_key(&d.peer, &d.user)) {
                    let _ = tx.send(BrowseMsg::Done);
                    let end = SecondaryMessage::BrowseEnd(BrowseEnd {
                        peer: d.peer,
                        user: d.user,
                    })
                    .to_frame()?;
                    self.write(end, last_sent).await?;
                }
            }
            PrimaryMessage::AltPrimaries(a) => self.emit(Event::AltPrimaries(a.nodes)),
            PrimaryMessage::PrimaryRenamed(r) => self.emit(Event::PrimaryRenamed(r)),
            PrimaryMessage::Keepalive(_) | PrimaryMessage::ClientId(_) => {}
            m @ PrimaryMessage::Unknown(_) => self.emit(Event::Message(m)),
        }
        Ok(())
    }
}
