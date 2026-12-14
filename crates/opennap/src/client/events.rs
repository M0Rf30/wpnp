//! Replies and events of a client session.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::Stream;
use tokio::sync::{mpsc, oneshot};

use crate::error::Error;
use crate::proto::{ChannelMember, NapShareFile, NapText, NapWhois, ServerMsg, Stats};
use crate::proto::{Level, LinkSpeed};

/// Why a session ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum NapDisconnect {
    /// [`NapClient::shutdown`](super::NapClient::shutdown) was called or every handle was dropped.
    Shutdown,
    /// The server closed the connection.
    PeerClosed,
    /// A protocol, timeout or socket error ended the session.
    Error(Error),
}

/// The files of a user, from either kind of browse (07 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Browse {
    /// The browsed user.
    pub nick: NapText,
    /// The share listing.
    pub files: Vec<NapShareFile>,
    /// The user's address when the server told (`213`, server relayed browse only).
    pub ip: Option<Ipv4Addr>,
    /// False when the server reported the user as not online (`210` before `213`).
    pub online: bool,
}

/// How a browse ended, after its [`NapBrowseStream`] ran dry.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BrowseSummary {
    /// The browsed user.
    pub nick: NapText,
    /// Files delivered through the stream (at most [`NapClientConfig::max_browse_entries`](super::NapClientConfig)).
    pub files: usize,
    /// The user's address when the server told (`213`, server relayed browse only).
    pub ip: Option<Ipv4Addr>,
    /// False when the server reported the user as not online.
    pub online: bool,
}

/// The files of a browse as they arrive: a `Stream` of [`NapShareFile`]s that ends with the list.
///
/// A big share (the server relays up to 100 000 entries) can be shown while it is still coming in
/// instead of after the last `212`. The stream ends at the end marker, when the browse times out
/// ([`NapClientConfig::browse_timeout`](super::NapClientConfig)), or when the session ends; only the
/// first case leaves a [`summary`](Self::summary). Entries beyond
/// [`max_browse_entries`](super::NapClientConfig) are dropped. Dropping the stream abandons the
/// browse.
#[derive(Debug)]
pub struct NapBrowseStream {
    rx: mpsc::UnboundedReceiver<NapShareFile>,
    end: Option<oneshot::Receiver<BrowseSummary>>,
    summary: Option<BrowseSummary>,
}

impl NapBrowseStream {
    pub(crate) fn new(
        rx: mpsc::UnboundedReceiver<NapShareFile>,
        end: oneshot::Receiver<BrowseSummary>,
    ) -> Self {
        Self {
            rx,
            end: Some(end),
            summary: None,
        }
    }

    /// Pick up the summary once the entries are exhausted.
    fn settle(&mut self) {
        if let Some(mut end) = self.end.take()
            && let Ok(s) = end.try_recv()
        {
            self.summary = Some(s);
        }
    }

    /// The next file; `None` once the list ended.
    pub async fn recv(&mut self) -> Option<NapShareFile> {
        let f = self.rx.recv().await;
        if f.is_none() {
            self.settle();
        }
        f
    }

    /// How the browse ended; `None` before the stream ran dry and when it ended without the
    /// server's end marker (timeout, session end).
    #[must_use]
    pub fn summary(&self) -> Option<&BrowseSummary> {
        self.summary.as_ref()
    }

    /// Read to the end and return the whole listing, like [`NapClient::browse`](super::NapClient::browse)
    /// does; `None` when the stream ended without an end marker.
    pub async fn collect_all(mut self) -> Option<Browse> {
        let mut files = Vec::new();
        while let Some(f) = self.recv().await {
            files.push(f);
        }
        let s = self.summary?;
        Some(Browse {
            nick: s.nick,
            files,
            ip: s.ip,
            online: s.online,
        })
    }
}

impl Stream for NapBrowseStream {
    type Item = NapShareFile;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<NapShareFile>> {
        let p = self.rx.poll_recv(cx);
        if matches!(p, Poll::Ready(None)) {
            self.settle();
        }
        p
    }
}

/// The answer to a whois (07 §6).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NapWhoisReply {
    /// `604`: the user is online.
    Online(Box<NapWhois>),
    /// `605`: a registered user that is offline.
    Offline {
        /// Nick.
        nick: NapText,
        /// Level.
        level: Level,
        /// Unix time of the last login.
        last_seen: u64,
    },
}

/// The result of joining a channel: the member list sent after `405` (07 §7).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChannelJoin {
    /// Channel, as the server spells it.
    pub channel: NapText,
    /// Members including yourself.
    pub members: Vec<ChannelMember>,
}

/// Something that happened in a channel.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChannelEvent {
    /// `405`: you are in.
    Joined(NapText),
    /// `401`: you left.
    Parted(NapText),
    /// `406`: somebody joined.
    UserJoined(ChannelMember),
    /// `407`: somebody left.
    UserLeft(ChannelMember),
    /// `408`: one entry of the member list sent after joining.
    Member(ChannelMember),
    /// `409`: end of that list.
    MembersEnd(NapText),
    /// `410`: the topic.
    Topic {
        /// Channel.
        channel: NapText,
        /// Topic.
        topic: NapText,
    },
    /// `403`: public message (also your own).
    Message {
        /// Channel.
        channel: NapText,
        /// Sender.
        nick: NapText,
        /// Text.
        text: NapText,
    },
    /// `824`: emote.
    Emote {
        /// Channel.
        channel: NapText,
        /// Sender.
        nick: NapText,
        /// Text.
        text: NapText,
    },
}

/// Progress and outcome of data transfers.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NapTransferEvent {
    /// A download began receiving data.
    DownloadStarted {
        /// Download ID.
        id: u64,
        /// Uploader.
        nick: NapText,
        /// Path on the uploader.
        path: NapText,
        /// Total file size.
        size: u64,
        /// Bytes already on disk from an earlier try.
        offset: u64,
    },
    /// A download finished and the file is in place.
    DownloadDone {
        /// Download ID.
        id: u64,
        /// Uploader.
        nick: NapText,
        /// Path on the uploader.
        path: NapText,
        /// The finished file.
        dest: PathBuf,
    },
    /// A download ended without the file.
    DownloadFailed {
        /// Download ID.
        id: u64,
        /// Uploader.
        nick: NapText,
        /// Path on the uploader.
        path: NapText,
        /// Why.
        reason: String,
    },
    /// A user began fetching one of our files.
    UploadStarted {
        /// Upload ID.
        id: u64,
        /// Downloader.
        nick: NapText,
        /// Path.
        path: NapText,
        /// File size.
        size: u64,
        /// Where the transfer starts.
        offset: u64,
    },
    /// An upload sent everything it was asked for.
    UploadDone {
        /// Upload ID.
        id: u64,
        /// Downloader.
        nick: NapText,
        /// Path.
        path: NapText,
        /// Bytes sent.
        bytes: u64,
    },
    /// An upload ended early.
    UploadFailed {
        /// Upload ID.
        id: u64,
        /// Downloader.
        nick: NapText,
        /// Path.
        path: NapText,
        /// Why.
        reason: String,
    },
    /// A `607` was declined (`609` or `619` sent).
    UploadRefused {
        /// Downloader.
        nick: NapText,
        /// Path.
        path: NapText,
        /// Why.
        reason: &'static str,
    },
    /// An upload request (`607`) was accepted (`608` sent): the slot is reserved until the
    /// downloader connects or the reservation expires. There is no waiting line in this
    /// protocol; a request that finds no free slot is refused ([`UploadRefused`](Self::UploadRefused)).
    UploadAccepted {
        /// Upload ID, the one the later `UploadStarted` carries.
        id: u64,
        /// Downloader.
        nick: NapText,
        /// Path.
        path: NapText,
    },
    /// How far a running upload got, at most once per
    /// [`NapClientConfig::progress_interval`](super::NapClientConfig).
    UploadProgress {
        /// Upload ID.
        id: u64,
        /// Downloader.
        nick: NapText,
        /// Path.
        path: NapText,
        /// Bytes of the file the downloader has now, resume offset included.
        sent: u64,
        /// File size.
        size: u64,
    },
    /// `620`: the uploader's queue limit stopped a download.
    QueueLimit {
        /// Uploader.
        nick: NapText,
        /// Path.
        path: NapText,
        /// Its limit.
        limit: u32,
    },
}

/// Something that happened on the session that no pending request was waiting for.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum NapEvent {
    /// The first statistics arrived: the session is usable (WinMX shows "Ready" here).
    Ready(Stats),
    /// One line of the message of the day (`621`).
    Motd(NapText),
    /// `214`: server totals.
    Stats(Stats),
    /// `404`: text from the server (errors and information).
    Notice(NapText),
    /// `0` after login: an error text.
    ServerError(NapText),
    /// `205`: a private message.
    PrivateMessage {
        /// Sender.
        from: NapText,
        /// Text.
        text: NapText,
    },
    /// `209`: a hotlisted user came online (or was online when added).
    UserOnline {
        /// Nick.
        nick: NapText,
        /// Speed.
        speed: LinkSpeed,
    },
    /// `210`: a hotlisted user left.
    UserOffline(NapText),
    /// `642`: a direct browse that no request is waiting for.
    BrowseRefused {
        /// The target.
        nick: NapText,
        /// The reason.
        text: NapText,
    },
    /// Channel traffic.
    Channel(ChannelEvent),
    /// Data transfers.
    Transfer(NapTransferEvent),
    /// `821`: the server asks to use another one.
    Redirect {
        /// Host.
        host: NapText,
        /// Port.
        port: u16,
    },
    /// Any other server message, undecoded or without a typed event here (hotlist and ignore
    /// acknowledgements, moderator messages, resume results, unknown numbers).
    Message(ServerMsg),
    /// Events were dropped because the consumer lagged: `n` events (counted since the last
    /// report) are missing just before this point. See [`NapEvents`].
    Lagged(u64),
    /// The session ended; the last event.
    Disconnected(std::sync::Arc<NapDisconnect>),
}

/// Receiving end of a session's [`NapEvent`]s. A `Stream`; ends after [`NapEvent::Disconnected`].
///
/// The queue behind it is bounded ([`NapClientConfig::event_buffer`](super::NapClientConfig)): while
/// the consumer lags, further events are dropped (counted by [`NapEvents::dropped`]) instead of
/// growing memory. The first event that fits again is preceded by [`NapEvent::Lagged`] with the
/// number that went missing, so a consumer that mirrors state can resynchronise (re-list
/// [`uploads`](super::NapClient::uploads), re-read progress) instead of silently drifting.
/// [`NapEvent::Disconnected`] is still delivered once the consumer catches up.
#[derive(Debug)]
pub struct NapEvents {
    rx: mpsc::Receiver<NapEvent>,
    dropped: Arc<AtomicU64>,
}

/// Sending end of [`NapEvents`].
#[derive(Clone, Debug)]
pub(crate) struct EventTx {
    tx: mpsc::Sender<NapEvent>,
    dropped: Arc<AtomicU64>,
    /// Dropped events not yet reported with [`NapEvent::Lagged`].
    unreported: Arc<AtomicU64>,
}

impl EventTx {
    /// A queue of `capacity` events.
    pub(crate) fn channel(capacity: usize) -> (Self, NapEvents) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let dropped = Arc::new(AtomicU64::new(0));
        (
            Self {
                tx,
                dropped: Arc::clone(&dropped),
                unreported: Arc::new(AtomicU64::new(0)),
            },
            NapEvents { rx, dropped },
        )
    }

    /// Queue `e`; dropped (and counted) when the consumer lags. When room is back, the report of
    /// what went missing goes first.
    pub(crate) fn emit(&self, e: NapEvent) {
        let missed = self.unreported.swap(0, Ordering::Relaxed);
        if missed > 0 && self.tx.try_send(NapEvent::Lagged(missed)).is_err() {
            self.unreported.fetch_add(missed, Ordering::Relaxed);
        }
        if let Err(mpsc::error::TrySendError::Full(_)) = self.tx.try_send(e) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            self.unreported.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Queue the final event, waiting a little for room.
    pub(crate) async fn emit_last(&self, e: NapEvent) {
        let missed = self.unreported.swap(0, Ordering::Relaxed);
        if missed > 0 {
            let _ =
                tokio::time::timeout(LAST_EVENT_WAIT, self.tx.send(NapEvent::Lagged(missed))).await;
        }
        let _ = tokio::time::timeout(LAST_EVENT_WAIT, self.tx.send(e)).await;
    }
}

/// How long the closing event waits for a consumer that lags.
const LAST_EVENT_WAIT: Duration = Duration::from_secs(5);

impl NapEvents {
    /// The next event; `None` after the session ended and everything was read.
    pub async fn recv(&mut self) -> Option<NapEvent> {
        self.rx.recv().await
    }

    /// An event that is already waiting, if any.
    pub fn try_recv(&mut self) -> Option<NapEvent> {
        self.rx.try_recv().ok()
    }

    /// Events dropped so far because the consumer did not keep up.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl Stream for NapEvents {
    type Item = NapEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<NapEvent>> {
        self.rx.poll_recv(cx)
    }
}
