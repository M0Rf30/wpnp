//! Events a secondary session reports besides replies to its own requests.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use futures_util::Stream;
use tokio::sync::mpsc::Receiver;
use wpnp_proto::cache::NodeRecord;
use wpnp_proto::chat::ListEntry as ChannelEntry;
use wpnp_proto::secondary::{PmStatus, PrimaryRenamed, SearchResult};
use wpnp_proto::session::FromPrimary;
use wpnp_proto::types::{PeerId, RawString, UserName};

use crate::error::Error;

/// A remote user: the peer ID string of their primary and their full user name
/// (03-secondary §5). Whois, PM and browse address users this way.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UserRef {
    /// The user's primary.
    pub peer: PeerId,
    /// The full user name, `base_<client ID>`.
    pub user: UserName,
}

impl UserRef {
    /// A user on the primary identified by `peer`.
    #[must_use]
    pub fn new(peer: PeerId, user: UserName) -> Self {
        Self { peer, user }
    }

    /// The owner of a search result.
    #[must_use]
    pub fn from_result(r: &SearchResult) -> Self {
        Self {
            peer: PeerId::new(r.primary_addr()),
            user: r.user.clone(),
        }
    }
}

/// A private message delivered by the primary (`0x13F6`).
///
/// With [`auto_ack_pm`](super::SecondaryConfig::auto_ack_pm) (the default) the client has
/// already acknowledged it with status `SENT` (`0x144F`) before this event was queued, and the
/// sender is told the message was delivered. Without it the application decides and answers
/// with [`Secondary::ack_pm`](super::Secondary::ack_pm), for instance with the privacy text of
/// 03-secondary §10.4 for a sender it does not want to hear from.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PrivateMessage {
    /// The sender.
    pub from: UserRef,
    /// The message text.
    pub text: RawString,
    /// The opaque message ID the primary chose.
    pub message_id: [u8; 12],
    /// The client acknowledged the message itself; [`Secondary::ack_pm`](super::Secondary::ack_pm)
    /// is not needed.
    pub auto_acked: bool,
    /// When the message arrived; [`Secondary::ack_pm`](super::Secondary::ack_pm) refuses an
    /// acknowledgement later than [`PM_ACK_DEADLINE`](super::PM_ACK_DEADLINE) after it.
    pub received: tokio::time::Instant,
}

/// Why a session ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum SecondaryDisconnect {
    /// [`Secondary::shutdown`](super::Secondary::shutdown) was called or every handle was dropped.
    Shutdown,
    /// The primary closed the connection.
    PeerClosed,
    /// A protocol, timeout or socket error ended the session.
    Error(Error),
}

/// Something that happened on the session that no pending request was waiting for.
///
/// The queue behind [`SecondaryEvents`] is bounded
/// ([`event_queue`](super::SecondaryConfig::event_queue)). A reader that falls behind loses the
/// newest events, never the session: it sees [`Lagged`](Self::Lagged) with the number lost, and
/// [`Disconnected`](Self::Disconnected) is always delivered.
#[derive(Debug)]
#[non_exhaustive]
pub enum SecondaryEvent {
    /// A private message arrived.
    PrivateMessage(PrivateMessage),
    /// A delivery status (`0x13ED`) that matches no pending `send_pm`.
    PmStatus(PmStatus),
    /// The primary's list of alternative primaries (`0x03A1`, every 30 s), usable as fallback
    /// nodes, see [`Reconnect`](super::Reconnect).
    AltPrimaries(Vec<NodeRecord>),
    /// The primary changed its own user name (`0x039D`).
    PrimaryRenamed(PrimaryRenamed),
    /// Any other message of the primary: the transfer messages (`0x1FA4`–`0x1FD6`, 05-transfer)
    /// and channel list entries (`0x238E`) as their decoded [`FromPrimary`] variants, IDs nobody
    /// defines as [`FromPrimary::Unknown`], and replies that match no request.
    Message(FromPrimary),
    /// The reader was too slow and this many events were dropped since the previous one it
    /// read. Whatever state it derived from events may be stale.
    Lagged(u64),
    /// The session ended; the last event.
    Disconnected(SecondaryDisconnect),
}

impl SecondaryEvent {
    /// The channel list entry (`0x238E`, 06-chat §10.2) this event carries, if it is one.
    /// Malformed entries give `None`.
    #[must_use]
    pub fn channel_entry(&self) -> Option<ChannelEntry> {
        match self {
            Self::Message(FromPrimary::ListEntry(e)) => Some(e.clone()),
            _ => None,
        }
    }
}

/// Receiving end of a session's [`SecondaryEvent`]s. A `Stream`; ends after
/// [`SecondaryEvent::Disconnected`].
#[derive(Debug)]
pub struct SecondaryEvents {
    rx: Receiver<SecondaryEvent>,
    lagged: Arc<AtomicU64>,
}

impl SecondaryEvents {
    pub(crate) fn new(rx: Receiver<SecondaryEvent>, lagged: Arc<AtomicU64>) -> Self {
        Self { rx, lagged }
    }

    fn lag(&self) -> Option<SecondaryEvent> {
        match self.lagged.swap(0, Ordering::AcqRel) {
            0 => None,
            n => Some(SecondaryEvent::Lagged(n)),
        }
    }

    /// The next event; `None` after the session ended and everything was read.
    pub async fn recv(&mut self) -> Option<SecondaryEvent> {
        if let Some(lag) = self.lag() {
            return Some(lag);
        }
        self.rx.recv().await
    }

    /// An event that is already waiting, if any.
    pub fn try_recv(&mut self) -> Option<SecondaryEvent> {
        self.lag().or_else(|| self.rx.try_recv().ok())
    }
}

impl Stream for SecondaryEvents {
    type Item = SecondaryEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<SecondaryEvent>> {
        if let Some(lag) = self.lag() {
            return Poll::Ready(Some(lag));
        }
        self.rx.poll_recv(cx)
    }
}
