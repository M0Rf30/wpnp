//! Events a secondary session reports besides replies to its own requests.

use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::Stream;
use tokio::sync::mpsc::UnboundedReceiver;
use wpnp_proto::Payload;
use wpnp_proto::cache::NodeRecord;
use wpnp_proto::chat::{self, ListEntry as ChannelEntry};
use wpnp_proto::secondary::{PmStatus, PrimaryMessage, PrimaryRenamed, SearchResult};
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
            peer: PeerId::new(r.primary_ip, r.primary_udp_port),
            user: r.user.clone(),
        }
    }
}

/// A private message delivered by the primary (`0x13F6`). The client has already acknowledged it
/// with `0x144F`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateMessage {
    /// The sender.
    pub from: UserRef,
    /// The message text.
    pub text: RawString,
    /// The opaque message ID the primary chose.
    pub message_id: [u8; 12],
}

/// Why a session ended.
#[derive(Debug)]
pub enum Disconnect {
    /// [`Secondary::shutdown`](super::Secondary::shutdown) was called or every handle was dropped.
    Shutdown,
    /// The primary closed the connection.
    PeerClosed,
    /// A protocol, timeout or socket error ended the session.
    Error(Error),
}

/// Something that happened on the session that no pending request was waiting for.
#[derive(Debug)]
#[non_exhaustive]
pub enum Event {
    /// A private message arrived.
    PrivateMessage(PrivateMessage),
    /// A delivery status (`0x13ED`) that matches no pending `send_pm`.
    PmStatus(PmStatus),
    /// The primary's list of alternative primaries (`0x03A1`, every 30 s), usable as fallback
    /// nodes.
    AltPrimaries(Vec<NodeRecord>),
    /// The primary changed its own user name (`0x039D`).
    PrimaryRenamed(PrimaryRenamed),
    /// Any other message of the primary, undecoded where the ID is unknown to this crate. This is
    /// where transfer messages (`0x1FA4`–`0x1FD6`, 05-transfer) and the channel list (`0x238E`)
    /// arrive, as [`PrimaryMessage::Unknown`] frames, and replies that match no request.
    Message(PrimaryMessage),
    /// The session ended; the last event.
    Disconnected(Disconnect),
}

impl Event {
    /// The channel list entry (`0x238E`, 06-chat §10.2) this event carries, if it is one.
    /// Malformed entries give `None`.
    #[must_use]
    pub fn channel_entry(&self) -> Option<ChannelEntry> {
        let Self::Message(PrimaryMessage::Unknown(f)) = self else {
            return None;
        };
        if f.id != chat::id::LIST_ENTRY {
            return None;
        }
        ChannelEntry::decode(&f.payload).ok()
    }
}

/// Receiving end of a session's [`Event`]s. A `Stream`; ends after [`Event::Disconnected`].
#[derive(Debug)]
pub struct Events {
    rx: UnboundedReceiver<Event>,
}

impl Events {
    pub(crate) fn new(rx: UnboundedReceiver<Event>) -> Self {
        Self { rx }
    }

    /// The next event; `None` after the session ended and everything was read.
    pub async fn recv(&mut self) -> Option<Event> {
        self.rx.recv().await
    }

    /// An event that is already waiting, if any.
    pub fn try_recv(&mut self) -> Option<Event> {
        self.rx.try_recv().ok()
    }
}

impl Stream for Events {
    type Item = Event;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Event>> {
        self.rx.poll_recv(cx)
    }
}
