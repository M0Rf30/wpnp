//! ChatEvents of a chat session.

use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use futures_util::Stream;
use tokio::sync::mpsc::Receiver;
use wpnp_proto::chat::{ChannelName, UserEntry, UserKey};
use wpnp_proto::frame::Frame;
use wpnp_proto::types::RawString;

use crate::error::Error;

/// Why a session ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum ChatDisconnect {
    /// [`ChatClient::shutdown`](super::ChatClient::shutdown) was called or every handle was dropped.
    Shutdown,
    /// The host closed the connection.
    PeerClosed,
    /// Nothing was received for the idle limit (06-chat §2.2).
    Timeout,
    /// The host redirected this client (06-chat §8); join the channel with
    /// [`ChatClient::connect_redirected`](super::ChatClient::connect_redirected).
    Redirected(ChannelName),
    /// A socket or protocol error ended the session.
    Error(Error),
}

/// Something that happened in the channel, in wire order.
#[derive(Debug)]
#[non_exhaustive]
pub enum ChatEvent {
    /// The host confirmed the join: the client's own `0x71` arrived. Everything before it (topic,
    /// MOTD, user list) has already been reported.
    Joined,
    /// A user joined (`0x71`, `0x75`, legacy `0x6E`).
    UserJoined {
        /// The entry.
        entry: UserEntry,
        /// The user's real IP, when the host sent it (`0x75`).
        real_ip: Option<Ipv4Addr>,
    },
    /// A user that was already in the channel (`0x72`, legacy `0x6F`).
    UserListed(UserEntry),
    /// A user left (`0x73`).
    UserLeft(UserKey),
    /// A user changed name, line type, files or access level (`0x74`, legacy `0x70`).
    UserUpdated {
        /// Identity before the change.
        old: UserKey,
        /// Entry after the change.
        new: UserEntry,
    },
    /// The topic (`0x12C`), on join and on every change.
    Topic(RawString),
    /// One MOTD line (`0x78`).
    Motd(RawString),
    /// The channel was renamed (`0x12D`); `channel` is the rebuilt full name (06-chat §5.8).
    Renamed {
        /// The new base name.
        base: RawString,
        /// Base plus the address of the connection.
        channel: ChannelName,
    },
    /// A chat line (`0xC9`).
    Chat {
        /// Display name of the sender.
        sender: RawString,
        /// The text, possibly with colour codes.
        text: RawString,
        /// The flag byte, when the host sent it: the sender's level is high (06-chat §5.6).
        flag: Option<bool>,
    },
    /// An action line (`0xCB`); an empty `name` is a plain line.
    Action {
        /// Display name of the actor.
        name: RawString,
        /// The action text.
        text: RawString,
    },
    /// A system line (`0xD2`, legacy `0xD3`): notices, command replies, third-party chat lines.
    System(RawString),
    /// A prompt line (`0xD3`): drawn after a `> ` prompt (06-chat §5.14).
    Prompt(RawString),
    /// The host asked this client to move to another channel (`0x190`). The session ends with
    /// [`ChatDisconnect::Redirected`] right after.
    Redirect(ChannelName),
    /// A frame this crate does not model (06-chat §12), for callers that care.
    Unknown(Frame),
    /// The session ended; the last event. It is never dropped.
    Disconnected(ChatDisconnect),
    /// The consumer was too slow and events were dropped (see [`ChatEvents`]). The state kept by
    /// the [`ChatClient`](super::ChatClient) (users, topic, MOTD) is complete regardless.
    Lagged {
        /// Number of events that were dropped.
        missed: u64,
    },
}

impl ChatEvent {
    /// Whether the text of this event is parsed for `03 X` colour escapes (`Some(true)`: topic,
    /// MOTD, system and prompt lines) or has bytes `00`–`1F` removed (`Some(false)`: chat and
    /// action lines); `None` for events without room text (06-chat §7.3).
    #[must_use]
    pub fn carries_colour(&self) -> Option<bool> {
        match self {
            ChatEvent::Topic(_)
            | ChatEvent::Motd(_)
            | ChatEvent::System(_)
            | ChatEvent::Prompt(_) => Some(true),
            ChatEvent::Chat { .. } | ChatEvent::Action { .. } => Some(false),
            _ => None,
        }
    }

    /// The MOTD pieces of an [`ChatEvent::Motd`]: the payload split at `\n` (06-chat §5.12).
    pub fn motd_lines(&self) -> impl Iterator<Item = &[u8]> {
        let text = match self {
            ChatEvent::Motd(t) => t.as_bytes(),
            _ => &[],
        };
        let lines = wpnp_proto::chat::format::motd_lines(text);
        lines.take(if text.is_empty() { 0 } else { usize::MAX })
    }
}

/// Receiving end of a session's [`ChatEvent`]s. A `Stream`; ends after
/// [`ChatEvent::Disconnected`].
///
/// The queue is bounded ([`ChatClientConfig::event_capacity`](super::ChatClientConfig::event_capacity)).
/// The session never waits for the consumer: an event that finds the queue full is dropped, and
/// the next event that is received is preceded by one [`ChatEvent::Lagged`] that counts what was
/// lost. [`ChatEvent::Disconnected`] is the exception: it is always delivered.
#[derive(Debug)]
pub struct ChatEvents {
    rx: Receiver<ChatEvent>,
    dropped: Arc<AtomicU64>,
    held: Option<ChatEvent>,
}

impl ChatEvents {
    pub(crate) fn new(rx: Receiver<ChatEvent>, dropped: Arc<AtomicU64>) -> Self {
        Self {
            rx,
            dropped,
            held: None,
        }
    }

    /// The next event; `None` after the session ended and everything was read.
    pub async fn recv(&mut self) -> Option<ChatEvent> {
        if let Some(ev) = self.held.take() {
            return Some(ev);
        }
        let ev = self.rx.recv().await?;
        Some(self.lagged_before(ev))
    }

    /// An event that is already waiting, if any.
    pub fn try_recv(&mut self) -> Option<ChatEvent> {
        if let Some(ev) = self.held.take() {
            return Some(ev);
        }
        let ev = self.rx.try_recv().ok()?;
        Some(self.lagged_before(ev))
    }

    fn lagged_before(&mut self, ev: ChatEvent) -> ChatEvent {
        match self.dropped.swap(0, Ordering::Relaxed) {
            0 => ev,
            missed => {
                self.held = Some(ev);
                ChatEvent::Lagged { missed }
            }
        }
    }
}

impl Stream for ChatEvents {
    type Item = ChatEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<ChatEvent>> {
        if let Some(ev) = self.held.take() {
            return Poll::Ready(Some(ev));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(ev)) => Poll::Ready(Some(self.lagged_before(ev))),
            other => other,
        }
    }
}
