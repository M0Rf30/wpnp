//! Events of a chat session.

use std::net::Ipv4Addr;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::Stream;
use tokio::sync::mpsc::UnboundedReceiver;
use wpnp_proto::chat::{ChannelName, UserEntry, UserKey};
use wpnp_proto::frame::Frame;
use wpnp_proto::types::RawString;

use crate::error::Error;

/// Why a session ended.
#[derive(Debug)]
pub enum Disconnect {
    /// [`Client::shutdown`](super::Client::shutdown) was called or every handle was dropped.
    Shutdown,
    /// The host closed the connection.
    PeerClosed,
    /// Nothing was received for the idle limit (06-chat §2.2).
    Timeout,
    /// The host redirected this client (06-chat §8); join the channel with
    /// [`Client::connect_redirected`](super::Client::connect_redirected).
    Redirected(ChannelName),
    /// A socket or protocol error ended the session.
    Error(Error),
}

/// Something that happened in the channel, in wire order.
#[derive(Debug)]
#[non_exhaustive]
pub enum Event {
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
    /// [`Disconnect::Redirected`] right after.
    Redirect(ChannelName),
    /// A frame this crate does not model (06-chat §12), for callers that care.
    Unknown(Frame),
    /// The session ended; the last event.
    Disconnected(Disconnect),
}

impl Event {
    /// Whether the text of this event is parsed for `03 X` colour escapes (`Some(true)`: topic,
    /// MOTD, system and prompt lines) or has bytes `00`–`1F` removed (`Some(false)`: chat and
    /// action lines); `None` for events without room text (06-chat §7.3).
    #[must_use]
    pub fn carries_colour(&self) -> Option<bool> {
        match self {
            Event::Topic(_) | Event::Motd(_) | Event::System(_) | Event::Prompt(_) => Some(true),
            Event::Chat { .. } | Event::Action { .. } => Some(false),
            _ => None,
        }
    }

    /// The MOTD pieces of an [`Event::Motd`]: the payload split at `\n` (06-chat §5.12).
    pub fn motd_lines(&self) -> impl Iterator<Item = &[u8]> {
        let text = match self {
            Event::Motd(t) => t.as_bytes(),
            _ => &[],
        };
        let lines = wpnp_proto::chat::format::motd_lines(text);
        lines.take(if text.is_empty() { 0 } else { usize::MAX })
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
