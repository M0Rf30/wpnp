//! WPNP chat channels, written from `docs/spec/06-chat.md`.
//!
//! | Module | What |
//! |---|---|
//! | [`client`] | join a channel, event stream, send text and actions, follow redirects |
//! | [`host`] | channel host: login, broadcasts, levels and commands, bans, announcements |
//! | [`list`] | channel list query through a secondary session (`0x238D`/`0x238E`) |
//!
//! Wire formats live in `wpnp_proto::chat`; the types of that crate that appear in this crate's
//! API are re-exported here, so a program needs only `wpnp-chat`. [`format`](mod@format) is the colour and
//! text handling of 06-chat §7: how to render a line.
//!
//! # Delivery and limits
//!
//! The event streams ([`ChatEvents`], [`HostEvents`]) and the client's send queue are bounded;
//! the sessions never wait for a slow consumer. A full event queue drops the newest event and
//! the next one delivered is a `Lagged { missed }` that says how many were lost. A full send
//! queue makes [`ChatClient::send_text`] fail with [`Error::QueueFull`].
//!
//! # Not implemented
//!
//! The host answers the commands of 06-chat §9.2 that the spec marks as needed. The optional
//! ones (`/ignore`, `/unignore`, `/join`, `/part`, `/minlevel`, `/loadcfg`, `/savecfg`, `/raw`,
//! `/setssb*`) are unknown commands.
//!
//! # Security defaults
//!
//! [`HostConfig::loopback_owner`] is off: a connection from `127.0.0.1` is an ordinary user.
//! [`HostConfig::max_per_ip`] limits the connections of one remote address.

pub mod client;
mod error;
pub mod host;
pub mod list;

pub use client::{ChatClient, ChatClientConfig, ChatDisconnect, ChatEvent, ChatEvents};
pub use error::{Error, Result};
pub use host::{
    ChatAccount, ChatBan, ChatUserInfo, CommandLevels, Host, HostConfig, HostEvent, HostEvents,
    HostSnapshot, PasswordCheck, RejectReason,
};
pub use list::ChannelLister;
pub use wpnp_cipher::KeyBlock;
pub use wpnp_net::conn::HandshakeOptions;
pub use wpnp_proto::chat::{
    Announce, ChannelAnnouncer, ChannelName, InfoUpdate, ListEntry, NameRules, UserEntry, UserKey,
    format,
};
pub use wpnp_proto::types::{LineType, RawString, UserName};

/// A [`RawString`] from arbitrary bytes: NUL bytes (which cannot be on the wire) become spaces.
pub(crate) fn raw(bytes: &[u8]) -> wpnp_proto::types::RawString {
    use wpnp_proto::types::RawString;
    RawString::new(bytes).unwrap_or_else(|_| {
        let v: Vec<u8> = bytes
            .iter()
            .map(|&b| if b == 0 { b' ' } else { b })
            .collect();
        RawString::new(v).unwrap_or_default()
    })
}

/// The examples of the README, compiled as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
