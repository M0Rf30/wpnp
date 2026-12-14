//! WPNP chat channels, written from `docs/spec/06-chat.md`.
//!
//! | Module | What |
//! |---|---|
//! | [`client`] | join a channel, event stream, send text and actions, follow redirects |
//! | [`host`] | channel host: login, broadcasts, levels and commands, bans, announcements |
//! | [`list`] | channel list query through a secondary session (`0x238D`/`0x238E`) |
//!
//! Wire formats live in `wpnp_proto::chat`.

pub mod client;
mod error;
pub mod host;
pub mod list;

pub use client::{Client, ClientConfig, Disconnect, Event, Events};
pub use error::{Error, Result};
pub use host::{
    Account, BanInfo, Host, HostConfig, HostEvent, HostEvents, HostSnapshot, PasswordCheck,
    RejectReason, UserInfo,
};
pub use list::ChannelLister;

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
