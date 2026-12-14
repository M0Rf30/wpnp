//! The secondary client (03-secondary): login to a primary, keep the session alive, search,
//! browse, whois, private messages.
//!
//! [`Secondary::connect_via_caches`] is the whole join sequence: ask the peer caches for nodes,
//! try them in order until one accepts the handshake and the login, then upload the configured
//! share index. The session runs in its own task; the [`Secondary`] handle issues requests and
//! the [`Events`] stream reports everything unsolicited, including transfer messages that are
//! forwarded undecoded as [`PrimaryMessage::Unknown`](wpnp_proto::secondary::PrimaryMessage)
//! for the transfer crate. Other crates send raw frames with [`Secondary::send_frame`].

mod actor;
mod browse;
mod client;
mod config;
mod events;
mod search;

pub use browse::BrowseStream;
pub use client::{Secondary, SessionInfo};
pub use config::{SecondaryConfig, ShareEntry};
pub use events::{Disconnect, Event, Events, PrivateMessage, UserRef};
pub use search::{SearchEnd, SearchOptions, SearchStream};
