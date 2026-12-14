//! The secondary client (03-secondary): login to a primary, keep the session alive, search,
//! browse, whois, private messages.
//!
//! [`Secondary::connect_via_caches`] is the whole join sequence: ask the peer caches for nodes,
//! try them in order until one accepts the handshake and the login, then upload the configured
//! share index. The session runs in its own task; the [`Secondary`] handle issues requests and
//! the [`SecondaryEvents`] stream reports everything unsolicited, including the transfer messages
//! and channel list entries, forwarded as [`SecondaryEvent::Message`] with the decoded
//! [`FromPrimary`](wpnp_proto::session::FromPrimary) for the transfer and chat crates. Other
//! crates send raw frames with [`Secondary::send_frame`].
//! [`Reconnect`] opens a replacement session after the primary is lost.
//!
//! Every queue between the session task and the application is bounded; see
//! [`SecondaryConfig`] for the sizes and what happens on overflow: requests fail with
//! [`Error::QueueFull`](crate::Error::QueueFull), surplus search results and events are dropped
//! and counted, and a browse that cannot be delivered is cancelled.

mod actor;
mod browse;
mod client;
mod config;
mod events;
mod reconnect;
mod search;

pub use browse::SecondaryBrowseStream;
pub use client::{PM_ACK_DEADLINE, Secondary, SecondarySessionInfo};
pub use config::{SecondaryConfig, ShareEntry};
pub use events::{PrivateMessage, SecondaryDisconnect, SecondaryEvent, SecondaryEvents, UserRef};
pub use reconnect::Reconnect;
pub use search::{SearchEnd, SearchOptions, SecondarySearchStream};
