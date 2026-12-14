//! A WPNP primary node (`docs/spec/04-primary.md`).
//!
//! A [`PrimaryNode`] listens on one TCP port and one UDP port. On TCP it serves
//! P-links from other primaries (key block `0x50`), secondary clients (`0x52`) and hands `GET`,
//! `SEND` and `0x57` connections to a [`ConnectionHandler`]. Over UDP it runs the link handshake,
//! relays searches, private messages, whois, browse requests and transfer notices.
//!
//! One task, the *core*, owns all state and handles messages synchronously; the tasks around it
//! only move bytes. Timers are configured in [`Timers`] so tests can shorten them.

mod config;
mod core;
mod error;
mod events;
mod hooks;
mod index;
mod net;
mod node;
mod queue;
mod session;
mod table;

pub use config::{NodeConfig, SlotLimits, Timers, Tuning};
pub use error::{Error, Result};
pub use events::{
    LinkInfo, NodeEvent, NodeMetrics, NodeMetricsSnapshot, NodeStatus, SecondaryInfo, SeedKind,
};
pub use hooks::{ChannelAnnouncer, ConnectionHandler};
pub use node::{NodeHandle, PrimaryNode, PrimaryNodeBuilder};

/// The examples of the README, compiled as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
