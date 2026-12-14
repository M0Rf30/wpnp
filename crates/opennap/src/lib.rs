//! OpenNap (Napster protocol) for WinMX interoperability, written from
//! `docs/spec/07-opennap.md`.
//!
//! | Module | Feature | What |
//! |---|---|---|
//! | [`proto`] | always | framing and every message as Rust types (pure, no I/O) |
//! | `client` | `client` | client: login, search, browse, chat, transfers |
//! | `server` | `server` | server with server-to-server links |
//!
//! Both features are on by default; `default-features = false` leaves the pure protocol layer.

#[cfg(feature = "client")]
pub mod client;
mod error;
pub mod proto;
#[cfg(feature = "server")]
pub mod server;

pub use error::{Error, Result};

/// The examples of the README, compiled as doctests.
#[cfg(all(doctest, feature = "client"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
