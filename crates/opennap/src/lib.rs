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
//!
//! # Scope
//!
//! The protocol is IPv4 only: addresses travel as 32-bit numbers (07 §1.3), so the server
//! refuses IPv6 peers and the client connects to a `SocketAddrV4`.
//!
//! The optional parts of the specification that are not implemented: the metaserver
//! registration, the SlavaNap extensions (`8112`, `8113`) and the link messages
//! `10301`–`10304`.
//!
//! The client identifies itself as `opennap-rs <version>`; servers that only accept WinMX
//! clients need [`client::WINMX_CLIENT_INFO`] (see `NapClientConfig::client_info`).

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
