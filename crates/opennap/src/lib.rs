//! OpenNap (Napster protocol) for WinMX interoperability, written from
//! `docs/spec/07-opennap.md`.
//!
//! | Module | What |
//! |---|---|
//! | [`proto`] | framing and every message as Rust types (pure, no I/O) |
//! | [`client`] | client: login, search, browse, chat, transfers |

pub mod client;
mod error;
pub mod proto;
pub mod server;

pub use error::{Error, Result};
