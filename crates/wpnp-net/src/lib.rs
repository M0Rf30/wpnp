//! WPNP networking on tokio, written from `docs/spec/`.
//!
//! | Module | Spec | What |
//! |---|---|---|
//! | [`conn`] | 01-crypto §4, 03-secondary §2–§3 | key-block handshake and encrypted framed connections |
//! | [`listener`] | 04-primary §4, 05-transfer §4.1 | classify accepted TCP streams on the shared port |
//! | [`cache`] | 02-peer-cache | peer-cache client and server, node ranking, blocklist |
//! | [`secondary`] | 03-secondary | secondary client: login, keepalive, search, browse, whois, PM |
//!
//! Primary nodes, transfers and chat build on [`conn::Connection`] and [`listener::Incoming`].

pub mod cache;
pub mod conn;
mod error;
pub mod listener;
pub mod secondary;

pub use error::{Error, Result};

/// The examples of the README, compiled as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
