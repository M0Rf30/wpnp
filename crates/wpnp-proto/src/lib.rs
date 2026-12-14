//! WPNP wire formats. Pure data: no sockets, no clock, no randomness.
//!
//! * [`frame`] — packet framing over the decrypted stream (03-secondary §3).
//! * [`types`] — field types shared by message families (strings, user names, line types, file
//!   metadata).
//! * [`search`] — search filters, media codes and keyword rules (03-secondary §8).
//! * [`secondary`] — every secondary ↔ primary message (03-secondary).
//! * [`transfer`] — transfer signalling `0x1F40`–`0x1FFF`, the UDP `M` relay and the direct
//!   transfer connection texts (05-transfer).
//! * [`cache`] — peer-cache node records, cache session layout, blocklist (02-peer-cache).
//!
//! Message families of other spec files (primary ↔ primary, UDP, transfer, chat) are added as
//! sibling modules that reuse [`frame::Frame`], [`Payload`] and [`types`].
//!
//! Section references such as `03-secondary §8.5` point into `docs/spec/`.

pub mod cache;
pub mod chat;
pub mod error;
pub mod frame;
pub mod plink;
pub mod search;
pub mod secondary;
pub mod transfer;
pub mod types;
pub mod udp;
mod wire;

use bytes::{Bytes, BytesMut};

pub use error::{Error, Result};
pub use frame::Frame;

/// A message body: decoded from and encoded to the payload bytes of a frame (no header).
pub trait Payload: Sized {
    /// Parse a payload. Fails on truncation, trailing bytes where the spec fixes the length, and
    /// (for messages a primary receives) on limits whose violation makes a primary close the
    /// connection.
    fn decode(payload: &[u8]) -> Result<Self>;

    /// Append the payload to `dst`. Nothing is written when the value violates a sender-side limit.
    fn encode(&self, dst: &mut BytesMut) -> Result<()>;

    /// Encode into a fresh buffer.
    fn to_bytes(&self) -> Result<Bytes> {
        let mut b = BytesMut::new();
        self.encode(&mut b)?;
        Ok(b.freeze())
    }
}

/// The examples of the README, compiled as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
