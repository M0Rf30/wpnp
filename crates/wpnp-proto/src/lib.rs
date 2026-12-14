//! WPNP wire formats. Pure data: no sockets, no clock, no randomness.
//!
//! * [`frame`] — packet framing over the decrypted stream (03-secondary §3).
//! * [`types`] — field types shared by message families (strings, user names, line types, file
//!   metadata).
//! * [`search`] — search filters, media codes and keyword rules (03-secondary §8).
//! * [`secondary`] — every secondary ↔ primary message (03-secondary).
//! * [`transfer`] — transfer signalling `0x1F40`–`0x1FFF`, the UDP `M` relay and the direct
//!   transfer connection texts (05-transfer).
//! * [`session`] — [`ToPrimary`](session::ToPrimary) and [`FromPrimary`](session::FromPrimary):
//!   every message of a secondary session (secondary, transfer and channel-list IDs) behind one
//!   `from_frame`.
//! * [`plink`] — primary ↔ primary link frames (`P`-frames, 04-primary).
//! * [`udp`] — UDP datagram payloads of a primary (04-primary).
//! * [`chat`] — the chat host protocol (06-chat).
//! * [`cache`] — peer-cache node records, cache session layout, blocklist (02-peer-cache).
//! * [`error`] — the one [`Error`] of the crate.
//!
//! Every message type implements [`Payload`]; decoding is zero-copy where it can be
//! ([`Payload::decode_bytes`]). Decoders are tolerant of trailing bytes except on the messages
//! whose length the spec fixes, and bounded: nothing allocates more than the input justifies.
//!
//! ```
//! use bytes::BytesMut;
//! use wpnp_proto::Frame;
//! use wpnp_proto::secondary::Keepalive;
//! use wpnp_proto::session::ToPrimary;
//!
//! // Message → frame → wire bytes → frame → message.
//! let mut wire = BytesMut::new();
//! ToPrimary::Keepalive(Keepalive).to_frame()?.encode(&mut wire)?;
//! let frame = Frame::decode(&mut wire)?.expect("a whole frame");
//! assert!(wire.is_empty());
//! assert_eq!(frame.id, 0xFDE8);
//! assert!(matches!(ToPrimary::from_frame(&frame)?, ToPrimary::Keepalive(_)));
//! # Ok::<(), wpnp_proto::Error>(())
//! ```
//!
//! Section references such as `03-secondary §8.5` point into `docs/spec/`.

#![warn(missing_docs)]

pub mod cache;
pub mod chat;
pub mod error;
pub mod frame;
pub mod plink;
pub mod search;
pub mod secondary;
pub mod session;
pub mod transfer;
pub mod types;
pub mod udp;
mod wire;

use bytes::{Bytes, BytesMut};

pub use error::{Error, Result};
pub use frame::Frame;

/// A message body: decoded from and encoded to the payload bytes of a frame (no header).
///
/// Decoding is zero-copy where it can be: strings and opaque tails of a message decoded with
/// [`decode_bytes`](Payload::decode_bytes) share the buffer of the payload. [`decode`](Payload::decode)
/// takes a plain slice and copies it once first.
pub trait Payload: Sized {
    /// Parse a payload held in a shared buffer (what a [`Frame`] carries). Fails on truncation,
    /// trailing bytes where the spec fixes the length, and (for messages a primary receives) on
    /// limits whose violation makes a primary close the connection.
    fn decode_bytes(payload: &Bytes) -> Result<Self>;

    /// Parse a payload given as a plain slice (copies it into a [`Bytes`] once; prefer
    /// [`decode_bytes`](Payload::decode_bytes) when the payload is already shared).
    fn decode(payload: &[u8]) -> Result<Self> {
        Self::decode_bytes(&Bytes::copy_from_slice(payload))
    }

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
