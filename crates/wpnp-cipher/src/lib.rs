//! Obfuscation primitives of the WinMX Peer Network Protocol (`docs/spec/01-crypto.md`).
//!
//! Everything here is pure: no I/O, no clock and no randomness source. Functions that need
//! random bytes take them as arguments, so test vectors reproduce exactly.
//!
//! | Module | Spec section |
//! |---|---|
//! | [`KeyBlock`], [`HandshakePair`] | §3, §4 |
//! | [`StreamCipher`], [`SessionKeys`] | §4.2, §5 |
//! | [`ChainDecoder`], [`ChainEncoder`] | §7 |
//! | [`udp_encode`], [`udp_decode_in_place`] | §8 |
//! | [`udp_token_generate`], [`udp_token_valid`] | §9 |

mod block;
mod chain;
mod stream;
mod tables;
mod udp;

pub use block::{CACHE_ANSWER_ID, HandshakePair, KeyBlock};
pub use chain::{ChainDecoder, ChainEncoder};
pub use stream::{SessionKeys, StreamCipher};
pub use udp::{
    udp_decode_in_place, udp_encode, udp_encode_in_place, udp_token_generate, udp_token_valid,
};

/// Errors of the UDP datagram cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// An encoded datagram needs at least one payload byte after the 4-byte prefix.
    #[error("datagram of {0} bytes is too short: need a 4-byte prefix and at least 1 payload byte")]
    DatagramTooShort(usize),
}

/// The examples of the README, compiled as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
