//! Obfuscation primitives of the WinMX Peer Network Protocol (`docs/spec/01-crypto.md`).
//!
//! Everything here is pure: no I/O, no clock and no randomness source. Functions that need
//! random bytes take them as arguments, so test vectors reproduce exactly.
//!
//! The crate is `#![no_std]` (it needs `alloc` for [`udp_encode`] only) and has no dependencies.
//! These are obfuscation routines of a legacy protocol, **not** cryptography: they protect
//! nothing against an eavesdropper.
//!
//! | Item | Spec section |
//! |---|---|
//! | [`KeyBlock`], [`HandshakePair`] | §3, §4 |
//! | [`StreamCipher`], [`SessionKeys`] | §4.2, §5 |
//! | [`ChainDecoder`], [`ChainEncoder`] | §7 |
//! | [`udp_encode`], [`udp_decode_in_place`] | §8 |
//! | [`udp_token_generate`], [`udp_token_valid`] | §9 |

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod block;
mod chain;
mod stream;
mod tables;
mod udp;

pub use block::{CACHE_ANSWER_ID, HandshakePair, KeyBlock, block_id};
pub use chain::{ChainDecoder, ChainEncoder};
pub use stream::{SessionKeys, StreamCipher};
pub use udp::{
    MAX_UDP_RECV_DATAGRAM, MAX_UDP_SEND_PAYLOAD, udp_decode_in_place, udp_encode,
    udp_encode_in_place, udp_token_generate, udp_token_valid,
};

/// Result alias using [`Error`].
pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Errors of the UDP datagram cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// An encoded datagram needs at least one payload byte after the 4-byte prefix.
    DatagramTooShort(usize),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DatagramTooShort(n) => write!(
                f,
                "datagram of {n} bytes is too short: need a 4-byte prefix and at least 1 payload byte"
            ),
        }
    }
}

impl core::error::Error for Error {}

/// The examples of the README, compiled as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
