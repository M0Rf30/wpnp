//! Neutral file-sharing building blocks for WinMX-compatible clients: the share index, the
//! file hash, MP3 analysis, protocol file names, rate limiting and the plain-text direct data
//! connection (`GET`/`SEND`).
//!
//! Nothing here depends on the WPN network layer, so the same code serves `wpnp-transfer` (WPN
//! signalling) and `opennap` (OpenNap signalling). Written from `docs/spec/05-transfer.md` and
//! `docs/spec/03-secondary.md` (the file index).
//!
//! | Module | Spec | What |
//! |---|---|---|
//! | [`share`] | 03 §8, §11, §12; 05 §5.1, §7 | share index: scan, hash cache, search, browse, login entries |
//! | [`hash`] | 05 §6 | the file hash |
//! | [`mp3`] | 05 §7.3 | MPEG audio analysis for bitrate / sample rate / duration |
//! | [`names`] | 03 §1 | Windows-1252 text, file-name hygiene, part-file paths |
//! | [`rate`] | 05 §4 | upload/download rate limits |
//! | [`direct`] | 05 §4 | the direct connection primitives, usable without WPN signalling |
//! | [`serve`], [`stream`] | 05 §4, §5 | sending file data (offset and range mode) and reading request lines |

pub mod direct;
mod error;
pub mod hash;
pub mod mp3;
pub mod names;
pub mod rate;
pub mod serve;
pub mod share;
pub mod stream;

pub use error::{Error, Result};

/// The `wpnp-proto` types that appear in this crate's signatures, so that a caller does not have
/// to depend on `wpnp-proto` itself to name them.
pub use wpnp_proto::search::MediaCode;
pub use wpnp_proto::secondary::{IndexAddFile, KeywordSearch};
pub use wpnp_proto::types::{FileHash, MediaInfo, RawString, SharedFile};

/// The examples of the README, compiled as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
