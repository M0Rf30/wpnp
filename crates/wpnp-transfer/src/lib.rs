//! WPNP file transfer, written from `docs/spec/05-transfer.md`: the upload server and queue, the
//! downloader with resume, direct and firewalled (push) transfers, and the [`TransferManager`]
//! that ties them to a primary session.
//!
//! The share index, file hash, MP3 analysis, rate limiting and the plain-text data connection
//! primitives are in `wpnp-share`; this crate adds the WPN signalling on top of them.
//!
//! | Module | Spec | What |
//! |---|---|---|
//! | [`upload`] | 05 §4, §5 | upload slots and queue, GET (offset and range mode) and push |
//! | [`download`] | 05 §2, §4 | downloads with resume, direct and firewalled |
//! | [`event`] | 05 §2 | transfer events |
//! | [`manager`] | 05 §2 | [`TransferManager`]: re-attachable, with by-id control, pause/resume, rate limits and an upload hold |

pub mod download;
mod error;
pub mod event;
pub mod manager;
pub mod upload;

pub use download::{DownloadConfig, DownloadHandle, DownloadRequest, ExistsPolicy, RangePolicy};
pub use error::{DownloadError, Error, Result};
pub use event::{Direction, DownloadEvent, TransferEvent, TransferEvents, UploadEvent};
pub use manager::{Signal, TransferConfig, TransferManager};
pub use upload::{UploadConfig, UploadInfo, UploadState};

/// The examples of the README, compiled as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
