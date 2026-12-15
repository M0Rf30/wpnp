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
//!
//! # Events
//!
//! [`TransferEvents`] is a bounded queue ([`TransferConfig::event_capacity`]). The manager never
//! waits for the consumer: progress and rate events go first when the queue fills, then
//! everything, and the next event the consumer reads is preceded by a
//! [`TransferEvent::Lagged`] with the number lost. State that must not be missed (what is
//! uploading, queued) can always be read from the manager.
//!
//! # Limits and policy
//!
//! * [`TransferConfig::max_connections`] and [`max_connections_per_ip`](TransferConfig::max_connections_per_ip)
//!   bound the incoming connections [`TransferManager::serve`] handles at once (loopback is not
//!   counted per address).
//! * [`UploadPolicy`] (in [`UploadConfig::policy`], or
//!   [`TransferManager::set_upload_policy`]) decides per request whether a shared file is served,
//!   queued, refused as busy or refused as not shared.
//! * [`DownloadConfig::queue_timeout`] ends a download that waits too long in the uploader's queue.
//!
//! # Types of other crates
//!
//! The types that appear in this crate's API are re-exported here: [`FileHash`], [`PeerId`],
//! [`RawString`], [`UserName`], [`SearchResult`], [`UploadRequest`], [`ShareFile`],
//! [`ShareIndex`].

pub mod download;
mod error;
pub mod event;
pub mod manager;
pub mod upload;

pub use download::{
    DownloadConfig, DownloadHandle, DownloadInfo, DownloadRequest, DownloadState, ExistsPolicy,
    RangePolicy,
};
pub use error::{DownloadError, Error, IoFailure, Result};
pub use event::{
    Direction, DownloadEvent, ScanSummary, TransferEvent, TransferEvents, UploadEvent,
};
pub use manager::{Signal, TransferConfig, TransferManager};
pub use upload::{Admission, UploadConfig, UploadInfo, UploadLimits, UploadPolicy, UploadState};
pub use wpnp_proto::secondary::SearchResult;
pub use wpnp_proto::transfer::UploadRequest;
pub use wpnp_proto::types::{FileHash, PeerId, RawString, UserName};
pub use wpnp_share::share::{ShareFile, ShareIndex};

/// The examples of the README, compiled as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
