//! WPNP file transfer, written from `docs/spec/05-transfer.md` (and 03 for the file index).
//!
//! | Module | Spec | What |
//! |---|---|---|
//! | [`hash`] | 05 §6 | the file hash |
//! | [`mp3`] | 05 §7.3 | MPEG audio analysis for bitrate / sample rate / duration |
//! | [`share`] | 03 §8, §11, §12; 05 §5.1, §7 | share index: scan, hash cache, search, browse, login entries |
//! | [`upload`] | 05 §4, §5 | upload slots and queue, GET (offset and range mode) and push |
//! | [`direct`] | 05 §4 | the plain-text direct connection primitives, usable without WPN signalling |
//! | [`download`] | 05 §2, §4 | downloads with resume, direct and firewalled |
//! | [`manager`] | 05 §2 | [`TransferManager`]: ties the above to a primary session; re-attachable, with by-id control, pause/resume, rate limits and an upload hold |

pub mod direct;
pub mod download;
mod error;
pub mod event;
pub mod hash;
pub mod manager;
pub mod mp3;
pub mod names;
pub mod rate;
pub mod share;
mod stream;
pub mod upload;

pub use download::{DownloadConfig, DownloadHandle, DownloadRequest, ExistsPolicy, RangePolicy};
pub use error::{DownloadError, Error, Result};
pub use event::{Direction, DownloadEvent, TransferEvent, TransferEvents, UploadEvent};
pub use manager::{Signal, TransferConfig, TransferManager};
pub use share::{ScanDiff, ShareConfig, ShareFile, ShareIndex, ShareRoot, Snapshot};
pub use upload::{UploadConfig, UploadInfo, UploadState};
