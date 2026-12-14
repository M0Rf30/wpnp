//! Events reported to the application.

use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::Stream;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use wpnp_proto::transfer::RefusalStatus;
use wpnp_proto::types::{RawString, UserName};

use crate::error::DownloadError;

/// What happened to an upload (a remote user fetching one of our files).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UploadEvent {
    /// The request was refused with this status (busy or not shared).
    Refused(RefusalStatus),
    /// The request is waiting in the queue at this 1-based position.
    Queued {
        /// Position in the queue.
        position: u32,
    },
    /// A slot is reserved; we wait for the downloader to connect (or for a push request).
    Ready,
    /// Data is about to flow.
    Started {
        /// First byte sent (always 0 in range mode).
        offset: u64,
        /// File size.
        size: u64,
    },
    /// Bytes sent so far.
    Progress {
        /// Bytes sent.
        sent: u64,
        /// File size.
        size: u64,
    },
    /// The transfer ended normally.
    Completed {
        /// Bytes sent over the connection.
        bytes: u64,
    },
    /// The transfer ended with an error.
    Failed {
        /// What went wrong.
        reason: String,
    },
    /// The request was cancelled while queued or waiting.
    Cancelled,
    /// Nobody connected within the waiting time.
    Expired,
}

/// What happened to a download.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DownloadEvent {
    /// The request was sent through the primary.
    Requested,
    /// The uploader queued us at this position.
    Queued {
        /// 1-based queue position.
        position: u32,
    },
    /// The uploader is ready; connecting to it.
    Connecting,
    /// The uploader cannot be reached; we asked it to connect to us.
    WaitingForPush,
    /// Data is about to flow.
    Started {
        /// Offset the data starts at.
        offset: u64,
        /// Expected file size.
        total: u64,
    },
    /// Bytes on disk so far.
    Progress {
        /// Bytes on disk (including a resumed part).
        received: u64,
        /// Expected file size.
        total: u64,
    },
    /// The file is complete, verified and in place.
    Completed {
        /// Final path.
        path: PathBuf,
    },
    /// The download ended without a complete file.
    Failed(DownloadError),
}

/// The direction of a transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// We receive.
    Download,
    /// We send.
    Upload,
}

/// Result of a share rescan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScanSummary {
    /// New files.
    pub added: usize,
    /// Replaced files.
    pub changed: usize,
    /// Files no longer shared.
    pub removed: usize,
    /// Files skipped.
    pub skipped: usize,
    /// Hashes taken from the cache.
    pub cache_hits: usize,
    /// Files shared now.
    pub total: usize,
}

/// An event of the transfer manager.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferEvent {
    /// An upload changed state.
    Upload {
        /// Upload id (unique per manager).
        id: u64,
        /// The remote user.
        user: UserName,
        /// The shared path.
        path: RawString,
        /// What happened.
        event: UploadEvent,
    },
    /// A download changed state.
    Download {
        /// Download id (unique per manager).
        id: u64,
        /// The uploader.
        user: UserName,
        /// The path.
        path: RawString,
        /// What happened.
        event: DownloadEvent,
    },
    /// A share rescan finished.
    Scan(ScanSummary),
    /// The speed of a transfer, about once a second while it moves data (and once with 0 when it
    /// stops).
    Rate {
        /// Which kind of transfer `id` belongs to.
        direction: Direction,
        /// Transfer id.
        id: u64,
        /// Bytes per second over the last interval.
        bytes_per_sec: u64,
    },
}

/// Receiving end of the manager's events. A `Stream`.
#[derive(Debug)]
pub struct TransferEvents {
    rx: UnboundedReceiver<TransferEvent>,
}

impl TransferEvents {
    /// The next event; `None` once the manager and all its tasks are gone.
    pub async fn recv(&mut self) -> Option<TransferEvent> {
        self.rx.recv().await
    }

    /// An event that is already waiting.
    pub fn try_recv(&mut self) -> Option<TransferEvent> {
        self.rx.try_recv().ok()
    }
}

impl Stream for TransferEvents {
    type Item = TransferEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<TransferEvent>> {
        self.rx.poll_recv(cx)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct EventSink(UnboundedSender<TransferEvent>);

impl EventSink {
    pub(crate) fn channel() -> (Self, TransferEvents) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        (Self(tx), TransferEvents { rx })
    }

    pub(crate) fn emit(&self, ev: TransferEvent) {
        let _ = self.0.send(ev);
    }

    pub(crate) fn upload(&self, id: u64, user: &UserName, path: &RawString, event: UploadEvent) {
        self.emit(TransferEvent::Upload {
            id,
            user: user.clone(),
            path: path.clone(),
            event,
        });
    }

    pub(crate) fn download(
        &self,
        id: u64,
        user: &UserName,
        path: &RawString,
        event: DownloadEvent,
    ) {
        self.emit(TransferEvent::Download {
            id,
            user: user.clone(),
            path: path.clone(),
            event,
        });
    }
}
