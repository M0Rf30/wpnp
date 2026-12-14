//! Events reported to the application.

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use futures_util::Stream;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{Receiver, Sender};
use wpnp_proto::transfer::RefusalStatus;
use wpnp_proto::types::{RawString, UserName};

use crate::error::DownloadError;

/// What happened to an upload (a remote user fetching one of our files).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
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
#[non_exhaustive]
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
#[non_exhaustive]
pub enum Direction {
    /// We receive.
    Download,
    /// We send.
    Upload,
}

/// Result of a share rescan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScanSummary {
    /// New files.
    pub added: usize,
    /// Replaced files.
    pub changed: usize,
    /// Files no longer shared.
    pub removed: usize,
    /// Files skipped (see [`ScanDiff::skipped`](wpnp_share::share::ScanDiff::skipped) for why).
    pub skipped: usize,
    /// Folders that could not be read; what was shared below them stays shared.
    pub failed_dirs: usize,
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
    /// The consumer was too slow and events were dropped (see [`TransferEvents`]). The state of
    /// the transfers can be read with [`TransferManager::uploads`](crate::TransferManager::uploads).
    Lagged {
        /// Number of events that were dropped.
        missed: u64,
    },
}

/// Receiving end of the manager's events. A `Stream`.
///
/// The queue is bounded ([`TransferConfig::event_capacity`](crate::TransferConfig::event_capacity),
/// 1024 by default) and the manager never waits for the consumer. When the queue is three
/// quarters full only lifecycle events are queued: [`Progress`](DownloadEvent::Progress),
/// [`Rate`](TransferEvent::Rate) and upload progress are dropped. When it is full everything new
/// is dropped. The next event that is received after a drop is preceded by one
/// [`TransferEvent::Lagged`] that counts what was lost.
#[derive(Debug)]
pub struct TransferEvents {
    rx: Receiver<TransferEvent>,
    dropped: Arc<AtomicU64>,
    held: Option<TransferEvent>,
}

impl TransferEvents {
    /// The next event; `None` once the manager and all its tasks are gone.
    pub async fn recv(&mut self) -> Option<TransferEvent> {
        if let Some(ev) = self.held.take() {
            return Some(ev);
        }
        let ev = self.rx.recv().await?;
        Some(self.lagged_before(ev))
    }

    /// An event that is already waiting.
    pub fn try_recv(&mut self) -> Option<TransferEvent> {
        if let Some(ev) = self.held.take() {
            return Some(ev);
        }
        let ev = self.rx.try_recv().ok()?;
        Some(self.lagged_before(ev))
    }

    fn lagged_before(&mut self, ev: TransferEvent) -> TransferEvent {
        match self.dropped.swap(0, Ordering::Relaxed) {
            0 => ev,
            missed => {
                self.held = Some(ev);
                TransferEvent::Lagged { missed }
            }
        }
    }
}

impl Stream for TransferEvents {
    type Item = TransferEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<TransferEvent>> {
        if let Some(ev) = self.held.take() {
            return Poll::Ready(Some(ev));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(ev)) => Poll::Ready(Some(self.lagged_before(ev))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct EventSink {
    tx: Sender<TransferEvent>,
    dropped: Arc<AtomicU64>,
    /// Free slots below which progress-type events are dropped.
    reserve: usize,
}

impl TransferEvent {
    /// Events that a later one supersedes: they are the first to go when the queue fills.
    fn is_progress(&self) -> bool {
        matches!(
            self,
            Self::Rate { .. }
                | Self::Upload {
                    event: UploadEvent::Progress { .. },
                    ..
                }
                | Self::Download {
                    event: DownloadEvent::Progress { .. },
                    ..
                }
        )
    }
}

impl EventSink {
    pub(crate) fn channel(capacity: usize) -> (Self, TransferEvents) {
        let capacity = capacity.max(4);
        let (tx, rx) = tokio::sync::mpsc::channel(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        (
            Self {
                tx,
                dropped: Arc::clone(&dropped),
                reserve: capacity / 4,
            },
            TransferEvents {
                rx,
                dropped,
                held: None,
            },
        )
    }

    pub(crate) fn emit(&self, ev: TransferEvent) {
        let room = self.tx.capacity();
        if room == 0 || (room <= self.reserve && ev.is_progress()) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        match self.tx.try_send(ev) {
            // Closed: the consumer is gone, nobody to tell.
            Ok(()) | Err(TrySendError::Closed(_)) => {}
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn rate(id: u64) -> TransferEvent {
        TransferEvent::Rate {
            direction: Direction::Download,
            id,
            bytes_per_sec: 1,
        }
    }

    fn scan() -> TransferEvent {
        TransferEvent::Scan(ScanSummary::default())
    }

    #[test]
    fn a_full_queue_drops_progress_first_and_reports_the_loss_once() {
        let (sink, mut events) = EventSink::channel(4);
        // Four slots, one of them kept for lifecycle events: three rates fit.
        for id in 0..10 {
            sink.emit(rate(id));
        }
        sink.emit(scan());
        // Now the queue is full: even a lifecycle event is lost.
        sink.emit(scan());

        assert_eq!(events.try_recv(), Some(TransferEvent::Lagged { missed: 8 }));
        assert_eq!(events.try_recv(), Some(rate(0)));
        assert_eq!(events.try_recv(), Some(rate(1)));
        assert_eq!(events.try_recv(), Some(rate(2)));
        assert_eq!(events.try_recv(), Some(scan()));
        assert_eq!(events.try_recv(), None);

        // The count starts again after it was reported.
        sink.emit(rate(11));
        assert_eq!(events.try_recv(), Some(rate(11)));
    }

    #[test]
    fn a_consumer_that_keeps_up_never_sees_lagged() {
        let (sink, mut events) = EventSink::channel(4);
        for id in 0..100 {
            sink.emit(rate(id));
            assert_eq!(events.try_recv(), Some(rate(id)));
        }
    }
}
