//! Browse streams: a user's file list as it arrives (03-secondary §9).

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::Stream;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::{Instant, Sleep};
use wpnp_proto::frame::Frame;
use wpnp_proto::types::SharedFile;

use super::actor::BrowseMsg;
use super::client::Shared;
use crate::error::Error;

/// The files of one browse, as a `Stream` of `Result<SharedFile>`.
///
/// Entries are yielded as the primary sends them, so a list of any size can be shown, paged or
/// stored without holding it whole. The stream ends after the last entry (`0x1BC6`/`0x1BD0`).
/// A failure arrives as one final `Err` item, then the stream ends:
/// [`Error::Timeout`] when the overall browse deadline passes, [`Error::TooLarge`] past
/// `max_browse_entries`, [`Error::AlreadyBrowsing`] when that user is being browsed already and
/// [`Error::SessionClosed`] when the session ends. Dropping the stream early cancels the browse
/// and tells the primary to stop sending (`0x1B5A`).
#[derive(Debug)]
pub struct BrowseStream {
    rx: UnboundedReceiver<BrowseMsg>,
    deadline: Pin<Box<Sleep>>,
    shared: Arc<Shared>,
    key: Vec<u8>,
    end: Frame,
    count: usize,
    max: usize,
    /// The actor no longer routes entries to this stream.
    finished: bool,
}

impl BrowseStream {
    pub(crate) fn new(
        rx: UnboundedReceiver<BrowseMsg>,
        timeout: Duration,
        max: usize,
        key: Vec<u8>,
        end: Frame,
        shared: Arc<Shared>,
    ) -> Self {
        Self {
            rx,
            deadline: Box::pin(tokio::time::sleep_until(Instant::now() + timeout)),
            shared,
            key,
            end,
            count: 0,
            max,
            finished: false,
        }
    }

    /// Entries yielded so far.
    #[must_use]
    pub fn received(&self) -> usize {
        self.count
    }

    /// Give up: forget the browse and tell the primary to stop.
    fn abort(&mut self) {
        if !self.finished {
            self.finished = true;
            self.shared.abort_browse(&self.key, self.end.clone());
        }
    }

    /// The next entry; `None` at the end. A convenience over the `Stream` impl.
    pub async fn recv(&mut self) -> Option<Result<SharedFile, Error>> {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }

    /// Everything that is left, or the error that ended the browse.
    pub async fn collect_all(mut self) -> Result<Vec<SharedFile>, Error> {
        let mut files = Vec::new();
        while let Some(f) = self.recv().await {
            files.push(f?);
        }
        Ok(files)
    }
}

impl Stream for BrowseStream {
    type Item = Result<SharedFile, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        if this.finished {
            return Poll::Ready(None);
        }
        match this.rx.poll_recv(cx) {
            Poll::Ready(None) => {
                this.finished = true;
                return Poll::Ready(Some(Err(Error::SessionClosed)));
            }
            Poll::Ready(Some(BrowseMsg::Entry(f))) => {
                if this.count >= this.max {
                    let len = this.count + 1;
                    this.abort();
                    return Poll::Ready(Some(Err(Error::TooLarge { len, max: this.max })));
                }
                this.count += 1;
                return Poll::Ready(Some(Ok(*f)));
            }
            Poll::Ready(Some(BrowseMsg::Done)) => {
                this.finished = true;
                return Poll::Ready(None);
            }
            Poll::Ready(Some(BrowseMsg::Busy)) => {
                this.finished = true;
                return Poll::Ready(Some(Err(Error::AlreadyBrowsing)));
            }
            Poll::Pending => {}
        }
        if this.deadline.as_mut().poll(cx).is_ready() {
            this.abort();
            return Poll::Ready(Some(Err(Error::Timeout("browse"))));
        }
        Poll::Pending
    }
}

impl Drop for BrowseStream {
    fn drop(&mut self) {
        self.abort();
    }
}
