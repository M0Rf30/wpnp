//! Search streams and the client-side search limits (03-secondary §8).

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::Stream;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::{Instant, Sleep};
use wpnp_proto::frame::Frame;
use wpnp_proto::search::MediaCode;
use wpnp_proto::secondary::SearchResult;
use wpnp_proto::types::LineType;

use super::client::Shared;
use crate::error::{Error, Result};

/// The window of the search rate limit.
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Filters and timing of one search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchOptions {
    /// Drop results of users with a lower line type; [`LineType::Unknown`] = no restriction.
    pub min_line_type: LineType,
    /// Media selection of keyword searches; ignored for hash searches.
    pub media: MediaCode,
    /// The primary sends no end-of-search message, so a search ends this long after it started
    /// (the original client waits 15–20 s).
    pub timeout: Duration,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            min_line_type: LineType::Unknown,
            media: MediaCode::default(),
            timeout: Duration::from_secs(20),
        }
    }
}

/// The primary-side limits a client keeps below (03-secondary §8.1).
#[derive(Clone, Copy, Debug)]
pub(crate) struct SearchLimits {
    pub per_minute: usize,
    pub identical_per_minute: usize,
    pub active: usize,
}

/// Counts recent and running searches for the limits of the configuration.
#[derive(Debug, Default)]
pub(crate) struct SearchLimiter {
    /// Start time and identity (message ID plus payload after the search ID) of recent searches.
    recent: VecDeque<(Instant, u16, Bytes)>,
    /// IDs of running searches, oldest first.
    active: VecDeque<u32>,
}

impl SearchLimiter {
    /// Admit the search `id` whose frame is `frame`, or say why not. When the table of running
    /// searches is full, the oldest one is displaced and its ID returned: the caller must halt
    /// it (the primary tracks only a few searches per connection and a further one would wipe
    /// its table).
    pub(crate) fn start(
        &mut self,
        id: u32,
        frame: &Frame,
        limits: SearchLimits,
    ) -> Result<Option<u32>> {
        let now = Instant::now();
        while self
            .recent
            .front()
            .is_some_and(|(t, ..)| now.duration_since(*t) >= RATE_WINDOW)
        {
            self.recent.pop_front();
        }
        let retry_after = |t: Instant| (t + RATE_WINDOW).saturating_duration_since(now);
        if self.recent.len() >= limits.per_minute {
            let oldest = self.recent.front().map_or(now, |e| e.0);
            return Err(Error::RateLimited {
                retry_in: retry_after(oldest),
            });
        }
        let identity = frame.payload.get(4..).unwrap_or_default();
        let mut same = self
            .recent
            .iter()
            .filter(|(_, fid, rest)| *fid == frame.id && rest[..] == *identity);
        if same.clone().count() >= limits.identical_per_minute {
            let oldest = same.next().map_or(now, |e| e.0);
            return Err(Error::RepeatedSearch {
                retry_in: retry_after(oldest),
            });
        }
        self.recent.push_back((
            now,
            frame.id,
            frame.payload.slice(4.min(frame.payload.len())..),
        ));
        let displaced = if self.active.len() >= limits.active.max(1) {
            self.active.pop_front()
        } else {
            None
        };
        self.active.push_back(id);
        Ok(displaced)
    }

    /// Forget a running search (finished, halted or displaced).
    pub(crate) fn finish(&mut self, id: u32) {
        self.active.retain(|&a| a != id);
    }
}

/// Why a [`SearchStream`] ended, see [`SearchStream::end`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchEnd {
    /// The search timeout passed: the primary has no end-of-search message, so this is how every
    /// search that runs to completion ends.
    Timeout,
    /// The session ended (or its task stopped) before the timeout.
    SessionEnded,
}

/// The results of one search, as a `Stream` of [`SearchResult`]s.
///
/// The stream ends when the search timeout passes, after [`halt`](Self::halt), or when the
/// session ends. Dropping it halts the search: the primary is told with `0x1775` and later
/// results for the ID are ignored. Duplicates across primaries can occur (03-secondary §8.5).
#[derive(Debug)]
pub struct SearchStream {
    id: u32,
    rx: UnboundedReceiver<SearchResult>,
    deadline: Pin<Box<Sleep>>,
    shared: Arc<Shared>,
    done: bool,
    end: Option<SearchEnd>,
    received: usize,
}

impl SearchStream {
    pub(crate) fn new(
        id: u32,
        rx: UnboundedReceiver<SearchResult>,
        timeout: Duration,
        shared: Arc<Shared>,
    ) -> Self {
        Self {
            id,
            rx,
            deadline: Box::pin(tokio::time::sleep(timeout)),
            shared,
            done: false,
            end: None,
            received: 0,
        }
    }

    /// Why the stream ended; `None` while it is running. Once the stream has yielded `None`
    /// this is always `Some`, so a consumer can tell a finished search from a lost session.
    #[must_use]
    pub fn end(&self) -> Option<SearchEnd> {
        self.end
    }

    /// Results yielded so far.
    #[must_use]
    pub fn received(&self) -> usize {
        self.received
    }

    /// The search ID sent to the primary.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Stop the search now (`0x1775`); results still on the way are discarded.
    pub fn halt(mut self) {
        self.finish();
    }

    fn finish(&mut self) {
        if !self.done {
            self.done = true;
            self.shared.finish_search(self.id);
        }
    }
}

impl Stream for SearchStream {
    type Item = SearchResult;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<SearchResult>> {
        let this = &mut *self;
        if this.done {
            return Poll::Ready(None);
        }
        match this.rx.poll_recv(cx) {
            Poll::Ready(Some(r)) => {
                this.received += 1;
                return Poll::Ready(Some(r));
            }
            Poll::Ready(None) => {
                this.end = Some(SearchEnd::SessionEnded);
                this.finish();
                return Poll::Ready(None);
            }
            Poll::Pending => {}
        }
        if this.deadline.as_mut().poll(cx).is_ready() {
            this.end = Some(SearchEnd::Timeout);
            this.finish();
            return Poll::Ready(None);
        }
        Poll::Pending
    }
}

impl Drop for SearchStream {
    fn drop(&mut self) {
        self.finish();
    }
}
