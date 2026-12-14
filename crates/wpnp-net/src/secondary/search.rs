//! Search streams and the client-side search limits (03-secondary §8).

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::Stream;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc::Receiver;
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
#[non_exhaustive]
pub struct SearchOptions {
    /// Drop results of users with a lower line type; [`LineType::Unknown`] = no restriction.
    pub min_line_type: LineType,
    /// Media selection of keyword searches; ignored for hash searches.
    pub media: MediaCode,
    /// The primary sends no end-of-search message, so a search ends this long after it started
    /// (the original client waits 15–20 s).
    pub timeout: Duration,
}

impl SearchOptions {
    /// The defaults: no line-type restriction, any media, 20 s.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop results of users with a lower line type.
    #[must_use]
    pub fn min_line_type(mut self, line_type: LineType) -> Self {
        self.min_line_type = line_type;
        self
    }

    /// Media selection of a keyword search.
    #[must_use]
    pub fn media(mut self, media: MediaCode) -> Self {
        self.media = media;
        self
    }

    /// How long the search runs.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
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

/// Why a [`SecondarySearchStream`] ended, see [`SecondarySearchStream::end`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SearchEnd {
    /// The search timeout passed: the primary has no end-of-search message, so this is how every
    /// search that runs to completion ends.
    Timeout,
    /// The session ended (or its task stopped) before the timeout.
    SessionEnded,
    /// A newer search took this one's place: only a few searches run at once
    /// ([`max_active_searches`](super::SecondaryConfig::max_active_searches)) and starting one
    /// more halts the oldest.
    Displaced,
}

/// The results of one search, as a `Stream` of [`SearchResult`]s.
///
/// The stream ends when the search timeout passes, after [`halt`](Self::halt), or when the
/// session ends. Dropping it halts the search: the primary is told with `0x1775` and later
/// results for the ID are ignored. Duplicates across primaries can occur (03-secondary §8.5).
#[derive(Debug)]
pub struct SecondarySearchStream {
    id: u32,
    rx: Receiver<SearchResult>,
    dropped: Arc<AtomicU64>,
    deadline: Pin<Box<Sleep>>,
    shared: Arc<Shared>,
    done: bool,
    end: Option<SearchEnd>,
    received: usize,
}

impl SecondarySearchStream {
    pub(crate) fn new(
        id: u32,
        rx: Receiver<SearchResult>,
        dropped: Arc<AtomicU64>,
        timeout: Duration,
        shared: Arc<Shared>,
    ) -> Self {
        Self {
            id,
            rx,
            dropped,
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

    /// Results dropped so far because the stream was not read fast enough
    /// ([`result_queue`](super::SecondaryConfig::result_queue) results wait at most).
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Acquire)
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
            self.shared.take_displaced(self.id);
            self.shared.finish_search(self.id);
        }
    }
}

impl Stream for SecondarySearchStream {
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
                this.end = Some(if this.shared.take_displaced(this.id) {
                    SearchEnd::Displaced
                } else {
                    SearchEnd::SessionEnded
                });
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

impl Drop for SecondarySearchStream {
    fn drop(&mut self) {
        self.finish();
    }
}
