//! Search result streams (07 §4).

use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::Stream;
use tokio::sync::mpsc::Receiver;

use crate::proto::SearchHit;

/// The results of one search, as a `Stream` of [`SearchHit`]s.
///
/// Results carry no search ID in this protocol, so the session runs one search at a time and
/// queues the rest. The stream ends when the server sends `202`, when the search timeout passes
/// or when the session ends. The queue behind it is bounded
/// ([`NapClientConfig::search_buffer`](super::NapClientConfig)): results that arrive while the consumer
/// lags that far behind are dropped. Dropping it discards the remaining results; the server's `202` is
/// still awaited before the next queued search starts.
#[derive(Debug)]
pub struct NapSearchStream {
    rx: Receiver<SearchHit>,
}

impl NapSearchStream {
    pub(crate) fn new(rx: Receiver<SearchHit>) -> Self {
        Self { rx }
    }

    /// The next result; `None` once the search ended.
    pub async fn recv(&mut self) -> Option<SearchHit> {
        self.rx.recv().await
    }

    /// Wait for the end of the search and return every result.
    pub async fn collect_all(mut self) -> Vec<SearchHit> {
        let mut v = Vec::new();
        while let Some(h) = self.rx.recv().await {
            v.push(h);
        }
        v
    }
}

impl Stream for NapSearchStream {
    type Item = SearchHit;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<SearchHit>> {
        self.rx.poll_recv(cx)
    }
}
