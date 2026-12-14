//! Per-link priority output queue (04-primary §5.5 step 9).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::time::Instant;
use wpnp_proto::plink::{IDENTITY_LEN, PFrame};

/// Number of priority classes; index 0 is served first.
pub(crate) const CLASSES: usize = 32;
/// Most frames waiting per link; further frames are dropped (the mesh is lossy by design).
const MAX_WAITING: usize = 4096;

#[derive(Default)]
struct Inner {
    classes: [VecDeque<PFrame>; CLASSES],
    waiting: usize,
    closed: bool,
}

/// Output queue of one link, shared between the core (producer) and the writer task.
pub(crate) struct LinkQueue {
    inner: Mutex<Inner>,
    notify: Notify,
    closed: watch::Sender<bool>,
    /// Origin of `written`.
    base: Instant,
    /// Nanoseconds after `base` of the last completed write to the socket; 0 = none yet.
    written: AtomicU64,
}

impl LinkQueue {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner::default()),
            notify: Notify::new(),
            closed: watch::channel(false).0,
            base: Instant::now(),
            written: AtomicU64::new(0),
        })
    }

    /// The writer task finished writing a frame to the socket: link activity (04-primary §5.2).
    pub(crate) fn mark_written(&self) {
        let ns = u64::try_from(self.base.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.written.store(ns.max(1), Ordering::Relaxed);
    }

    /// When the writer task last completed a write.
    pub(crate) fn last_written(&self) -> Option<Instant> {
        match self.written.load(Ordering::Relaxed) {
            0 => None,
            ns => Some(self.base + Duration::from_nanos(ns)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue `frame` in class `index`; `false` when the queue is closed or full.
    pub(crate) fn push(&self, index: usize, frame: PFrame) -> bool {
        {
            let mut g = self.lock();
            if g.closed || g.waiting >= MAX_WAITING {
                return false;
            }
            g.classes[index.min(CLASSES - 1)].push_back(frame);
            g.waiting += 1;
        }
        self.notify.notify_one();
        true
    }

    /// Remove a waiting frame whose header starts with `identity` (04-primary §5.5 step 2).
    pub(crate) fn remove_waiting(&self, identity: &[u8; IDENTITY_LEN]) -> bool {
        let mut g = self.lock();
        for class in &mut g.classes {
            if let Some(pos) = class.iter().position(|f| f.header.identity() == *identity) {
                class.remove(pos);
                g.waiting -= 1;
                return true;
            }
        }
        false
    }

    /// Next frame in priority order; `None` once the queue is closed.
    pub(crate) async fn pop(&self) -> Option<PFrame> {
        loop {
            let notified = self.notify.notified();
            {
                let mut g = self.lock();
                if g.closed {
                    return None;
                }
                for class in &mut g.classes {
                    if let Some(f) = class.pop_front() {
                        g.waiting -= 1;
                        return Some(f);
                    }
                }
            }
            notified.await;
        }
    }

    /// Close the queue: the writer stops, the reader is told to stop, waiting frames are dropped.
    pub(crate) fn close(&self) {
        {
            let mut g = self.lock();
            g.closed = true;
            g.waiting = 0;
            for class in &mut g.classes {
                class.clear();
            }
        }
        self.closed.send_replace(true);
        self.notify.notify_one();
    }

    /// Resolves when the queue is closed.
    pub(crate) async fn closed(&self) {
        let mut rx = self.closed.subscribe();
        let _ = rx.wait_for(|c| *c).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use wpnp_proto::plink::PHeader;

    fn frame(seq: u32) -> PFrame {
        PFrame::new(
            PHeader {
                origin: Ipv4Addr::LOCALHOST,
                udp_port: 1,
                tcp_port: 2,
                sequence: seq,
                hop: 0,
                spare_primary: 0,
                spare_secondary: 0,
            },
            &b"N"[..],
        )
    }

    #[tokio::test]
    async fn priority_order_and_removal() {
        let q = LinkQueue::new();
        assert!(q.push(5, frame(1)));
        assert!(q.push(1, frame(2)));
        assert!(q.push(5, frame(3)));
        assert!(q.remove_waiting(&frame(3).header.identity()));
        assert!(!q.remove_waiting(&frame(3).header.identity()));
        assert_eq!(q.pop().await.map(|f| f.header.sequence), Some(2));
        assert_eq!(q.pop().await.map(|f| f.header.sequence), Some(1));
        q.close();
        assert!(q.pop().await.is_none());
        assert!(!q.push(1, frame(9)));
        q.closed().await;
    }
}
