//! Transfer pacing and metering: a global limit per direction ([`Throttle`]), an optional limit
//! per transfer, and the byte counter the speed events are computed from ([`Flow`]). The
//! `wpnp-transfer`'s `TransferManager` uses them for WPN transfers; other front ends that
//! move file data themselves (the OpenNap client) use the same pieces.
//!
//! Pacing is done with a "next free instant" per limiter: a chunk of `n` bytes reserves
//! `n / rate` seconds after the previous chunk, and the transfer sleeps until its reservation
//! starts. A limiter that sat idle does not bank credit, so a limit holds for any window longer
//! than one chunk. Reads and writes are sized by [`Flow::chunk`] so that one chunk never reserves
//! more than about a tenth of a second.

#![allow(clippy::cast_precision_loss, clippy::cast_sign_loss)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, sleep_until};

/// Smallest chunk a limit shrinks the I/O size to.
const MIN_CHUNK: u64 = 512;
/// Speeds are sampled at most this often.
const SAMPLE_EVERY: Duration = Duration::from_secs(1);

/// One bandwidth limit, shareable between transfers. A rate of 0 means unlimited.
#[derive(Debug, Default)]
pub struct Throttle {
    rate: AtomicU64,
    next: Mutex<Option<Instant>>,
}

impl Throttle {
    /// A limit of `rate` bytes per second; `None` is no limit.
    #[must_use]
    pub fn new(rate: Option<u64>) -> Self {
        let l = Self::default();
        l.set(rate);
        l
    }

    /// Change the rate in bytes per second; `None` or 0 removes the limit.
    pub fn set(&self, rate: Option<u64>) {
        self.rate.store(rate.unwrap_or(0), Ordering::Relaxed);
        *self.next.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// The rate in bytes per second, `None` when unlimited.
    #[must_use]
    pub fn rate(&self) -> Option<u64> {
        match self.rate.load(Ordering::Relaxed) {
            0 => None,
            r => Some(r),
        }
    }

    /// Reserve `n` bytes; the instant the caller has to wait for, if any.
    fn reserve(&self, n: u64) -> Option<Instant> {
        let rate = self.rate()?;
        let now = Instant::now();
        let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
        let start = next.map_or(now, |t| t.max(now));
        *next = Some(start + Duration::from_secs_f64(n as f64 / rate as f64));
        (start > now).then_some(start)
    }
}

/// Speed bookkeeping of one transfer.
#[derive(Debug)]
struct Sample {
    at: Instant,
    bytes: u64,
    last_rate: u64,
}

/// The pacing and counting state of one running (or paused) transfer.
#[derive(Debug)]
pub struct Flow {
    own: Throttle,
    global: Arc<Throttle>,
    bytes: AtomicU64,
    sample: Mutex<Sample>,
}

impl Flow {
    /// A flow nothing limits.
    #[must_use]
    pub fn unlimited() -> Self {
        Self::new(Arc::new(Throttle::default()))
    }

    /// A flow held to `global` (shared with the other flows of its direction) and to its own
    /// limit, set with [`set_rate`](Self::set_rate).
    #[must_use]
    pub fn new(global: Arc<Throttle>) -> Self {
        Self {
            own: Throttle::default(),
            global,
            bytes: AtomicU64::new(0),
            sample: Mutex::new(Sample {
                at: Instant::now(),
                bytes: 0,
                last_rate: 0,
            }),
        }
    }

    /// The I/O size to use for the next read or write, at most `max`: small enough that one
    /// chunk fits the tightest limit in a tenth of a second.
    #[must_use]
    pub fn chunk(&self, max: usize) -> usize {
        let tight = [self.own.rate(), self.global.rate()]
            .into_iter()
            .flatten()
            .min();
        match tight {
            Some(rate) => ((rate / 10).max(MIN_CHUNK) as usize).min(max),
            None => max,
        }
    }

    /// Account `n` bytes that moved and wait as long as the limits ask.
    pub async fn pass(&self, n: usize) {
        let n = n as u64;
        self.bytes.fetch_add(n, Ordering::Relaxed);
        let wait = [self.own.reserve(n), self.global.reserve(n)]
            .into_iter()
            .flatten()
            .max();
        if let Some(t) = wait {
            sleep_until(t).await;
        }
    }

    /// Change this transfer's own limit; `None` removes it.
    /// Limit transfer `id` alone to `rate` bytes per second (`None`: only the global limit).
    pub fn set_rate(&self, rate: Option<u64>) {
        self.own.set(rate);
    }

    /// This transfer's own limit.
    #[must_use]
    pub fn rate(&self) -> Option<u64> {
        self.own.rate()
    }

    /// Bytes counted so far.
    #[must_use]
    /// Bytes counted so far for transfer `id`.
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// The speed over the time since the last sample, once at least a second has passed; `None`
    /// when it is too early or when there is nothing new to say (idle again after a zero).
    fn sample(&self, now: Instant) -> Option<u64> {
        let bytes = self.bytes();
        let mut s = self.sample.lock().unwrap_or_else(PoisonError::into_inner);
        let dt = now.saturating_duration_since(s.at);
        if dt < SAMPLE_EVERY {
            return None;
        }
        let rate = ((bytes - s.bytes) as f64 / dt.as_secs_f64()) as u64;
        s.at = now;
        s.bytes = bytes;
        if rate == 0 && s.last_rate == 0 {
            return None;
        }
        s.last_rate = rate;
        Some(rate)
    }
}

/// The flows of one direction: the global limit and the per-transfer state by transfer id.
#[derive(Debug)]
pub struct Flows {
    global: Arc<Throttle>,
    by_id: Mutex<HashMap<u64, Arc<Flow>>>,
}

impl Default for Flows {
    fn default() -> Self {
        Self::new()
    }
}

impl Flows {
    /// No limits, no transfers.
    #[must_use]
    pub fn new() -> Self {
        Self {
            global: Arc::new(Throttle::default()),
            by_id: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Arc<Flow>>> {
        self.by_id.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Limit all transfers of this direction together to `rate` bytes per second (`None`: no limit).
    pub fn set_global(&self, rate: Option<u64>) {
        self.global.set(rate);
    }

    /// The global limit in bytes per second.
    pub fn global(&self) -> Option<u64> {
        self.global.rate()
    }

    /// The flow of transfer `id`, created on first use.
    pub fn flow(&self, id: u64) -> Arc<Flow> {
        Arc::clone(
            self.lock()
                .entry(id)
                .or_insert_with(|| Arc::new(Flow::new(Arc::clone(&self.global)))),
        )
    }

    /// Limit transfer `id` alone to `rate` bytes per second (`None`: only the global limit).
    pub fn set_rate(&self, id: u64, rate: Option<u64>) {
        self.flow(id).own.set(rate);
    }

    /// Forget transfer `id`.
    pub fn remove(&self, id: u64) {
        self.lock().remove(&id);
    }

    /// Bytes counted so far for transfer `id`.
    pub fn bytes(&self, id: u64) -> Option<u64> {
        self.lock().get(&id).map(|f| f.bytes())
    }

    /// `(id, bytes per second)` of the flows that are due for a new speed report.
    pub fn speeds(&self, now: Instant) -> Vec<(u64, u64)> {
        self.lock()
            .iter()
            .filter_map(|(&id, f)| f.sample(now).map(|r| (id, r)))
            .collect()
    }
}
