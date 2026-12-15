//! Per-secondary bookkeeping that is independent of the network: rate limits and the recent
//! search table (04-primary §8.2, §8.3, §10.2, §10.4).

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::time::Instant;

/// Search slots per secondary and their window (04-primary §10.2).
const SEARCH_SLOTS: usize = 10;
const SEARCH_WINDOW: Duration = Duration::from_secs(60);
/// A search is refused once this many slots in the window hold the same key.
const SAME_KEY: usize = 4;
/// Entries of the recent-search table (04-primary §10.4).
const RECENT: usize = 8;

/// The 10-slot, 60-second search limiter of one secondary.
#[derive(Debug, Default)]
pub(crate) struct SearchLimiter {
    used: VecDeque<(Instant, u32)>,
}

impl SearchLimiter {
    /// Try to use a slot for a search with checksum `key`.
    pub(crate) fn allow(&mut self, key: u32, now: Instant) -> bool {
        while self
            .used
            .front()
            .is_some_and(|(t, _)| now.saturating_duration_since(*t) >= SEARCH_WINDOW)
        {
            self.used.pop_front();
        }
        if self.used.len() >= SEARCH_SLOTS
            || self.used.iter().filter(|(_, k)| *k == key).count() >= SAME_KEY
        {
            return false;
        }
        self.used.push_back((now, key));
        true
    }
}

/// One entry of the recent-search table.
#[derive(Debug)]
struct RecentSearch {
    search_id: u32,
    sequence: u32,
    created: Instant,
    results: u32,
}

/// `{secondary's search id, relay sequence, creation time}` of the last 8 searches of a
/// secondary, with the number of results each took in.
#[derive(Debug, Default)]
pub(crate) struct RecentSearches {
    entries: VecDeque<RecentSearch>,
}

impl RecentSearches {
    pub(crate) fn add(&mut self, search_id: u32, sequence: u32, now: Instant) {
        if self.entries.len() >= RECENT {
            self.entries.pop_front();
        }
        self.entries.push_back(RecentSearch {
            search_id,
            sequence,
            created: now,
            results: 0,
        });
    }

    /// Whether `sequence` belongs to a search that is still known.
    pub(crate) fn knows(&self, sequence: u32) -> bool {
        self.entries.iter().any(|e| e.sequence == sequence)
    }

    /// Count one result for the search of relay `sequence` and return the secondary's search id;
    /// `None` when there is no such search, it is older than `ttl` or already took `max` results.
    pub(crate) fn take_result(
        &mut self,
        sequence: u32,
        now: Instant,
        ttl: Duration,
        max: u32,
    ) -> Option<u32> {
        let e = self.entries.iter_mut().find(|e| e.sequence == sequence)?;
        if e.results >= max || now.saturating_duration_since(e.created) >= ttl {
            return None;
        }
        e.results += 1;
        Some(e.search_id)
    }

    /// Forget a search (`0x1775`).
    pub(crate) fn remove(&mut self, search_id: u32) {
        self.entries.retain(|e| e.search_id != search_id);
    }
}

/// Token bucket for the index messages of one secondary: it holds `burst` messages and gains
/// `per_second` of them every second.
#[derive(Debug)]
pub(crate) struct IndexBucket {
    /// Messages available, scaled by 1000 so a refill needs no floating point.
    milli: u64,
    last: Instant,
}

impl IndexBucket {
    pub(crate) fn new(burst: u64, now: Instant) -> Self {
        Self {
            milli: burst.saturating_mul(1000),
            last: now,
        }
    }

    /// Take `n` messages; `false` (nothing taken) when the bucket holds fewer.
    pub(crate) fn take(&mut self, n: u64, now: Instant, per_second: u64, burst: u64) -> bool {
        let elapsed =
            u64::try_from(now.saturating_duration_since(self.last).as_millis()).unwrap_or(u64::MAX);
        self.last = now;
        self.milli = self
            .milli
            .saturating_add(elapsed.saturating_mul(per_second))
            .min(burst.saturating_mul(1000));
        let cost = n.saturating_mul(1000);
        if self.milli < cost {
            return false;
        }
        self.milli -= cost;
        true
    }
}

/// Throttle for bursts of searches and messages. The spec disconnects a secondary that has more
/// than 5 records in 10 s (04-primary §8.3); this node drops the excess message instead, which
/// 04-primary allows ("implementations may treat it as a per-session throttle"). The limits are
/// [`NodeConfig::flood_records`](crate::NodeConfig::flood_records) and
/// [`flood_window`](crate::NodeConfig::flood_window).
#[derive(Debug, Default)]
pub(crate) struct FloodGuard {
    records: VecDeque<Instant>,
}

impl FloodGuard {
    /// Count a message at `now`; `false` (not counted) when `max` records of the last `window`
    /// are already held. `max == 0` admits everything.
    pub(crate) fn admit(&mut self, now: Instant, max: usize, window: Duration) -> bool {
        if max == 0 {
            return true;
        }
        while self
            .records
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= window)
        {
            self.records.pop_front();
        }
        if self.records.len() >= max {
            return false;
        }
        self.records.push_back(now);
        true
    }
}

/// A counter over a fixed window that starts at the first use and restarts when it has run out.
#[derive(Debug, Default)]
pub(crate) struct WindowCounter {
    start: Option<Instant>,
    count: u64,
}

impl WindowCounter {
    fn roll(&mut self, now: Instant, window: Duration) {
        if self
            .start
            .is_none_or(|s| now.saturating_duration_since(s) >= window)
        {
            self.start = Some(now);
            self.count = 0;
        }
    }

    /// Count one event; `false` (not counted) when `max` events already happened in the window.
    pub(crate) fn allow(&mut self, now: Instant, window: Duration, max: u64) -> bool {
        self.roll(now, window);
        if self.count >= max {
            return false;
        }
        self.count += 1;
        true
    }

    /// Whether the counter's window is still running (a counter that is not can be forgotten).
    pub(crate) fn active(&self, now: Instant, window: Duration) -> bool {
        self.start
            .is_some_and(|s| now.saturating_duration_since(s) < window)
    }

    /// Events counted in the current window.
    pub(crate) fn used(&mut self, now: Instant, window: Duration) -> u64 {
        self.roll(now, window);
        self.count
    }

    /// Count `n` events without a limit test.
    pub(crate) fn add(&mut self, n: u64) {
        self.count = self.count.saturating_add(n);
    }
}

/// Count one event from `ip` in a per-address table of at most `cap` counters; `false` when `ip`
/// already had `max` events in the window. A full table first forgets the counters whose window
/// ended; if it is still full the event is let through uncounted, so the table stays bounded.
pub(crate) fn allow_from(
    table: &mut HashMap<Ipv4Addr, WindowCounter>,
    ip: Ipv4Addr,
    now: Instant,
    window: Duration,
    max: u64,
    cap: usize,
) -> bool {
    if !table.contains_key(&ip) && table.len() >= cap {
        table.retain(|_, c| c.active(now, window));
        if table.len() >= cap {
            return true;
        }
    }
    table.entry(ip).or_default().allow(now, window, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(base: Instant, s: u64) -> Instant {
        base + Duration::from_secs(s)
    }

    #[test]
    fn limiter_same_key_and_slots() {
        let base = Instant::now();
        let mut l = SearchLimiter::default();
        for _ in 0..4 {
            assert!(l.allow(7, base));
        }
        assert!(!l.allow(7, t(base, 1)), "fifth search with the same key");
        for k in 100..106 {
            assert!(l.allow(k, t(base, 1)));
        }
        assert!(!l.allow(999, t(base, 2)), "all ten slots used");
        assert!(l.allow(7, t(base, 61)), "slots free again after 60 s");
    }

    #[test]
    fn window_counter_limits_and_restarts() {
        let base = Instant::now();
        let w = Duration::from_secs(60);
        let mut c = WindowCounter::default();
        for _ in 0..3 {
            assert!(c.allow(base, w, 3));
        }
        assert!(!c.allow(t(base, 59), w, 3));
        assert!(c.allow(t(base, 60), w, 3), "a new window");
        c.add(10);
        assert_eq!(c.used(t(base, 61), w), 11);
        assert_eq!(c.used(t(base, 121), w), 0);
    }

    #[test]
    fn per_address_counters_are_independent_and_bounded() {
        let base = Instant::now();
        let w = Duration::from_secs(1);
        let (a, b) = (Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2));
        let mut table = HashMap::new();
        assert!(allow_from(&mut table, a, base, w, 1, 2));
        assert!(
            !allow_from(&mut table, a, base, w, 1, 2),
            "a is over its limit"
        );
        assert!(allow_from(&mut table, b, base, w, 1, 2), "b has its own");
        let c = Ipv4Addr::new(3, 3, 3, 3);
        assert!(
            allow_from(&mut table, c, base, w, 1, 2),
            "full table: uncounted"
        );
        assert_eq!(table.len(), 2);
        assert!(
            allow_from(&mut table, c, t(base, 2), w, 1, 2),
            "expired counters make room"
        );
        assert!(!allow_from(&mut table, c, t(base, 2), w, 1, 2));
    }

    #[test]
    fn recent_table_keeps_eight() {
        let (base, ttl) = (Instant::now(), Duration::from_secs(600));
        let mut r = RecentSearches::default();
        for i in 0..10 {
            r.add(i, 1000 + i, base);
        }
        assert!(!r.knows(1000));
        assert_eq!(r.take_result(1009, base, ttl, 5), Some(9));
        r.remove(9);
        assert!(!r.knows(1009));
    }

    #[test]
    fn a_search_takes_a_bounded_number_of_results_for_a_bounded_time() {
        let (base, ttl) = (Instant::now(), Duration::from_secs(600));
        let mut r = RecentSearches::default();
        r.add(7, 1000, base);
        for _ in 0..3 {
            assert_eq!(r.take_result(1000, base, ttl, 3), Some(7));
        }
        assert_eq!(r.take_result(1000, base, ttl, 3), None, "over the cap");
        r.add(8, 2000, base);
        assert_eq!(r.take_result(2000, t(base, 599), ttl, 3), Some(8));
        assert_eq!(r.take_result(2000, t(base, 600), ttl, 3), None, "expired");
    }

    #[test]
    fn index_bucket_allows_a_burst_then_the_rate() {
        let base = Instant::now();
        let mut b = IndexBucket::new(100, base);
        assert!(b.take(100, base, 10, 100), "the burst");
        assert!(!b.take(1, base, 10, 100), "empty");
        assert!(b.take(10, t(base, 1), 10, 100), "ten per second refill");
        assert!(!b.take(1, t(base, 1), 10, 100));
        assert!(
            b.take(100, t(base, 1000), 10, 100),
            "refill is capped at the burst"
        );
        assert!(!b.take(1, t(base, 1000), 10, 100));
    }

    #[test]
    fn flood_guard_throttles() {
        let base = Instant::now();
        let mut g = FloodGuard::default();
        let window = Duration::from_secs(10);
        for _ in 0..5 {
            assert!(g.admit(base, 5, window));
        }
        assert!(!g.admit(t(base, 9), 5, window));
        assert!(g.admit(t(base, 10), 5, window));
    }

    #[test]
    fn flood_guard_follows_its_limits_and_zero_turns_it_off() {
        let base = Instant::now();
        let window = Duration::from_secs(10);
        let mut g = FloodGuard::default();
        assert!(g.admit(base, 2, window));
        assert!(g.admit(base, 2, window));
        assert!(!g.admit(base, 2, window));
        let mut off = FloodGuard::default();
        for _ in 0..100 {
            assert!(off.admit(base, 0, window));
        }
    }
}
