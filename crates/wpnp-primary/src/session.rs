//! Per-secondary bookkeeping that is independent of the network: rate limits and the recent
//! search table (04-primary §8.2, §8.3, §10.2, §10.4).

use std::collections::VecDeque;
use std::time::Duration;

use tokio::time::Instant;

/// Search slots per secondary and their window (04-primary §10.2).
const SEARCH_SLOTS: usize = 10;
const SEARCH_WINDOW: Duration = Duration::from_secs(60);
/// A search is refused once this many slots in the window hold the same key.
const SAME_KEY: usize = 4;
/// Entries of the recent-search table (04-primary §10.4).
const RECENT: usize = 8;
/// Flood guard: records kept and their age limit (04-primary §8.3).
const FLOOD_RECORDS: usize = 5;
const FLOOD_WINDOW: Duration = Duration::from_secs(10);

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

/// `{secondary's search id, relay sequence}` of the last 8 searches of a secondary.
#[derive(Debug, Default)]
pub(crate) struct RecentSearches {
    entries: VecDeque<(u32, u32)>,
}

impl RecentSearches {
    pub(crate) fn add(&mut self, search_id: u32, sequence: u32) {
        if self.entries.len() >= RECENT {
            self.entries.pop_front();
        }
        self.entries.push_back((search_id, sequence));
    }

    /// The secondary's search id for a relay sequence.
    pub(crate) fn by_sequence(&self, sequence: u32) -> Option<u32> {
        self.entries
            .iter()
            .find(|(_, s)| *s == sequence)
            .map(|(id, _)| *id)
    }

    /// Forget a search (`0x1775`).
    pub(crate) fn remove(&mut self, search_id: u32) {
        self.entries.retain(|(id, _)| *id != search_id);
    }
}

/// Throttle for bursts of searches and messages. The spec disconnects a secondary that has more
/// than 5 records in 10 s (04-primary §8.3); this node drops the excess message instead, which
/// 04-primary allows ("implementations may treat it as a per-session throttle").
#[derive(Debug, Default)]
pub(crate) struct FloodGuard {
    records: VecDeque<Instant>,
}

impl FloodGuard {
    pub(crate) fn admit(&mut self, now: Instant) -> bool {
        while self
            .records
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= FLOOD_WINDOW)
        {
            self.records.pop_front();
        }
        if self.records.len() >= FLOOD_RECORDS {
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
    fn recent_table_keeps_eight() {
        let mut r = RecentSearches::default();
        for i in 0..10 {
            r.add(i, 1000 + i);
        }
        assert_eq!(r.by_sequence(1000), None);
        assert_eq!(r.by_sequence(1009), Some(9));
        r.remove(9);
        assert_eq!(r.by_sequence(1009), None);
    }

    #[test]
    fn flood_guard_throttles() {
        let base = Instant::now();
        let mut g = FloodGuard::default();
        for _ in 0..5 {
            assert!(g.admit(base));
        }
        assert!(!g.admit(t(base, 9)));
        assert!(g.admit(t(base, 10)));
    }
}
