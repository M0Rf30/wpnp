//! Node table and per-origin duplicate suppression (04-primary §3, §6.2).

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::time::Instant;
use wpnp_proto::cache::NodeRecord;

/// Which nodes a serialised list may contain (§3.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Filter {
    /// Every node.
    Any,
    /// Spare primary slots ≠ 0.
    SparePrimary,
    /// Spare secondary slots ≠ 0.
    SpareSecondary,
}

fn ago(now: Instant, d: Duration) -> Instant {
    now.checked_sub(d).unwrap_or(now)
}

/// Item of a seen list (§6.2).
#[derive(Clone, Copy, Debug)]
struct SeenItem {
    sequence: u32,
    checksum: u32,
    first: Instant,
    last: Instant,
}

/// Seen list of one origin, newest first (§6.2).
#[derive(Debug, Default)]
pub(crate) struct SeenList {
    items: VecDeque<SeenItem>,
}

/// Life of a seen-list item after its last sighting.
const SEEN_LIFE: Duration = Duration::from_mins(12);
/// Window of rule 3 (same content under another sequence).
const SAME_CONTENT_WINDOW: Duration = Duration::from_secs(60);
/// Checksum of the heartbeat payload `N`.
const HEARTBEAT_CHECKSUM: u32 = 0x0000_004e;
/// Flood protection windows and their thresholds (§6.2 step 4).
const FLOOD_RULES: [(Duration, usize); 4] = [
    (Duration::from_secs(60), 31),
    (Duration::from_secs(120), 51),
    (Duration::from_secs(300), 111),
    (Duration::from_secs(600), 181),
];

impl SeenList {
    /// Run the duplicate test for a frame with `sequence` and `checksum`; `true` = duplicate
    /// (drop). A new frame is recorded.
    pub(crate) fn is_duplicate(&mut self, sequence: u32, checksum: u32, now: Instant) -> bool {
        let limit = if checksum == HEARTBEAT_CHECKSUM { 5 } else { 3 };
        let mut count = 0;
        let mut cut = None;
        for (i, item) in self.items.iter_mut().enumerate() {
            if now > item.last + SEEN_LIFE {
                cut = Some(i);
                break;
            }
            if item.sequence == sequence {
                item.last = now;
                return true;
            }
            if item.checksum == checksum && now < item.first + SAME_CONTENT_WINDOW {
                count += 1;
                if count >= limit {
                    return true;
                }
            }
        }
        if let Some(i) = cut {
            self.items.truncate(i);
        }
        for (window, threshold) in FLOOD_RULES {
            let n = self
                .items
                .iter()
                .filter(|it| now.saturating_duration_since(it.first) <= window)
                .count();
            if n >= threshold {
                return true;
            }
        }
        self.items.push_front(SeenItem {
            sequence,
            checksum,
            first: now,
            last: now,
        });
        false
    }
}

/// An entry of the node table (§3.1).
#[derive(Debug)]
pub(crate) struct NodeEntry {
    pub(crate) ip: Ipv4Addr,
    pub(crate) udp_port: u16,
    pub(crate) tcp_port: u16,
    pub(crate) spare_primary: u8,
    pub(crate) spare_secondary: u8,
    pub(crate) touched: Instant,
    pub(crate) seen: SeenList,
}

impl NodeEntry {
    /// The entry as a list record, aged to `now`.
    pub(crate) fn record(&self, now: Instant) -> NodeRecord {
        let mut r = NodeRecord::new(self.ip, self.udp_port, self.tcp_port);
        r.spare_primary = self.spare_primary;
        r.spare_secondary = self.spare_secondary;
        r.age_s = u16::try_from(now.saturating_duration_since(self.touched).as_secs())
            .unwrap_or(u16::MAX);
        r
    }

    fn matches(&self, filter: Filter) -> bool {
        match filter {
            Filter::Any => true,
            Filter::SparePrimary => self.spare_primary != 0,
            Filter::SpareSecondary => self.spare_secondary != 0,
        }
    }
}

/// Fields a header or datagram refreshes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Touch {
    pub(crate) ip: Ipv4Addr,
    pub(crate) udp_port: u16,
    pub(crate) tcp_port: u16,
    pub(crate) spare_primary: u8,
    pub(crate) spare_secondary: u8,
}

/// The node table.
#[derive(Debug)]
pub(crate) struct NodeTable {
    map: HashMap<Ipv4Addr, NodeEntry>,
    ttl: Duration,
    max_entries: usize,
}

impl NodeTable {
    pub(crate) fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    /// Before a new entry is added: when the table is full, drop expired entries, then the one
    /// that was refreshed longest ago.
    fn make_room(&mut self, ip: Ipv4Addr, now: Instant) {
        if self.map.len() < self.max_entries || self.map.contains_key(&ip) {
            return;
        }
        self.purge(now);
        if self.map.len() < self.max_entries {
            return;
        }
        if let Some(oldest) = self.map.values().min_by_key(|e| e.touched).map(|e| e.ip) {
            self.map.remove(&oldest);
        }
    }

    fn alive(&self, e: &NodeEntry, now: Instant) -> bool {
        now.saturating_duration_since(e.touched) < self.ttl
    }

    /// Number of live entries.
    pub(crate) fn len(&self, now: Instant) -> usize {
        self.map.values().filter(|e| self.alive(e, now)).count()
    }

    /// Look an entry up; an expired one is deleted on the way (§3.1).
    pub(crate) fn get(&mut self, ip: Ipv4Addr, now: Instant) -> Option<&mut NodeEntry> {
        if self.map.get(&ip).is_some_and(|e| !self.alive(e, now)) {
            self.map.remove(&ip);
        }
        self.map.get_mut(&ip)
    }

    pub(crate) fn contains(&mut self, ip: Ipv4Addr, now: Instant) -> bool {
        self.get(ip, now).is_some()
    }

    /// Create or refresh the entry from a direct sign of life (frame, datagram, handshake).
    pub(crate) fn touch(&mut self, t: Touch, now: Instant) -> &mut NodeEntry {
        self.get(t.ip, now);
        self.make_room(t.ip, now);
        let e = self.map.entry(t.ip).or_insert_with(|| NodeEntry {
            ip: t.ip,
            udp_port: t.udp_port,
            tcp_port: t.tcp_port,
            spare_primary: t.spare_primary,
            spare_secondary: t.spare_secondary,
            touched: now,
            seen: SeenList::default(),
        });
        e.udp_port = t.udp_port;
        e.tcp_port = t.tcp_port;
        e.spare_primary = t.spare_primary;
        e.spare_secondary = t.spare_secondary;
        e.touched = now;
        e
    }

    /// Find or create the entry of a frame's origin and run the duplicate test of §6.2 on it
    /// (§5.5 step 4). A newly created entry takes its fields from `t`; an existing one is not
    /// changed until the frame has passed.
    pub(crate) fn dup_check(
        &mut self,
        t: Touch,
        sequence: u32,
        checksum: u32,
        now: Instant,
    ) -> bool {
        self.get(t.ip, now);
        self.make_room(t.ip, now);
        let e = self.map.entry(t.ip).or_insert_with(|| NodeEntry {
            ip: t.ip,
            udp_port: t.udp_port,
            tcp_port: t.tcp_port,
            spare_primary: t.spare_primary,
            spare_secondary: t.spare_secondary,
            touched: now,
            seen: SeenList::default(),
        });
        e.seen.is_duplicate(sequence, checksum, now)
    }

    /// Insert or refresh from a record of a received list; its age sets the entry's time, so
    /// nodes known only second-hand expire on the sender's schedule. Records that are unusable or
    /// already as old as the lifetime are skipped.
    pub(crate) fn insert_record(&mut self, r: &NodeRecord, now: Instant) {
        let r = r.clamped();
        let age = Duration::from_secs(u64::from(r.age_s));
        if !r.is_usable() || age >= self.ttl {
            return;
        }
        let when = ago(now, age);
        self.get(r.ip, now);
        self.make_room(r.ip, now);
        let e = self.map.entry(r.ip).or_insert_with(|| NodeEntry {
            ip: r.ip,
            udp_port: r.udp_port,
            tcp_port: r.tcp_port,
            spare_primary: r.spare_primary,
            spare_secondary: r.spare_secondary,
            touched: when,
            seen: SeenList::default(),
        });
        if when >= e.touched {
            // The sender's information is at least as fresh as ours.
            e.udp_port = r.udp_port;
            e.tcp_port = r.tcp_port;
            e.spare_primary = r.spare_primary;
            e.spare_secondary = r.spare_secondary;
            e.touched = when;
        }
    }

    pub(crate) fn purge(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.map
            .retain(|_, e| now.saturating_duration_since(e.touched) < ttl);
    }

    /// Records for a list: live entries passing `filter`, at most `max`, without the nodes in
    /// `exclude`, in random order so that no node is always first.
    pub(crate) fn records(
        &self,
        filter: Filter,
        max: usize,
        exclude: &[Ipv4Addr],
        now: Instant,
        mut pick: impl FnMut(usize) -> usize,
    ) -> Vec<NodeRecord> {
        let mut all: Vec<&NodeEntry> = self
            .map
            .values()
            .filter(|e| self.alive(e, now) && e.matches(filter) && !exclude.contains(&e.ip))
            .collect();
        // Partial Fisher–Yates with the caller's source of randomness.
        let n = all.len().min(max);
        for i in 0..n {
            let j = i + pick(all.len() - i);
            all.swap(i, j);
        }
        all.truncate(n);
        all.into_iter().map(|e| e.record(now)).collect()
    }

    /// Live entries.
    pub(crate) fn entries(&self, now: Instant) -> impl Iterator<Item = &NodeEntry> {
        self.map.values().filter(move |e| self.alive(e, now))
    }
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use super::*;

    fn t(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    #[test]
    fn same_sequence_is_duplicate() {
        let base = Instant::now();
        let mut l = SeenList::default();
        assert!(!l.is_duplicate(1, 10, base));
        assert!(l.is_duplicate(1, 10, t(base, 1)));
        assert!(!l.is_duplicate(2, 11, t(base, 1)));
    }

    #[test]
    fn same_content_three_times_within_a_minute() {
        let base = Instant::now();
        let mut l = SeenList::default();
        // Three earlier items with this checksum make the next frame a duplicate.
        for s in 1..=3 {
            assert!(!l.is_duplicate(s, 7, t(base, s.into())));
        }
        assert!(l.is_duplicate(4, 7, t(base, 4)));
        // After the window passes it is accepted again.
        assert!(!l.is_duplicate(5, 7, t(base, 70)));
    }

    #[test]
    fn heartbeat_allows_five() {
        let base = Instant::now();
        let mut l = SeenList::default();
        for s in 1..=5 {
            assert!(!l.is_duplicate(s, HEARTBEAT_CHECKSUM, t(base, s.into())));
        }
        assert!(l.is_duplicate(6, HEARTBEAT_CHECKSUM, t(base, 6)));
    }

    #[test]
    fn flood_rule_stops_chatty_origin() {
        let base = Instant::now();
        let mut l = SeenList::default();
        let mut accepted = 0;
        for s in 0..60u32 {
            // All different content, so only rule 4 applies.
            if !l.is_duplicate(s, s + 1000, t(base, 1)) {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 31);
    }

    #[test]
    fn old_items_are_forgotten() {
        let base = Instant::now();
        let mut l = SeenList::default();
        assert!(!l.is_duplicate(1, 5, base));
        assert!(!l.is_duplicate(1, 5, t(base, 800)));
    }

    #[test]
    fn table_expiry_and_records() {
        let base = Instant::now();
        let mut tab = NodeTable::new(Duration::from_secs(180), 100);
        let touch = |ip: [u8; 4]| Touch {
            ip: Ipv4Addr::from(ip),
            udp_port: 6257,
            tcp_port: 6699,
            spare_primary: 1,
            spare_secondary: 0,
        };
        tab.touch(touch([1, 1, 1, 1]), base);
        tab.touch(touch([2, 2, 2, 2]), t(base, 100));
        assert_eq!(tab.len(t(base, 150)), 2);
        assert_eq!(tab.len(t(base, 200)), 1);
        let recs = tab.records(Filter::SparePrimary, 20, &[], t(base, 150), |_| 0);
        assert_eq!(recs.len(), 2);
        assert!(
            tab.records(Filter::SpareSecondary, 20, &[], t(base, 150), |_| 0)
                .is_empty()
        );
        let recs = tab.records(
            Filter::Any,
            20,
            &[Ipv4Addr::new(1, 1, 1, 1)],
            t(base, 150),
            |_| 0,
        );
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].age_s, 50);
        tab.purge(t(base, 200));
        assert!(!tab.contains(Ipv4Addr::new(1, 1, 1, 1), t(base, 200)));
    }

    #[test]
    fn table_is_capped_and_evicts_the_oldest() {
        let base = Instant::now() + Duration::from_secs(1000);
        let mut tab = NodeTable::new(Duration::from_secs(180), 3);
        let touch = |i: u8| Touch {
            ip: Ipv4Addr::new(5, 5, 5, i),
            udp_port: 1,
            tcp_port: 2,
            spare_primary: 1,
            spare_secondary: 1,
        };
        for i in 1..=3 {
            tab.touch(touch(i), t(base, u64::from(i)));
        }
        // A forged origin per frame cannot grow the table: the oldest entry makes room.
        for i in 4..=50 {
            assert!(!tab.dup_check(touch(i), 1000, 1, t(base, 10 + u64::from(i))));
        }
        assert_eq!(tab.len(t(base, 70)), 3);
        assert!(tab.contains(Ipv4Addr::new(5, 5, 5, 50), t(base, 70)));
        assert!(!tab.contains(Ipv4Addr::new(5, 5, 5, 1), t(base, 70)));
        // A refreshed entry survives.
        tab.touch(touch(48), t(base, 71));
        tab.touch(touch(51), t(base, 72));
        assert!(tab.contains(Ipv4Addr::new(5, 5, 5, 48), t(base, 72)));
        assert!(!tab.contains(Ipv4Addr::new(5, 5, 5, 49), t(base, 72)));
    }

    #[test]
    fn list_records_inherit_their_age() {
        let base = Instant::now() + Duration::from_secs(1000);
        let mut tab = NodeTable::new(Duration::from_secs(180), 100);
        let mut rec = NodeRecord::new(Ipv4Addr::new(9, 9, 9, 9), 6257, 6699);
        rec.spare_primary = 9;
        rec.spare_secondary = 1;
        rec.age_s = 170;
        tab.insert_record(&rec, base);
        let e = tab.get(rec.ip, base).unwrap();
        assert_eq!(e.spare_primary, 4, "counters are clamped");
        assert!(tab.get(rec.ip, t(base, 15)).is_none());
        let mut stale = rec;
        stale.age_s = 180;
        tab.insert_record(&stale, base);
        assert!(!tab.contains(rec.ip, base));
    }
}
