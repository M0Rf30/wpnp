//! Peer caches (02-peer-cache): the client that finds primaries, the server that hands them out
//! and the community blocklist service.
//!
//! * [`CacheClient`] resolves the community cache host names, queries caches in the spec's order
//!   and returns usable node records, sorted best first ([`rank_nodes`]).
//! * [`CacheServer`] answers cache sessions exactly like a live community cache.
//! * [`CacheClient::fetch_blocklist`] and [`spawn_blocklist_updater`] implement the TCP 7930
//!   blocklist download of the community patch.

mod blocklist;
mod client;
mod server;
mod udp;

use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

pub use blocklist::{
    BLOCKLIST_PORT, BLOCKLIST_REFRESH, BLOCKLIST_RETRY, query_blocklist, read_blocklist,
    serve_blocklist, spawn_blocklist_updater,
};
pub use client::{CacheClient, query_cache, read_node_list};
pub use server::{
    CacheEvent, CacheServer, CacheStats, CacheStatsSnapshot, NodeSource, answer_cache_mode,
    close_gracefully, encode_node_list,
};
pub use udp::{SEED_UDP_PORTS, SeedLimits, SeedResponder, SeedStep};
use wpnp_proto::cache::NodeRecord;

/// TCP ports of the community caches; all three behave identically (02-peer-cache §2.2).
pub const CACHE_PORTS: [u16; 3] = [7950, 7951, 7952];

/// The community cache name resolved first (02-peer-cache §2.2).
pub const PRIMARY_CACHE_HOST: &str = "caches.winmxworld.net";

/// Domains of the community patch's built-in list `cache0` … `cache9` (02-peer-cache §2.2).
pub const CACHE_DOMAINS: [&str; 6] = [
    "winmxworld.net",
    "winmxcache.com",
    "winmxconex.net",
    "winmxcache.net",
    "winmxconex.com",
    "mxpie.co.uk",
];

/// Connect and per-read timeout of the cache client (02-peer-cache §3).
pub const CACHE_TIMEOUT: Duration = Duration::from_secs(5);

/// The 60 fallback names `cacheN.<domain>`, in list order.
#[must_use]
pub fn fallback_hosts() -> Vec<String> {
    CACHE_DOMAINS
        .iter()
        .flat_map(|d| (0..10).map(move |n| format!("cache{n}.{d}")))
        .collect()
}

/// Node records merged from several sources, one entry per IPv4 address.
///
/// Records that fail [`NodeRecord::is_usable`] are dropped. For a repeated address the entry with
/// the higher counters (then the lower age) wins; the counters are clamped when the pool is read
/// out ([`NodePool::into_ranked`], 02-peer-cache §4).
#[derive(Clone, Debug, Default)]
pub struct NodePool {
    nodes: Vec<NodeRecord>,
    index: HashMap<Ipv4Addr, usize>,
}

impl NodePool {
    /// Add records, keeping the better of two records for the same address.
    pub fn extend(&mut self, records: impl IntoIterator<Item = NodeRecord>) {
        for r in records.into_iter().filter(NodeRecord::is_usable) {
            if let Some(&i) = self.index.get(&r.ip) {
                let old = &mut self.nodes[i];
                if (r.spare_secondary, r.spare_primary, Reverse(r.age_s))
                    > (old.spare_secondary, old.spare_primary, Reverse(old.age_s))
                {
                    *old = r;
                }
            } else {
                self.index.insert(r.ip, self.nodes.len());
                self.nodes.push(r);
            }
        }
    }

    /// Number of distinct addresses.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// True when no usable record was added.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Clamp the counters and order the nodes best first: higher `c2`, then higher `c1`, then
    /// more recently seen. The sort is stable, so equal nodes keep their arrival order.
    #[must_use]
    pub fn into_ranked(self) -> Vec<NodeRecord> {
        let mut v: Vec<NodeRecord> = self.nodes.into_iter().map(NodeRecord::clamped).collect();
        v.sort_by_key(|r| {
            (
                Reverse(r.spare_secondary),
                Reverse(r.spare_primary),
                r.age_s,
            )
        });
        v
    }
}

/// Sanitize, de-duplicate and sort records for use as connection candidates, best first
/// (02-peer-cache §4.1 and §5): see [`NodePool`].
#[must_use]
pub fn rank_nodes(records: impl IntoIterator<Item = NodeRecord>) -> Vec<NodeRecord> {
    let mut pool = NodePool::default();
    pool.extend(records);
    pool.into_ranked()
}
