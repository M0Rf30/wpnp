//! UDP seed responder of a cache (02-peer-cache §7.1, 04-primary §7.6).
//!
//! Original primaries bootstrap over UDP against the cache hosts: `'5'` → `'2'`, `'3'` → `'4'`,
//! datagrams in the cipher of 01-crypto §8. [`SeedResponder`] is the responder side as a pure
//! state machine (time and randomness aside); [`CacheServer::serve_udp`](super::CacheServer)
//! wraps it around a socket.
//!
//! Abuse limits: all state is bounded and expires, every source IPv4 address gets a fixed
//! datagram budget per window, a reply is never larger than the spec's `'4'` and that one is
//! only sent to a source that echoed the unpredictable token₂ of its own `'2'`, so a spoofed
//! source cannot aim the node list at a third party.

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use rand::Rng;
use rand::seq::IndexedRandom;
use tokio::time::Instant;
use wpnp_crypto::{udp_decode_in_place, udp_encode, udp_token_generate, udp_token_valid};
use wpnp_proto::Payload;
use wpnp_proto::cache::NodeRecord;
use wpnp_proto::udp::{LinkChallenge, LinkNoSlot, UdpMessage};

use super::NodeSource;

/// UDP ports of the seed exchange on a cache host (02-peer-cache §7.1).
pub const SEED_UDP_PORTS: [u16; 2] = [7940, 7941];

/// Datagram sizes of the two requests: 4 prefix bytes plus a 12-byte (`'5'`) or 13-byte (`'3'`)
/// payload. Anything else is dropped before the cipher runs.
const PROBE_DATAGRAM: usize = 4 + 12;
const CONFIRM_DATAGRAM: usize = 4 + 13;

/// Bounds of a [`SeedResponder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedLimits {
    /// Exchanges waiting for their `'3'`; the oldest is dropped beyond this.
    pub max_pending: usize,
    /// How long a `'2'` waits for its `'3'` (the original sends it about 1 ms later).
    pub pending_ttl: Duration,
    /// Datagrams accepted per source IPv4 address in one window.
    pub per_source: u32,
    /// Length of the rate-limit window.
    pub window: Duration,
    /// Source addresses tracked at once; the table is reset beyond this.
    pub max_sources: usize,
}

impl Default for SeedLimits {
    /// 4096 pending exchanges for 30 s; 20 datagrams per source per 10 s (an original sends a
    /// `'5'`/`'3'` pair every 2–10 s); 8192 sources.
    fn default() -> Self {
        Self {
            max_pending: 4096,
            pending_ttl: Duration::from_secs(30),
            per_source: 20,
            window: Duration::from_secs(10),
            max_sources: 8192,
        }
    }
}

/// What a datagram handed to [`SeedResponder::respond_traced`] turned out to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedStep {
    /// A valid `'5'`, answered with a `'2'`.
    Probe,
    /// A matching `'3'`, answered with a `'4'` of `records` nodes.
    Nodes {
        /// Records in the answer.
        records: usize,
    },
    /// Over the per-source budget; dropped before decoding.
    RateLimited,
    /// Anything else (wrong size, undecodable, bad token, unmatched `'3'`, not IPv4): dropped.
    Ignored,
}

struct Pending {
    tokens: [u8; 12],
    at: Instant,
}

struct Window {
    start: Instant,
    count: u32,
}

/// Responder side of the legacy seed exchange.
pub struct SeedResponder {
    source: Arc<dyn NodeSource>,
    records: usize,
    limits: SeedLimits,
    pending: HashMap<SocketAddrV4, Pending>,
    /// Insertion order of `pending`; an entry is stale if its time differs from the map's.
    order: VecDeque<(SocketAddrV4, Instant)>,
    sources: HashMap<Ipv4Addr, Window>,
}

impl std::fmt::Debug for SeedResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedResponder")
            .field("records", &self.records)
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl SeedResponder {
    /// A responder that puts up to `records` random nodes of `source` into each `'4'`.
    #[must_use]
    pub fn new(source: Arc<dyn NodeSource>, records: usize, limits: SeedLimits) -> Self {
        Self {
            source,
            records,
            limits,
            pending: HashMap::new(),
            order: VecDeque::new(),
            sources: HashMap::new(),
        }
    }

    /// Exchanges currently waiting for their `'3'`.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Handle one received datagram (modified in place by the cipher). Returns the datagram to
    /// send back to `from`, or `None` to stay silent: not IPv4, over budget, undecodable, not a
    /// well-formed `'5'`/`'3'`, an invalid token₁, or a `'3'` that does not match a `'2'` sent to
    /// the same address.
    pub fn respond(
        &mut self,
        now: Instant,
        from: SocketAddr,
        datagram: &mut [u8],
    ) -> Option<Vec<u8>> {
        self.respond_traced(now, from, datagram).0
    }

    /// Like [`respond`](Self::respond), and say what the datagram was.
    pub fn respond_traced(
        &mut self,
        now: Instant,
        from: SocketAddr,
        datagram: &mut [u8],
    ) -> (Option<Vec<u8>>, SeedStep) {
        let SocketAddr::V4(from) = from else {
            return (None, SeedStep::Ignored);
        };
        if !self.admit(now, *from.ip()) {
            return (None, SeedStep::RateLimited);
        }
        if datagram.len() != PROBE_DATAGRAM && datagram.len() != CONFIRM_DATAGRAM {
            return (None, SeedStep::Ignored);
        }
        let Ok(payload) = udp_decode_in_place(datagram) else {
            return (None, SeedStep::Ignored);
        };
        let Ok(message) = UdpMessage::decode(payload) else {
            return (None, SeedStep::Ignored);
        };
        let (reply, step) = match message {
            UdpMessage::LegacyProbe(probe) if udp_token_valid(&probe.token) => {
                (self.challenge(now, from, probe.token), SeedStep::Probe)
            }
            UdpMessage::LegacyConfirm(confirm) => match self.nodes(now, from, &confirm.echo) {
                Some((reply, records)) => (Some(reply), SeedStep::Nodes { records }),
                None => (None, SeedStep::Ignored),
            },
            _ => (None, SeedStep::Ignored),
        };
        let mut rng = rand::rng();
        match reply.and_then(|r| udp_encode(rng.random(), &r).ok()) {
            Some(datagram) => (Some(datagram), step),
            None => (None, SeedStep::Ignored),
        }
    }

    /// Per-source budget: `per_source` datagrams per `window`.
    fn admit(&mut self, now: Instant, ip: Ipv4Addr) -> bool {
        if !self.sources.contains_key(&ip) && self.sources.len() >= self.limits.max_sources {
            let window = self.limits.window;
            self.sources
                .retain(|_, w| now.duration_since(w.start) < window);
            if self.sources.len() >= self.limits.max_sources {
                self.sources.clear();
            }
        }
        let w = self.sources.entry(ip).or_insert(Window {
            start: now,
            count: 0,
        });
        if now.duration_since(w.start) >= self.limits.window {
            *w = Window {
                start: now,
                count: 0,
            };
        }
        w.count += 1;
        w.count <= self.limits.per_source
    }

    /// `'5'` → `'2'`: remember `(from → token₁‖token₂)`.
    fn challenge(&mut self, now: Instant, from: SocketAddrV4, first: [u8; 6]) -> Option<Vec<u8>> {
        let mut rng = rand::rng();
        let second = udp_token_generate(rng.random(), rng.random());
        let mut tokens = [0u8; 12];
        tokens[..6].copy_from_slice(&first);
        tokens[6..].copy_from_slice(&second);
        self.remember(now, from, tokens);
        UdpMessage::LegacyChallenge(LinkChallenge {
            echo: first,
            token: second,
        })
        .to_bytes()
        .ok()
        .map(|b| b.to_vec())
    }

    fn remember(&mut self, now: Instant, from: SocketAddrV4, tokens: [u8; 12]) {
        self.expire(now);
        while self.pending.len() >= self.limits.max_pending {
            let Some((addr, at)) = self.order.pop_front() else {
                break;
            };
            if self.pending.get(&addr).is_some_and(|p| p.at == at) {
                self.pending.remove(&addr);
            }
        }
        self.pending.insert(from, Pending { tokens, at: now });
        self.order.push_back((from, now));
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(addr, at)) = self.order.front() {
            if now.duration_since(at) < self.limits.pending_ttl {
                break;
            }
            self.order.pop_front();
            if self.pending.get(&addr).is_some_and(|p| p.at == at) {
                self.pending.remove(&addr);
            }
        }
    }

    /// `'3'` → `'4'` when the 12 bytes and the source match what a `'2'` announced.
    fn nodes(
        &mut self,
        now: Instant,
        from: SocketAddrV4,
        echo: &[u8; 12],
    ) -> Option<(Vec<u8>, usize)> {
        self.expire(now);
        if self.pending.get(&from).is_none_or(|p| &p.tokens != echo) {
            return None;
        }
        self.pending.remove(&from);
        let nodes: Vec<NodeRecord> = self
            .source
            .nodes()
            .into_iter()
            .filter(|n| n.ip != *from.ip())
            .collect::<Vec<_>>()
            .choose_multiple(&mut rand::rng(), self.records)
            .copied()
            .collect();
        let records = nodes.len();
        UdpMessage::LegacyNodes(LinkNoSlot {
            echo: *echo,
            your_ip: *from.ip(),
            nodes,
        })
        .to_bytes()
        .ok()
        .map(|b| (b.to_vec(), records))
    }
}
