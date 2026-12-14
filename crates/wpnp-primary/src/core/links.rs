//! P-link lifecycle and the receive procedure of P-frames (04-primary §5, §6).

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;

use tokio::time::Instant;
use tracing::{debug, trace};
use wpnp_proto::plink::{self, PBody, PFrame};

use super::search::{hash_query, keyword_query};
use super::{Admission, Core, LinkId, Msg};
use crate::events::{NodeEvent, NodeMetrics};
use crate::net;
use crate::queue::LinkQueue;
use crate::session::WindowCounter;
use crate::table::{Filter, Touch};

/// One P-link.
pub(crate) struct Link {
    pub(crate) id: LinkId,
    pub(crate) peer: Ipv4Addr,
    pub(crate) outgoing: bool,
    pub(crate) established: bool,
    pub(crate) queue: Arc<LinkQueue>,
    pub(crate) started: Instant,
    /// Last time a frame arrived. The idle test also counts completed writes
    /// ([`LinkQueue::last_written`]).
    pub(crate) last_rx: Instant,
    /// Last time a frame was queued for this link (§5.2: something every 8 s).
    pub(crate) last_tx: Instant,
    /// Origins this link introduced that the node table did not know (hop > 0 frames).
    pub(crate) new_origins: WindowCounter,
    /// Frames received in the current second.
    pub(crate) rate: WindowCounter,
}

impl Link {
    /// Queue a frame; remembers the time for the keepalive rule.
    pub(crate) fn send(&mut self, index: usize, frame: PFrame) -> bool {
        let ok = self.queue.push(index, frame);
        if ok {
            self.last_tx = Instant::now();
        }
        ok
    }
}

/// Hop count of the link keepalive: not below the limit of class `S`–`Z`, so never relayed.
const KEEPALIVE_HOP: u8 = 8;
/// Seconds between accepted `B` frames (04-primary §6.3).
const B_SPACING: std::time::Duration = std::time::Duration::from_secs(40);
/// Window of the per-link budget of new origins.
const NEW_ORIGIN_WINDOW: std::time::Duration = std::time::Duration::from_mins(1);
/// Window of the per-link frame budget.
const RATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);
/// Probes in flight at the same time.
const MAX_PROBES: usize = 3;

impl Core {
    /// An incoming `0x50` block: accept while a link slot is free, else stay silent (§2.3).
    pub(super) fn admit_link(
        &mut self,
        peer: SocketAddrV4,
        queue: Arc<LinkQueue>,
        now: Instant,
    ) -> Admission {
        if self.links.len() >= usize::from(self.env.limits.link_max) {
            debug!(%peer, "no link slot; staying silent");
            return Admission::Refuse;
        }
        let id = self.fresh_id();
        self.links.insert(
            id,
            Link {
                id,
                peer: *peer.ip(),
                outgoing: false,
                established: false,
                queue,
                started: now,
                last_rx: now,
                last_tx: now,
                new_origins: WindowCounter::default(),
                rate: WindowCounter::default(),
            },
        );
        Admission::Accept(id)
    }

    /// Open a P-link to `target` (the node's TCP address, §5.1).
    pub(super) fn start_connect(&mut self, target: SocketAddrV4, now: Instant) {
        let id = self.fresh_id();
        let queue = LinkQueue::new();
        self.links.insert(
            id,
            Link {
                id,
                peer: *target.ip(),
                outgoing: true,
                established: false,
                queue: queue.clone(),
                started: now,
                last_rx: now,
                last_tx: now,
                new_origins: WindowCounter::default(),
                rate: WindowCounter::default(),
            },
        );
        self.tasks.spawn(net::connect_link(
            id,
            target,
            self.env.bound_ip,
            queue,
            self.tx.clone(),
            self.env.cfg.timers.link_connect,
        ));
    }

    /// Of two links to the same peer, whether the one that just came up should replace the old
    /// one. Both ends apply the same rule: the link initiated by the lower address survives;
    /// between links with the same initiator the newer one does (§5.1: a new connection replaces
    /// an older one from the same peer).
    fn new_link_wins(&self, old: &Link, new: &Link) -> bool {
        let Some(own) = self.own_ip else {
            return true;
        };
        let initiator = |l: &Link| if l.outgoing { own } else { l.peer };
        let (io, in_) = (initiator(old), initiator(new));
        if io == in_ { true } else { in_ < io }
    }

    pub(super) fn on_link_established(&mut self, id: LinkId, now: Instant) {
        if !self.links.contains_key(&id) {
            return;
        }
        let old = self
            .links
            .values()
            .find(|l| {
                l.id != id && l.established && Some(l.peer) == self.links.get(&id).map(|n| n.peer)
            })
            .map(|l| l.id);
        if let Some(old_id) = old {
            let keep_new = match (self.links.get(&old_id), self.links.get(&id)) {
                (Some(o), Some(n)) => self.new_link_wins(o, n),
                _ => true,
            };
            if keep_new {
                self.drop_link(old_id, "replaced by a newer link");
            } else {
                self.drop_link(id, "duplicate link");
                return;
            }
        }
        let Some(link) = self.links.get_mut(&id) else {
            return;
        };
        link.established = true;
        link.last_rx = now;
        link.last_tx = now;
        let (peer, outgoing) = (link.peer, link.outgoing);
        debug!(%peer, outgoing, "link up");
        self.emit(NodeEvent::LinkUp { peer, outgoing });
        // The original sends nothing on a new link and closes it after 12 s of silence (§5.2).
        self.send_keepalive(id, now);
        self.publish_status(now);
    }

    pub(super) fn drop_link(&mut self, id: LinkId, why: &str) {
        let Some(link) = self.links.remove(&id) else {
            return;
        };
        link.queue.close();
        if link.established {
            debug!(peer = %link.peer, why, "link down");
            self.emit(NodeEvent::LinkDown { peer: link.peer });
        }
        self.publish_status(Instant::now());
    }

    pub(super) fn tick_links(&mut self, now: Instant) {
        let t = &self.env.cfg.timers;
        let dead: Vec<(LinkId, &'static str)> = self
            .links
            .values()
            .filter_map(|l| {
                // §5.2: bytes received and frames written both count as activity.
                let age = now.saturating_duration_since(if l.established {
                    l.queue
                        .last_written()
                        .map_or(l.last_rx, |w| w.max(l.last_rx))
                } else {
                    l.started
                });
                if l.established && now.saturating_duration_since(l.last_rx) > t.link_rx_silence {
                    // Our own keepalives keep the write side busy: a peer that never answers
                    // must still go.
                    Some((l.id, "silent"))
                } else if l.established && age > t.link_idle {
                    Some((l.id, "idle"))
                } else if !l.established && age > t.link_connect {
                    Some((l.id, "connect timeout"))
                } else {
                    None
                }
            })
            .collect();
        for (id, why) in dead {
            self.drop_link(id, why);
        }
        let quiet: Vec<LinkId> = self
            .links
            .values()
            .filter(|l| {
                l.established
                    && now.saturating_duration_since(l.last_tx)
                        >= self.env.cfg.timers.link_keepalive
            })
            .map(|l| l.id)
            .collect();
        for id in quiet {
            self.send_keepalive(id, now);
        }
    }

    /// Write a `Z` frame with hop 8 to one link: the receiver counts it as traffic but does not
    /// relay it (§5.2).
    fn send_keepalive(&mut self, id: LinkId, now: Instant) {
        let seq = self.next_sequence();
        let Some(mut frame) = self.frame_with(seq, &b"Z"[..]) else {
            return;
        };
        frame.header.hop = KEEPALIVE_HOP;
        if let Some(l) = self.links.get_mut(&id) {
            let index = plink::queue_index(b'Z', KEEPALIVE_HOP);
            if l.send(index, frame) {
                l.last_tx = now;
            }
        }
    }

    /// Link maintenance (§5.3) and peer-cache bootstrap.
    pub(super) fn tick_maintenance(&mut self, now: Instant) {
        let t = self.env.cfg.timers.clone();
        if self.table.len(now) == 0
            && !self.fetching
            && now >= self.next_fetch
            && let Some(cache) = self.env.cfg.cache.clone()
        {
            self.fetching = true;
            self.next_fetch = now + t.cache_refetch;
            let tx = self.tx.clone();
            self.tasks.spawn(async move {
                let records = cache.fetch_nodes().await.unwrap_or_default();
                let _ = tx.send(Msg::Nodes(records)).await;
            });
        }

        let have = self.links.len();
        let want = usize::from(self.env.limits.link_want).saturating_sub(have);
        if want == 0 {
            return;
        }
        let connecting = self
            .links
            .values()
            .filter(|l| l.outgoing && !l.established)
            .count();
        if connecting >= 2 || self.probes_out.len() >= MAX_PROBES {
            return;
        }
        if want == 1
            && self
                .last_attempt
                .is_some_and(|t0| now.saturating_duration_since(t0) < t.link_retry)
        {
            return;
        }
        let own = self.own_ip;
        let mut preferred = Vec::new();
        let mut others = Vec::new();
        for e in self.table.entries(now) {
            let busy = Some(e.ip) == own
                || self.links.values().any(|l| l.peer == e.ip)
                || self.probes_out.contains_key(&e.ip)
                || self.probes_in.keys().any(|k| *k.ip() == e.ip)
                || self
                    .tried
                    .get(&e.ip)
                    .is_some_and(|t0| now.saturating_duration_since(*t0) < t.retry_node);
            if busy || e.udp_port == 0 {
                continue;
            }
            if e.spare_primary != 0 {
                preferred.push((e.ip, e.udp_port));
            } else {
                others.push((e.ip, e.udp_port));
            }
        }
        let pool = if preferred.is_empty() {
            others
        } else {
            preferred
        };
        if pool.is_empty() {
            return;
        }
        let (ip, port) = pool[Self::rand_below(pool.len())];
        self.last_attempt = Some(now);
        self.start_probe(SocketAddrV4::new(ip, port), now);
    }

    // -- P-frame receive procedure (§5.5) -------------------------------------------------------

    pub(super) fn on_pframe(&mut self, id: LinkId, frame: &PFrame, now: Instant) {
        let m = self.metrics();
        NodeMetrics::inc(&m.frames_in);
        let Some(link) = self.links.get_mut(&id) else {
            return;
        };
        link.last_rx = now;
        // One peer must not make the node process and relay frames at line rate.
        if !link.rate.allow(
            now,
            RATE_WINDOW,
            u64::from(self.env.cfg.link_frames_per_second),
        ) {
            NodeMetrics::inc(&self.metrics().frames_dropped);
            return;
        }
        let (peer, queue) = (link.peer, link.queue.clone());
        let h = frame.header;

        // 1. A node may only introduce frames it created; loops back to the origin end here.
        if (h.hop == 0 && h.origin != peer) || Some(h.origin) == self.own_ip {
            NodeMetrics::inc(&self.metrics().frames_dropped);
            return;
        }
        // 1b. Origins that cannot be nodes, or are blocklisted, are forged or unwanted; and a link
        // may introduce only so many origins the table has never seen, or one peer could mint
        // an entry (and a fresh flood budget) per forged address.
        let new_origin = h.hop > 0 && !self.table.contains(h.origin, now);
        let admitted = !self.blocked(h.origin)
            && self.routable(h.origin)
            && (!new_origin
                || self.links.get_mut(&id).is_some_and(|l| {
                    l.new_origins.allow(
                        now,
                        NEW_ORIGIN_WINDOW,
                        u64::from(self.env.cfg.new_origins_per_link_minute),
                    )
                }));
        if !admitted {
            debug!(origin = %h.origin, "frame from an unacceptable origin dropped");
            NodeMetrics::inc(&self.metrics().frames_dropped);
            return;
        }
        // 2. The peer evidently has a frame we still hold for it.
        if queue.remove_waiting(&h.identity()) {
            NodeMetrics::inc(&self.metrics().frames_dropped);
            return;
        }
        // 3./4. Duplicate and rate test.
        let touch = Touch {
            ip: h.origin,
            udp_port: h.udp_port,
            tcp_port: h.tcp_port,
            spare_primary: h.spare_primary,
            spare_secondary: h.spare_secondary,
        };
        if self
            .table
            .dup_check(touch, h.sequence, frame.dup_checksum(), now)
        {
            trace!(origin = %h.origin, seq = h.sequence, "duplicate frame");
            NodeMetrics::inc(&self.metrics().frames_dropped);
            return;
        }
        // 5. Refresh the origin's entry.
        self.table.touch(touch, now);
        // 6. Deliver locally.
        self.deliver_pframe(frame, now);
        // 7./8. Relay.
        let Some(letter) = frame.letter() else {
            return;
        };
        let relayed = frame.relayed();
        if relayed.header.hop == 0 || relayed.header.hop >= plink::hop_limit(letter) {
            return;
        }
        let index = plink::queue_index(letter, relayed.header.hop);
        let mut sent = false;
        for l in self
            .links
            .values_mut()
            .filter(|l| l.established && l.id != id)
        {
            sent |= l.send(index, relayed.clone());
        }
        if sent {
            NodeMetrics::inc(&self.metrics().frames_relayed);
        }
    }

    fn deliver_pframe(&mut self, frame: &PFrame, now: Instant) {
        let h = frame.header;
        let Some(letter) = frame.letter() else {
            return;
        };
        match letter {
            b'N' => {
                if frame.payload.len() == 1 {
                    self.on_channel_query(SocketAddrV4::new(h.origin, h.udp_port), h.sequence, now);
                }
            }
            b'B' => {
                if self
                    .last_b
                    .is_some_and(|t| now.saturating_duration_since(t) < B_SPACING)
                {
                    return;
                }
                if let Ok(PBody::NodeList(records)) = frame.body() {
                    self.last_b = Some(now);
                    for r in records {
                        self.add_peer(r);
                    }
                }
            }
            b'S' | b'T' | b'U' | b'V' => match frame.body() {
                Ok(PBody::KeywordSearch(k)) => {
                    if let Some(q) = keyword_query(&k, self.env.cfg.max_search_terms) {
                        self.on_remote_search(h.origin, h.udp_port, h.sequence, &q, now);
                    }
                }
                Ok(PBody::HashSearch(k)) => {
                    self.on_remote_search(h.origin, h.udp_port, h.sequence, &hash_query(&k), now);
                }
                _ => debug!(letter = %(letter as char), "malformed search frame"),
            },
            _ => {}
        }
    }

    /// Records of table nodes with spare primary slots, for `D`/`E` replies.
    pub(super) fn spare_primary_records(
        &self,
        exclude: Ipv4Addr,
        now: Instant,
    ) -> Vec<wpnp_proto::cache::NodeRecord> {
        self.node_records(
            Filter::SparePrimary,
            wpnp_proto::udp::link::MAX_NODES,
            &[exclude],
            now,
        )
    }
}
