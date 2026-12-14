//! Searches: flooding the mesh, answering other nodes' searches from the local indexes and
//! delivering results (04-primary §10).

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::time::Instant;
use tracing::debug;
use wpnp_proto::Payload;
use wpnp_proto::plink::{self, HashSearchFrame, KeywordSearchFrame, PBody};
use wpnp_proto::secondary::{
    HashSearch, KeywordSearch, PrimaryMessage as ToSecondary, SearchResult,
};
use wpnp_proto::types::{LineType, QueueStatus, SharedFile, UserName};
use wpnp_proto::udp::UdpMessage;
use wpnp_proto::udp::result::ResultDatagram;

use super::{Core, SessionId};
use crate::events::{Metrics, NodeEvent};
use crate::index::{MAX_RESULTS, Query, Target, parse_keywords};

/// The query of a keyword search frame; `None` when the stop-list gate says it matches nothing.
pub(super) fn keyword_query(k: &KeywordSearchFrame) -> Option<Query> {
    Some(Query {
        target: Target::Keywords(parse_keywords(k.keywords.as_bytes())?),
        min_line_type: k.min_line_type.to_u8(),
        media: k.media,
    })
}

pub(super) fn hash_query(h: &HashSearchFrame) -> Query {
    Query {
        target: Target::Digest(h.digest),
        min_line_type: h.min_line_type.to_u8(),
        media: h.media,
    }
}

/// Window of the budgets for searches of other nodes.
const BUDGET_WINDOW: Duration = Duration::from_secs(1);

/// A file found in a local index with its owner.
struct Match {
    file: SharedFile,
    line_type: LineType,
    owner_ip: Ipv4Addr,
    owner: UserName,
    status: QueueStatus,
}

impl Core {
    pub(super) fn on_keyword_search(&mut self, id: SessionId, k: &KeywordSearch, now: Instant) {
        let Some(user) = self.session_user(id) else {
            return;
        };
        // §10.1 step 3: a request whose both strings are empty is dropped.
        if k.keywords.is_empty() && k.second.is_empty() {
            return;
        }
        let frame = KeywordSearchFrame {
            firewalled: user.tcp_port == 0,
            min_line_type: k.filter.min_line_type,
            media: k.filter.media,
            keywords: k.keywords.clone(),
            second: k.second.clone(),
        };
        let query = keyword_query(&frame);
        self.start_search(id, k.search_id, &PBody::KeywordSearch(frame), query, now);
    }

    pub(super) fn on_hash_search(&mut self, id: SessionId, h: &HashSearch, now: Instant) {
        let Some(user) = self.session_user(id) else {
            return;
        };
        let frame = HashSearchFrame {
            firewalled: user.tcp_port == 0,
            min_line_type: h.filter.min_line_type,
            media: h.filter.media,
            digest: h.digest,
        };
        let query = hash_query(&frame);
        self.start_search(id, h.search_id, &PBody::HashSearch(frame), Some(query), now);
    }

    /// Flood a secondary's search and run it against the local indexes (§10.2).
    fn start_search(
        &mut self,
        id: SessionId,
        search_id: u32,
        body: &PBody,
        query: Option<Query>,
        now: Instant,
    ) {
        let Ok(payload) = body.to_bytes() else {
            return;
        };
        let key = plink::dup_checksum(&payload);
        let sequence = self.next_sequence();
        let Some(s) = self.sessions.get_mut(&id) else {
            return;
        };
        if !s.limiter.allow(key, now) {
            debug!(id, "search limiter: refused");
            return;
        }
        s.recent.add(search_id, sequence);
        if let Some(frame) = self.frame_with(sequence, payload) {
            self.flood(&frame);
        }
        Metrics::inc(&self.metrics().searches_flooded);
        self.emit(NodeEvent::SearchFlooded {
            secondary: self.session_name(id),
            search_id,
            sequence,
        });
        if let Some(q) = query {
            self.answer_local(id, search_id, sequence, &q, now);
        }
    }

    /// Matches of `q` in the indexes of all local secondaries, and the number of index entries
    /// examined to find them.
    fn collect_matches(&self, q: &Query, scan_limit: u64) -> (Vec<Match>, u64) {
        let mut out: Vec<Match> = Vec::new();
        let mut scanned = 0u64;
        for s in self.sessions.values() {
            let Some(l) = &s.login else {
                continue;
            };
            let mut hits = Vec::new();
            let left = usize::try_from(scan_limit - scanned).unwrap_or(usize::MAX);
            scanned += s.index.search(
                q,
                l.line_type.to_u8(),
                &mut hits,
                MAX_RESULTS - out.len(),
                left,
            ) as u64;
            for f in hits {
                let Some(file) = f.to_shared() else {
                    continue;
                };
                out.push(Match {
                    file,
                    line_type: l.line_type,
                    owner_ip: *s.addr.ip(),
                    owner: l.name.clone(),
                    status: s.status.clone(),
                });
            }
            if out.len() >= MAX_RESULTS || scanned >= scan_limit {
                break;
            }
        }
        (out, scanned)
    }

    /// The search of `id` also runs against this node's own indexes; hits go straight back as
    /// `0x177A` (§10.2 step 6).
    fn answer_local(
        &mut self,
        id: SessionId,
        search_id: u32,
        sequence: u32,
        q: &Query,
        now: Instant,
    ) {
        let (matches, scanned) =
            self.collect_matches(q, self.env.cfg.search_scan_budget_per_second);
        self.scanned.used(now, BUDGET_WINDOW);
        self.scanned.add(scanned);
        let mut tag = [0u8; 5];
        tag[0] = b'N';
        tag[1..].copy_from_slice(&sequence.to_le_bytes());
        let primary_ip = self.own_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let primary_udp_port = self.env.udp_port;
        for m in matches {
            let msg = ToSecondary::SearchResult(SearchResult {
                search_id,
                primary_ip,
                primary_udp_port,
                relay_tag: tag,
                file: m.file,
                line_type: m.line_type,
                line_flags: 0,
                owner_ip: m.owner_ip,
                user: m.owner,
                queue_status: m.status,
            });
            if !self.send_to_secondary(id, &msg) {
                return;
            }
            Metrics::inc(&self.metrics().results_delivered);
        }
    }

    /// A search from another node: answer with one result datagram per hit (§10.3).
    ///
    /// The origin of a frame can be forged and every hit becomes a datagram to it, so nothing is
    /// answered to an address that cannot be a node or is blocklisted. The core also bounds the
    /// work other nodes can make it do: at most `remote_searches_per_second` searches and
    /// `search_scan_budget_per_second` examined entries per second; the rest is dropped.
    pub(super) fn on_remote_search(
        &mut self,
        origin: Ipv4Addr,
        udp_port: u16,
        sequence: u32,
        q: &Query,
        now: Instant,
    ) {
        if udp_port == 0 || !self.routable(origin) || self.blocked(origin) {
            return;
        }
        let cfg = &self.env.cfg;
        let (per_second, scan_budget) = (
            u64::from(cfg.remote_searches_per_second),
            cfg.search_scan_budget_per_second,
        );
        if !self.remote_searches.allow(now, BUDGET_WINDOW, per_second)
            || self.scanned.used(now, BUDGET_WINDOW) >= scan_budget
        {
            debug!(%origin, sequence, "remote search over budget; dropped");
            Metrics::inc(&self.metrics().frames_dropped);
            return;
        }
        Metrics::inc(&self.metrics().searches_received);
        let left = scan_budget - self.scanned.used(now, BUDGET_WINDOW);
        let (matches, scanned) = self.collect_matches(q, left);
        self.scanned.add(scanned);
        let n = matches.len();
        let to = SocketAddrV4::new(origin, udp_port);
        for m in matches {
            self.send_udp(
                to,
                &UdpMessage::Result(ResultDatagram {
                    search_id: sequence,
                    file: m.file,
                    line_type: m.line_type,
                    owner_ip: m.owner_ip,
                    owner: m.owner,
                    queue: m.status,
                }),
            );
            Metrics::inc(&self.metrics().results_sent);
        }
        self.emit(NodeEvent::SearchReceived {
            origin,
            sequence,
            results: n,
        });
    }
}
