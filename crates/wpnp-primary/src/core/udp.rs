//! UDP: datagram dispatch, the link handshake `A`–`E` (04-primary §7), search results `N`.

use std::net::{Ipv4Addr, SocketAddrV4};

use tokio::sync::mpsc::error::TrySendError;
use tokio::time::Instant;
use tracing::{debug, trace};
use wpnp_cipher::udp_token_valid;
use wpnp_proto::Payload;
use wpnp_proto::cache::NodeRecord;
use wpnp_proto::frame::Frame;
use wpnp_proto::secondary::id::SEARCH_RESULT;
use wpnp_proto::udp::link::{
    LinkChallenge, LinkConfirm, LinkConnect, LinkNoSlot, LinkProbe, MAX_NODES,
};
use wpnp_proto::udp::result::{ResultDatagram, to_search_result};
use wpnp_proto::udp::seed::MAX_UPLOAD_BYTES;
use wpnp_proto::udp::{SeedAnswer, SeedQuery, SeedUpload, Token, UdpMessage};

use super::Core;
use crate::events::{NodeEvent, NodeMetrics, SeedKind};
use crate::index::MAX_RESULTS;
use crate::session::allow_from;
use crate::table::{Filter, Touch};

/// Smallest seed-query divisor a seed may set (04-primary §7.5).
const MIN_SEED_DIVISOR: u32 = 1801;

/// The divisor after a seed's `R` with `reply`: a reply below 1801 is ignored and the previous
/// divisor stays (04-primary §7.5).
fn next_divisor(current: u32, reply: u32) -> u32 {
    if reply >= MIN_SEED_DIVISOR {
        reply
    } else {
        current
    }
}

/// Responder records kept at most (04-primary §7.2).
const MAX_PENDING: usize = 4091;
/// Responder records kept for one address (its source ports share them).
const MAX_PENDING_PER_IP: usize = 8;
/// Window of the per-address datagram budget, and the addresses it tracks at most.
const RATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);
const MAX_RATE_ADDRESSES: usize = 8192;

/// Initiator side of a link handshake with one node.
pub(crate) struct OutProbe {
    pub(crate) tok1: Token,
    /// The `C` echo once the node's `B` arrived.
    pub(crate) confirm: Option<[u8; 12]>,
    pub(crate) started: Instant,
}

/// Responder record of a handshake in progress, keyed by the initiator's UDP address.
pub(crate) struct InProbe {
    pub(crate) tok1: Token,
    pub(crate) tok2: Token,
    pub(crate) spare_primary: u8,
    pub(crate) spare_secondary: u8,
    pub(crate) tcp_port: u16,
    /// The handshake started with a legacy `'5'` (§7.6) and is answered with `'2'`/`'4'`.
    pub(crate) legacy: bool,
    pub(crate) created: Instant,
}

impl Core {
    pub(super) fn on_udp(&mut self, from: SocketAddrV4, data: &[u8], now: Instant) {
        if self.blocked(*from.ip()) {
            trace!(%from, "datagram from a blocklisted address");
            return;
        }
        let per_second = u64::from(self.env.cfg.udp_datagrams_per_ip_per_second);
        if !allow_from(
            &mut self.udp_rate,
            *from.ip(),
            now,
            RATE_WINDOW,
            per_second,
            MAX_RATE_ADDRESSES,
        ) {
            NodeMetrics::inc(&self.metrics().frames_dropped);
            return;
        }
        let Ok(msg) = UdpMessage::decode(data) else {
            trace!(%from, "undecodable datagram");
            return;
        };
        match msg {
            UdpMessage::LinkProbe(a) => self.on_probe(from, a, false, now),
            UdpMessage::LegacyProbe(a) => {
                let probe = LinkProbe {
                    token: a.token,
                    spare_primary: a.spare_primary,
                    spare_secondary: a.spare_secondary,
                    tcp_port: a.tcp_port,
                };
                self.on_probe(from, probe, true, now);
            }
            UdpMessage::LegacyConfirm(c) | UdpMessage::LinkConfirm(c) => {
                self.on_confirm(from, c, now);
            }
            UdpMessage::LinkChallenge(b) => self.on_challenge(from, b),
            UdpMessage::LinkNoSlot(d) => self.on_no_slot(from, d, now),
            UdpMessage::LinkConnect(e) => self.on_connect_reply(from, e, now),
            UdpMessage::Result(r) => self.on_result(from, data, &r, now),
            UdpMessage::Announce(a) => self.on_announce(from, &a, now),
            UdpMessage::Tx(t) => self.on_tx(from, &t, now),
            UdpMessage::Transfer(t) => self.on_transfer_packet(from, t, now),
            UdpMessage::Whois(w) => self.on_whois(from, w, now),
            UdpMessage::Rename(r) => {
                self.emit(NodeEvent::Renamed {
                    old_name: r.old_name,
                    new_name: r.new_name,
                    from,
                });
            }
            UdpMessage::PortNotice { tcp_port } => {
                if let Some(e) = self.table.get(*from.ip(), now) {
                    e.tcp_port = tcp_port;
                    e.spare_secondary = e.spare_secondary.max(1);
                }
            }
            // The seed exchange, `^`, `~`, the lowercase family: optional (04-primary §7.5). The
            // `'n'` channel query is not answered: it would be an unauthenticated reflector; channel
            // queries come as P-frames.
            UdpMessage::SeedQuery(_) => self.seed_datagram(from, SeedKind::Query),
            UdpMessage::SeedAnswer(a) => {
                self.seed_datagram(from, SeedKind::Answer);
                self.on_seed_answer(from, &a, now);
            }
            UdpMessage::SeedUpload(_) => self.seed_datagram(from, SeedKind::Upload),
            // Heartbeats, node address lists, `'2'`/`'4'` (they only answer a `'5'` this node never
            // sends), pings, opaque datagrams and kinds added to the protocol crate later.
            _ => {}
        }
    }

    fn seed_datagram(&self, from: SocketAddrV4, kind: SeedKind) {
        NodeMetrics::inc(&self.metrics().seed_in);
        self.emit(NodeEvent::SeedDatagram { from, kind });
    }

    // -- seed exchange (04-primary §7.5) --------------------------------------------------------

    /// Maybe send a `'Q'` to one of the configured seeds: at most once per
    /// [`Timers::seed_query`](crate::Timers::seed_query), and then only with probability
    /// 1 / `seed_divisor` per tick.
    fn tick_seeds(&mut self, now: Instant) {
        let wait = self.env.cfg.timers.probe_reply;
        self.seeds_out
            .retain(|_, (_, sent)| now.saturating_duration_since(*sent) < wait);
        if self.env.cfg.seeds.is_empty() || now < self.next_seed_query {
            return;
        }
        if Self::rand_below(usize::try_from(self.seed_divisor).unwrap_or(usize::MAX)) != 0 {
            return;
        }
        let seed = self.env.cfg.seeds[Self::rand_below(self.env.cfg.seeds.len())];
        let token = Self::new_token();
        self.seeds_out.insert(seed, (token, now));
        self.next_seed_query = now + self.env.cfg.timers.seed_query;
        self.send_udp(seed, &UdpMessage::SeedQuery(SeedQuery { token }));
    }

    /// The answer of a seed to our `'Q'`: it must come from the address asked, echo the token and
    /// carry a valid second token, or it is dropped. `'R'` ends the exchange (its interval is the
    /// new divisor when at least 1801); `'S'` is answered with a `'T'` carrying this node's list.
    fn on_seed_answer(&mut self, from: SocketAddrV4, a: &SeedAnswer, now: Instant) {
        let Some((token, _)) = self.seeds_out.get(&from) else {
            return;
        };
        if *token != a.echo || !udp_token_valid(&a.token) {
            return;
        }
        self.seeds_out.remove(&from);
        if !a.wants_upload {
            self.seed_divisor = next_divisor(self.seed_divisor, a.interval);
            return;
        }
        let mut echo = [0u8; 12];
        echo[..6].copy_from_slice(&a.echo);
        echo[6..].copy_from_slice(&a.token);
        let nodes = self.node_records(Filter::Any, MAX_UPLOAD_BYTES / NodeRecord::LEN, &[], now);
        let count = nodes.len();
        self.send_udp(from, &UdpMessage::SeedUpload(SeedUpload { echo, nodes }));
        NodeMetrics::inc(&self.metrics().seeds_uploaded);
        self.emit(NodeEvent::SeedUploaded {
            seed: from,
            nodes: count,
        });
    }

    // -- initiator ----------------------------------------------------------------------------

    /// Send an `A` to a node (§7.1 step 1).
    pub(super) fn start_probe(&mut self, target: SocketAddrV4, now: Instant) {
        let ip = *target.ip();
        if self.probes_out.contains_key(&ip) {
            return;
        }
        let tok1 = Self::new_token();
        self.probes_out.insert(
            ip,
            OutProbe {
                tok1,
                confirm: None,
                started: now,
            },
        );
        self.tried.insert(ip, now);
        let a = LinkProbe {
            token: tok1,
            spare_primary: self.spare_primary(),
            spare_secondary: self.spare_secondary(),
            tcp_port: self.env.tcp_port,
        };
        self.send_udp(target, &UdpMessage::LinkProbe(a));
    }

    fn on_challenge(&mut self, from: SocketAddrV4, b: LinkChallenge) {
        let Some(p) = self.probes_out.get_mut(from.ip()) else {
            return;
        };
        if p.tok1 != b.echo || !udp_token_valid(&b.token) {
            return;
        }
        let echo = b.echo_bytes();
        p.confirm = Some(echo);
        self.send_udp(from, &UdpMessage::LinkConfirm(LinkConfirm { echo }));
    }

    /// Whether `echo` belongs to our open probe of `ip`; a matching probe is consumed.
    fn take_probe(&mut self, ip: Ipv4Addr, echo: &[u8; 12]) -> bool {
        if self
            .probes_out
            .get(&ip)
            .is_some_and(|p| p.confirm.as_ref() == Some(echo))
        {
            self.probes_out.remove(&ip);
            true
        } else {
            false
        }
    }

    fn learn_nodes(&mut self, nodes: Vec<wpnp_proto::cache::NodeRecord>, your_ip: Ipv4Addr) {
        for r in nodes {
            if r.ip != your_ip {
                self.add_peer(r.clamped());
            }
        }
    }

    fn on_no_slot(&mut self, from: SocketAddrV4, d: LinkNoSlot, now: Instant) {
        if !self.take_probe(*from.ip(), &d.echo) {
            return;
        }
        self.learn_own_ip(d.your_ip, false);
        if let Some(e) = self.table.get(*from.ip(), now) {
            e.spare_primary = 0;
        }
        self.learn_nodes(d.nodes, d.your_ip);
    }

    fn on_connect_reply(&mut self, from: SocketAddrV4, e: LinkConnect, now: Instant) {
        let ip = *from.ip();
        if !self.take_probe(ip, &e.echo) {
            return;
        }
        self.learn_own_ip(e.your_ip, false);
        let (sp, ss) = self
            .table
            .get(ip, now)
            .map_or((1, 0), |n| (n.spare_primary.max(1), n.spare_secondary));
        self.table.touch(
            Touch {
                ip,
                udp_port: from.port(),
                tcp_port: e.tcp_port,
                spare_primary: sp,
                spare_secondary: ss,
            },
            now,
        );
        self.learn_nodes(e.nodes, e.your_ip);

        let known_peer = e
            .peers
            .iter()
            .any(|p| self.links.values().any(|l| l.peer == *p));
        let connecting = self
            .links
            .values()
            .filter(|l| l.outgoing && !l.established)
            .count();
        // Without a public own address a node stamps frames with a placeholder and the
        // original's links never form (§3.4); do not link either.
        if e.tcp_port != 0
            && self.own_ip.is_some()
            && !known_peer
            && !self.links.values().any(|l| l.peer == ip)
            && self.links.len() < usize::from(self.env.limits.link_max)
            && connecting < 2
        {
            self.start_connect(SocketAddrV4::new(ip, e.tcp_port), now);
        }
    }

    // -- responder ----------------------------------------------------------------------------

    fn on_probe(&mut self, from: SocketAddrV4, a: LinkProbe, legacy: bool, now: Instant) {
        if !udp_token_valid(&a.token) || Some(*from.ip()) == self.own_ip {
            return;
        }
        let tok2 = match self.probes_in.get(&from) {
            Some(p) if p.tok1 == a.token => p.tok2,
            _ => {
                if !self.probes_in.contains_key(&from) {
                    let from_ip = self
                        .probes_in
                        .keys()
                        .filter(|k| k.ip() == from.ip())
                        .count();
                    if self.probes_in.len() >= MAX_PENDING || from_ip >= MAX_PENDING_PER_IP {
                        return;
                    }
                }
                let tok2 = Self::new_token();
                self.probes_in.insert(
                    from,
                    InProbe {
                        tok1: a.token,
                        tok2,
                        spare_primary: a.spare_primary,
                        spare_secondary: a.spare_secondary,
                        tcp_port: a.tcp_port,
                        legacy,
                        created: now,
                    },
                );
                tok2
            }
        };
        let b = LinkChallenge {
            echo: a.token,
            token: tok2,
        };
        let reply = if legacy {
            UdpMessage::LegacyChallenge(b)
        } else {
            UdpMessage::LinkChallenge(b)
        };
        self.send_udp(from, &reply);
    }

    fn on_confirm(&mut self, from: SocketAddrV4, c: LinkConfirm, now: Instant) {
        let Some(p) = self.probes_in.get(&from) else {
            return;
        };
        if c.echo[..6] != p.tok1 || c.echo[6..] != p.tok2 {
            return;
        }
        let ip = *from.ip();
        self.table.touch(
            Touch {
                ip,
                udp_port: from.port(),
                tcp_port: p.tcp_port,
                spare_primary: p.spare_primary,
                spare_secondary: p.spare_secondary,
            },
            now,
        );
        let free = self
            .env
            .limits
            .link_max
            .saturating_sub(u16::try_from(self.links.len()).unwrap_or(u16::MAX));
        let legacy = p.legacy;
        let nodes = self.spare_primary_records(ip, now);
        if free == 0 || legacy {
            let d = LinkNoSlot {
                echo: c.echo,
                your_ip: ip,
                nodes,
            };
            let reply = if legacy {
                UdpMessage::LegacyNodes(d)
            } else {
                UdpMessage::LinkNoSlot(d)
            };
            self.send_udp(from, &reply);
        } else {
            let mut peers: Vec<Ipv4Addr> = self
                .links
                .values()
                .filter(|l| l.established)
                .map(|l| l.peer)
                .collect();
            peers.truncate(MAX_NODES);
            self.send_udp(
                from,
                &UdpMessage::LinkConnect(LinkConnect {
                    echo: c.echo,
                    tcp_port: self.env.tcp_port,
                    your_ip: ip,
                    peers,
                    nodes,
                }),
            );
        }
    }

    pub(super) fn tick_udp(&mut self, now: Instant) {
        self.tick_seeds(now);
        let t = &self.env.cfg.timers;
        self.probes_out.retain(|_, p| {
            let age = now.saturating_duration_since(p.started);
            age < t.probe_total && (p.confirm.is_some() || age < t.probe_reply)
        });
        self.probes_in
            .retain(|_, p| now.saturating_duration_since(p.created) < t.pending_record);
        self.udp_rate.retain(|_, c| c.active(now, RATE_WINDOW));
        self.result_rate.retain(|_, c| c.active(now, RATE_WINDOW));
        let keep = t.retry_node * 2;
        self.tried
            .retain(|_, t0| now.saturating_duration_since(*t0) < keep);
    }

    // -- search results ---------------------------------------------------------------------

    /// A UDP `N` (§10.3): forward it as `0x177A` to the secondary that searched.
    fn on_result(&mut self, from: SocketAddrV4, raw: &[u8], r: &ResultDatagram, now: Instant) {
        if !self.table.contains(*from.ip(), now) {
            debug!(%from, "result from an unknown node");
            return;
        }
        if !self.sessions.values().any(|s| s.recent.knows(r.search_id)) {
            return;
        }
        let seen = self
            .results_seen
            .entry((*from.ip(), r.search_id))
            .or_insert((0, now));
        if seen.0 >= u32::try_from(MAX_RESULTS).unwrap_or(40) {
            return;
        }
        seen.0 += 1;
        let (ttl, max) = (
            self.env.cfg.timers.search_ttl,
            self.env.cfg.max_results_per_search,
        );
        let Some((session, search_id)) = self.sessions.iter_mut().find_map(|(id, s)| {
            s.recent
                .take_result(r.search_id, now, ttl, max)
                .map(|x| (*id, x))
        }) else {
            return;
        };
        let payload = to_search_result(raw, search_id, from);
        // Results are lossy: a secondary whose queue is full misses some, it is not
        // disconnected for them (nodes other than the searcher choose how many arrive).
        let Some(s) = self.sessions.get_mut(&session) else {
            return;
        };
        match s.out.try_send(Frame::new(SEARCH_RESULT, payload)) {
            Ok(()) => {
                s.last_tx = now;
                NodeMetrics::inc(&self.metrics().results_delivered);
                self.emit(NodeEvent::ResultDelivered {
                    secondary: self.session_name(session),
                    search_id,
                });
            }
            Err(TrySendError::Full(_)) => {
                NodeMetrics::inc(&self.metrics().frames_dropped);
            }
            Err(TrySendError::Closed(_)) => self.drop_session(session),
        }
    }

    /// Nodes of the table with a free secondary slot, for lists to secondaries.
    pub(super) fn alt_records(&self, now: Instant) -> Vec<wpnp_proto::cache::NodeRecord> {
        self.node_records(Filter::SpareSecondary, 8, &[], now)
            .into_iter()
            .map(|mut r| {
                r.age_s = 0;
                r
            })
            .collect()
    }
}

#[cfg(test)]
mod divisor_tests {
    use super::next_divisor;

    #[test]
    fn a_small_reply_keeps_the_previous_divisor() {
        assert_eq!(next_divisor(36_000, 1800), 36_000);
        assert_eq!(next_divisor(5000, 0), 5000);
        assert_eq!(next_divisor(36_000, 1801), 1801);
        assert_eq!(next_divisor(1801, 90_000), 90_000);
    }
}
