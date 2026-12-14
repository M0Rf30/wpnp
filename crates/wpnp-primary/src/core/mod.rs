//! The node core: one task that owns all state (04-primary).
//!
//! Network tasks (UDP receive, TCP accept, link and session I/O) only forward decoded input to
//! the core as [`Msg`]; the core is synchronous and never awaits while it handles a message.

mod chat;
mod links;
mod search;
mod sessions;
mod transfer;
mod txn;
mod udp;

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use bytes::Bytes;
use rand::RngExt;
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, interval};
use tracing::{debug, trace};
use wpnp_cipher::{udp_encode, udp_token_generate};
use wpnp_proto::Payload;
use wpnp_proto::cache::{Blocklist, NodeRecord};
use wpnp_proto::chat::ChannelAnnouncer;
use wpnp_proto::frame::Frame;
use wpnp_proto::plink::{self, PFrame, PHeader};
use wpnp_proto::session::FromPrimary as ToSecondary;
use wpnp_proto::udp::{Token, UdpMessage};

use crate::config::{NodeConfig, SlotLimits, Tuning};
use crate::events::{LinkInfo, NodeEvent, NodeMetrics, NodeStatus, SecondaryInfo};
use crate::queue::LinkQueue;
use crate::session::WindowCounter;
use crate::table::{Filter, NodeTable};

/// How often the node-table snapshot for `NodeHandle::node_source` is refreshed.
const NODE_SNAPSHOT: std::time::Duration = std::time::Duration::from_secs(5);
/// Most records of that snapshot.
const NODE_SNAPSHOT_MAX: usize = 512;

/// Equal consecutive `D`/`E` reports needed to adopt an own address (§3.4).
const OWN_IP_REPORTS: u8 = 3;

/// Whether `ip` may become the node's own address: not private, loopback, link-local, `0.x`
/// or the broadcast address (§3.4), unless private addresses are allowed (loopback tests).
pub(crate) fn adoptable(ip: Ipv4Addr, allow_private: bool) -> bool {
    if ip.is_unspecified() || ip.is_broadcast() || ip.octets()[0] == 0 {
        return false;
    }
    allow_private || !(ip.is_private() || ip.is_loopback() || ip.is_link_local())
}

pub(crate) type LinkId = u64;
pub(crate) type SessionId = u64;

/// Everything the network tasks tell the core.
pub(crate) enum Msg {
    /// A decrypted datagram.
    Udp { from: SocketAddrV4, data: Bytes },
    /// An incoming connection announced a `0x50` block.
    AdmitLink {
        peer: SocketAddrV4,
        queue: Arc<LinkQueue>,
        reply: oneshot::Sender<Admission>,
    },
    /// An incoming connection announced a `0x52` block.
    AdmitSession {
        peer: SocketAddrV4,
        out: mpsc::Sender<Frame>,
        /// The node's own user (in-process connection).
        local: bool,
        reply: oneshot::Sender<Admission>,
    },
    /// The handshake of a link finished.
    LinkEstablished(LinkId),
    /// A P-frame arrived.
    LinkFrame { id: LinkId, frame: PFrame },
    /// A link ended (error, close, failed connect).
    LinkClosed(LinkId),
    /// The handshake of a secondary session finished.
    SessionOpen(SessionId),
    /// A frame arrived from a secondary.
    SessionFrame { id: SessionId, frame: Frame },
    /// A secondary connection ended.
    SessionClosed(SessionId),
    /// Records from a peer cache.
    Nodes(Vec<NodeRecord>),
    /// Add a node to the table.
    AddPeer(NodeRecord),
    /// Observation and control requests of the handle.
    Query(Query),
    /// Stop the node.
    Shutdown,
}

/// A request of a [`NodeHandle`](crate::NodeHandle) that the core answers.
pub(crate) enum Query {
    Secondaries(oneshot::Sender<Vec<SecondaryInfo>>),
    Links(oneshot::Sender<Vec<LinkInfo>>),
    Nodes(usize, oneshot::Sender<Vec<NodeRecord>>),
    Tune(Tuning, oneshot::Sender<Tuning>),
    /// Disconnect the secondary of this full user name; answers whether one was found.
    Kick(Vec<u8>, oneshot::Sender<bool>),
}

/// The core's answer to an admission request.
pub(crate) enum Admission {
    /// Go ahead; the connection has this id.
    Accept(u64),
    /// Answer cache-style with these nodes, then close (04-primary §8.4).
    Cache(Vec<NodeRecord>),
    /// Close without an answer.
    Refuse,
}

/// State shared with the handles.
pub(crate) struct Shared {
    pub(crate) events: broadcast::Sender<NodeEvent>,
    pub(crate) status: watch::Sender<NodeStatus>,
    pub(crate) tuning: watch::Sender<Tuning>,
    /// Snapshot of the node table for [`NodeHandle::node_source`](crate::NodeHandle::node_source).
    pub(crate) nodes: watch::Sender<Arc<Vec<NodeRecord>>>,
    pub(crate) metrics: Arc<NodeMetrics>,
}

/// Static facts of the node.
pub(crate) struct Env {
    pub(crate) cfg: NodeConfig,
    pub(crate) limits: SlotLimits,
    pub(crate) tcp_port: u16,
    pub(crate) udp_port: u16,
    /// Address the sockets are bound to, when specific.
    pub(crate) bound_ip: Option<Ipv4Addr>,
    /// The community blocklist; connections, datagrams and frames from listed addresses are
    /// refused.
    pub(crate) blocklist: Option<watch::Receiver<Arc<Blocklist>>>,
}

pub(crate) struct Core {
    pub(crate) env: Env,
    pub(crate) rx: mpsc::Receiver<Msg>,
    pub(crate) tx: mpsc::Sender<Msg>,
    pub(crate) udp: Arc<UdpSocket>,
    pub(crate) shared: Arc<Shared>,
    pub(crate) channel: Option<Arc<dyn ChannelAnnouncer>>,

    pub(crate) own_ip: Option<Ipv4Addr>,
    /// `own_ip` was configured or is the bound address; replies of other nodes do not change it.
    pub(crate) own_ip_fixed: bool,
    /// The address `D`/`E` replies reported last and how many times in a row (§3.4).
    pub(crate) own_ip_reports: Option<(Ipv4Addr, u8)>,
    pub(crate) table: NodeTable,
    pub(crate) counter: u32,
    pub(crate) next_id: u64,

    pub(crate) links: HashMap<LinkId, links::Link>,
    pub(crate) probes_out: HashMap<Ipv4Addr, udp::OutProbe>,
    pub(crate) probes_in: HashMap<SocketAddrV4, udp::InProbe>,
    /// Datagrams received from each address in the current second.
    pub(crate) udp_rate: HashMap<Ipv4Addr, WindowCounter>,
    pub(crate) tried: HashMap<Ipv4Addr, Instant>,
    pub(crate) last_attempt: Option<Instant>,
    pub(crate) last_b: Option<Instant>,
    pub(crate) next_z: Instant,
    pub(crate) next_purge: Instant,
    pub(crate) next_fetch: Instant,
    pub(crate) fetching: bool,
    pub(crate) next_snapshot: Instant,
    /// Outgoing seed queries awaiting an answer: the token sent and when.
    pub(crate) seeds_out: HashMap<SocketAddrV4, (Token, Instant)>,
    pub(crate) next_seed_query: Instant,
    pub(crate) seed_divisor: u32,
    /// Background tasks the core started (link connects, cache fetches); they end with it.
    pub(crate) tasks: JoinSet<()>,

    pub(crate) sessions: HashMap<SessionId, sessions::Session>,
    pub(crate) by_name: HashMap<Vec<u8>, SessionId>,

    pub(crate) results_seen: HashMap<(Ipv4Addr, u32), (u32, Instant)>,
    pub(crate) tx_out: HashMap<(Ipv4Addr, Token), txn::TxOut>,
    pub(crate) tx_in: HashMap<(u8, SocketAddrV4, Token), txn::TxIn>,
    /// Packed browse listings of local users by session and index version, shared by the
    /// responder records that use them.
    pub(crate) browse_cache: HashMap<SessionId, (u64, Arc<Vec<Bytes>>)>,
    pub(crate) whois_out: HashMap<Token, txn::WhoisOut>,
    pub(crate) pm_waiting: HashMap<[u8; 12], txn::PmWaiting>,
    pub(crate) m_out: HashMap<(Ipv4Addr, Token), transfer::MOut>,
    pub(crate) m_in: HashMap<(SocketAddrV4, Token), transfer::MIn>,
    pub(crate) channel_tokens: VecDeque<chat::ChannelQuery>,
    pub(crate) last_channel_query: Option<Instant>,
    /// When a channel announcement last went to each origin.
    pub(crate) announced: HashMap<Ipv4Addr, Instant>,
    /// Searches of other nodes answered in the current second.
    pub(crate) remote_searches: WindowCounter,
    /// Index entries examined in the current second.
    pub(crate) scanned: WindowCounter,
    /// Result datagrams sent to each origin of a search in the current second.
    pub(crate) result_rate: HashMap<Ipv4Addr, WindowCounter>,
    /// Where the next search starts among the sessions, so that a search cut off by its budget
    /// does not always leave the same sessions unsearched.
    pub(crate) search_rotor: usize,
    /// Bytes of all session indexes, and per source address.
    pub(crate) index_total: usize,
    pub(crate) index_by_ip: HashMap<Ipv4Addr, usize>,
}

impl Core {
    pub(crate) fn new(
        env: Env,
        rx: mpsc::Receiver<Msg>,
        tx: mpsc::Sender<Msg>,
        udp: Arc<UdpSocket>,
        shared: Arc<Shared>,
        channel: Option<Arc<dyn ChannelAnnouncer>>,
    ) -> Self {
        let now = Instant::now();
        let t = env.cfg.timers.clone();
        let allow_private = env.cfg.allow_private_own_ip;
        let own_ip = env
            .cfg
            .advertised_ip
            .or(env.bound_ip.filter(|ip| adoptable(*ip, allow_private)));
        Self {
            seeds_out: HashMap::new(),
            next_seed_query: now,
            seed_divisor: env.cfg.seed_divisor.max(1),
            tasks: JoinSet::new(),
            table: NodeTable::new(t.node_ttl, env.cfg.max_table_entries),
            next_z: now + t.z_frame,
            next_purge: now + t.purge,
            next_fetch: now,
            next_snapshot: now,
            env,
            rx,
            tx,
            udp,
            shared,
            channel,
            own_ip,
            own_ip_fixed: own_ip.is_some(),
            own_ip_reports: None,
            counter: plink::SEQUENCE_START,
            next_id: 1,
            links: HashMap::new(),
            probes_out: HashMap::new(),
            probes_in: HashMap::new(),
            udp_rate: HashMap::new(),
            tried: HashMap::new(),
            last_attempt: None,
            last_b: None,
            fetching: false,
            sessions: HashMap::new(),
            by_name: HashMap::new(),
            results_seen: HashMap::new(),
            tx_out: HashMap::new(),
            tx_in: HashMap::new(),
            browse_cache: HashMap::new(),
            whois_out: HashMap::new(),
            pm_waiting: HashMap::new(),
            m_out: HashMap::new(),
            m_in: HashMap::new(),
            channel_tokens: VecDeque::new(),
            last_channel_query: None,
            announced: HashMap::new(),
            remote_searches: WindowCounter::default(),
            scanned: WindowCounter::default(),
            result_rate: HashMap::new(),
            search_rotor: 0,
            index_total: 0,
            index_by_ip: HashMap::new(),
        }
    }

    /// Run until [`Msg::Shutdown`].
    pub(crate) async fn run(mut self) {
        let mut ticker = interval(self.env.cfg.timers.tick);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        for rec in self.env.cfg.peers.clone() {
            self.add_peer(rec);
        }
        self.publish_status(Instant::now());
        loop {
            tokio::select! {
                msg = self.rx.recv() => match msg {
                    None | Some(Msg::Shutdown) => break,
                    Some(m) => self.handle(m),
                },
                _ = ticker.tick() => self.tick(),
            }
        }
        self.shutdown();
    }

    fn handle(&mut self, msg: Msg) {
        let now = Instant::now();
        match msg {
            Msg::Udp { from, data } => self.on_udp(from, &data, now),
            Msg::AdmitLink { peer, queue, reply } => {
                let a = if self.blocked(*peer.ip()) {
                    Admission::Refuse
                } else {
                    self.admit_link(peer, queue, now)
                };
                let _ = reply.send(a);
            }
            Msg::AdmitSession {
                peer,
                out,
                local,
                reply,
            } => {
                let a = if !local && self.blocked(*peer.ip()) {
                    Admission::Refuse
                } else {
                    self.admit_session(peer, out, local, now)
                };
                let _ = reply.send(a);
            }
            Msg::LinkEstablished(id) => self.on_link_established(id, now),
            Msg::LinkFrame { id, frame } => self.on_pframe(id, &frame, now),
            Msg::LinkClosed(id) => self.drop_link(id, "closed"),
            Msg::SessionOpen(id) => self.on_session_open(id, now),
            Msg::SessionFrame { id, frame } => self.on_session_frame(id, &frame, now),
            Msg::SessionClosed(id) => self.drop_session(id),
            Msg::Nodes(records) => {
                self.fetching = false;
                for r in records {
                    self.add_peer(r);
                }
            }
            Msg::AddPeer(r) => self.add_peer(r),
            Msg::Query(q) => self.on_query(q, now),
            Msg::Shutdown => {}
        }
    }

    fn on_query(&mut self, q: Query, now: Instant) {
        match q {
            Query::Secondaries(reply) => {
                let _ = reply.send(self.secondary_infos(now));
            }
            Query::Links(reply) => {
                let mut v: Vec<LinkInfo> = self
                    .links
                    .values()
                    .filter(|l| l.established)
                    .map(|l| LinkInfo {
                        peer: l.peer,
                        outgoing: l.outgoing,
                        up: now.saturating_duration_since(l.started),
                    })
                    .collect();
                v.sort_by_key(|l| l.peer);
                let _ = reply.send(v);
            }
            Query::Nodes(max, reply) => {
                let mut v: Vec<NodeRecord> =
                    self.table.entries(now).map(|e| e.record(now)).collect();
                v.sort_by_key(|r| r.ip);
                v.truncate(max);
                let _ = reply.send(v);
            }
            Query::Tune(t, reply) => {
                t.apply_to(&mut self.env.cfg);
                self.env.limits = t.limits;
                self.publish_status(now);
                let now_in_force = Tuning::of(&self.env.cfg);
                self.shared.tuning.send_replace(now_in_force);
                let _ = reply.send(now_in_force);
            }
            Query::Kick(name, reply) => {
                let found = self.session_by_name(&name);
                if let Some(id) = found {
                    self.drop_session(id);
                }
                let _ = reply.send(found.is_some());
            }
        }
    }

    fn tick(&mut self) {
        let now = Instant::now();
        while self.tasks.try_join_next().is_some() {}
        self.tick_links(now);
        self.tick_sessions(now);
        self.tick_udp(now);
        self.tick_txn(now);
        self.tick_transfer(now);
        self.tick_periodic(now);
        self.tick_maintenance(now);
        self.publish_nodes(now);
        self.publish_status(now);
    }

    fn shutdown(&mut self) {
        for (_, l) in self.links.drain() {
            l.queue.close();
        }
        self.sessions.clear();
        self.by_name.clear();
        self.publish_status(Instant::now());
    }

    // -- small helpers ------------------------------------------------------------------------

    pub(crate) fn fresh_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// Whether `ip` is on the community blocklist.
    pub(crate) fn blocked(&self, ip: Ipv4Addr) -> bool {
        self.env
            .blocklist
            .as_ref()
            .is_some_and(|b| b.borrow().is_blocked(ip))
    }

    /// Whether `ip` can be a real node or user on the network: not private, loopback or
    /// link-local (§3.4), unless the configuration allows those. Datagrams and frames are never
    /// answered to other addresses.
    pub(crate) fn routable(&self, ip: Ipv4Addr) -> bool {
        adoptable(ip, self.env.cfg.allow_private_own_ip)
    }

    pub(crate) fn add_peer(&mut self, rec: NodeRecord) {
        if Some(rec.ip) == self.own_ip || self.blocked(rec.ip) {
            return;
        }
        self.table.insert_record(&rec, Instant::now());
    }

    pub(crate) fn emit(&self, event: NodeEvent) {
        let _ = self.shared.events.send(event);
    }

    pub(crate) fn metrics(&self) -> &NodeMetrics {
        &self.shared.metrics
    }

    /// Spare primary slots this node advertises.
    pub(crate) fn spare_primary(&self) -> u8 {
        let n = self
            .env
            .limits
            .pri_adv
            .saturating_sub(u16::try_from(self.links.len()).unwrap_or(u16::MAX));
        u8::try_from(n).unwrap_or(u8::MAX)
    }

    /// Spare secondary slots this node advertises.
    pub(crate) fn spare_secondary(&self) -> u8 {
        let n = self
            .env
            .limits
            .sec_adv
            .saturating_sub(u16::try_from(self.sessions.len()).unwrap_or(u16::MAX));
        u8::try_from(n).unwrap_or(u8::MAX)
    }

    /// Record this node's own address from the "your IP" field of a reply (04-primary §3.4):
    /// `immediate` for `'4'`, otherwise after three equal reports in a row. Addresses that
    /// cannot be a public identity are never adopted unless the config allows them.
    pub(crate) fn learn_own_ip(&mut self, ip: Ipv4Addr, immediate: bool) {
        if self.own_ip_fixed || !adoptable(ip, self.env.cfg.allow_private_own_ip) {
            self.own_ip_reports = None;
            return;
        }
        let n = match self.own_ip_reports {
            Some((prev, n)) if prev == ip => n.saturating_add(1),
            _ => 1,
        };
        self.own_ip_reports = Some((ip, n));
        if immediate || n >= OWN_IP_REPORTS {
            self.own_ip = Some(ip);
        }
    }

    pub(crate) fn own_peer_id(&self) -> wpnp_proto::types::PeerId {
        wpnp_proto::types::PeerId::new(SocketAddrV4::new(
            self.own_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
            self.env.udp_port,
        ))
    }

    pub(crate) fn new_token() -> Token {
        let mut rng = rand::rng();
        udp_token_generate(rng.random(), rng.random())
    }

    pub(crate) fn rand_below(n: usize) -> usize {
        if n <= 1 {
            0
        } else {
            rand::rng().random_range(0..n)
        }
    }

    // -- sending ------------------------------------------------------------------------------

    pub(crate) fn send_udp_raw(&self, to: SocketAddrV4, payload: &[u8]) {
        let mut prefix = [0u8; 4];
        rand::rng().fill(&mut prefix);
        let Ok(buf) = udp_encode(prefix, payload) else {
            return;
        };
        match self.udp.try_send_to(&buf, SocketAddr::V4(to)) {
            Ok(_) => NodeMetrics::inc(&self.metrics().udp_out),
            Err(e) => debug!(%to, error = %e, "udp send failed"),
        }
    }

    pub(crate) fn send_udp(&self, to: SocketAddrV4, msg: &UdpMessage) {
        match msg.to_bytes() {
            Ok(p) => {
                trace!(%to, letter = %(msg.letter() as char), "udp out");
                self.send_udp_raw(to, &p);
            }
            Err(e) => debug!(error = %e, "udp message not encodable"),
        }
    }

    /// Send a frame to a secondary; a full or closed channel ends the session (a consumer that
    /// cannot keep up is disconnected).
    pub(crate) fn send_frame(&mut self, id: SessionId, frame: Frame) -> bool {
        let Some(s) = self.sessions.get_mut(&id) else {
            return false;
        };
        if s.out.try_send(frame).is_ok() {
            s.last_tx = Instant::now();
            true
        } else {
            debug!(id, "secondary cannot keep up or is gone; closing");
            self.drop_session(id);
            false
        }
    }

    pub(crate) fn send_to_secondary(&mut self, id: SessionId, msg: &ToSecondary) -> bool {
        match msg.to_frame() {
            Ok(f) => self.send_frame(id, f),
            Err(e) => {
                debug!(error = %e, "message to secondary not encodable");
                false
            }
        }
    }

    // -- P-frame creation -----------------------------------------------------------------------

    /// The next sequence number for a frame this node creates.
    pub(crate) fn next_sequence(&mut self) -> u32 {
        let seq = plink::make_sequence(self.counter, rand::rng().random());
        self.counter = plink::next_counter(self.counter);
        seq
    }

    /// A frame created by this node (hop 0) with this sequence; `None` while the node does not
    /// know its own address.
    pub(crate) fn frame_with(&self, sequence: u32, payload: impl Into<Bytes>) -> Option<PFrame> {
        let origin = self.own_ip?;
        Some(PFrame::new(
            {
                let mut h = PHeader::new(origin, self.env.udp_port, self.env.tcp_port, sequence);
                h.spare_primary = self.spare_primary();
                h.spare_secondary = self.spare_secondary();
                h
            },
            payload,
        ))
    }

    /// A new frame created by this node (hop 0, fresh sequence).
    pub(crate) fn new_frame(&mut self, payload: impl Into<Bytes>) -> Option<PFrame> {
        let seq = self.next_sequence();
        self.frame_with(seq, payload)
    }

    /// Queue a frame the node created on every established link.
    pub(crate) fn flood(&mut self, frame: &PFrame) {
        let Some(letter) = frame.letter() else {
            return;
        };
        let index = plink::queue_index(letter, frame.header.hop);
        for l in self.links.values_mut().filter(|l| l.established) {
            l.send(index, frame.clone());
        }
    }

    // -- user table ---------------------------------------------------------------------------

    pub(crate) fn session_by_name(&self, name: &[u8]) -> Option<SessionId> {
        self.by_name.get(name).copied()
    }

    // -- periodic work ------------------------------------------------------------------------

    fn tick_periodic(&mut self, now: Instant) {
        let t = self.env.cfg.timers.clone();
        if now >= self.next_z {
            self.next_z = now + t.z_frame;
            if let Some(f) = self.new_frame(&b"Z"[..]) {
                self.flood(&f);
            }
        }
        if now >= self.next_purge {
            self.next_purge = now + t.purge;
            self.table.purge(now);
        }
        self.results_seen.retain(|_, (_, t)| {
            now.saturating_duration_since(*t) < std::time::Duration::from_secs(300)
        });
    }

    /// Refresh the node-table snapshot read by `node_source` (every [`NODE_SNAPSHOT`]).
    fn publish_nodes(&mut self, now: Instant) {
        if now < self.next_snapshot {
            return;
        }
        self.next_snapshot = now + NODE_SNAPSHOT;
        let records = self.node_records(Filter::Any, NODE_SNAPSHOT_MAX, &[], now);
        self.shared.nodes.send_replace(Arc::new(records));
    }

    pub(crate) fn publish_status(&mut self, now: Instant) {
        let links: Vec<Ipv4Addr> = {
            let mut v: Vec<Ipv4Addr> = self
                .links
                .values()
                .filter(|l| l.established)
                .map(|l| l.peer)
                .collect();
            v.sort();
            v
        };
        let status = NodeStatus {
            links,
            secondaries: self.sessions.values().filter(|s| s.login.is_some()).count(),
            known_nodes: self.table.len(now),
            own_ip: self.own_ip,
            spare_primary: self.spare_primary(),
            spare_secondary: self.spare_secondary(),
        };
        self.shared.status.send_if_modified(|s| {
            if *s == status {
                false
            } else {
                *s = status;
                true
            }
        });
    }

    /// Nodes for a list; random order, excluding `exclude`.
    pub(crate) fn node_records(
        &self,
        filter: Filter,
        max: usize,
        exclude: &[Ipv4Addr],
        now: Instant,
    ) -> Vec<NodeRecord> {
        self.table
            .records(filter, max, exclude, now, Self::rand_below)
    }
}

impl Drop for Core {
    /// Dropping the core (the node's task was aborted or panicked) must not leave link writer
    /// tasks parked on their queues.
    fn drop(&mut self) {
        for l in self.links.values() {
            l.queue.close();
        }
    }
}
