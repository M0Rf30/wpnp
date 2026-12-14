//! Observation of a running node: events, a status snapshot and counters.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use wpnp_proto::types::{LineType, RawString, UserName};

/// Which seed datagram (`'Q'`, `'R'`/`'S'`, `'T'`; 02-peer-cache §7) reached the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SeedKind {
    /// `'Q'`: a node-list query.
    Query,
    /// `'R'`/`'S'`: a node-list answer.
    Answer,
    /// `'T'`: a node list uploaded to this node.
    Upload,
}

/// A logged-in secondary of the node, see [`NodeHandle::secondaries`](crate::NodeHandle).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecondaryInfo {
    /// Full user name, `base_<client ID>`; opaque bytes (see [`UserName`]).
    pub name: UserName,
    /// The secondary's IP address and the data port it announced at login.
    pub addr: SocketAddrV4,
    /// The client ID the node assigned.
    pub client_id: u16,
    /// Line type announced at login.
    pub line_type: LineType,
    /// Files in its index.
    pub files: usize,
    /// Bytes its index uses against the node's budget.
    pub index_bytes: usize,
    /// Time since it logged in.
    pub online: Duration,
}

/// An established P-link, see [`NodeHandle::links`](crate::NodeHandle).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LinkInfo {
    /// IP of the peer primary.
    pub peer: Ipv4Addr,
    /// Whether this node connected.
    pub outgoing: bool,
    /// Time since the link was established.
    pub up: Duration,
}

/// Something that happened in the node.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NodeEvent {
    /// A P-link is established.
    LinkUp {
        /// IP of the peer primary.
        peer: Ipv4Addr,
        /// Whether this node connected.
        outgoing: bool,
    },
    /// A P-link ended.
    LinkDown {
        /// IP of the peer primary.
        peer: Ipv4Addr,
    },
    /// A secondary logged in.
    SecondaryLogin {
        /// Its full user name.
        name: UserName,
        /// Its TCP address.
        addr: SocketAddrV4,
    },
    /// A secondary session ended.
    SecondaryGone {
        /// Its full user name, empty if it never logged in.
        name: UserName,
    },
    /// A search of a local secondary was flooded to the mesh.
    SearchFlooded {
        /// The secondary's full user name.
        secondary: UserName,
        /// The secondary's own search id.
        search_id: u32,
        /// The P-frame sequence that identifies the search in the mesh.
        sequence: u32,
    },
    /// A search from another node was matched against the local indexes.
    SearchReceived {
        /// Origin node.
        origin: Ipv4Addr,
        /// P-frame sequence of the search.
        sequence: u32,
        /// Result datagrams sent.
        results: usize,
    },
    /// A result datagram was forwarded to a local secondary as `0x177A`.
    ResultDelivered {
        /// The secondary's full user name.
        secondary: UserName,
        /// The secondary's search id.
        search_id: u32,
    },
    /// A rename notice (`H`) arrived.
    Renamed {
        /// Name before.
        old_name: UserName,
        /// Name after.
        new_name: UserName,
        /// Sender of the notice.
        from: SocketAddrV4,
    },
    /// A seed datagram arrived. A node only answers or counts these, it takes no part in the
    /// exchange it did not start (see [`NodeConfig::seeds`](crate::NodeConfig::seeds)).
    SeedDatagram {
        /// Sender.
        from: SocketAddrV4,
        /// Which of the family it is.
        kind: SeedKind,
    },
    /// A node list was uploaded to a seed (`'T', 04-primary §7.5).
    SeedUploaded {
        /// The seed.
        seed: SocketAddrV4,
        /// Records in the list.
        nodes: usize,
    },
    /// A channel announcement (`G`) was forwarded to secondaries.
    ChannelSeen {
        /// The channel's base name.
        name: RawString,
        /// The node's address.
        from: Ipv4Addr,
    },
}

/// A snapshot of the node's state, published after every change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeStatus {
    /// IPs of the established P-links.
    pub links: Vec<Ipv4Addr>,
    /// Number of logged-in secondaries.
    pub secondaries: usize,
    /// Live entries of the node table.
    pub known_nodes: usize,
    /// The node's own address once known (the `N` frame header origin).
    pub own_ip: Option<Ipv4Addr>,
    /// P-link slots still advertised (what the node's own record shows).
    pub spare_primary: u8,
    /// Secondary slots still advertised (what the node's own record shows).
    pub spare_secondary: u8,
}

/// Monotonic counters, updated by the node.
#[derive(Debug, Default)]
pub struct NodeMetrics {
    pub(crate) frames_in: AtomicU64,
    pub(crate) frames_relayed: AtomicU64,
    pub(crate) frames_dropped: AtomicU64,
    pub(crate) udp_in: AtomicU64,
    pub(crate) udp_out: AtomicU64,
    pub(crate) seed_in: AtomicU64,
    pub(crate) sessions: AtomicU64,
    pub(crate) refused_full: AtomicU64,
    pub(crate) searches_flooded: AtomicU64,
    pub(crate) searches_received: AtomicU64,
    pub(crate) results_sent: AtomicU64,
    pub(crate) results_delivered: AtomicU64,
    pub(crate) pms_relayed: AtomicU64,
    pub(crate) whois_relayed: AtomicU64,
    pub(crate) browses_relayed: AtomicU64,
    pub(crate) transfers_relayed: AtomicU64,
    pub(crate) refused_pending: AtomicU64,
    pub(crate) refused_blocked: AtomicU64,
    pub(crate) seeds_uploaded: AtomicU64,
}

/// Plain copy of [`NodeMetrics`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeMetricsSnapshot {
    /// P-frames received.
    pub frames_in: u64,
    /// P-frames forwarded to other links.
    pub frames_relayed: u64,
    /// P-frames dropped (duplicates, bad origin, rate).
    pub frames_dropped: u64,
    /// UDP datagrams received and decoded.
    pub udp_in: u64,
    /// UDP datagrams sent.
    pub udp_out: u64,
    /// Seed datagrams (`'Q'`, `'R'`/`'S'`, `'T'`) received.
    pub seed_in: u64,
    /// Secondary sessions accepted.
    pub sessions: u64,
    /// Secondaries sent away with a node list because the node was full.
    pub refused_full: u64,
    /// Searches of local secondaries flooded.
    pub searches_flooded: u64,
    /// Searches from other nodes processed.
    pub searches_received: u64,
    /// Result datagrams sent.
    pub results_sent: u64,
    /// Result datagrams turned into `0x177A`.
    pub results_delivered: u64,
    /// Private messages relayed (either direction).
    pub pms_relayed: u64,
    /// Whois queries relayed (either direction).
    pub whois_relayed: u64,
    /// Browse requests relayed (either direction).
    pub browses_relayed: u64,
    /// Transfer notices relayed (either direction).
    pub transfers_relayed: u64,
    /// Connections closed before classification because too many were pending.
    pub refused_pending: u64,
    /// Connections closed on sight because the address is on the blocklist.
    pub refused_blocked: u64,
    /// Node lists uploaded to seeds (`'T'`).
    pub seeds_uploaded: u64,
}

impl NodeMetrics {
    pub(crate) fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Read all counters.
    #[must_use]
    pub fn snapshot(&self) -> NodeMetricsSnapshot {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        NodeMetricsSnapshot {
            frames_in: g(&self.frames_in),
            frames_relayed: g(&self.frames_relayed),
            frames_dropped: g(&self.frames_dropped),
            udp_in: g(&self.udp_in),
            udp_out: g(&self.udp_out),
            seed_in: g(&self.seed_in),
            sessions: g(&self.sessions),
            refused_full: g(&self.refused_full),
            searches_flooded: g(&self.searches_flooded),
            searches_received: g(&self.searches_received),
            results_sent: g(&self.results_sent),
            results_delivered: g(&self.results_delivered),
            pms_relayed: g(&self.pms_relayed),
            whois_relayed: g(&self.whois_relayed),
            browses_relayed: g(&self.browses_relayed),
            transfers_relayed: g(&self.transfers_relayed),
            refused_pending: g(&self.refused_pending),
            refused_blocked: g(&self.refused_blocked),
            seeds_uploaded: g(&self.seeds_uploaded),
        }
    }
}
