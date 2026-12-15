//! Node configuration: addresses, bandwidth-derived slot limits and timers (04-primary §2, §9).

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use wpnp_net::cache::CacheClient;
use wpnp_proto::cache::NodeRecord;
use wpnp_proto::types::{LineType, RawString};

/// The five limits one bandwidth setting selects (04-primary §2.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct SlotLimits {
    /// Secondary slots advertised (spare = this − sessions, clamped at 0).
    pub sec_adv: u16,
    /// Hard maximum of simultaneous secondary sessions.
    pub sec_max: u16,
    /// P-links the node tries to hold by connecting outward.
    pub link_want: u16,
    /// Primary slots advertised (spare = this − links, clamped at 0).
    pub pri_adv: u16,
    /// Hard maximum of P-links, in and out.
    pub link_max: u16,
}

impl SlotLimits {
    /// Limits of a node without a bandwidth setting.
    pub const UNSET: Self = Self::new(10, 12, 6, 7, 8);

    /// A custom set of limits.
    #[must_use]
    pub const fn new(
        sec_adv: u16,
        sec_max: u16,
        link_want: u16,
        pri_adv: u16,
        link_max: u16,
    ) -> Self {
        Self {
            sec_adv,
            sec_max,
            link_want,
            pri_adv,
            link_max,
        }
    }

    /// The row of the 04-primary §2.2 table for a bandwidth setting in bytes/s. The rows between
    /// 12288 and 13312 are **UNVERIFIED** in the spec; they use the 12288 row here.
    #[must_use]
    pub const fn from_bandwidth(bw: u32) -> Self {
        match bw {
            0..=7168 => Self::new(9, 12, 5, 6, 8),
            7169..=8192 => Self::new(10, 14, 7, 8, 9),
            8193..=9216 => Self::new(11, 15, 7, 8, 9),
            9217..=10240 => Self::new(12, 16, 7, 9, 11),
            10241..=11264 => Self::new(13, 17, 7, 10, 12),
            11265..=13312 => Self::new(14, 18, 7, 11, 13),
            _ => Self::new(15, 19, 8, 12, 16),
        }
    }
}

/// The settings of a running node that [`NodeHandle::set_tuning`](crate::NodeHandle::set_tuning)
/// can change without a restart. Lowering a limit does not end sessions or links that exist; it
/// applies to the next admission, advertisement and search.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Tuning {
    /// Slot limits (bandwidth setting).
    pub limits: SlotLimits,
    /// Most secondary sessions from one IP address.
    pub max_sessions_per_ip: usize,
    /// Most secondary sessions from one IP address that have not logged in yet.
    pub max_pending_sessions_per_ip: usize,
    /// Most files one secondary may index.
    pub max_files_per_secondary: usize,
    /// Memory budget for the files indexed by all secondaries.
    pub max_index_bytes: usize,
    /// The share of that budget one IP address may use.
    pub max_index_bytes_per_ip: usize,
    /// Searches of other nodes answered per second.
    pub remote_searches_per_second: u32,
    /// Search work per second (entries examined times terms); see
    /// [`NodeConfig::search_scan_budget_per_second`].
    pub search_scan_budget_per_second: u64,
    /// Previously unknown origins one link may introduce per minute.
    pub new_origins_per_link_minute: u32,
}

impl Tuning {
    /// The tunable part of `cfg`.
    #[must_use]
    pub fn of(cfg: &NodeConfig) -> Self {
        Self {
            limits: cfg.slot_limits(),
            max_sessions_per_ip: cfg.max_sessions_per_ip,
            max_pending_sessions_per_ip: cfg.max_pending_sessions_per_ip,
            max_files_per_secondary: cfg.max_files_per_secondary,
            max_index_bytes: cfg.max_index_bytes,
            max_index_bytes_per_ip: cfg.max_index_bytes_per_ip,
            remote_searches_per_second: cfg.remote_searches_per_second,
            search_scan_budget_per_second: cfg.search_scan_budget_per_second,
            new_origins_per_link_minute: cfg.new_origins_per_link_minute,
        }
    }

    /// These settings with the slot limits of a bandwidth setting in bytes/s
    /// ([`SlotLimits::from_bandwidth`]).
    #[must_use]
    pub fn with_bandwidth(mut self, bandwidth: u32) -> Self {
        self.limits = SlotLimits::from_bandwidth(bandwidth);
        self
    }

    /// Write these settings into `cfg`; [`NodeConfig::slot_limits`] then returns
    /// [`limits`](Self::limits).
    pub fn apply_to(&self, cfg: &mut NodeConfig) {
        cfg.limits = Some(self.limits);
        cfg.max_sessions_per_ip = self.max_sessions_per_ip;
        cfg.max_pending_sessions_per_ip = self.max_pending_sessions_per_ip;
        cfg.max_files_per_secondary = self.max_files_per_secondary;
        cfg.max_index_bytes = self.max_index_bytes;
        cfg.max_index_bytes_per_ip = self.max_index_bytes_per_ip;
        cfg.remote_searches_per_second = self.remote_searches_per_second;
        cfg.search_scan_budget_per_second = self.search_scan_budget_per_second;
        cfg.new_origins_per_link_minute = self.new_origins_per_link_minute;
    }
}

/// Every timer of the node. [`Timers::default`] holds the values of the spec; tests shorten them.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Timers {
    /// Granularity of all time checks (04-primary §5.3 runs link maintenance once per second).
    pub tick: Duration,
    /// A link that has been written nothing for this long gets a `Z` keepalive; the original
    /// closes a link after 12 s without bytes and sends no keepalive itself (§5.2).
    pub link_keepalive: Duration,
    /// P-frame `Z` period.
    pub z_frame: Duration,
    /// Node-table purge period.
    pub purge: Duration,
    /// Lifetime of a node-table entry without a sign of life.
    pub node_ttl: Duration,
    /// Silence after which a P-link is closed. The original closes after 12 s, but sends almost
    /// nothing itself, so this node waits longer (§5.2 advises at least 30 s).
    pub link_idle: Duration,
    /// Limit for TCP connect plus link handshake.
    pub link_connect: Duration,
    /// An outgoing UDP probe without a `B` is abandoned after this.
    pub probe_reply: Duration,
    /// A probe that did not finish the handshake is abandoned after this.
    pub probe_total: Duration,
    /// Lifetime of a responder's pending `A` record.
    pub pending_record: Duration,
    /// Minimum spacing of link attempts while only one link is missing.
    pub link_retry: Duration,
    /// A node tried once is not tried again for this long.
    pub retry_node: Duration,
    /// Resend interval of an initiator's unanswered transaction packet.
    pub tx_resend: Duration,
    /// Lifetime of a responder transaction record.
    pub tx_record: Duration,
    /// Silence after which a P-link is dropped although it is not idle by the write side: nothing
    /// *received* for this long means the peer is gone (default 700 s, a little more than two
    /// `Z` periods, the only traffic a quiet peer sends).
    pub link_rx_silence: Duration,
    /// Time a freshly accepted connection has to show its protocol (classification and handshake
    /// of a secondary or P-link) before it is dropped.
    pub handshake: Duration,
    /// Minimum spacing of seed-list queries (`Q`) to the configured [`seeds`](NodeConfig::seeds)
    /// (04-primary §7.5: 15 min).
    pub seed_query: Duration,
    /// Whois timeout.
    pub whois: Duration,
    /// Browse: first answer.
    pub browse_first: Duration,
    /// Browse: whole transfer.
    pub browse_total: Duration,
    /// Time a secondary may take to send its login.
    pub login: Duration,
    /// Nothing sent to a secondary for this long → `0xFDE8`.
    pub keepalive: Duration,
    /// Nothing received from a secondary for this long → disconnect.
    pub session_dead: Duration,
    /// Period of the `0x03A1` list.
    pub alt_nodes: Duration,
    /// Minimum spacing of channel-list network queries.
    pub channel_query: Duration,
    /// Time a channel query stays open for `G` answers.
    pub channel_window: Duration,
    /// Re-ask the peer caches this often while the node table is empty.
    pub cache_refetch: Duration,
    /// Time a pending PM acknowledgement id is remembered.
    pub pm_ack: Duration,
    /// Minimum spacing of channel announcements sent to one origin.
    pub announce_gap: Duration,
    /// How long an entry of a secondary's recent-search table (04-primary §10.4) accepts
    /// results; the spec keeps the creation time but names no lifetime.
    pub search_ttl: Duration,
}

impl Default for Timers {
    fn default() -> Self {
        let s = Duration::from_secs;
        Self {
            tick: s(1),
            link_keepalive: s(5),
            z_frame: Duration::from_millis(300_001),
            purge: s(60),
            node_ttl: s(180),
            link_idle: s(60),
            link_rx_silence: s(700),
            handshake: s(8),
            seed_query: s(900),
            link_connect: s(15),
            probe_reply: s(8),
            probe_total: s(30),
            pending_record: s(30),
            link_retry: s(60),
            retry_node: s(60),
            tx_resend: s(8),
            tx_record: s(28),
            whois: s(8),
            browse_first: s(8),
            browse_total: s(40),
            login: s(30),
            keepalive: s(90),
            session_dead: s(120),
            alt_nodes: s(30),
            channel_query: s(15),
            channel_window: s(300),
            cache_refetch: s(60),
            pm_ack: s(60),
            announce_gap: s(10),
            search_ttl: s(600),
        }
    }
}

/// Configuration of a [`PrimaryNode`](crate::PrimaryNode).
#[derive(Clone)]
#[non_exhaustive]
pub struct NodeConfig {
    /// TCP listen address (default `0.0.0.0:6699`).
    pub tcp_bind: SocketAddrV4,
    /// UDP bind address (default `0.0.0.0:6257`).
    pub udp_bind: SocketAddrV4,
    /// The IPv4 address other nodes reach this one at, when it differs from the bound address
    /// (NAT, wildcard bind). Without it a wildcard-bound node learns its address from the
    /// `your IP` field of `D`/`E` datagrams.
    pub advertised_ip: Option<Ipv4Addr>,
    /// Allow private, loopback and link-local addresses as the node's own address. The spec
    /// rule (§3.4) never adopts them, which keeps links from forming on a LAN; the default is
    /// `false`. Meant for tests on loopback.
    pub allow_private_own_ip: bool,
    /// Base name of the node's own user (04-primary §12), used by [`NodeHandle::local_user`](crate::NodeHandle::local_user).
    pub name: RawString,
    /// The own user's line type.
    pub line_type: LineType,
    /// Bandwidth setting in bytes/s; selects [`SlotLimits`]. `None` = unset.
    pub bandwidth: Option<u32>,
    /// Explicit slot limits, overriding the bandwidth table.
    pub limits: Option<SlotLimits>,
    /// Timers.
    pub timers: Timers,
    /// Nodes to start from, probed over UDP like any other candidate.
    pub peers: Vec<NodeRecord>,
    /// Peer-cache client used while the node table is empty.
    pub cache: Option<Arc<CacheClient>>,
    /// Most files one secondary may index.
    pub max_files_per_secondary: usize,
    /// Most node-table entries; the oldest is evicted for a new one when the table is full.
    pub max_table_entries: usize,
    /// Distinct, previously unknown origins one link may introduce per minute (hop > 0 frames).
    pub new_origins_per_link_minute: u32,
    /// Most secondary sessions from one IP address, logged in or not.
    pub max_sessions_per_ip: usize,
    /// Most secondary sessions from one IP address that have not logged in yet.
    pub max_pending_sessions_per_ip: usize,
    /// Memory budget for the files indexed by all secondaries (path bytes plus overhead).
    pub max_index_bytes: usize,
    /// The share of that budget one IP address may use.
    pub max_index_bytes_per_ip: usize,
    /// Searches of other nodes answered per second; the rest are dropped.
    pub remote_searches_per_second: u32,
    /// Search work per second, in index entries examined times keyword terms (a term longer
    /// than 64 bytes counts once per 64 bytes; a digest search costs one unit per entry). Searches of other nodes are dropped once three quarters of it
    /// are used; the rest is kept for the node's own secondaries, whose searches stop when it is
    /// gone. One search uses at most a quarter of it and resumes where the previous one stopped.
    pub search_scan_budget_per_second: u64,
    /// Most terms a keyword query may have; a query with more returns nothing. Every term costs a
    /// scan of each path. The spec bounds only the 400-byte string, so this is a node limit.
    pub max_search_terms: usize,
    /// Most results one search of a secondary takes in from the mesh before further results are
    /// dropped (the spec keeps only a 40-per-sender cap).
    pub max_results_per_search: u32,
    /// Memory for the browse listings this node holds for other nodes' browses (packed chunks,
    /// shared between browses of one listing). A browse that needs more is not answered.
    pub max_browse_snapshot_bytes: usize,
    /// Index messages one secondary may send per second on average. A session may send a burst
    /// of twice [`max_files_per_secondary`](Self::max_files_per_secondary) messages (a complete
    /// share, then a rescan) and is disconnected when it exceeds the budget.
    pub index_ops_per_second: u32,
    /// Result datagrams the node sends per second to the origin of searches (default 80). The
    /// origin of a search frame can be forged, so this bounds what a victim can be sent.
    pub result_datagrams_per_origin_per_second: u32,
    /// Frames the node accepts per second from one P-link; the excess is dropped (default 1000).
    pub link_frames_per_second: u32,
    /// Datagrams the node accepts per second from one IP address; the excess is dropped
    /// (default 500).
    pub udp_datagrams_per_ip_per_second: u32,
    /// Flood guard: messages (searches, whois, browse, private messages and transfer requests)
    /// one remote secondary may send within [`flood_window`](Self::flood_window) (default 5);
    /// the excess is dropped, and a dropped file or push request is answered with a "server is
    /// busy" failure. The node's own local user is exempt, and so are the answers a secondary
    /// gives to a request (`UploadRefused`, `UploadQueued`, `UploadReady`). `0` turns the guard
    /// off (04-primary §8.3).
    pub flood_records: usize,
    /// The window of the flood guard (default 10 s).
    pub flood_window: Duration,
    /// Connections accepted but not yet classified and admitted, over all addresses (default
    /// 256). A connection beyond it is closed at once, so idle sockets cannot starve logins.
    pub max_pending_connections: usize,
    /// The same, per IP address (default 8).
    pub max_pending_connections_per_ip: usize,
    /// Events buffered per [`NodeHandle::subscribe`](crate::NodeHandle::subscribe) receiver
    /// (default 1024); a receiver that falls further behind loses the oldest and gets
    /// `RecvError::Lagged`.
    pub event_capacity: usize,
    /// Seed caches to upload node lists to (04-primary §7.5, UDP `Q`/`T`). Empty by default:
    /// nothing is sent.
    pub seeds: Vec<SocketAddrV4>,
    /// Chance of 1 in this many per tick (once [`Timers::seed_query`] has passed) that a `Q` is
    /// sent to one of the seeds. Starts at 36000 (04-primary §7.5); a seed answering `R` with an
    /// interval of at least 1801 replaces it, a smaller interval is ignored.
    pub seed_divisor: u32,
}

impl Default for NodeConfig {
    /// [`NodeConfig::new`] with the own-user base name `wpnp`.
    fn default() -> Self {
        Self::new(RawString::try_from("wpnp").expect("no NUL in a literal"))
    }
}

impl Default for SlotLimits {
    fn default() -> Self {
        Self::UNSET
    }
}

impl NodeConfig {
    /// Defaults with the given own-user base name.
    #[must_use]
    pub fn new(name: RawString) -> Self {
        Self {
            tcp_bind: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 6699),
            udp_bind: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 6257),
            advertised_ip: None,
            allow_private_own_ip: false,
            name,
            line_type: LineType::Cable,
            bandwidth: None,
            limits: None,
            timers: Timers::default(),
            peers: Vec::new(),
            cache: None,
            max_files_per_secondary: 200_000,
            max_table_entries: 8192,
            new_origins_per_link_minute: 256,
            max_sessions_per_ip: 16,
            max_pending_sessions_per_ip: 4,
            max_index_bytes: 512 << 20,
            max_index_bytes_per_ip: 64 << 20,
            remote_searches_per_second: 50,
            search_scan_budget_per_second: 2_000_000,
            max_search_terms: 16,
            max_results_per_search: 1000,
            max_browse_snapshot_bytes: 64 << 20,
            index_ops_per_second: 20_000,
            result_datagrams_per_origin_per_second: 80,
            link_frames_per_second: 1000,
            udp_datagrams_per_ip_per_second: 500,
            flood_records: 5,
            flood_window: Duration::from_secs(10),
            max_pending_connections: 256,
            max_pending_connections_per_ip: 8,
            event_capacity: 1024,
            seeds: Vec::new(),
            seed_divisor: 36_000,
        }
    }

    /// The effective slot limits.
    #[must_use]
    pub fn slot_limits(&self) -> SlotLimits {
        self.limits
            .or_else(|| self.bandwidth.map(SlotLimits::from_bandwidth))
            .unwrap_or(SlotLimits::UNSET)
    }
}

impl std::fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeConfig")
            .field("tcp_bind", &self.tcp_bind)
            .field("udp_bind", &self.udp_bind)
            .field("advertised_ip", &self.advertised_ip)
            .field("name", &self.name)
            .field("limits", &self.slot_limits())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bandwidth_rows() {
        assert_eq!(
            SlotLimits::from_bandwidth(7168),
            SlotLimits::new(9, 12, 5, 6, 8)
        );
        assert_eq!(
            SlotLimits::from_bandwidth(1),
            SlotLimits::new(9, 12, 5, 6, 8)
        );
        assert_eq!(
            SlotLimits::from_bandwidth(8192),
            SlotLimits::new(10, 14, 7, 8, 9)
        );
        assert_eq!(
            SlotLimits::from_bandwidth(10240),
            SlotLimits::new(12, 16, 7, 9, 11)
        );
        assert_eq!(
            SlotLimits::from_bandwidth(12288),
            SlotLimits::new(14, 18, 7, 11, 13)
        );
        assert_eq!(
            SlotLimits::from_bandwidth(50_000),
            SlotLimits::new(15, 19, 8, 12, 16)
        );
    }

    #[test]
    fn explicit_limits_win() {
        let mut cfg = NodeConfig::new(RawString::try_from("n").unwrap());
        assert_eq!(cfg.slot_limits(), SlotLimits::UNSET);
        cfg.bandwidth = Some(8192);
        assert_eq!(cfg.slot_limits().sec_max, 14);
        cfg.limits = Some(SlotLimits::new(1, 1, 1, 1, 1));
        assert_eq!(cfg.slot_limits().link_max, 1);
    }
}
