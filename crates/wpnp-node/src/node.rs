//! [`PrimaryNode`]: binding, running and observing a node.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use wpnp_net::conn::HandshakeOptions;
use wpnp_net::listener::ClassifyOptions;
use wpnp_proto::cache::{Blocklist, NodeRecord};

use crate::config::{NodeConfig, Tuning};
use crate::core::{Core, Env, Msg, Query, Shared};
use crate::error::{Error, Result};
use crate::events::{LinkInfo, Metrics, MetricsSnapshot, NodeEvent, NodeStatus, SecondaryInfo};
use crate::hooks::{ChannelAnnouncer, ConnectionHandler};
use crate::net::{AcceptCtx, accept_loop, udp_loop};

/// Messages the core can have waiting before network tasks wait for it.
const CORE_QUEUE: usize = 8192;

/// Configures a [`PrimaryNode`].
pub struct PrimaryNodeBuilder {
    cfg: NodeConfig,
    handler: Option<Arc<dyn ConnectionHandler>>,
    channel: Option<Arc<dyn ChannelAnnouncer>>,
    blocklist: Option<watch::Receiver<Arc<Blocklist>>>,
}

impl PrimaryNodeBuilder {
    /// Serve `GET`/`SEND` and `0x57` connections with this handler; without one they are closed.
    #[must_use]
    pub fn connection_handler(mut self, handler: impl ConnectionHandler) -> Self {
        self.handler = Some(Arc::new(handler));
        self
    }

    /// Announce the channel this process hosts (06-chat §11).
    #[must_use]
    pub fn channel_announcer(mut self, channel: Arc<dyn ChannelAnnouncer>) -> Self {
        self.channel = Some(channel);
        self
    }

    /// Refuse links, sessions, datagrams and frames from the addresses on this blocklist. The
    /// receiver is typically fed by `wpnp_net::cache::spawn_blocklist_updater`; the node reads the
    /// current list on every use. Without a blocklist nothing is refused.
    #[must_use]
    pub fn blocklist(mut self, list: watch::Receiver<Arc<Blocklist>>) -> Self {
        self.blocklist = Some(list);
        self
    }

    /// Like [`blocklist`](Self::blocklist) with a fixed list.
    #[must_use]
    pub fn static_blocklist(self, list: Blocklist) -> Self {
        let (_tx, rx) = watch::channel(Arc::new(list));
        self.blocklist(rx)
    }

    /// Add a node to link to (besides the cache and what the mesh teaches).
    #[must_use]
    pub fn peer(mut self, record: NodeRecord) -> Self {
        self.cfg.peers.push(record);
        self
    }

    /// Bind the sockets.
    ///
    /// # Errors
    /// Fails when a socket cannot be bound.
    pub async fn bind(self) -> Result<PrimaryNode> {
        let Self {
            cfg,
            handler,
            channel,
            blocklist,
        } = self;
        let tcp = TcpListener::bind(cfg.tcp_bind).await?;
        let udp = UdpSocket::bind(cfg.udp_bind).await?;
        let (SocketAddr::V4(tcp_addr), SocketAddr::V4(udp_addr)) =
            (tcp.local_addr()?, udp.local_addr()?)
        else {
            return Err(Error::Io(std::io::Error::other("IPv4 sockets expected")));
        };
        let bound_ip = Some(*tcp_addr.ip()).filter(|ip| !ip.is_unspecified());
        let (tx, rx) = mpsc::channel(CORE_QUEUE);
        let (events, _) = broadcast::channel(1024);
        let (status_tx, status_rx) = watch::channel(NodeStatus::default());
        let (tuning_tx, tuning_rx) = watch::channel(Tuning::of(&cfg));
        let (done_tx, done_rx) = watch::channel(false);
        let metrics = Arc::new(Metrics::default());
        let shared = Arc::new(Shared {
            events: events.clone(),
            status: status_tx,
            tuning: tuning_tx,
            metrics: metrics.clone(),
        });
        let handle = NodeHandle {
            tcp: tcp_addr,
            udp: udp_addr,
            events,
            status: status_rx,
            metrics,
            tuning: tuning_rx,
            tx: tx.clone(),
            done: done_rx,
        };
        let env = Env {
            limits: cfg.slot_limits(),
            cfg,
            tcp_port: tcp_addr.port(),
            udp_port: udp_addr.port(),
            bound_ip,
            blocklist,
        };
        Ok(PrimaryNode {
            tcp,
            udp: Arc::new(udp),
            env,
            handler,
            channel,
            shared,
            rx,
            tx,
            done_tx,
            handle,
        })
    }
}

/// A primary node with bound sockets, ready to [`run`](Self::run).
pub struct PrimaryNode {
    tcp: TcpListener,
    udp: Arc<UdpSocket>,
    env: Env,
    handler: Option<Arc<dyn ConnectionHandler>>,
    channel: Option<Arc<dyn ChannelAnnouncer>>,
    shared: Arc<Shared>,
    rx: mpsc::Receiver<Msg>,
    tx: mpsc::Sender<Msg>,
    done_tx: watch::Sender<bool>,
    handle: NodeHandle,
}

impl PrimaryNode {
    /// Start configuring a node.
    #[must_use]
    pub fn builder(cfg: NodeConfig) -> PrimaryNodeBuilder {
        PrimaryNodeBuilder {
            cfg,
            handler: None,
            blocklist: None,
            channel: None,
        }
    }

    /// A handle to observe and stop the node; usable before and while it runs.
    #[must_use]
    pub fn handle(&self) -> NodeHandle {
        self.handle.clone()
    }

    /// Run the node until [`NodeHandle::shutdown`].
    ///
    /// # Errors
    /// Currently never fails after binding; the result is reserved for fatal runtime errors.
    pub async fn run(self) -> Result<()> {
        let Self {
            tcp,
            udp,
            env,
            handler,
            channel,
            shared,
            rx,
            tx,
            done_tx,
            handle: _,
        } = self;
        let ctx = Arc::new(AcceptCtx {
            tx: tx.clone(),
            handler,
            handshake: HandshakeOptions::default(),
            classify: ClassifyOptions::default(),
        });
        let accept = tokio::spawn(accept_loop(tcp, ctx));
        let recv = tokio::spawn(udp_loop(udp.clone(), tx.clone(), shared.metrics.clone()));
        Core::new(env, rx, tx, udp, shared, channel).run().await;
        accept.abort();
        recv.abort();
        let _ = done_tx.send(true);
        Ok(())
    }

    /// Run the node on a new task and return its handle.
    #[must_use]
    pub fn spawn(self) -> NodeHandle {
        let handle = self.handle.clone();
        tokio::spawn(async move {
            let _ = self.run().await;
        });
        handle
    }
}

/// Observe and control a running node. Cheap to clone.
#[derive(Clone)]
pub struct NodeHandle {
    tcp: SocketAddrV4,
    udp: SocketAddrV4,
    events: broadcast::Sender<NodeEvent>,
    status: watch::Receiver<NodeStatus>,
    metrics: Arc<Metrics>,
    tuning: watch::Receiver<Tuning>,
    tx: mpsc::Sender<Msg>,
    done: watch::Receiver<bool>,
}

impl NodeHandle {
    /// The TCP address the node listens on.
    #[must_use]
    pub fn tcp_addr(&self) -> SocketAddrV4 {
        self.tcp
    }

    /// The UDP address of the node.
    #[must_use]
    pub fn udp_addr(&self) -> SocketAddrV4 {
        self.udp
    }

    /// The node's own record as other nodes would list it, for configuring peers.
    #[must_use]
    pub fn record(&self) -> NodeRecord {
        NodeRecord {
            ip: *self.tcp.ip(),
            udp_port: self.udp.port(),
            tcp_port: self.tcp.port(),
            c1: 1,
            c2: 1,
            age_s: 0,
        }
    }

    /// Subscribe to events; slow subscribers miss events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<NodeEvent> {
        self.events.subscribe()
    }

    /// The current status.
    #[must_use]
    pub fn status(&self) -> NodeStatus {
        self.status.borrow().clone()
    }

    /// Wait until the status satisfies `pred`; `None` on timeout or when the node stopped.
    pub async fn wait_status(
        &self,
        mut pred: impl FnMut(&NodeStatus) -> bool,
        limit: Duration,
    ) -> Option<NodeStatus> {
        let mut rx = self.status.clone();
        let r = tokio::time::timeout(limit, rx.wait_for(|s| pred(s))).await;
        match r {
            Ok(Ok(s)) => Some(s.clone()),
            _ => None,
        }
    }

    /// Counters.
    #[must_use]
    pub fn metrics(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Add a node to the table.
    ///
    /// # Errors
    /// [`Error::Stopped`] when the node has stopped.
    pub async fn add_peer(&self, record: NodeRecord) -> Result<()> {
        self.tx
            .send(Msg::AddPeer(record))
            .await
            .map_err(|_| Error::Stopped)
    }

    async fn ask<T>(&self, query: impl FnOnce(oneshot::Sender<T>) -> Query) -> Result<T> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Msg::Query(query(tx)))
            .await
            .map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)
    }

    /// The logged-in secondaries with their addresses, line types and index sizes, sorted by
    /// name.
    ///
    /// # Errors
    /// [`Error::Stopped`] when the node has stopped.
    pub async fn secondaries(&self) -> Result<Vec<SecondaryInfo>> {
        self.ask(Query::Secondaries).await
    }

    /// The established P-links, sorted by peer address.
    ///
    /// # Errors
    /// [`Error::Stopped`] when the node has stopped.
    pub async fn links(&self) -> Result<Vec<LinkInfo>> {
        self.ask(Query::Links).await
    }

    /// Up to `max` live entries of the node table, sorted by address. `c1` and `c2` of each
    /// record are the primary and secondary slots the node advertised last.
    ///
    /// # Errors
    /// [`Error::Stopped`] when the node has stopped.
    pub async fn known_nodes(&self, max: usize) -> Result<Vec<NodeRecord>> {
        self.ask(|tx| Query::Nodes(max, tx)).await
    }

    /// Disconnect the secondary with this full user name (see [`SecondaryInfo::name`]); `true`
    /// when there was one.
    ///
    /// # Errors
    /// [`Error::Stopped`] when the node has stopped.
    pub async fn kick_secondary(&self, name: &str) -> Result<bool> {
        let name = name.as_bytes().to_vec();
        self.ask(|tx| Query::Kick(name, tx)).await
    }

    /// The settings that can change while the node runs.
    #[must_use]
    pub fn tuning(&self) -> Tuning {
        *self.tuning.borrow()
    }

    /// Change slot limits and admission and search budgets without a restart (a changed
    /// bandwidth setting is [`Tuning::with_bandwidth`]). Existing sessions and links stay; the
    /// next admission, advertisement and search use the new values. Returns the settings now in
    /// force.
    ///
    /// # Errors
    /// [`Error::Stopped`] when the node has stopped.
    pub async fn set_tuning(&self, tuning: Tuning) -> Result<Tuning> {
        self.ask(|tx| Query::Tune(tuning, tx)).await
    }

    /// Stop the node and wait until it has.
    pub async fn shutdown(&self) {
        let _ = self.tx.send(Msg::Shutdown).await;
        let mut done = self.done.clone();
        let _ = done.wait_for(|d| *d).await;
    }

    /// The IPv4 address of the node's TCP socket.
    #[must_use]
    pub fn ip(&self) -> Ipv4Addr {
        *self.tcp.ip()
    }
}
