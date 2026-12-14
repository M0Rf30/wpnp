//! [`PrimaryNode`]: binding, running and observing a node.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tracing::{error, warn};
use wpnp_net::cache::NodeSource;
use wpnp_net::conn::HandshakeOptions;
use wpnp_net::listener::ClassifyOptions;
use wpnp_net::secondary::{Secondary, SecondaryConfig, SecondaryEvents};
use wpnp_proto::cache::{Blocklist, NodeRecord};
use wpnp_proto::types::{LineType, RawString};

use crate::config::{NodeConfig, Tuning};
use crate::core::{Admission, Core, Env, Msg, Query, Shared};
use crate::error::{Error, Result};
use crate::events::{
    LinkInfo, NodeEvent, NodeMetrics, NodeMetricsSnapshot, NodeStatus, SecondaryInfo,
};
use crate::hooks::{ChannelAnnouncer, ConnectionHandler};
use crate::net::{
    AbortOnDrop, AcceptCtx, Pending, SESSION_QUEUE, accept_loop, serve_local, udp_loop,
};

/// Messages the core can have waiting before network tasks wait for it.
const CORE_QUEUE: usize = 8192;
/// Buffer of the in-process stream between the node and its local user.
const LOCAL_STREAM_BUFFER: usize = 64 * 1024;

/// Configures a [`PrimaryNode`].
pub struct PrimaryNodeBuilder {
    cfg: NodeConfig,
    handler: Option<Arc<dyn ConnectionHandler>>,
    channel: Option<Arc<dyn ChannelAnnouncer>>,
    blocklist: Option<watch::Receiver<Arc<Blocklist>>>,
}

impl fmt::Debug for PrimaryNodeBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrimaryNodeBuilder")
            .field("cfg", &self.cfg)
            .field("handler", &self.handler.is_some())
            .field("channel", &self.channel.is_some())
            .field("blocklist", &self.blocklist.is_some())
            .finish()
    }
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
    /// current list on every use, and checks it before the greeting digit of a TCP connection
    /// (also for connections that go to the [`ConnectionHandler`]). Without a blocklist nothing
    /// is refused.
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
        let (events, _) = broadcast::channel(cfg.event_capacity.max(1));
        let (status_tx, status_rx) = watch::channel(NodeStatus::default());
        let (tuning_tx, tuning_rx) = watch::channel(Tuning::of(&cfg));
        let (nodes_tx, nodes_rx) = watch::channel(Arc::new(Vec::new()));
        let (done_tx, done_rx) = watch::channel(false);
        let metrics = Arc::new(NodeMetrics::default());
        let shared = Arc::new(Shared {
            events: events.clone(),
            status: status_tx,
            tuning: tuning_tx,
            nodes: nodes_tx,
            metrics: metrics.clone(),
        });
        let handle = NodeHandle {
            tcp: tcp_addr,
            udp: udp_addr,
            events,
            status: status_rx,
            metrics,
            tuning: tuning_rx,
            nodes: nodes_rx,
            tx: tx.clone(),
            done: done_rx,
            local: Arc::new(LocalSpec {
                name: cfg.name.clone(),
                line_type: cfg.line_type,
            }),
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

impl fmt::Debug for PrimaryNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrimaryNode")
            .field("tcp", &self.handle.tcp)
            .field("udp", &self.handle.udp)
            .field("name", &self.env.cfg.name)
            .finish_non_exhaustive()
    }
}

/// Tells the handles that the node has stopped, however its task ends: shut down, aborted,
/// dropped before it ever ran, or panicked.
struct DoneOnDrop(watch::Sender<bool>);

impl Drop for DoneOnDrop {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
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
    /// The node owns every task it starts: when the returned future is dropped (for example the
    /// task it runs on is aborted), the sockets are closed and all connection tasks end.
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
        let _done = DoneOnDrop(done_tx);
        let t = &env.cfg.timers;
        let ctx = Arc::new(AcceptCtx {
            tx: tx.clone(),
            handler,
            handshake: HandshakeOptions::default().with_timeout(t.handshake),
            classify: ClassifyOptions::default().with_timeout(t.handshake),
            blocklist: env.blocklist.clone(),
            pending: Pending::new(
                env.cfg.max_pending_connections,
                env.cfg.max_pending_connections_per_ip,
            ),
            metrics: shared.metrics.clone(),
        });
        let mut accept = AbortOnDrop(tokio::spawn(accept_loop(tcp, ctx)));
        let mut recv = AbortOnDrop(tokio::spawn(udp_loop(
            udp.clone(),
            tx.clone(),
            shared.metrics.clone(),
        )));
        Core::new(env, rx, tx, udp, shared, channel).run().await;
        // Wait until the listener and the UDP socket are really closed: `shutdown` returns after
        // this, and the ports must be free then.
        accept.stop().await;
        recv.stop().await;
        Ok(())
    }

    /// Run the node on a new task and return its handle. The node keeps running until
    /// [`NodeHandle::shutdown`], whatever happens to the handles; a failure or panic of the task
    /// is logged and ends the node ([`NodeHandle::stopped`]).
    #[must_use]
    pub fn spawn(self) -> NodeHandle {
        let handle = self.handle.clone();
        let task = tokio::spawn(self.run());
        tokio::spawn(async move {
            match task.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => warn!(error = %e, "node ended with an error"),
                Err(e) => error!(error = %e, "node task failed"),
            }
        });
        handle
    }
}

/// What the local user logs in with.
#[derive(Debug)]
struct LocalSpec {
    name: RawString,
    line_type: LineType,
}

/// Observe and control a running node. Cheap to clone.
#[derive(Clone, Debug)]
pub struct NodeHandle {
    tcp: SocketAddrV4,
    udp: SocketAddrV4,
    events: broadcast::Sender<NodeEvent>,
    status: watch::Receiver<NodeStatus>,
    metrics: Arc<NodeMetrics>,
    tuning: watch::Receiver<Tuning>,
    nodes: watch::Receiver<Arc<Vec<NodeRecord>>>,
    tx: mpsc::Sender<Msg>,
    done: watch::Receiver<bool>,
    local: Arc<LocalSpec>,
}

impl NodeHandle {
    /// The TCP address the node listens on. With a wildcard bind this is `0.0.0.0` and the port;
    /// see [`record`](Self::record) for the address other nodes use.
    #[must_use]
    pub fn tcp_addr(&self) -> SocketAddrV4 {
        self.tcp
    }

    /// The UDP address of the node (see [`tcp_addr`](Self::tcp_addr) for wildcard binds).
    #[must_use]
    pub fn udp_addr(&self) -> SocketAddrV4 {
        self.udp
    }

    /// The node's own record as other nodes would list it, for configuring peers: the address
    /// the node knows itself by (configured, the bound one, or learned from the mesh, see
    /// [`NodeStatus::own_ip`]), its ports and its current spare slots. `None` while the node does
    /// not know its own address: before it runs, or while it is bound to a wildcard address
    /// without an [`advertised_ip`](NodeConfig::advertised_ip) and has not learned one yet.
    #[must_use]
    pub fn record(&self) -> Option<NodeRecord> {
        let st = self.status.borrow();
        let mut r = NodeRecord::new(st.own_ip?, self.udp.port(), self.tcp.port());
        r.spare_primary = st.spare_primary;
        r.spare_secondary = st.spare_secondary;
        Some(r)
    }

    /// A [`NodeSource`] for a [`CacheServer`](wpnp_net::cache::CacheServer): the nodes this node
    /// knows (a snapshot refreshed every few seconds, at most a few hundred) and itself.
    #[must_use]
    pub fn node_source(&self) -> impl NodeSource + use<> {
        let this = self.clone();
        move || {
            let mut nodes: Vec<NodeRecord> = this.nodes.borrow().as_ref().clone();
            nodes.extend(this.record());
            nodes
        }
    }

    /// Subscribe to events. A subscriber that falls more than
    /// [`event_capacity`](NodeConfig::event_capacity) events behind loses the oldest ones; its
    /// next `recv` returns `RecvError::Lagged(n)`.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<NodeEvent> {
        self.events.subscribe()
    }

    /// The current status.
    #[must_use]
    pub fn status(&self) -> NodeStatus {
        self.status.borrow().clone()
    }

    /// Wait until the status satisfies `pred`.
    ///
    /// # Errors
    /// [`Error::Timeout`] after `limit`; [`Error::Stopped`] when the node stopped first.
    pub async fn wait_status(
        &self,
        mut pred: impl FnMut(&NodeStatus) -> bool,
        limit: Duration,
    ) -> Result<NodeStatus> {
        let mut rx = self.status.clone();
        match tokio::time::timeout(limit, rx.wait_for(|s| pred(s))).await {
            Ok(Ok(s)) => Ok(s.clone()),
            Ok(Err(_)) => Err(Error::Stopped),
            Err(_) => Err(Error::Timeout("node status")),
        }
    }

    /// Counters.
    #[must_use]
    pub fn metrics(&self) -> NodeMetricsSnapshot {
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
    /// name. The node's own local user ([`local_user`](Self::local_user)) is listed too.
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

    /// Disconnect the secondary with this full user name (see [`SecondaryInfo::name`]; the name
    /// is compared as bytes); `true` when there was one.
    ///
    /// # Errors
    /// [`Error::Stopped`] when the node has stopped.
    pub async fn kick_secondary(&self, name: impl AsRef<[u8]>) -> Result<bool> {
        let name = name.as_ref().to_vec();
        self.ask(|tx| Query::Kick(name, tx)).await
    }

    /// Log the node's own user in, the user named by [`NodeConfig::name`] with its
    /// [`line_type`](NodeConfig::line_type) (04-primary §12).
    ///
    /// The user is a [`Secondary`] connected to the node in-process: it logs in, indexes a share,
    /// searches, browses, sends and receives private messages and transfer notices exactly like
    /// a remote secondary, and the node serves it through the same code. Its
    /// [`SecondaryEvents`] carry what arrives for it. The user is a session like any other: it
    /// counts towards the secondary slots and is listed by [`secondaries`](Self::secondaries),
    /// but is exempt from the per-address and full-node refusals.
    ///
    /// Only one local user can be attached at a time; call again after the session has ended
    /// ([`Secondary::is_closed`]). Without an attached local user, messages for the node's
    /// own name find nobody (whois says offline, private messages are answered as offline).
    ///
    /// # Errors
    /// [`Error::LocalUserInUse`] while a local user is attached, [`Error::Stopped`] when the node
    /// has stopped, [`Error::LocalUser`] when the in-process login failed.
    pub async fn local_user(&self) -> Result<(Secondary, SecondaryEvents)> {
        let (client, server) = tokio::io::duplex(LOCAL_STREAM_BUFFER);
        let (out, out_rx) = mpsc::channel(SESSION_QUEUE);
        let (reply, answer) = oneshot::channel();
        self.tx
            .send(Msg::AdmitSession {
                peer: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
                out,
                local: true,
                reply,
            })
            .await
            .map_err(|_| Error::Stopped)?;
        let id = match answer.await {
            Ok(Admission::Accept(id)) => id,
            Ok(_) => return Err(Error::LocalUserInUse),
            Err(_) => return Err(Error::Stopped),
        };
        // Ends with the session: when the client end is dropped, or the core drops the session.
        tokio::spawn(serve_local(
            id,
            server,
            out_rx,
            HandshakeOptions::default(),
            self.tx.clone(),
        ));
        let mut cfg = SecondaryConfig::new(self.local.name.clone());
        cfg.line_type = self.local.line_type;
        cfg.port = self.tcp.port();
        Secondary::connect_stream(client, cfg, None)
            .await
            .map_err(|e| Error::LocalUser(Box::new(e)))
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

    /// Stop the node and wait until it has: its sockets are closed and its tasks have ended.
    pub async fn shutdown(&self) {
        let _ = self.tx.send(Msg::Shutdown).await;
        self.stopped().await;
    }

    /// Wait until the node has stopped, however that came about (shutdown, the running task
    /// being aborted or dropped, a panic).
    pub async fn stopped(&self) {
        let mut done = self.done.clone();
        let _ = done.wait_for(|d| *d).await;
    }

    /// Whether the node has stopped.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        *self.done.borrow()
    }

    /// The IPv4 address of the node's TCP socket.
    #[must_use]
    pub fn ip(&self) -> Ipv4Addr {
        *self.tcp.ip()
    }
}
