//! An OpenNap (Napster protocol) server with server-to-server linking (07 §11, §12).
//!
//! ```no_run
//! # async fn run() -> std::io::Result<()> {
//! use opennap::server::{MemoryStore, Server, ServerConfig};
//!
//! let mut cfg = ServerConfig::default();
//! cfg.bind = "127.0.0.1:8888".parse().unwrap();
//! let server = Server::start(cfg, MemoryStore::new(0)).await?;
//! println!("listening on {}", server.local_addr());
//! server.shutdown().await;
//! # Ok(()) }
//! ```
//!
//! All protocol state lives in one `core::Core` behind a mutex; connection tasks frame bytes
//! and call into it (no `await` ever happens with the lock held). Every outbound queue is
//! bounded: a client that cannot keep up is disconnected, never buffered without limit.

#![allow(
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::struct_excessive_bools,
    clippy::needless_pass_by_value
)]

mod actor;
mod admin;
mod bans;
mod channels;
mod config;
mod conn;
mod control;
mod core;
mod dispatch;
mod error;
mod file;
mod files;
mod index;
mod link;
mod login;
mod social;
mod store;
mod transfer;
mod zlib;

use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;

pub use self::config::{ChannelDef, PeerConfig, ServerConfig};
pub use self::control::{ChannelSummary, NapBan, NapUserInfo, ReloadReport};
use self::core::{Core, DialRequest};
pub use self::core::{ServerMetrics, ServerMetricsSnapshot, mode};
pub use self::error::ControlError;
pub use self::file::{ConfigError, ServerFile, VarValue, ensure_admin, read_motd};
pub use self::store::{
    FLAG_CLOAKED, FLAG_CRIMINAL, FLAG_FRIEND, FLAG_MUZZLED, FileStore, MemoryStore, NapAccount,
    StoreError, UserStore, hash_password, verify_password,
};
use crate::proto::Level;

/// A user of this network, local or on a linked server (opaque).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct UserId(pub u64);

/// A server link (opaque).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct LinkId(pub u64);

/// Things that happen on the server, for logging and tests.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerEvent {
    /// A client logged in.
    Login {
        /// Its nick.
        nick: String,
        /// Where it connected from.
        addr: IpAddr,
    },
    /// A user (local or remote) is gone.
    Logout {
        /// Its nick.
        nick: String,
    },
    /// A user was killed.
    Kill {
        /// The victim.
        nick: String,
        /// Who did it.
        by: String,
    },
    /// A ban was set.
    Ban {
        /// Nick or address pattern.
        target: String,
        /// Who set it.
        by: String,
    },
    /// A ban was lifted.
    Unban {
        /// Nick or address pattern.
        target: String,
    },
    /// A peer server linked.
    LinkUp {
        /// The peer's name.
        name: String,
    },
    /// A peer server (and everything behind it) left.
    LinkDown {
        /// The peer's name.
        name: String,
    },
    /// Writing the account store failed. The server retries every few seconds and reports
    /// this once, until a write succeeds again; accounts registered meanwhile exist in memory
    /// only.
    StoreFailed {
        /// What the store reported.
        error: String,
    },
}

struct Shared {
    core: Mutex<Core>,
    events: broadcast::Sender<ServerEvent>,
    metrics: Arc<ServerMetrics>,
    stop: watch::Sender<bool>,
    dial: mpsc::Sender<DialRequest>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the handles of a server share. When the last handle goes away the server is told to
/// stop, as [`Server::shutdown`] does (without waiting for it).
struct Inner {
    shared: Arc<Shared>,
    addr: SocketAddrV4,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let _ = self.shared.stop.send(true);
    }
}

/// A running server. Cloning gives another handle to the same server; the server stops when
/// the last handle is dropped (use [`Server::shutdown`] to wait until it has).
///
/// The server is IPv4 only: the protocol carries addresses as 32-bit numbers (07 §1.3), so
/// clients that connect over IPv6 are refused with an error.
///
/// Peers linked with [`PeerConfig`] exchange the plaintext passwords of the users that log in
/// (the link login of 07 §12.2): run links only over a network you trust. Without peers the
/// server keeps no plaintext password.
///
/// # Events and queues
///
/// [`Server::events`] is a broadcast channel of 1024 events: a receiver that falls behind
/// loses the oldest events and sees [`broadcast::error::RecvError::Lagged`]. Every client and
/// link has a bounded send queue (`ServerConfig::send_queue`): one that cannot keep up is
/// disconnected. Requests to open links ([`Server::link_to`], `10100`, `auto_link`) wait in a
/// queue of 64; past that they are refused or dropped.
///
/// Not implemented, because the specification marks them optional: the metaserver
/// registration, the SlavaNap extensions (`8112`, `8113`) and `10301`–`10304`.
#[derive(Clone)]
pub struct Server {
    inner: Arc<Inner>,
}

impl Server {
    /// Bind `cfg.bind` and start serving on a new task.
    ///
    /// # Errors
    /// The socket cannot be bound.
    pub async fn start(cfg: ServerConfig, store: impl UserStore + 'static) -> io::Result<Self> {
        let listener = TcpListener::bind(cfg.bind).await?;
        let addr = match listener.local_addr()? {
            SocketAddr::V4(a) => a,
            SocketAddr::V6(_) => unreachable!("bound to an IPv4 address"),
        };
        let (events, _) = broadcast::channel(1024);
        let metrics = Arc::new(ServerMetrics::default());
        let (dial, dial_rx) = mpsc::channel(core::DIAL_QUEUE);
        let (stop, stop_rx) = watch::channel(false);
        let mut core = Core::new(
            cfg,
            Box::new(store),
            events.clone(),
            metrics.clone(),
            dial.clone(),
        );
        core.listen_port = addr.port();
        let shared = Arc::new(Shared {
            core: Mutex::new(core),
            events,
            metrics,
            stop,
            dial,
        });
        let task = tokio::spawn(conn::run(shared.clone(), listener, dial_rx, stop_rx));
        Ok(Self {
            inner: Arc::new(Inner {
                shared,
                addr,
                task: Mutex::new(Some(task)),
            }),
        })
    }

    /// The address the server listens on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddrV4 {
        self.inner.addr
    }

    /// This server's name.
    #[must_use]
    pub fn name(&self) -> String {
        self.inner.shared.lock().cfg.name.clone()
    }

    /// Subscribe to [`ServerEvent`]s.
    #[must_use]
    pub fn events(&self) -> broadcast::Receiver<ServerEvent> {
        self.inner.shared.events.subscribe()
    }

    /// Live counters.
    #[must_use]
    pub fn metrics(&self) -> ServerMetricsSnapshot {
        self.inner.shared.metrics.snapshot()
    }

    /// Add (or replace) a peer server definition.
    ///
    /// The server keeps a user's password (for the link login that carries it to the peers) only
    /// while at least one peer is configured. Users who logged in before the first peer was
    /// added are announced to a linked server with a placeholder password, which a server that
    /// holds an account of that nick refuses (07 §12.3). The link form has no way to announce a
    /// user without the typed password (07 §12.8, "Passwords without clear text"), so this is as
    /// good as the reference allows: configure the peers in [`ServerConfig::peers`] before
    /// [`Server::start`] when the server links.
    pub fn add_peer(&self, peer: PeerConfig) {
        let mut core = self.inner.shared.lock();
        core.cfg
            .peers
            .retain(|p| !p.name.eq_ignore_ascii_case(&peer.name));
        core.cfg.peers.push(peer);
    }

    /// Open a link to a configured peer (same as an admin's `10100`).
    ///
    /// # Errors
    /// The peer is not configured, or the server cannot take the request now.
    pub fn link_to(&self, peer: &str) -> Result<(), ControlError> {
        let p = self
            .inner
            .shared
            .lock()
            .cfg
            .peers
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(peer))
            .cloned()
            .ok_or_else(|| ControlError::UnknownPeer(peer.to_owned()))?;
        self.inner
            .shared
            .dial
            .try_send(DialRequest { peer: p })
            .map_err(|_| ControlError::Busy)
    }

    /// Create an account. The password is hashed on the calling thread (tens of milliseconds):
    /// call it from `spawn_blocking` when many accounts are made on an async thread.
    ///
    /// # Errors
    /// The nick is invalid or taken, or the store is full.
    pub fn register_account(
        &self,
        nick: &str,
        password: &str,
        email: &str,
        level: Level,
    ) -> Result<(), ControlError> {
        let hash = hash_password(password.as_bytes());
        let mut core = self.inner.shared.lock();
        let nick = core
            .valid_nick(nick.as_bytes())
            .ok_or(ControlError::InvalidNick)?;
        let acct = NapAccount {
            email: email.to_owned(),
            level,
            ..NapAccount::new(nick, hash)
        };
        core.store.insert(acct).map_err(ControlError::from)
    }

    /// Nicks of everybody online on the network, sorted.
    #[must_use]
    pub fn online(&self) -> Vec<String> {
        let core = self.inner.shared.lock();
        let mut v: Vec<String> = core.users.values().map(|u| u.nick.clone()).collect();
        v.sort();
        v
    }

    /// Names of the servers linked directly to this one, sorted.
    #[must_use]
    pub fn links(&self) -> Vec<String> {
        let core = self.inner.shared.lock();
        let mut v: Vec<String> = core.links.values().map(|l| l.name.clone()).collect();
        v.sort();
        v
    }

    /// Names of every other server in the network, sorted.
    #[must_use]
    pub fn known_servers(&self) -> Vec<String> {
        let core = self.inner.shared.lock();
        let mut v: Vec<String> = core.servers.values().map(|s| s.name.clone()).collect();
        v.sort();
        v
    }

    /// Stop accepting, say goodbye to every user and link, and wait until everything is closed.
    pub async fn shutdown(&self) {
        let _ = self.inner.shared.stop.send(true);
        let task = self
            .inner
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(t) = task {
            let _ = t.await;
        }
    }

    /// Wait until the server has stopped (after [`Server::shutdown`] or a `10110` kill).
    pub async fn wait(&self) {
        let task = self
            .inner
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(t) = task {
            let _ = t.await;
        }
    }
}
