//! An OpenNap (Napster protocol) server with server-to-server linking (07 §11, §12).
//!
//! ```no_run
//! # async fn run() -> std::io::Result<()> {
//! use opennap::server::{MemoryStore, Server, ServerConfig};
//!
//! let mut cfg = ServerConfig::default();
//! cfg.bind = "127.0.0.1:8888".parse().unwrap();
//! let server = Server::start(cfg, Box::new(MemoryStore::new(0))).await?;
//! println!("listening on {}", server.local_addr());
//! server.shutdown().await;
//! # Ok(()) }
//! ```
//!
//! All protocol state lives in one [`core::Core`] behind a mutex; connection tasks frame bytes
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
mod files;
mod index;
mod link;
mod login;
mod social;
mod store;
mod transfer;
mod zlib;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;

pub use self::config::{ChannelDef, PeerConfig, ServerConfig};
pub use self::control::{BanInfo, ChannelSummary, UserInfo};
use self::core::{Core, DialRequest};
pub use self::core::{Metrics, MetricsSnapshot, mode};
pub use self::store::{
    Account, FLAG_CLOAKED, FLAG_CRIMINAL, FLAG_FRIEND, FLAG_MUZZLED, FileStore, MemoryStore,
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
}

struct Shared {
    core: Mutex<Core>,
    events: broadcast::Sender<ServerEvent>,
    metrics: Arc<Metrics>,
    stop: watch::Sender<bool>,
    dial: mpsc::UnboundedSender<DialRequest>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A running server. Cloning gives another handle to the same server.
#[derive(Clone)]
pub struct Server {
    shared: Arc<Shared>,
    addr: SocketAddr,
    task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl Server {
    /// Bind `cfg.bind` and start serving.
    ///
    /// # Errors
    /// The socket cannot be bound.
    pub async fn start(cfg: ServerConfig, store: Box<dyn UserStore>) -> io::Result<Self> {
        let listener = TcpListener::bind(cfg.bind).await?;
        let addr = listener.local_addr()?;
        let (events, _) = broadcast::channel(1024);
        let metrics = Arc::new(Metrics::default());
        let (dial, dial_rx) = mpsc::unbounded_channel();
        let (stop, stop_rx) = watch::channel(false);
        let mut core = Core::new(cfg, store, events.clone(), metrics.clone(), dial.clone());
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
            shared,
            addr,
            task: Arc::new(Mutex::new(Some(task))),
        })
    }

    /// The address the server listens on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// This server's name.
    #[must_use]
    pub fn name(&self) -> String {
        self.shared.lock().cfg.name.clone()
    }

    /// Subscribe to [`ServerEvent`]s.
    #[must_use]
    pub fn events(&self) -> broadcast::Receiver<ServerEvent> {
        self.shared.events.subscribe()
    }

    /// Live counters.
    #[must_use]
    pub fn metrics(&self) -> MetricsSnapshot {
        self.shared.metrics.snapshot()
    }

    /// Add (or replace) a peer server definition.
    pub fn add_peer(&self, peer: PeerConfig) {
        let mut core = self.shared.lock();
        core.cfg
            .peers
            .retain(|p| !p.name.eq_ignore_ascii_case(&peer.name));
        core.cfg.peers.push(peer);
    }

    /// Open a link to a configured peer (same as an admin's `10100`).
    ///
    /// # Errors
    /// The peer is not configured.
    pub fn link_to(&self, peer: &str) -> Result<(), String> {
        let core = self.shared.lock();
        let Some(p) = core
            .cfg
            .peers
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(peer))
            .cloned()
        else {
            return Err(format!("{peer} is not a configured peer"));
        };
        drop(core);
        self.shared
            .dial
            .send(DialRequest { peer: p })
            .map_err(|e| e.to_string())
    }

    /// Create an account.
    ///
    /// # Errors
    /// The nick is taken, invalid, or the store is full.
    pub fn register_account(
        &self,
        nick: &str,
        password: &str,
        email: &str,
        level: Level,
    ) -> Result<(), String> {
        let hash = hash_password(password.as_bytes());
        let mut core = self.shared.lock();
        let Some(nick) = core.valid_nick(nick.as_bytes()) else {
            return Err("invalid nick".into());
        };
        let now = core::unix_now();
        core.store
            .insert(Account {
                nick,
                pass_hash: hash,
                email: email.to_owned(),
                level,
                created: now,
                last_seen: now,
                flags: 0,
            })
            .map_err(|e| e.to_string())
    }

    /// Nicks of everybody online on the network, sorted.
    #[must_use]
    pub fn online(&self) -> Vec<String> {
        let core = self.shared.lock();
        let mut v: Vec<String> = core.users.values().map(|u| u.nick.clone()).collect();
        v.sort();
        v
    }

    /// Names of the servers linked directly to this one, sorted.
    #[must_use]
    pub fn links(&self) -> Vec<String> {
        let core = self.shared.lock();
        let mut v: Vec<String> = core.links.values().map(|l| l.name.clone()).collect();
        v.sort();
        v
    }

    /// Names of every other server in the network, sorted.
    #[must_use]
    pub fn known_servers(&self) -> Vec<String> {
        let core = self.shared.lock();
        let mut v: Vec<String> = core.servers.values().map(|s| s.name.clone()).collect();
        v.sort();
        v
    }

    /// Stop accepting, say goodbye to every user and link, and wait until everything is closed.
    pub async fn shutdown(&self) {
        let _ = self.shared.stop.send(true);
        let task = self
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
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(t) = task {
            let _ = t.await;
        }
    }
}
