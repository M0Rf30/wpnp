//! Replacing a lost session (03-secondary §7.7, §7.8).
//!
//! A primary that disappears takes the session's searches and browses with it; the secondary is
//! expected to log in again, preferably to one of the alternative primaries the old primary
//! advertised every 30 s (`0x03A1`), otherwise to a node from the peer caches. [`Reconnect`]
//! keeps that fallback list and does the choosing:
//!
//! ```no_run
//! # async fn run() -> Result<(), wpnp_net::Error> {
//! use wpnp_net::cache::CacheClient;
//! use wpnp_net::secondary::{Reconnect, SecondaryConfig, SecondaryEvent};
//! use wpnp_proto::types::RawString;
//!
//! let cfg = SecondaryConfig::new(RawString::try_from("alice")?);
//! let mut reconnect = Reconnect::new(cfg).caches(CacheClient::community());
//! loop {
//!     let (session, mut events) = reconnect.connect().await?;
//!     reconnect.remember(session.info());
//!     while let Some(event) = events.recv().await {
//!         reconnect.observe(&event);
//!         if matches!(event, SecondaryEvent::Disconnected(_)) {
//!             break;
//!         }
//!     }
//!     tokio::time::sleep(std::time::Duration::from_secs(5)).await;
//! }
//! # }
//! ```

use wpnp_proto::cache::NodeRecord;

use super::client::{Secondary, SecondarySessionInfo};
use super::config::SecondaryConfig;
use super::events::{SecondaryEvent, SecondaryEvents};
use crate::cache::CacheClient;
use crate::error::{Error, Result};

/// Most fallback nodes kept; the primary advertises 8 at a time.
const MAX_FALLBACK: usize = 32;

/// Opens sessions again and again with the same configuration, trying the alternative primaries
/// of the previous session first and the peer caches after them.
#[derive(Clone, Debug)]
pub struct Reconnect {
    cfg: SecondaryConfig,
    caches: Option<CacheClient>,
    fallback: Vec<NodeRecord>,
}

impl Reconnect {
    /// A reconnecting client with the configuration `cfg` and no fallback nodes yet.
    #[must_use]
    pub fn new(cfg: SecondaryConfig) -> Self {
        Self {
            cfg,
            caches: None,
            fallback: Vec::new(),
        }
    }

    /// Ask these peer caches for nodes when the fallback nodes fail or there are none.
    #[must_use]
    pub fn caches(mut self, caches: CacheClient) -> Self {
        self.caches = Some(caches);
        self
    }

    /// Start from these nodes, tried before the caches.
    #[must_use]
    pub fn nodes(mut self, nodes: Vec<NodeRecord>) -> Self {
        self.fallback = nodes;
        self.fallback.truncate(MAX_FALLBACK);
        self
    }

    /// The configuration used for every session; change it between sessions as needed.
    pub fn config_mut(&mut self) -> &mut SecondaryConfig {
        &mut self.cfg
    }

    /// The nodes that will be tried first, in order.
    #[must_use]
    pub fn fallback(&self) -> &[NodeRecord] {
        &self.fallback
    }

    /// Feed every event of the running session through here: the primary's latest list of
    /// alternative primaries replaces the fallback nodes.
    pub fn observe(&mut self, event: &SecondaryEvent) {
        if let SecondaryEvent::AltPrimaries(nodes) = event
            && !nodes.is_empty()
        {
            self.fallback.clone_from(nodes);
            self.fallback.truncate(MAX_FALLBACK);
        }
    }

    /// Note the primary of a session that just came up, so it is tried again later (last, after
    /// the alternatives it advertises).
    pub fn remember(&mut self, info: &SecondarySessionInfo) {
        if let Some(node) = info.primary
            && self.fallback.len() < MAX_FALLBACK
            && !self.fallback.iter().any(|n| n.ip == node.ip)
        {
            self.fallback.push(node);
        }
    }

    /// Open a session: the fallback nodes first, then the caches.
    ///
    /// # Errors
    /// [`Error::NoNodes`] when there is neither a fallback node nor a cache client; otherwise
    /// the error of the last way tried ([`Error::NoPrimary`] when no node accepted).
    pub async fn connect(&mut self) -> Result<(Secondary, SecondaryEvents)> {
        let mut last = None;
        if !self.fallback.is_empty() {
            match Secondary::connect_nodes(self.fallback.clone(), self.cfg.clone()).await {
                Ok(session) => return Ok(session),
                Err(e) => last = Some(e),
            }
        }
        if let Some(caches) = &self.caches {
            return Secondary::connect_via_caches(caches, self.cfg.clone()).await;
        }
        Err(last.unwrap_or(Error::NoNodes))
    }
}
