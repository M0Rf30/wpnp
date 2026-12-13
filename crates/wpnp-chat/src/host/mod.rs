//! The channel host (06-chat §2–§4, §6, §9, §11).
//!
//! A [`Host`] is one hosted channel. It accepts `0x57` connections either on its own listener
//! ([`Host::run`], [`Host::serve`]) or from a port-sharing listener that already classified the
//! connection ([`Host::serve_block`]; check [`Host::wants_connection`] first, as the original
//! node does before answering `0x58`). Every protocol failure closes the connection without a
//! message (06-chat §3.3).
//!
//! The primary node announces the channel through [`ChannelAnnouncer`].

mod commands;
mod config;
mod session;
mod state;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::Stream;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use wpnp_crypto::{HandshakePair, KeyBlock};
use wpnp_net::conn;
use wpnp_proto::chat::{Announce, ChannelName, ListEntry, UserEntry};
use wpnp_proto::types::{RawString, UserName};

pub use config::{Account, CommandLevels, HostConfig, normalize_base};

use crate::error::{Error, Result};
use state::State;

/// Why a connection was closed during the login (06-chat §3.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RejectReason {
    /// The channel name in the login does not carry this channel's base name.
    WrongChannel,
    /// The address is banned.
    Banned,
    /// The user name has the wrong shape.
    BadName,
    /// Another user's name collides with it (06-chat §3.4 rule 2).
    NameInUse,
    /// The client came through a redirect and the host does not allow that.
    RedirectNotAllowed,
    /// The channel is full.
    Full,
    /// The client sent something other than a well-formed login first.
    Malformed,
    /// The joining client was redirected to another channel instead (`join_redirect`).
    Redirected,
}

/// Something that happened in the channel, for logging and supervision.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum HostEvent {
    /// A login was accepted and the login sequence is being sent.
    Accepted {
        /// The connection's address.
        peer: SocketAddr,
    },
    /// A user is now in the channel.
    Joined {
        /// Full name.
        name: UserName,
        /// The connection's IP.
        peer: IpAddr,
    },
    /// A user left or was removed.
    Left {
        /// Full name.
        name: UserName,
    },
    /// A login was refused.
    Rejected {
        /// The connection's address.
        peer: SocketAddr,
        /// Why.
        reason: RejectReason,
    },
    /// A chat line was broadcast.
    Chat {
        /// Sender's full name.
        name: UserName,
        /// Text.
        text: RawString,
    },
    /// An action was broadcast.
    Action {
        /// Actor's full name.
        name: UserName,
        /// Text.
        text: RawString,
    },
    /// A `/command` was issued.
    Command {
        /// Issuer's full name.
        name: UserName,
        /// The line.
        line: RawString,
    },
    /// The topic changed.
    TopicChanged {
        /// New topic.
        topic: RawString,
        /// Who changed it; `None` for the host program or a restored default.
        by: Option<UserName>,
    },
    /// A user was kicked (also flood kicks, with `by` `None`).
    Kicked {
        /// Victim's full name.
        name: UserName,
        /// Who kicked.
        by: Option<UserName>,
    },
    /// An address was banned.
    Banned {
        /// The address.
        ip: IpAddr,
    },
}

/// Receiving end of a host's [`HostEvent`]s. A `Stream`.
#[derive(Debug)]
pub struct HostEvents {
    rx: mpsc::UnboundedReceiver<HostEvent>,
}

impl HostEvents {
    /// The next event; `None` once the host and all its connections are gone.
    pub async fn recv(&mut self) -> Option<HostEvent> {
        self.rx.recv().await
    }

    /// An event that is already waiting, if any.
    pub fn try_recv(&mut self) -> Option<HostEvent> {
        self.rx.try_recv().ok()
    }
}

impl Stream for HostEvents {
    type Item = HostEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<HostEvent>> {
        self.rx.poll_recv(cx)
    }
}

/// A user as the host sees it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UserInfo {
    /// The entry other users get.
    pub entry: UserEntry,
    /// The address the connection comes from.
    pub peer: IpAddr,
    /// Access level (0–255).
    pub level: u8,
    /// A muzzled user cannot talk.
    pub muzzled: bool,
}

/// What a primary node needs from a channel host (06-chat §11).
pub trait ChannelAnnouncer: Send + Sync {
    /// The UDP `'G'` announcement answering a P-frame `'N'` with this token, or `None` when the
    /// host must not answer: channel not visible, no user, a zero user limit or an empty base
    /// name.
    fn announce(&self, token: u32) -> Option<Announce>;

    /// The entry for the node's own channel in the channel list it builds for its secondaries
    /// (the requester also lists its own hosted channel, 06-chat §11 step 3); same conditions
    /// as [`announce`](Self::announce).
    fn listing(&self) -> Option<ListEntry>;
}

/// A hosted channel. Cheap to clone; clones share the channel.
#[derive(Clone, Debug)]
pub struct Host {
    state: Arc<Mutex<State>>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("base", &self.cfg.base)
            .field("users", &self.users.len())
            .finish_non_exhaustive()
    }
}

impl Host {
    /// Create a host for the channel described by `cfg`.
    pub fn new(mut cfg: HostConfig) -> Result<(Self, HostEvents)> {
        cfg.base = normalize_base(cfg.base.as_bytes());
        cfg.validate()?;
        let (tx, rx) = mpsc::unbounded_channel();
        let host = Self {
            state: Arc::new(Mutex::new(State::new(cfg, tx))),
        };
        Ok((host, HostEvents { rx }))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `f` under the lock, then drop users whose queue overflowed.
    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let mut g = self.lock();
        let r = f(&mut g);
        g.reap();
        r
    }

    fn reject(&self, peer: SocketAddr, reason: RejectReason) {
        self.lock().emit(HostEvent::Rejected { peer, reason });
    }

    // -- accepting ---------------------------------------------------------------------------

    /// Whether the channel can take another connection: a primary node answers `0x58` only
    /// then and otherwise closes (06-chat §2).
    #[must_use]
    pub fn wants_connection(&self) -> bool {
        self.lock().has_free_slot()
    }

    /// Accept connections on `listener`, serving each in its own task, until the task is
    /// dropped. A failing `accept` (out of descriptors, an aborted connection) is logged and
    /// retried after a short pause. The listener is dedicated to this channel: every connection
    /// starts with the greeting digit ([`serve`](Self::serve)).
    pub async fn run(&self, listener: TcpListener) -> Result<()> {
        self.accept_loop(|| async {
            let (stream, peer) = listener.accept().await?;
            let _ = stream.set_nodelay(true);
            Ok((stream, peer))
        })
        .await
    }

    async fn accept_loop<S, F, Fut>(&self, mut accept: F) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = std::io::Result<(S, SocketAddr)>>,
    {
        loop {
            let (stream, peer) = match accept().await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "chat accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let host = self.clone();
            tokio::spawn(async move {
                if let Err(e) = host.serve(stream, peer).await {
                    tracing::debug!(%peer, error = %e, "chat connection ended");
                }
            });
        }
    }

    /// Serve one connection of a dedicated listener: send the greeting digit, run the `0x57`/
    /// `0x58` handshake and the session until it ends. A full channel closes silently.
    pub async fn serve<S>(&self, stream: S, peer: SocketAddr) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if !self.wants_connection() {
            return Ok(());
        }
        let opts = self.lock().cfg.handshake.clone();
        let c = conn::accept(stream, &[HandshakePair::Alt], &opts).await?;
        session::run(self.clone(), c, peer).await
    }

    /// Serve a connection whose greeting digit and key block were already handled by a
    /// port-sharing listener (`wpnp_net::listener::classify`): answer with the `0x58` block and
    /// run the session. The caller should have checked [`wants_connection`](Self::wants_connection).
    pub async fn serve_block<S>(&self, stream: S, block: KeyBlock, peer: SocketAddr) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if !self.wants_connection() {
            return Ok(());
        }
        let opts = self.lock().cfg.handshake.clone();
        let c = conn::accept_block(stream, block, &[HandshakePair::Alt], &opts).await?;
        session::run(self.clone(), c, peer).await
    }

    // -- channel facts -----------------------------------------------------------------------

    /// The full channel name: the base, the public IP and the port (06-chat §1).
    #[must_use]
    pub fn channel_name(&self) -> ChannelName {
        self.lock().channel_name()
    }

    /// Replace the public IP used in the channel name, for a node that learns its address late.
    pub fn set_public_ip(&self, ip: Ipv4Addr) {
        let mut g = self.lock();
        let port = g.cfg.public_addr.port();
        g.cfg.public_addr = std::net::SocketAddrV4::new(ip, port);
    }

    /// Current number of users.
    #[must_use]
    pub fn user_count(&self) -> usize {
        self.lock().users.len()
    }

    /// The users in the channel, in order of arrival.
    #[must_use]
    pub fn users(&self) -> Vec<UserInfo> {
        let g = self.lock();
        g.users.iter().map(State::info).collect()
    }

    /// The current topic.
    #[must_use]
    pub fn topic(&self) -> RawString {
        self.lock().cfg.topic.clone()
    }

    /// Whether the channel is listed in announcements.
    #[must_use]
    pub fn is_visible(&self) -> bool {
        self.lock().cfg.visible
    }

    // -- administration from the host program ------------------------------------------------

    /// Change the topic and tell everybody (`0x12C`).
    pub fn set_topic(&self, topic: &[u8]) -> Result<()> {
        if topic.len() > wpnp_proto::chat::MAX_TOPIC {
            return Err(Error::InvalidConfig("topic is longer than 400 bytes"));
        }
        self.with(|s| s.set_topic(crate::raw(topic), None));
        Ok(())
    }

    /// Rename the channel (`0x12D`). The base is cut to 40 bytes and control bytes become
    /// spaces (06-chat §9.3); an empty name is refused.
    pub fn set_base(&self, base: &[u8]) -> Result<()> {
        let base = normalize_base(base);
        if base.is_empty() {
            return Err(Error::InvalidConfig("base name is empty"));
        }
        self.with(|s| s.rename_channel(base));
        Ok(())
    }

    /// Show or hide the channel in announcements.
    pub fn set_visible(&self, visible: bool) {
        self.with(|s| s.cfg.visible = visible);
    }

    /// Change the user limit (1–600).
    pub fn set_max_users(&self, max: usize) -> Result<()> {
        if !(1..=600).contains(&max) {
            return Err(Error::InvalidConfig("max_users must be 1..=600"));
        }
        self.with(|s| s.cfg.max_users = max);
        Ok(())
    }

    /// Set the access level of the user whose full name is `name` (ignoring case); the change
    /// is announced with `0x74` when the flags change. False when no such user.
    #[must_use]
    pub fn set_level(&self, name: &[u8], level: u8) -> bool {
        self.with(|s| {
            let Some(i) = s
                .users
                .iter()
                .position(|u| u.entry.name.as_bytes().eq_ignore_ascii_case(name))
            else {
                return false;
            };
            s.set_level(i, level);
            true
        })
    }

    /// Remove the user whose full name is `name` (ignoring case). False when no such user.
    #[must_use]
    pub fn kick(&self, name: &[u8]) -> bool {
        self.with(|s| {
            let id = s
                .users
                .iter()
                .find(|u| u.entry.name.as_bytes().eq_ignore_ascii_case(name))
                .map(|u| (u.id, u.entry.name.clone()));
            let Some((id, name)) = id else { return false };
            s.emit(HostEvent::Kicked { name, by: None });
            s.remove(id);
            true
        })
    }

    /// Ban an address for `minutes` (0: permanent). Connected users of that address stay until
    /// kicked.
    pub fn ban_ip(&self, ip: IpAddr, minutes: u32) {
        self.with(|s| s.ban(ip, minutes));
    }

    /// Remove a ban. True when there was one.
    #[must_use]
    pub fn unban_ip(&self, ip: IpAddr) -> bool {
        self.with(|s| {
            let before = s.bans.len();
            s.bans.retain(|b| b.ip != ip);
            s.bans.len() != before
        })
    }

    /// Show a system line (`0xD2`) to everybody.
    pub fn say(&self, text: &[u8]) {
        self.with(|s| s.say_all(text));
    }

    /// Remove everybody (the channel is closing).
    pub fn close_all(&self) {
        self.with(|s| {
            let ids: Vec<u64> = s.users.iter().map(|u| u.id).collect();
            for id in ids {
                s.remove(id);
            }
        });
    }
}

impl ChannelAnnouncer for Host {
    fn announce(&self, token: u32) -> Option<Announce> {
        let g = self.lock();
        let users = u32::try_from(g.users.len()).ok()?;
        let max = u32::try_from(g.cfg.max_users).ok()?;
        if !g.cfg.visible || users == 0 || max == 0 || g.cfg.base.is_empty() {
            return None;
        }
        Some(Announce {
            token,
            users,
            max,
            port: g.cfg.public_addr.port(),
            base: g.cfg.base.clone(),
            topic: g.cfg.topic.clone(),
        })
    }

    fn listing(&self) -> Option<ListEntry> {
        let ip = *self.lock().cfg.public_addr.ip();
        self.announce(0).map(|a| a.list_entry(ip))
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn accept_errors_do_not_end_the_host() {
        let (host, _ev) = Host::new(HostConfig::local(
            wpnp_proto::types::RawString::new("Lobby").unwrap(),
            6699,
        ))
        .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
        let task = tokio::spawn(async move {
            host.accept_loop(move || {
                let n = c.fetch_add(1, Ordering::SeqCst);
                async move {
                    match n {
                        0 | 1 => Err(io::Error::other("EMFILE")),
                        2 => Ok((tokio::io::duplex(64).0, peer)),
                        _ => std::future::pending().await,
                    }
                }
            })
            .await
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        // Two failures and one connection were all handled; the loop waits for the next.
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert!(!task.is_finished());
        task.abort();
    }
}
