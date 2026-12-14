//! The channel host (06-chat §2–§4, §6, §9, §11).
//!
//! A [`Host`] is one hosted channel. It accepts `0x57` connections either on its own listener
//! ([`Host::run`], [`Host::serve`]) or from a port-sharing listener that already classified the
//! connection ([`Host::serve_block`]; check [`Host::wants_connection`] first, as the original
//! node does before answering `0x58`). Every protocol failure closes the connection without a
//! message (06-chat §3.3).
//!
//! The primary node announces the channel through [`ChannelAnnouncer`] (`wpnp_proto::chat`),
//! which [`Host`] implements.

mod commands;
mod config;
mod session;
mod state;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::Stream;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use wpnp_cipher::{HandshakePair, KeyBlock};
use wpnp_net::conn;
use wpnp_proto::chat::{Announce, ChannelAnnouncer, ChannelName, ListEntry, UserEntry};
use wpnp_proto::types::{RawString, UserName};

pub use config::{ChatAccount, CommandLevels, HostConfig, PasswordCheck, normalize_base};

use crate::error::{Error, Result};
use state::State;

/// Why a connection was closed during the login (06-chat §3.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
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
    /// The address already holds [`max_per_ip`](HostConfig::max_per_ip) connections.
    TooManyFromAddress,
    /// Too many connections were still logging in
    /// ([`max_pending`](HostConfig::max_pending), [`max_pending_per_ip`](HostConfig::max_pending_per_ip)).
    TooManyPending,
}

/// Something that happened in the channel, for logging and supervision.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum HostEvent {
    /// A login was accepted and the login sequence is being sent; followed by
    /// [`Joined`](Self::Joined).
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
    /// The ban list changed (a ban was added, lifted or cleared, by a command or the host
    /// program): read [`Host::bans`] to store it.
    BansChanged,
    /// The login accounts changed (`/mklogin`, `/rmlogin`, `/clearlogins` or the host program):
    /// read [`Host::accounts`].
    AccountsChanged,
    /// A setting changed (base name, MOTD, user limit, visibility, levels, default ban time,
    /// redirect policy; the topic has [`TopicChanged`](Self::TopicChanged)): read
    /// [`Host::snapshot`].
    SettingsChanged,
    /// A connected user's access level or muzzle changed.
    UserChanged {
        /// Full name.
        name: UserName,
    },
    /// The consumer was too slow and events were dropped (see [`HostEvents`]).
    Lagged {
        /// Number of events that were dropped.
        missed: u64,
    },
}

/// Receiving end of a host's [`HostEvent`]s. A `Stream`.
///
/// The queue is bounded ([`HostConfig::event_capacity`]). The host never waits for the consumer:
/// an event that finds the queue full is dropped, and the next event that is received is
/// preceded by one [`HostEvent::Lagged`] that counts what was lost. After a lag, re-read the
/// state the events summarise ([`Host::snapshot`], [`Host::bans`], [`Host::accounts`]).
#[derive(Debug)]
pub struct HostEvents {
    rx: mpsc::Receiver<HostEvent>,
    dropped: Arc<AtomicU64>,
    held: Option<HostEvent>,
}

impl HostEvents {
    /// The next event; `None` once the host and all its connections are gone.
    pub async fn recv(&mut self) -> Option<HostEvent> {
        if let Some(ev) = self.held.take() {
            return Some(ev);
        }
        let ev = self.rx.recv().await?;
        Some(self.lagged_before(ev))
    }

    /// An event that is already waiting, if any.
    pub fn try_recv(&mut self) -> Option<HostEvent> {
        if let Some(ev) = self.held.take() {
            return Some(ev);
        }
        let ev = self.rx.try_recv().ok()?;
        Some(self.lagged_before(ev))
    }

    fn lagged_before(&mut self, ev: HostEvent) -> HostEvent {
        match self.dropped.swap(0, Ordering::Relaxed) {
            0 => ev,
            missed => {
                self.held = Some(ev);
                HostEvent::Lagged { missed }
            }
        }
    }
}

impl Stream for HostEvents {
    type Item = HostEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<HostEvent>> {
        if let Some(ev) = self.held.take() {
            return Poll::Ready(Some(ev));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(ev)) => Poll::Ready(Some(self.lagged_before(ev))),
            other => other,
        }
    }
}

/// A user as the host sees it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct ChatUserInfo {
    /// The entry other users get.
    pub entry: UserEntry,
    /// The address the connection comes from.
    pub peer: IpAddr,
    /// Access level (0–255).
    pub level: u8,
    /// A muzzled user cannot talk.
    pub muzzled: bool,
}

/// A ban as the host holds it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct ChatBan {
    /// The banned address.
    pub ip: IpAddr,
    /// Time left; `None` for a permanent ban.
    pub remaining: Option<Duration>,
}

/// Everything about a channel that a supervisor shows or stores, read under one lock.
/// [`Host::accounts`] has the accounts, which carry passwords.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct HostSnapshot {
    /// The full channel name.
    pub channel: ChannelName,
    /// The base name.
    pub base: RawString,
    /// The topic.
    pub topic: RawString,
    /// The MOTD lines.
    pub motd: Vec<RawString>,
    /// Whether the channel is listed in announcements.
    pub visible: bool,
    /// The user limit.
    pub max_users: usize,
    /// Level of a new connection.
    pub default_level: u8,
    /// Level a user needs to talk.
    pub talk_level: u8,
    /// Minutes a `/ban` lasts when the command gives none.
    pub default_ban_minutes: u32,
    /// Whether clients that arrive through a redirect are accepted.
    pub allow_incoming_redirects: bool,
    /// The channel joining clients are redirected to.
    pub join_redirect: Option<RawString>,
    /// The users, in order of arrival.
    pub users: Vec<ChatUserInfo>,
    /// The active bans.
    pub bans: Vec<ChatBan>,
}

/// A hosted channel. Cheap to clone; clones share the channel.
#[derive(Clone, Debug)]
pub struct Host {
    state: Arc<Mutex<State>>,
}

/// A connection that is logging in, counted against
/// [`max_pending`](HostConfig::max_pending); released when dropped.
struct PendingGuard {
    host: Host,
    ip: IpAddr,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut g = self.host.lock();
        g.pending = g.pending.saturating_sub(1);
        if let Some(n) = g.pending_by_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                g.pending_by_ip.remove(&self.ip);
            }
        }
    }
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
        let (tx, rx) = mpsc::channel(cfg.event_capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let host = Self {
            state: Arc::new(Mutex::new(State::new(cfg, tx, Arc::clone(&dropped)))),
        };
        Ok((
            host,
            HostEvents {
                rx,
                dropped,
                held: None,
            },
        ))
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

    /// Count a connection that is about to log in: `None` when the channel is full or too many
    /// connections are logging in already (the connection is to be closed silently).
    fn admit(&self, peer: SocketAddr) -> Option<PendingGuard> {
        let ip = peer.ip();
        let mut g = self.lock();
        if !g.has_free_slot() {
            return None;
        }
        let per_ip = g.pending_by_ip.get(&ip).copied().unwrap_or(0);
        if g.pending >= g.cfg.max_pending
            || (!ip.is_loopback() && per_ip >= g.cfg.max_pending_per_ip)
        {
            g.emit(HostEvent::Rejected {
                peer,
                reason: RejectReason::TooManyPending,
            });
            return None;
        }
        g.pending += 1;
        *g.pending_by_ip.entry(ip).or_insert(0) += 1;
        Some(PendingGuard {
            host: self.clone(),
            ip,
        })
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
    /// `0x58` handshake and the session until it ends. A full channel, or too many connections still logging in, closes silently.
    pub async fn serve<S>(&self, stream: S, peer: SocketAddr) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(pending) = self.admit(peer) else {
            return Ok(());
        };
        let opts = self.lock().cfg.handshake.clone();
        let c = conn::accept(stream, &[HandshakePair::Chat], opts).await?;
        session::run(self.clone(), c, peer, pending).await
    }

    /// Serve a connection whose greeting digit and key block were already handled by a
    /// port-sharing listener (`wpnp_net::listener::classify`): answer with the `0x58` block and
    /// run the session. The caller should have checked [`wants_connection`](Self::wants_connection).
    pub async fn serve_block<S>(&self, stream: S, block: KeyBlock, peer: SocketAddr) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(pending) = self.admit(peer) else {
            return Ok(());
        };
        let opts = self.lock().cfg.handshake.clone();
        let c = conn::accept_block(stream, block, &[HandshakePair::Chat], opts).await?;
        session::run(self.clone(), c, peer, pending).await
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
    pub fn users(&self) -> Vec<ChatUserInfo> {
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

    /// The channel's state in one consistent read.
    #[must_use]
    pub fn snapshot(&self) -> HostSnapshot {
        let mut g = self.lock();
        let bans = g.ban_list();
        HostSnapshot {
            channel: g.channel_name(),
            base: g.cfg.base.clone(),
            topic: g.cfg.topic.clone(),
            motd: g.cfg.motd.clone(),
            visible: g.cfg.visible,
            max_users: g.cfg.max_users,
            default_level: g.cfg.default_level,
            talk_level: g.cfg.talk_level,
            default_ban_minutes: g.cfg.default_ban_minutes,
            allow_incoming_redirects: g.cfg.allow_incoming_redirects,
            join_redirect: g.cfg.join_redirect.clone(),
            users: g.users.iter().map(State::info).collect(),
            bans,
        }
    }

    /// The active bans, expired ones dropped.
    #[must_use]
    pub fn bans(&self) -> Vec<ChatBan> {
        self.lock().ban_list()
    }

    /// The login accounts (`/login`), with their passwords.
    #[must_use]
    pub fn accounts(&self) -> Vec<ChatAccount> {
        self.lock().cfg.accounts.clone()
    }

    // -- administration from the host program ------------------------------------------------

    /// Add a login account, or replace the one with the same name. The level is 5–230 as for
    /// `/mklogin`; name and password must not be empty.
    pub fn set_account(&self, account: ChatAccount) -> Result<()> {
        if account.name.is_empty() || account.password.is_empty() {
            return Err(Error::InvalidConfig("account name or password is empty"));
        }
        if !(5..=230).contains(&account.level) {
            return Err(Error::InvalidConfig("account level must be 5..=230"));
        }
        self.with(|s| s.set_account(account));
        Ok(())
    }

    /// Remove the account with this name. True when there was one.
    #[must_use]
    pub fn remove_account(&self, name: &[u8]) -> bool {
        self.with(|s| s.remove_account(name))
    }

    /// Remove every account.
    pub fn clear_accounts(&self) {
        self.with(State::clear_accounts);
    }

    /// Remove every ban.
    pub fn clear_bans(&self) {
        self.with(State::clear_bans);
    }

    /// Mute or unmute the user whose full name is `name` (ignoring case). False when no such
    /// user.
    #[must_use]
    pub fn set_muzzled(&self, name: &[u8], on: bool) -> bool {
        self.with(|s| {
            let Some(i) = s
                .users
                .iter()
                .position(|u| u.entry.name.as_bytes().eq_ignore_ascii_case(name))
            else {
                return false;
            };
            s.set_muzzled(i, on);
            true
        })
    }

    /// Replace the MOTD lines sent to users who join from now on.
    pub fn set_motd(&self, lines: Vec<RawString>) {
        self.with(|s| {
            s.cfg.motd = lines
                .into_iter()
                .map(|l| state::clip_row(l.as_bytes()))
                .collect();
            s.emit(HostEvent::SettingsChanged);
        });
    }

    /// Change the level of a new connection (5–230).
    pub fn set_default_level(&self, level: u8) -> Result<()> {
        if !(5..=230).contains(&level) {
            return Err(Error::InvalidConfig("level must be 5..=230"));
        }
        self.with(|s| {
            s.cfg.default_level = level;
            s.emit(HostEvent::SettingsChanged);
        });
        Ok(())
    }

    /// Change the level a user needs to talk (5–230).
    pub fn set_talk_level(&self, level: u8) -> Result<()> {
        if !(5..=230).contains(&level) {
            return Err(Error::InvalidConfig("level must be 5..=230"));
        }
        self.with(|s| {
            s.cfg.talk_level = level;
            s.emit(HostEvent::SettingsChanged);
        });
        Ok(())
    }

    /// Change how long a `/ban` without a time lasts, in minutes (0: permanent).
    pub fn set_default_ban_minutes(&self, minutes: u32) {
        self.with(|s| {
            s.cfg.default_ban_minutes = minutes;
            s.emit(HostEvent::SettingsChanged);
        });
    }

    /// Accept or refuse clients that arrive through a redirect.
    pub fn set_allow_incoming_redirects(&self, allow: bool) {
        self.with(|s| {
            s.cfg.allow_incoming_redirects = allow;
            s.emit(HostEvent::SettingsChanged);
        });
    }

    /// Redirect every joining client below the `/redirect` level to another channel (a full
    /// channel name), or `None` to admit them again.
    pub fn set_join_redirect(&self, target: Option<&[u8]>) -> Result<()> {
        let target = match target {
            Some(t) => {
                ChannelName::parse(t)
                    .map_err(|_| Error::InvalidConfig("redirect target is not a channel name"))?;
                Some(crate::raw(t))
            }
            None => None,
        };
        self.with(|s| {
            s.cfg.join_redirect = target;
            s.emit(HostEvent::SettingsChanged);
        });
        Ok(())
    }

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
        self.with(|s| {
            s.cfg.visible = visible;
            s.emit(HostEvent::SettingsChanged);
        });
    }

    /// Change the user limit (1–600).
    pub fn set_max_users(&self, max: usize) -> Result<()> {
        if !(1..=600).contains(&max) {
            return Err(Error::InvalidConfig("max_users must be 1..=600"));
        }
        self.with(|s| {
            s.cfg.max_users = max;
            s.emit(HostEvent::SettingsChanged);
        });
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
        self.with(|s| s.unban(ip))
    }

    /// Show a system line (`0xD2`) to everybody, in the system colour (`03 08` prefix).
    pub fn say(&self, text: &[u8]) {
        self.with(|s| s.say_all(text));
    }

    /// Show a system line (`0xD2`) to everybody exactly as given, with no colour prefix added:
    /// the text may carry its own `03 X` escapes (06-chat §7). Cut to 900 bytes.
    pub fn say_raw(&self, text: &[u8]) {
        self.with(|s| s.say_raw(text, wpnp_proto::chat::MAX_CHAT_TEXT));
    }

    /// Show several rows, each as one raw system line cut to 250 bytes (06-chat §7.10): colour
    /// text pictures. The rows are queued under one lock, so other lines cannot interleave.
    pub fn say_lines<'a>(&self, rows: impl IntoIterator<Item = &'a [u8]>) {
        self.with(|s| {
            for row in rows {
                s.say_raw(row, state::MAX_ROW);
            }
        });
    }

    /// Say `text` in the channel as `name` (a chat line, `0xC9`), the way a user would, but
    /// without a connection: for the program that runs the host. `name` is the display name
    /// shown (cut to 60 bytes), not necessarily a user. Recipients at or above
    /// [`flag_viewer_level`](HostConfig::flag_viewer_level) get the sender flag byte. Colour
    /// escapes in `text` are kept; it is cut to 900 bytes. No [`HostEvent::Chat`] is emitted.
    pub fn chat_as(&self, name: &[u8], text: &[u8]) {
        self.with(|s| s.chat_as(name, text));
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
        Some(Announce::new(
            token,
            users,
            max,
            g.cfg.public_addr.port(),
            g.cfg.base.clone(),
            g.cfg.topic.clone(),
        ))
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
