//! The server's shared state and the primitives every handler uses: user registry, sending,
//! notices, removal.
//!
//! All protocol logic is synchronous code on [`Core`] under one mutex; connection tasks only
//! frame bytes and call in. Every outbound queue is bounded: a connection that cannot keep up is
//! dropped, never buffered without limit.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::sync::{broadcast, mpsc};
use tokio::time::Instant;

use super::bans::Bans;
use super::channels::Channel;
use super::config::{PeerConfig, ServerConfig};
use super::index::{FileIndex, IndexConfig, UserFiles};
use super::link::{Link, PendingSearch, ServerInfo};
use super::store::UserStore;
use super::{LinkId, ServerEvent, UserId};
use crate::proto::{Level, NapFrame, NapText, Out, ty};

/// Notice classes a moderator can subscribe to with `10203` (07 §8).
pub mod mode {
    /// Errors.
    pub const ERROR: u32 = 1;
    /// Bans.
    pub const BAN: u32 = 1 << 1;
    /// Changes (registrations, ports, passwords).
    pub const CHANGE: u32 = 1 << 2;
    /// Kills.
    pub const KILL: u32 = 1 << 3;
    /// Level changes.
    pub const LEVEL: u32 = 1 << 4;
    /// Server links.
    pub const SERVER: u32 = 1 << 5;
    /// Muzzles.
    pub const MUZZLE: u32 = 1 << 6;
    /// Port changes.
    pub const PORT: u32 = 1 << 7;
    /// Wallops.
    pub const WALLOP: u32 = 1 << 8;
    /// Cloaking.
    pub const CLOAK: u32 = 1 << 9;
    /// Floods.
    pub const FLOOD: u32 = 1 << 10;
    /// Pings.
    pub const PING: u32 = 1 << 11;
    /// Private messages.
    pub const MSG: u32 = 1 << 12;
    /// Whois lookups.
    pub const WHOIS: u32 = 1 << 13;
    /// Abuse.
    pub const ABUSE: u32 = 1 << 14;
    /// Default subscription of a new moderator.
    pub const DEFAULT: u32 =
        ERROR | BAN | CHANGE | KILL | LEVEL | SERVER | MUZZLE | PORT | WALLOP | CLOAK;
    /// Names for `10203`.
    pub const NAMES: [(&str, u32); 15] = [
        ("ERROR", ERROR),
        ("BAN", BAN),
        ("CHANGE", CHANGE),
        ("KILL", KILL),
        ("LEVEL", LEVEL),
        ("SERVER", SERVER),
        ("MUZZLE", MUZZLE),
        ("PORT", PORT),
        ("WALLOP", WALLOP),
        ("CLOAK", CLOAK),
        ("FLOOD", FLOOD),
        ("PING", PING),
        ("MSG", MSG),
        ("WHOIS", WHOIS),
        ("ABUSE", ABUSE),
    ];
}

/// Counters readable without the state lock.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct ServerMetrics {
    /// TCP connections accepted.
    pub connections: AtomicU64,
    /// Successful logins.
    pub logins: AtomicU64,
    /// Logins refused.
    pub login_failures: AtomicU64,
    /// Users online now (local and linked).
    pub users: AtomicU64,
    /// Files indexed now (local).
    pub files: AtomicU64,
    /// Searches answered.
    pub searches: AtomicU64,
    /// Frames received from clients and links.
    pub frames_in: AtomicU64,
    /// Frames queued to clients and links.
    pub frames_out: AtomicU64,
    /// Connections closed for flooding or overflowing their queue.
    pub dropped: AtomicU64,
    /// Server links up now.
    pub links: AtomicU64,
}

/// A point-in-time copy of [`ServerMetrics`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerMetricsSnapshot {
    /// See [`ServerMetrics::connections`].
    pub connections: u64,
    /// See [`ServerMetrics::logins`].
    pub logins: u64,
    /// See [`ServerMetrics::login_failures`].
    pub login_failures: u64,
    /// See [`ServerMetrics::users`].
    pub users: u64,
    /// See [`ServerMetrics::files`].
    pub files: u64,
    /// See [`ServerMetrics::searches`].
    pub searches: u64,
    /// See [`ServerMetrics::frames_in`].
    pub frames_in: u64,
    /// See [`ServerMetrics::frames_out`].
    pub frames_out: u64,
    /// See [`ServerMetrics::dropped`].
    pub dropped: u64,
    /// See [`ServerMetrics::links`].
    pub links: u64,
}

impl ServerMetrics {
    /// Read all counters.
    #[must_use]
    pub fn snapshot(&self) -> ServerMetricsSnapshot {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        ServerMetricsSnapshot {
            connections: g(&self.connections),
            logins: g(&self.logins),
            login_failures: g(&self.login_failures),
            users: g(&self.users),
            files: g(&self.files),
            searches: g(&self.searches),
            frames_in: g(&self.frames_in),
            frames_out: g(&self.frames_out),
            dropped: g(&self.dropped),
            links: g(&self.links),
        }
    }
}

/// Local connection state of a user.
pub(crate) struct Conn {
    pub tx: mpsc::Sender<NapFrame>,
    pub peer: IpAddr,
    pub last_rx: Instant,
    pub ping_sent: Option<Instant>,
    pub flood_start: Instant,
    pub flood_count: u32,
    /// Reading from the client is suspended until then.
    pub flood_pause: Option<Instant>,
    pub searches: VecDeque<Instant>,
    pub search_total: usize,
    pub share_warned: bool,
}

/// A plaintext password held for the link login; wiped when dropped and never printed.
#[derive(Default)]
pub(crate) struct Secret(zeroize::Zeroizing<String>);

impl Secret {
    pub fn new(password: &[u8]) -> Self {
        Self(zeroize::Zeroizing::new(
            String::from_utf8_lossy(password).into_owned(),
        ))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// A user, local or learned over a link.
pub(crate) struct User {
    pub nick: String,
    /// The password as typed at login, kept only while links are configured: the link login
    /// (07 §12.2) carries it to peers. Empty otherwise.
    pub secret: Secret,
    /// The client's source port as its own server saw it.
    pub src_port: u16,
    pub level: Level,
    pub speed: u8,
    pub port: u16,
    pub client: NapText,
    pub email: String,
    pub ip: Ipv4Addr,
    pub connect_time: u64,
    pub online_since: Instant,
    /// Name of the server the user is connected to.
    pub server: String,
    /// `Some` for a user learned over this link.
    pub via: Option<LinkId>,
    pub conn: Option<Conn>,
    pub registered: bool,
    pub channels: Vec<String>,
    pub hotlist: Vec<String>,
    pub ignores: Vec<String>,
    pub files: UserFiles,
    /// Share totals of a remote user (10012).
    pub remote_shared: (u32, u64),
    pub muzzled: bool,
    pub cloaked: bool,
    pub friend: bool,
    pub criminal: bool,
    pub modes: u32,
    pub downloads: u32,
    pub uploads: u32,
    pub total_down: u64,
    pub total_up: u64,
}

impl User {
    pub fn is_local(&self) -> bool {
        self.via.is_none()
    }

    pub fn shared_count(&self) -> u32 {
        if self.is_local() {
            u32::try_from(self.files.count()).unwrap_or(u32::MAX)
        } else {
            self.remote_shared.0
        }
    }

    pub fn shared_kb(&self) -> u64 {
        if self.is_local() {
            self.files.total_size() / 1024
        } else {
            self.remote_shared.1
        }
    }

    pub fn ip_num(&self) -> u32 {
        crate::proto::ip_to_u32(self.ip)
    }

    pub fn ignores(&self, nick: &str) -> bool {
        self.ignores.iter().any(|i| i.eq_ignore_ascii_case(nick))
    }
}

/// A departed user (`10121`).
pub(crate) struct WhoWas {
    pub nick: String,
    pub ip: Ipv4Addr,
    pub server: String,
    pub time: u64,
    pub client: NapText,
}

/// Per-address bookkeeping.
#[derive(Default)]
pub(crate) struct IpState {
    pub conns: usize,
    pub last_login: Option<Instant>,
    pub last_register: Option<Instant>,
    /// Accounts created from this address.
    pub accounts: usize,
    pub bad_logins: VecDeque<Instant>,
    /// Logins between their precheck and their end (the slow password check in between).
    pub hashing: usize,
}

/// Link requests waiting for the accept loop; one more than this is dropped (the next
/// housekeeping tick retries `auto_link` peers).
pub(crate) const DIAL_QUEUE: usize = 64;

/// A request to the accept loop to open an outgoing link.
pub(crate) struct DialRequest {
    pub peer: PeerConfig,
}

/// Seconds since the Unix epoch.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn lossy(b: &[u8]) -> String {
    NapText::copy(b).to_string_lossy().into_owned()
}

/// Build a frame from a payload builder.
pub(crate) fn frame(ty: u16, out: Out) -> NapFrame {
    NapFrame {
        ty,
        payload: out.finish(),
    }
}

/// A `404` notice.
pub(crate) fn notice(text: impl AsRef<[u8]>) -> NapFrame {
    NapFrame {
        ty: ty::NOTICE,
        payload: Bytes::copy_from_slice(text.as_ref()),
    }
}

/// `from` plus `d`, or a point decades away when that overflows (a duration set to "forever").
pub(crate) fn after(from: Instant, d: Duration) -> Instant {
    from.checked_add(d)
        .or_else(|| from.checked_add(Duration::from_hours(30 * 365 * 24)))
        .unwrap_or(from)
}

/// The "both ends are firewalled" refusal for a transfer or browse with `nick`.
pub(crate) fn both_firewalled(nick: &str) -> String {
    format!("Both you and {nick} are firewalled; you cannot browse or download from them.")
}

/// Cut `s` to at most `max` bytes without splitting a UTF-8 character.
pub(crate) fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut n = max;
    while n > 0 && !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

/// Cut bytes to at most `max`.
pub(crate) fn clip_bytes(b: &[u8], max: usize) -> &[u8] {
    &b[..b.len().min(max)]
}

pub(crate) struct Core {
    pub cfg: ServerConfig,
    pub store: Box<dyn UserStore>,
    pub users: HashMap<UserId, User>,
    pub nicks: HashMap<String, UserId>,
    pub channels: HashMap<String, Channel>,
    pub index: FileIndex,
    pub bans: Bans,
    pub links: HashMap<LinkId, Link>,
    pub servers: HashMap<String, ServerInfo>,
    pub searches: HashMap<u32, PendingSearch>,
    pub watchers: HashMap<String, HashSet<UserId>>,
    pub whowas: VecDeque<WhoWas>,
    /// Transfer requests handed to an uploader and not yet answered: per downloader, the
    /// uploaders asked and when, oldest first.
    pub pending_xfers: HashMap<UserId, VecDeque<(UserId, Instant)>>,
    /// Per command type: how many arrived and how many payload bytes they carried.
    pub cmd_stats: std::collections::BTreeMap<u16, (u64, u64)>,
    pub ips: HashMap<IpAddr, IpState>,
    pub nuked: HashSet<String>,
    pub conns: usize,
    pub next_user: u64,
    pub next_link: u64,
    pub next_search: u32,
    pub doomed: Vec<UserId>,
    pub doomed_links: Vec<LinkId>,
    pub events: broadcast::Sender<ServerEvent>,
    pub metrics: Arc<ServerMetrics>,
    pub dial: mpsc::Sender<DialRequest>,
    pub listen_port: u16,
    pub shutting_down: bool,
    pub stop_requested: bool,
    pub started: u64,
    pub dirty_shares: HashSet<UserId>,
    pub dial_state: HashMap<String, Instant>,
    pub last_stats: Instant,
    pub last_expire: Instant,
    /// The argon2 hash of the password in the frame being handled (`701`, `753`, `10200`),
    /// computed by the connection task before it took the lock.
    pub prehashed: Option<String>,
    /// The result of checking the password of the link login being handled against the
    /// account hash it was checked with, computed before the lock was taken.
    pub link_verdict: Option<(String, bool)>,
    /// The last write of the account store failed and has not succeeded since.
    pub persist_failing: bool,
}

impl Core {
    pub fn new(
        cfg: ServerConfig,
        store: Box<dyn UserStore>,
        events: broadcast::Sender<ServerEvent>,
        metrics: Arc<ServerMetrics>,
        dial: mpsc::Sender<DialRequest>,
    ) -> Self {
        let index = FileIndex::new(IndexConfig {
            path_depth: cfg.index_path_depth,
            ignore_suffix: cfg.index_ignore_suffix,
            stop_threshold: cfg.file_count_threshold,
            stop_words: cfg.stop_words.clone(),
            max_total_bytes: cfg.max_total_index_bytes,
            blocked: cfg
                .blocked_names
                .iter()
                .map(|b| b.to_ascii_lowercase())
                .collect(),
        });
        let mut core = Self {
            cfg,
            store,
            users: HashMap::new(),
            nicks: HashMap::new(),
            channels: HashMap::new(),
            index,
            bans: Bans::default(),
            links: HashMap::new(),
            servers: HashMap::new(),
            searches: HashMap::new(),
            watchers: HashMap::new(),
            whowas: VecDeque::new(),
            pending_xfers: HashMap::new(),
            cmd_stats: std::collections::BTreeMap::new(),
            ips: HashMap::new(),
            nuked: HashSet::new(),
            conns: 0,
            next_user: 1,
            next_link: 1,
            next_search: 1,
            doomed: Vec::new(),
            doomed_links: Vec::new(),
            events,
            metrics,
            dial,
            listen_port: 0,
            shutting_down: false,
            stop_requested: false,
            started: unix_now(),
            dirty_shares: HashSet::new(),
            dial_state: HashMap::new(),
            last_stats: Instant::now(),
            last_expire: Instant::now(),
            prehashed: None,
            link_verdict: None,
            persist_failing: false,
        };
        core.create_predefined_channels();
        core
    }

    pub fn event(&self, e: ServerEvent) {
        let _ = self.events.send(e);
    }

    // ---- lookup ----

    pub fn find(&self, nick: &[u8]) -> Option<UserId> {
        let s = std::str::from_utf8(nick).ok()?;
        self.nicks.get(&s.to_ascii_lowercase()).copied()
    }

    pub fn find_str(&self, nick: &str) -> Option<UserId> {
        self.nicks.get(&nick.to_ascii_lowercase()).copied()
    }

    pub fn nick_of(&self, id: UserId) -> String {
        self.users
            .get(&id)
            .map(|u| u.nick.clone())
            .unwrap_or_default()
    }

    pub fn level_of(&self, id: UserId) -> Level {
        self.users.get(&id).map_or(Level::Leech, |u| u.level)
    }

    pub fn is_mod(&self, id: UserId) -> bool {
        self.level_of(id) >= Level::Moderator
    }

    /// Users online, files shared and whole gigabytes shared, over local and linked users.
    pub fn stats(&self) -> (usize, u64, u64) {
        let mut files = 0u64;
        let mut kb = 0u64;
        for u in self.users.values() {
            files += u64::from(u.shared_count());
            kb += u.shared_kb();
        }
        (self.users.len(), files, kb / (1024 * 1024))
    }

    pub fn local_users(&self) -> impl Iterator<Item = (UserId, &User)> {
        self.users
            .iter()
            .filter(|(_, u)| u.is_local())
            .map(|(i, u)| (*i, u))
    }

    pub fn sync_gauges(&self) {
        self.metrics
            .users
            .store(self.users.len() as u64, Ordering::Relaxed);
        self.metrics
            .files
            .store(self.index.files() as u64, Ordering::Relaxed);
        self.metrics
            .links
            .store(self.links.len() as u64, Ordering::Relaxed);
    }

    // ---- sending ----

    /// Queue a frame for a local user; a user whose queue is full is scheduled for removal.
    pub fn send(&mut self, id: UserId, f: NapFrame) {
        let Some(c) = self.users.get(&id).and_then(|u| u.conn.as_ref()) else {
            return;
        };
        match c.tx.try_send(f) {
            Ok(()) => {
                self.metrics.frames_out.fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.metrics.dropped.fetch_add(1, Ordering::Relaxed);
                self.doomed.push(id);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    pub fn send_notice(&mut self, id: UserId, text: impl AsRef<[u8]>) {
        self.send(id, notice(text));
    }

    pub fn send_empty(&mut self, id: UserId, ty: u16) {
        self.send(id, NapFrame::empty(ty));
    }

    /// Frames to every local user for which `pick` is true.
    pub fn broadcast_local(&mut self, f: &NapFrame, mut pick: impl FnMut(&User) -> bool) {
        let ids: Vec<UserId> = self
            .users
            .iter()
            .filter(|(_, u)| u.is_local() && pick(u))
            .map(|(i, _)| *i)
            .collect();
        for id in ids {
            self.send(id, f.clone());
        }
    }

    /// A notice to moderators subscribed to `mask`, here and (when `relay`) on every link.
    pub fn mod_notice(&mut self, mask: u32, text: &str, relay: bool) {
        let f = notice(text);
        self.broadcast_local(&f, |u| u.level >= Level::Moderator && u.modes & mask != 0);
        if relay {
            let out = frame(
                ty::LINK_MOD_NOTICE,
                Out::new()
                    .word(format!(":{}", self.cfg.name).as_bytes())
                    .num(mask)
                    .rest(text.as_bytes()),
            );
            self.link_flood(&out, None);
        }
    }

    // ---- registry ----

    pub fn alloc_user(&mut self) -> UserId {
        let id = UserId(self.next_user);
        self.next_user += 1;
        id
    }

    /// Insert a fully built user and index its nick.
    pub fn insert_user(&mut self, id: UserId, user: User) {
        self.nicks.insert(user.nick.to_ascii_lowercase(), id);
        self.users.insert(id, user);
        self.sync_gauges();
    }

    /// Write the account's mutable fields back (level, flags, last seen).
    pub fn save_account(&mut self, id: UserId) {
        let Some(u) = self.users.get(&id) else { return };
        if !u.registered || !u.is_local() {
            return;
        }
        let Some(mut a) = self.store.get(&u.nick) else {
            return;
        };
        a.level = u.level;
        a.last_seen = unix_now();
        a.flags = flags_of(u);
        a.email.clone_from(&u.email);
        self.store.update(a);
    }

    /// Remove a user everywhere: channels, index, watchers, links. `relay` floods the departure
    /// to linked servers (a user that vanished with its link is not relayed).
    pub fn remove_user(&mut self, id: UserId, relay: bool) {
        let Some(user) = self.users.get(&id) else {
            return;
        };
        let nick = user.nick.clone();
        let local = user.is_local();
        let key = nick.to_ascii_lowercase();
        let chans = user.channels.clone();
        for c in chans {
            self.leave_channel_silent(id, &c);
        }
        for w in self
            .users
            .get(&id)
            .map(|u| u.hotlist.clone())
            .unwrap_or_default()
        {
            if let Some(set) = self.watchers.get_mut(&w) {
                set.remove(&id);
                if set.is_empty() {
                    self.watchers.remove(&w);
                }
            }
        }
        if local {
            self.save_account(id);
        }
        self.pending_xfers.remove(&id);
        let Some(mut user) = self.users.remove(&id) else {
            return;
        };
        self.index.clear_user(id, &mut user.files);
        if self.nicks.get(&key) == Some(&id) {
            self.nicks.remove(&key);
        }
        self.whowas.push_back(WhoWas {
            nick: user.nick.clone(),
            ip: user.ip,
            server: user.server.clone(),
            time: unix_now(),
            client: user.client.clone(),
        });
        while self.whowas.len() > self.cfg.whowas_size {
            self.whowas.pop_front();
        }
        let sign_off = frame(ty::USER_OFFLINE, Out::new().word(nick.as_bytes()));
        if let Some(ws) = self.watchers.get(&key).cloned() {
            for w in ws {
                self.send(w, sign_off.clone());
            }
        }
        if relay && local {
            let out = frame(ty::LINK_USER_QUIT, Out::new().word(nick.as_bytes()));
            self.link_flood(&out, None);
        }
        self.event(ServerEvent::Logout { nick });
        self.sync_gauges();
        // dropping `user` drops its sender: the connection task drains its queue and closes
    }

    /// Disconnect a local user: optional `316`, then removal.
    pub fn disconnect(&mut self, id: UserId, say_bye: bool) {
        if say_bye {
            self.send(id, NapFrame::new(ty::DISCONNECT, Bytes::from_static(b"0")));
        }
        self.remove_user(id, true);
    }

    /// Remove users whose queues overflowed during the last operation.
    pub fn flush_doomed(&mut self) {
        while let Some(id) = self.doomed.pop() {
            if self.users.contains_key(&id) {
                self.remove_user(id, true);
            }
        }
        while let Some(l) = self.doomed_links.pop() {
            self.drop_link(l, "send queue overflow");
        }
    }

    /// The `404` text a killed user sees, then disconnection.
    pub fn kill_user(&mut self, id: UserId, text: &str) {
        self.send_notice(id, text);
        self.disconnect(id, true);
    }

    pub fn start_shutdown(&mut self) {
        self.shutting_down = true;
        let ids: Vec<UserId> = self.local_users().map(|(i, _)| i).collect();
        for id in ids {
            self.disconnect(id, true);
        }
        let ls: Vec<LinkId> = self.links.keys().copied().collect();
        for l in ls {
            self.drop_link(l, "server shutting down");
        }
    }
}

pub(crate) fn flags_of(u: &User) -> u32 {
    use super::store::{FLAG_CLOAKED, FLAG_CRIMINAL, FLAG_FRIEND, FLAG_MUZZLED};
    let mut f = 0;
    if u.muzzled {
        f |= FLAG_MUZZLED;
    }
    if u.friend {
        f |= FLAG_FRIEND;
    }
    if u.criminal {
        f |= FLAG_CRIMINAL;
    }
    if u.cloaked {
        f |= FLAG_CLOAKED;
    }
    f
}
