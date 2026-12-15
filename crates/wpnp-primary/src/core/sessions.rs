//! Secondary sessions (03-secondary, 04-primary §8, §9).

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use bytes::Bytes;
use rand::RngExt;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::debug;
use wpnp_proto::frame::Frame;
use wpnp_proto::secondary::{AltPrimaries, ClientId, Keepalive, Login};
use wpnp_proto::session::{FromPrimary as ToSecondary, ToPrimary};
use wpnp_proto::types::{LineType, PeerId, QueueStatus, RawString, UserName};

use super::txn::Pending;
use super::{Admission, Core, SessionId};
use crate::events::{NodeEvent, NodeMetrics, SecondaryInfo};
use crate::index::FileIndex;
use crate::session::{FloodGuard, IndexBucket, RecentSearches, SearchLimiter};
use crate::table::Filter;

/// What a secondary announced at login.
pub(crate) struct LoggedIn {
    pub(crate) name: UserName,
    pub(crate) client_id: u16,
    pub(crate) line_type: LineType,
    pub(crate) tcp_port: u16,
    pub(crate) since: Instant,
}

pub(crate) struct Session {
    pub(crate) addr: SocketAddrV4,
    /// The node's own user, connected in-process ([`NodeHandle::local_user`](crate::NodeHandle::local_user)).
    pub(crate) local: bool,
    pub(crate) out: mpsc::Sender<Frame>,
    pub(crate) accepted: Instant,
    pub(crate) last_rx: Instant,
    pub(crate) last_tx: Instant,
    pub(crate) next_alt: Instant,
    pub(crate) login: Option<LoggedIn>,
    pub(crate) index: FileIndex,
    /// Bumped by every index message; a cached browse listing is valid for one version.
    pub(crate) index_version: u64,
    /// Budget of index messages.
    pub(crate) index_ops: IndexBucket,
    pub(crate) recent: RecentSearches,
    pub(crate) limiter: SearchLimiter,
    pub(crate) flood: FloodGuard,
    /// Requests for files delivered to this secondary that it may still answer
    /// (`UploadRefused`, `UploadQueued`, `UploadReady`).
    pub(crate) owed: Owed,
    /// A bogus queue status was seen: ignore everything from now on (§8.2).
    pub(crate) ignore: bool,
    /// Channel list entries are forwarded until this time (06-chat §10.2).
    pub(crate) channel_until: Option<Instant>,
    pub(crate) status: QueueStatus,
    /// Browse output waiting for room in the session's send queue (in order).
    pub(crate) backlog: VecDeque<Pending>,
}

/// How long a delivered file request may be answered: a queued download can wait for hours.
const OWED_TTL: Duration = Duration::from_hours(6);
/// Delivered requests remembered per secondary; the oldest is forgotten beyond it.
const MAX_OWED: usize = 4096;

/// The file requests delivered to a secondary, by (requesting user, path). Its answers are
/// relayed only for these, to the node that asked, so a secondary cannot make this node send
/// datagrams to addresses nobody asked it about.
#[derive(Default)]
pub(crate) struct Owed(HashMap<(UserName, RawString), (PeerId, Instant)>);

impl Owed {
    /// Remember a request of `user` at `node` for `path`, delivered at `now`.
    pub(crate) fn delivered(
        &mut self,
        node: PeerId,
        user: UserName,
        path: RawString,
        now: Instant,
    ) {
        if self.0.len() >= MAX_OWED && !self.0.contains_key(&(user.clone(), path.clone())) {
            self.0
                .retain(|_, (_, t)| now.saturating_duration_since(*t) < OWED_TTL);
            if self.0.len() >= MAX_OWED
                && let Some(oldest) = self
                    .0
                    .iter()
                    .min_by_key(|(_, (_, t))| *t)
                    .map(|(k, _)| k.clone())
            {
                self.0.remove(&oldest);
            }
        }
        self.0.insert((user, path), (node, now));
    }

    /// Whether the secondary may answer the request of `user` at `node` for `path` at `now`;
    /// `last` ends it (a refusal is the final answer).
    pub(crate) fn answer(
        &mut self,
        node: &PeerId,
        user: &UserName,
        path: &RawString,
        now: Instant,
        last: bool,
    ) -> bool {
        let key = (user.clone(), path.clone());
        let ok = self
            .0
            .get(&key)
            .is_some_and(|(n, t)| n == node && now.saturating_duration_since(*t) < OWED_TTL);
        if ok && last {
            self.0.remove(&key);
        }
        ok
    }
}

/// What whois tells about a user.
pub(crate) struct UserInfo {
    pub(crate) line_type: LineType,
    pub(crate) online_secs: u32,
    pub(crate) files: u16,
    pub(crate) status: QueueStatus,
}

impl Core {
    pub(super) fn admit_session(
        &mut self,
        peer: SocketAddrV4,
        out: mpsc::Sender<Frame>,
        local: bool,
        now: Instant,
    ) -> Admission {
        if local {
            return self.admit_local(peer, out, now);
        }
        // One address must not hold the slots: cap its sessions, and those that are still
        // waiting for the handshake and login.
        let (mut total, mut pending) = (0usize, 0usize);
        for s in self.sessions.values().filter(|s| s.addr.ip() == peer.ip()) {
            total += 1;
            pending += usize::from(s.login.is_none());
        }
        if total >= self.env.cfg.max_sessions_per_ip
            || pending >= self.env.cfg.max_pending_sessions_per_ip
        {
            debug!(%peer, total, pending, "too many sessions from this address");
            return Admission::Refuse;
        }
        // Sessions that never log in must not take every slot: a quarter of them is kept for
        // users who do.
        let sec_max = usize::from(self.env.limits.sec_max);
        let pending_all = self.sessions.values().filter(|s| s.login.is_none()).count();
        if pending_all >= (sec_max - sec_max / 4).max(1) {
            debug!(%peer, pending_all, "too many sessions waiting for their login");
            return Admission::Refuse;
        }
        if self.sessions.len() >= sec_max {
            NodeMetrics::inc(&self.metrics().refused_full);
            // Full: answer like a cache (§8.4).
            return Admission::Cache(self.node_records(Filter::SpareSecondary, 20, &[], now));
        }
        let id = self.fresh_id();
        self.insert_session(id, peer, out, false, now);
        Admission::Accept(id)
    }

    /// Admit the node's own user: exempt from the per-address and slot limits, one at a time.
    fn admit_local(
        &mut self,
        peer: SocketAddrV4,
        out: mpsc::Sender<Frame>,
        now: Instant,
    ) -> Admission {
        if self.sessions.values().any(|s| s.local) {
            return Admission::Refuse;
        }
        let id = self.fresh_id();
        self.insert_session(id, peer, out, true, now);
        Admission::Accept(id)
    }

    /// Index messages a session may send in a burst: a whole share, then a rescan.
    fn index_burst(&self) -> u64 {
        (self.env.cfg.max_files_per_secondary as u64)
            .saturating_mul(2)
            .max(1)
    }

    /// Charge `n` index messages to the session; one over its budget is disconnected.
    fn index_ops_ok(&mut self, id: SessionId, n: usize, now: Instant) -> bool {
        let (per_second, burst) = (
            u64::from(self.env.cfg.index_ops_per_second),
            self.index_burst(),
        );
        let ok = self
            .sessions
            .get_mut(&id)
            .is_some_and(|s| s.index_ops.take(n as u64, now, per_second, burst));
        if !ok {
            debug!(id, "index messages over the session's budget; closing");
            self.drop_session(id);
        }
        ok
    }

    fn insert_session(
        &mut self,
        id: SessionId,
        peer: SocketAddrV4,
        out: mpsc::Sender<Frame>,
        local: bool,
        now: Instant,
    ) {
        self.sessions.insert(
            id,
            Session {
                addr: peer,
                local,
                out,
                accepted: now,
                last_rx: now,
                last_tx: now,
                next_alt: now + self.env.cfg.timers.alt_nodes,
                login: None,
                index: FileIndex::default(),
                index_version: 0,
                index_ops: IndexBucket::new(self.index_burst(), now),
                recent: RecentSearches::default(),
                limiter: SearchLimiter::default(),
                flood: FloodGuard::default(),
                owed: Owed::default(),
                ignore: false,
                channel_until: None,
                status: QueueStatus::default(),
                backlog: VecDeque::new(),
            },
        );
    }

    /// The IP address a session counts as: its peer address, or for the local user the node's
    /// own address (loopback while that is unknown).
    pub(crate) fn session_addr_ip(&self, s: &Session) -> Ipv4Addr {
        if s.local {
            self.own_ip.unwrap_or(Ipv4Addr::LOCALHOST)
        } else {
            *s.addr.ip()
        }
    }

    pub(crate) fn session_ip(&self, id: SessionId) -> Option<Ipv4Addr> {
        self.sessions.get(&id).map(|s| self.session_addr_ip(s))
    }

    /// The logged-in secondaries, sorted by name.
    pub(super) fn secondary_infos(&self, now: Instant) -> Vec<SecondaryInfo> {
        let mut v: Vec<SecondaryInfo> = self
            .sessions
            .values()
            .filter_map(|s| {
                let l = s.login.as_ref()?;
                Some(SecondaryInfo {
                    name: l.name.clone(),
                    addr: SocketAddrV4::new(self.session_addr_ip(s), l.tcp_port),
                    client_id: l.client_id,
                    line_type: l.line_type,
                    files: s.index.len(),
                    index_bytes: s.index.bytes(),
                    online: now.saturating_duration_since(l.since),
                })
            })
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }

    pub(super) fn on_session_open(&mut self, id: SessionId, now: Instant) {
        if let Some(s) = self.sessions.get_mut(&id) {
            s.accepted = now;
            s.last_rx = now;
            NodeMetrics::inc(&self.shared.metrics.sessions);
        }
    }

    pub(super) fn drop_session(&mut self, id: SessionId) {
        let Some(s) = self.sessions.remove(&id) else {
            return;
        };
        let name = match &s.login {
            Some(l) => {
                let key = l.name.0.as_bytes();
                if self.by_name.get(key) == Some(&id) {
                    self.by_name.remove(key);
                }
                l.name.clone()
            }
            None => UserName::default(),
        };
        self.release_index(self.session_addr_ip(&s), s.index.bytes());
        debug!(id, %name, "session gone");
        self.emit(NodeEvent::SecondaryGone { name });
        self.publish_status(Instant::now());
    }

    fn release_index(&mut self, ip: Ipv4Addr, bytes: usize) {
        self.index_total = self.index_total.saturating_sub(bytes);
        if let Some(used) = self.index_by_ip.get_mut(&ip) {
            *used = used.saturating_sub(bytes);
            if *used == 0 {
                self.index_by_ip.remove(&ip);
            }
        }
    }

    /// Run `f` on the index of session `id` with the number of bytes it may still grow by (the
    /// smaller of the node's and the address's remaining budget); the budgets follow the change.
    fn with_index<R>(
        &mut self,
        id: SessionId,
        f: impl FnOnce(&mut FileIndex, usize) -> R,
    ) -> Option<R> {
        let ip = self.session_ip(id)?;
        let used_by_ip = self.index_by_ip.get(&ip).copied().unwrap_or(0);
        let cfg = &self.env.cfg;
        let room = cfg
            .max_index_bytes
            .saturating_sub(self.index_total)
            .min(cfg.max_index_bytes_per_ip.saturating_sub(used_by_ip));
        let s = self.sessions.get_mut(&id)?;
        let before = s.index.bytes();
        let r = f(&mut s.index, room);
        s.index_version += 1;
        let after = s.index.bytes();
        if after >= before {
            let grown = after - before;
            self.index_total += grown;
            *self.index_by_ip.entry(ip).or_insert(0) += grown;
        } else {
            self.release_index(ip, before - after);
        }
        Some(r)
    }

    pub(crate) fn session_name(&self, id: SessionId) -> UserName {
        self.sessions
            .get(&id)
            .and_then(|s| s.login.as_ref())
            .map(|l| l.name.clone())
            .unwrap_or_default()
    }

    /// The logged-in user's name, line type and port of a session.
    pub(crate) fn session_user(&self, id: SessionId) -> Option<&LoggedIn> {
        self.sessions.get(&id)?.login.as_ref()
    }

    pub(super) fn tick_sessions(&mut self, now: Instant) {
        let t = self.env.cfg.timers.clone();
        let mut dead = Vec::new();
        let mut keepalive = Vec::new();
        let mut alt = Vec::new();
        for (id, s) in &self.sessions {
            if s.login.is_none() {
                if now.saturating_duration_since(s.accepted) > t.login {
                    dead.push(*id);
                }
                continue;
            }
            if now.saturating_duration_since(s.last_rx) > t.session_dead {
                dead.push(*id);
                continue;
            }
            if now.saturating_duration_since(s.last_tx) > t.keepalive {
                keepalive.push(*id);
            }
            if now >= s.next_alt {
                alt.push(*id);
            }
        }
        for id in dead {
            debug!(id, "session timed out");
            self.drop_session(id);
        }
        for id in keepalive {
            self.send_to_secondary(id, &ToSecondary::Keepalive(Keepalive));
        }
        for id in alt {
            let nodes = self.alt_records(now);
            if let Some(s) = self.sessions.get_mut(&id) {
                s.next_alt = now + t.alt_nodes;
            }
            if !nodes.is_empty() {
                self.send_to_secondary(id, &ToSecondary::AltPrimaries(AltPrimaries { nodes }));
            }
        }
    }

    // -- incoming frames ----------------------------------------------------------------------

    pub(super) fn on_session_frame(&mut self, id: SessionId, frame: &Frame, now: Instant) {
        let Some(s) = self.sessions.get_mut(&id) else {
            return;
        };
        s.last_rx = now;
        if s.ignore {
            return;
        }
        let logged_in = s.login.is_some();
        let msg = match ToPrimary::from_frame(frame) {
            Ok(m) => m,
            Err(e) => {
                debug!(id, frame = frame.id, error = %e, "malformed secondary frame");
                // Before login anything malformed ends the session. After it, a length rule of
                // 03-secondary (search strings, index paths, whois, login) is a protocol
                // violation that closes the connection; other malformed payloads are ignored.
                if !logged_in || e.is_limit_violation() {
                    self.drop_session(id);
                }
                return;
            }
        };
        if !logged_in {
            if let ToPrimary::Login(l) = msg {
                self.on_login(id, &l, now);
            } else {
                debug!(id, "first frame is not a login");
                self.drop_session(id);
            }
            return;
        }
        self.on_secondary_message(id, msg, now);
    }

    fn on_login(&mut self, id: SessionId, login: &Login, now: Instant) {
        let Some(client_id) = self.pick_client_id() else {
            debug!(id, "no client ID left; closing");
            self.drop_session(id);
            return;
        };
        let name = UserName::assign(&login.name, client_id, |lo, hi| {
            rand::rng().random_range(lo..=hi)
        });
        let own_ip = self.own_ip.unwrap_or(Ipv4Addr::LOCALHOST);
        let Some(s) = self.sessions.get_mut(&id) else {
            return;
        };
        let addr = SocketAddrV4::new(if s.local { own_ip } else { *s.addr.ip() }, login.port);
        s.login = Some(LoggedIn {
            name: name.clone(),
            client_id,
            line_type: login.line_type,
            tcp_port: login.port,
            since: now,
        });
        let key = name.0.as_bytes().to_vec();
        let shown = name.clone();
        self.by_name.insert(key, id);
        self.send_to_secondary(id, &ToSecondary::ClientId(ClientId { client_id }));
        debug!(id, name = %shown, "secondary logged in");
        self.emit(NodeEvent::SecondaryLogin { name: shown, addr });
        self.publish_status(now);
    }

    /// A client ID unique among this node's users (03-secondary §4); `None` when all 55,000 IDs
    /// of the range are taken.
    fn pick_client_id(&self) -> Option<u16> {
        const IDS: std::ops::Range<u16> = 10_000..65_000;
        const COUNT: usize = 55_000;
        let used: std::collections::HashSet<u16> = self
            .sessions
            .values()
            .filter_map(|s| s.login.as_ref().map(|l| l.client_id))
            .collect();
        if used.len() >= COUNT {
            return None;
        }
        // A random draw finds a free ID at once unless the range is nearly full; then count
        // through the free IDs to the chosen one.
        let mut rng = rand::rng();
        let c: u16 = rng.random_range(IDS);
        if !used.contains(&c) {
            return Some(c);
        }
        let nth = rng.random_range(0..COUNT - used.len());
        IDS.filter(|c| !used.contains(c)).nth(nth)
    }

    fn on_secondary_message(&mut self, id: SessionId, msg: ToPrimary, now: Instant) {
        let max_files = self.env.cfg.max_files_per_secondary;
        match msg {
            ToPrimary::Login(_) | ToPrimary::Keepalive(_) | ToPrimary::AnnounceName(_) => {}
            ToPrimary::QueueStatus(q) => {
                if let Some(s) = self.sessions.get_mut(&id) {
                    if q.status.is_valid() {
                        s.status = q.status;
                    } else {
                        s.ignore = true;
                    }
                }
            }
            ToPrimary::RenameQueued(r) => self.on_rename_queued(id, &r),
            ToPrimary::IndexAddFile(f) => {
                if !self.index_ops_ok(id, 1, now) {
                    return;
                }
                self.with_index(id, |ix, room| {
                    ix.add(
                        Bytes::copy_from_slice(f.path.as_bytes()),
                        f.info,
                        max_files,
                        room,
                    )
                });
            }
            ToPrimary::IndexRemoveFile(f) => {
                if !self.index_ops_ok(id, 1, now) {
                    return;
                }
                self.with_index(id, |ix, _| ix.remove(f.path.as_bytes()));
            }
            ToPrimary::IndexAddFolder(f) => {
                if !self.index_ops_ok(id, f.files.len().max(1), now) {
                    return;
                }
                self.add_folder(id, &f);
            }
            ToPrimary::IndexRemoveFolder(f) => {
                if !self.index_ops_ok(id, 1, now) {
                    return;
                }
                self.with_index(id, |ix, _| ix.remove_folder(f.path.as_bytes()));
            }
            ToPrimary::Whois(w) => {
                if self.flood_ok(id, now) {
                    self.on_whois_request(id, &w.peer, &w.user, now);
                }
            }
            ToPrimary::SendPm(p) => {
                if self.flood_ok(id, now) {
                    self.on_send_pm(id, &p, now);
                }
            }
            ToPrimary::PmAck(a) => self.on_pm_ack(id, &a, now),
            ToPrimary::KeywordSearch(k) => {
                if self.flood_ok(id, now) {
                    self.on_keyword_search(id, &k, now);
                }
            }
            ToPrimary::HashSearch(h) => {
                if self.flood_ok(id, now) {
                    self.on_hash_search(id, &h, now);
                }
            }
            ToPrimary::StopSearch(s) => {
                if let Some(sess) = self.sessions.get_mut(&id) {
                    sess.recent.remove(s.search_id);
                }
            }
            ToPrimary::BrowseRequest(b) => {
                if self.flood_ok(id, now) {
                    self.on_browse_request(id, &b.peer, &b.user, now);
                }
            }
            ToPrimary::BrowseEnd(b) => self.on_browse_end(id, &b.peer, &b.user),
            ToPrimary::ListRequest(_) => self.on_list_request(id, now),
            ToPrimary::RequestFile(r) => {
                if self.flood_ok(id, now) {
                    self.on_transfer_request(id, ToPrimary::RequestFile(r), now);
                } else {
                    self.refuse_busy(id, r.node, r.user, r.path);
                }
            }
            ToPrimary::RequestPush(r) => {
                if self.flood_ok(id, now) {
                    self.on_transfer_request(id, ToPrimary::RequestPush(r), now);
                } else {
                    self.refuse_busy(id, r.node, r.user, r.path);
                }
            }
            // An answer is relayed only for a request that was delivered to this secondary (and
            // so only to the node that asked); the downloader waits for it, so it is not counted
            // by the flood guard.
            m @ (ToPrimary::UploadRefused(_)
            | ToPrimary::UploadQueued(_)
            | ToPrimary::UploadReady(_)) => self.on_upload_answer(id, m, now),
            // IDs the primary does not serve, and ones added later, are ignored (03-secondary §3).
            _ => debug!(id, "unhandled secondary message"),
        }
    }

    /// Add the files of a `0x0390` folder to the index of `id`.
    fn add_folder(&mut self, id: SessionId, f: &wpnp_proto::secondary::IndexAddFolder) {
        let max_files = self.env.cfg.max_files_per_secondary;
        let mut base = f.folder.as_bytes().to_vec();
        if base.last() != Some(&b'\\') {
            base.push(b'\\');
        }
        self.with_index(id, |ix, room| {
            let start = ix.bytes();
            for file in &f.files {
                // Exact capacity: `Bytes::from(Vec)` keeps all of it.
                let mut path = Vec::with_capacity(base.len() + file.name.as_bytes().len());
                path.extend_from_slice(&base);
                path.extend_from_slice(file.name.as_bytes());
                let left = room.saturating_sub(ix.bytes().saturating_sub(start));
                ix.add(Bytes::from(path), file.info, max_files, left);
            }
        });
    }

    /// Relay the answer of a secondary to a file request, when that request was delivered to it.
    fn on_upload_answer(&mut self, id: SessionId, m: ToPrimary, now: Instant) {
        let (node, user, path, last) = match &m {
            ToPrimary::UploadRefused(r) => (&r.node, &r.user, &r.path, true),
            ToPrimary::UploadQueued(q) => (&q.node, &q.user, &q.path, false),
            ToPrimary::UploadReady(r) => (&r.node, &r.user, &r.path, false),
            _ => return,
        };
        let ok = self
            .sessions
            .get_mut(&id)
            .is_some_and(|s| s.owed.answer(node, user, path, now, last));
        if ok {
            self.on_transfer_request(id, m, now);
        } else {
            debug!(id, "answer to a request nobody made, dropped");
        }
    }

    /// Whether a counted message of session `id` is within the flood limits. The node's own
    /// user is trusted and never limited.
    fn flood_ok(&mut self, id: SessionId, now: Instant) -> bool {
        let (max, window) = (self.env.cfg.flood_records, self.env.cfg.flood_window);
        let ok = self
            .sessions
            .get_mut(&id)
            .is_some_and(|s| s.local || s.flood.admit(now, max, window));
        if !ok {
            debug!(id, "flood guard: message dropped");
        }
        ok
    }

    // -- users --------------------------------------------------------------------------------

    /// The session of the user with this full name (the node's own user is a session too, see
    /// [`NodeHandle::local_user`](crate::NodeHandle::local_user)).
    pub(crate) fn lookup_user(&self, name: &[u8]) -> Option<SessionId> {
        self.session_by_name(name)
    }

    pub(crate) fn user_info(&self, id: SessionId, now: Instant) -> Option<UserInfo> {
        let s = self.sessions.get(&id)?;
        let l = s.login.as_ref()?;
        Some(UserInfo {
            line_type: l.line_type,
            online_secs: u32::try_from(now.saturating_duration_since(l.since).as_secs())
                .unwrap_or(u32::MAX),
            files: u16::try_from(s.index.len()).unwrap_or(u16::MAX),
            status: s.status.clone(),
        })
    }

    /// A name as bytes, for building raw strings.
    pub(crate) fn raw(text: &str) -> RawString {
        RawString::new(text.as_bytes()).unwrap_or(RawString::EMPTY)
    }
}
