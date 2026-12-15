//! Cross-node user operations: whois `K`, private messages `J`, browse `L`, rename `H`
//! (04-primary §11).

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;

use bytes::Bytes;
use tokio::time::Instant;
use tracing::debug;
use wpnp_cipher::udp_token_valid;
use wpnp_proto::Payload;
use wpnp_proto::secondary::{
    BrowseDone, BrowseEntry, PmAck, PmDelivery, PmStatus, RenameQueued, SecondaryWhoisReply,
    SendPm, WhoisFailed,
};
use wpnp_proto::session::FromPrimary as ToSecondary;
use wpnp_proto::types::{PeerId, RawString, SharedFile, UserName};
use wpnp_proto::udp::tx::{
    BrowseChunk, BrowseChunkRequest, BrowseOpen, BrowseOpened, Family, MAX_CHUNK_REQUEST,
    PmRequest, PmStatusReply, Step, TxPacket, pack_chunks, unpack_chunk,
};
use wpnp_proto::udp::whois::{OFFLINE_TEXT, RenameNotice, UdpWhois};
use wpnp_proto::udp::{Token, UdpMessage};

use super::{Core, SessionId};
use crate::events::NodeMetrics;
use crate::index::IndexedFile;

/// Pending records per family (04-primary §11.1).
const MAX_PM_BROWSE: usize = 64;
/// Pending PMs of one secondary.
const MAX_PM_PER_SESSION: usize = 8;
/// Browse or PM records a responder keeps for one source address.
const MAX_IN_PER_IP: usize = 4;
/// Pending whois requests.
const MAX_WHOIS: usize = 128;
/// Chunk window of a browse (§11.5).
const WINDOW: usize = 40;
/// Longest chunk the node packs.
const CHUNK_BYTES: usize = 1000;
/// Datagrams a browse chunk may be requested again before the browse is abandoned.
const CHUNK_TRIES: u8 = 3;
/// Bytes a browse record may send beyond three times its listing.
const BROWSE_SLACK: usize = 16 << 10;
/// Browse entries are only queued while the secondary's queue has this much room.
const QUEUE_ROOM: usize = 16;
/// Waiting browse entries at which no further chunks are requested.
const BACKLOG_HIGH: usize = 512;
/// Local browses of one secondary that may wait for queue room at the same time.
const MAX_LOCAL_BROWSES: usize = 2;
const TIMED_OUT: &str = "Request timed out.";
/// What a browser is told when the node cannot hold another listing for it.
pub(super) const BUSY: &str = "The server is busy. Try again later.";

pub(crate) struct WhoisOut {
    pub(crate) session: SessionId,
    pub(crate) peer: PeerId,
    pub(crate) user: UserName,
    pub(crate) target: Ipv4Addr,
    pub(crate) sent: Instant,
}

/// What an initiator-side `J`/`L` transaction is for.
pub(crate) enum TxKind {
    Pm {
        session: SessionId,
        peer: PeerId,
        user: UserName,
        c_data: Bytes,
    },
    Browse(Box<BrowseOut>),
}

/// Browse output of a secondary waiting for room in its send queue.
pub(crate) enum Pending {
    /// One entry.
    Entry {
        peer: PeerId,
        user: UserName,
        file: SharedFile,
    },
    /// A whole local listing, sent lazily.
    Local {
        peer: PeerId,
        user: UserName,
        files: std::vec::IntoIter<IndexedFile>,
    },
    /// The end of a browse.
    Done { peer: PeerId, user: UserName },
}

pub(crate) struct BrowseOut {
    session: SessionId,
    peer: PeerId,
    user: UserName,
    chunks: u16,
    opened: bool,
    next: u16,
    outstanding: HashMap<u16, (Instant, u8)>,
    got: u16,
    started: Instant,
}

/// Initiator record of a `J` or `L` transaction.
pub(crate) struct TxOut {
    family: Family,
    target: SocketAddrV4,
    tok1: Token,
    tok2: Option<Token>,
    last: TxPacket,
    last_sent: Instant,
    resends: u32,
    resend: bool,
    expire: Option<Instant>,
    kind: TxKind,
}

pub(crate) enum InKind {
    Pm,
    Browse {
        /// The packed listing, shared with the other records of the same index version.
        chunks: Arc<Vec<Bytes>>,
        error: Option<RawString>,
        /// Chunk bytes sent so far; the record answers no more once a few times the listing
        /// went out (a request of ~250 bytes asks for up to 120 chunks).
        served: usize,
    },
}

/// Responder record of a `J` or `L` transaction.
pub(crate) struct TxIn {
    tok2: Token,
    touched: Instant,
    done: bool,
    reply: Option<TxPacket>,
    kind: InKind,
}

/// A PM delivered to a local secondary whose acknowledgement is awaited.
pub(crate) enum PmWaiting {
    Remote {
        target: SessionId,
        src: SocketAddrV4,
        tok1: Token,
        tok2: Token,
        created: Instant,
    },
    Local {
        target: SessionId,
        sender: SessionId,
        peer: PeerId,
        user: UserName,
        created: Instant,
    },
}

impl PmWaiting {
    fn created(&self) -> Instant {
        match self {
            Self::Remote { created, .. } | Self::Local { created, .. } => *created,
        }
    }
}

impl Core {
    // -- whois --------------------------------------------------------------------------------

    pub(super) fn on_whois_request(
        &mut self,
        id: SessionId,
        peer: &PeerId,
        user: &UserName,
        now: Instant,
    ) {
        NodeMetrics::inc(&self.metrics().whois_relayed);
        let Some(addr_) = peer.addr() else {
            self.whois_failed(id, peer, user, OFFLINE_TEXT);
            return;
        };
        let (ip, port) = (*addr_.ip(), addr_.port());
        if Some(ip) == self.own_ip {
            match self
                .lookup_user(user.0.as_bytes())
                .and_then(|u| self.user_info(u, now))
            {
                Some(i) => {
                    let msg = ToSecondary::WhoisReply(SecondaryWhoisReply {
                        peer: peer.clone(),
                        user: user.clone(),
                        line_type: i.line_type,
                        online_secs: i.online_secs,
                        file_count: i.files,
                        queue_status: i.status,
                    });
                    self.send_to_secondary(id, &msg);
                }
                None => self.whois_failed(id, peer, user, OFFLINE_TEXT),
            }
            return;
        }
        if self.whois_out.len() >= MAX_WHOIS {
            self.whois_failed(id, peer, user, TIMED_OUT);
            return;
        }
        let token = Self::new_token();
        self.whois_out.insert(
            token,
            WhoisOut {
                session: id,
                peer: peer.clone(),
                user: user.clone(),
                target: ip,
                sent: now,
            },
        );
        self.send_udp(
            SocketAddrV4::new(ip, port),
            &UdpMessage::Whois(UdpWhois::Request {
                token,
                user: user.clone(),
            }),
        );
    }

    fn whois_failed(&mut self, id: SessionId, peer: &PeerId, user: &UserName, text: &str) {
        let msg = ToSecondary::WhoisFailed(WhoisFailed {
            peer: peer.clone(),
            user: user.clone(),
            message: Self::raw(text),
        });
        self.send_to_secondary(id, &msg);
    }

    /// A UDP `K`.
    pub(super) fn on_whois(&mut self, from: SocketAddrV4, w: UdpWhois, now: Instant) {
        match w {
            UdpWhois::Request { token, user } => {
                if !udp_token_valid(&token) {
                    return;
                }
                let reply = match self
                    .lookup_user(user.0.as_bytes())
                    .and_then(|u| self.user_info(u, now))
                {
                    Some(i) => UdpWhois::Reply {
                        token,
                        line_type: i.line_type,
                        online_secs: i.online_secs,
                        files: i.files,
                        info: i.status,
                    },
                    None => UdpWhois::NotFound {
                        token,
                        message: Self::raw(OFFLINE_TEXT),
                    },
                };
                self.send_udp(from, &UdpMessage::Whois(reply));
            }
            UdpWhois::Reply {
                token,
                line_type,
                online_secs,
                files,
                info,
            } => {
                let Some(rec) = self.take_whois(token, from) else {
                    return;
                };
                let msg = ToSecondary::WhoisReply(SecondaryWhoisReply {
                    peer: rec.peer,
                    user: rec.user,
                    line_type,
                    online_secs,
                    file_count: files,
                    queue_status: info,
                });
                self.send_to_secondary(rec.session, &msg);
            }
            UdpWhois::NotFound { token, message } => {
                let Some(rec) = self.take_whois(token, from) else {
                    return;
                };
                let msg = ToSecondary::WhoisFailed(WhoisFailed {
                    peer: rec.peer,
                    user: rec.user,
                    message,
                });
                self.send_to_secondary(rec.session, &msg);
            }
        }
    }

    fn take_whois(&mut self, token: Token, from: SocketAddrV4) -> Option<WhoisOut> {
        if self.whois_out.get(&token)?.target != *from.ip() {
            return None;
        }
        self.whois_out.remove(&token)
    }

    // -- private messages ---------------------------------------------------------------------

    fn pm_status(&mut self, id: SessionId, peer: &PeerId, user: &UserName, text: &str) {
        let msg = ToSecondary::PmStatus(PmStatus {
            peer: peer.clone(),
            user: user.clone(),
            status: Self::raw(text),
        });
        self.send_to_secondary(id, &msg);
    }

    pub(super) fn on_send_pm(&mut self, id: SessionId, p: &SendPm, now: Instant) {
        let Some(sender) = self.session_user(id).map(|l| l.name.clone()) else {
            return;
        };
        NodeMetrics::inc(&self.metrics().pms_relayed);
        let Some(addr_) = p.peer.addr() else {
            self.pm_status(id, &p.peer, &p.user, OFFLINE_TEXT);
            return;
        };
        let (ip, port) = (*addr_.ip(), addr_.port());
        if Some(ip) == self.own_ip {
            self.local_pm(id, &sender, p, now);
            return;
        }
        let (mut pending, mut mine) = (0, 0);
        for t in self.tx_out.values().filter(|t| t.family == Family::Pm) {
            pending += 1;
            mine += usize::from(matches!(&t.kind, TxKind::Pm { session, .. } if *session == id));
        }
        if pending >= MAX_PM_BROWSE || mine >= MAX_PM_PER_SESSION {
            self.pm_status(id, &p.peer, &p.user, TIMED_OUT);
            return;
        }
        let req = PmRequest {
            from: sender,
            to: p.user.clone(),
            text: p.text.clone(),
        };
        let Ok(c_data) = req.to_bytes() else {
            return;
        };
        let tok1 = Self::new_token();
        let a = TxPacket::offer(Family::Pm, tok1, Bytes::new());
        let target = SocketAddrV4::new(ip, port);
        self.tx_out.insert(
            (ip, tok1),
            TxOut {
                family: Family::Pm,
                target,
                tok1,
                tok2: None,
                last: a.clone(),
                last_sent: now,
                resends: 0,
                resend: true,
                expire: None,
                kind: TxKind::Pm {
                    session: id,
                    peer: p.peer.clone(),
                    user: p.user.clone(),
                    c_data,
                },
            },
        );
        self.send_udp(target, &UdpMessage::Tx(a));
    }

    /// PM between two users of this node.
    fn local_pm(&mut self, sender_id: SessionId, sender: &UserName, p: &SendPm, now: Instant) {
        match self.lookup_user(p.user.0.as_bytes()) {
            None => self.pm_status(sender_id, &p.peer, &p.user, OFFLINE_TEXT),
            Some(target) => {
                let mut message_id = [0u8; 12];
                rand::RngExt::fill(&mut rand::rng(), &mut message_id);
                let msg = ToSecondary::PmDelivery(PmDelivery {
                    message_id,
                    peer: self.own_peer_id(),
                    user: sender.clone(),
                    text: p.text.clone(),
                });
                if self.send_to_secondary(target, &msg) {
                    self.pm_waiting.insert(
                        message_id,
                        PmWaiting::Local {
                            target,
                            sender: sender_id,
                            peer: p.peer.clone(),
                            user: p.user.clone(),
                            created: now,
                        },
                    );
                } else {
                    self.pm_status(sender_id, &p.peer, &p.user, OFFLINE_TEXT);
                }
            }
        }
    }

    /// `0x144F`: the recipient acknowledged a delivery.
    pub(super) fn on_pm_ack(&mut self, id: SessionId, a: &PmAck, _now: Instant) {
        let belongs = match self.pm_waiting.get(&a.message_id) {
            Some(PmWaiting::Remote { target, .. } | PmWaiting::Local { target, .. }) => {
                *target == id
            }
            None => false,
        };
        if !belongs {
            return;
        }
        match self.pm_waiting.remove(&a.message_id) {
            Some(PmWaiting::Remote {
                src, tok1, tok2, ..
            }) => {
                self.pm_status_reply(src, tok1, tok2, a.status.clone());
            }
            Some(PmWaiting::Local {
                sender, peer, user, ..
            }) => {
                let msg = ToSecondary::PmStatus(PmStatus {
                    peer,
                    user,
                    status: a.status.clone(),
                });
                self.send_to_secondary(sender, &msg);
            }
            None => {}
        }
    }

    // -- browse -------------------------------------------------------------------------------

    /// Queue the end of a browse behind the entries already waiting.
    fn browse_done(&mut self, id: SessionId, peer: &PeerId, user: &UserName) {
        let done = Pending::Done {
            peer: peer.clone(),
            user: user.clone(),
        };
        self.browse_push(id, done);
    }

    /// Queue one entry of a browse.
    fn browse_entry(&mut self, id: SessionId, peer: &PeerId, user: &UserName, file: SharedFile) {
        let entry = Pending::Entry {
            peer: peer.clone(),
            user: user.clone(),
            file,
        };
        self.browse_push(id, entry);
    }

    fn browse_push(&mut self, id: SessionId, item: Pending) {
        if let Some(s) = self.sessions.get_mut(&id) {
            s.backlog.push_back(item);
        }
        self.drain_backlog(id);
    }

    /// Send as much waiting browse output as the session's queue has room for, in order. The
    /// rest stays until the next tick, so a long listing is never cut short.
    pub(super) fn drain_backlog(&mut self, id: SessionId) {
        loop {
            let Some(s) = self.sessions.get_mut(&id) else {
                return;
            };
            if s.out.capacity() < QUEUE_ROOM {
                return;
            }
            let done = |peer: PeerId, user: UserName| {
                ToSecondary::BrowseFinished(BrowseDone {
                    peer,
                    user,
                    trailer: Bytes::new(),
                })
            };
            let msg = match s.backlog.front_mut() {
                None => return,
                Some(Pending::Local { peer, user, files }) => {
                    if let Some(file) = files.find_map(|f| f.to_shared()) {
                        ToSecondary::BrowseEntry(BrowseEntry {
                            peer: peer.clone(),
                            user: user.clone(),
                            file,
                        })
                    } else {
                        let (peer, user) = (peer.clone(), user.clone());
                        s.backlog.pop_front();
                        done(peer, user)
                    }
                }
                Some(_) => match s.backlog.pop_front() {
                    Some(Pending::Entry { peer, user, file }) => {
                        ToSecondary::BrowseEntry(BrowseEntry { peer, user, file })
                    }
                    Some(Pending::Done { peer, user }) => done(peer, user),
                    _ => return,
                },
            };
            if !self.send_to_secondary(id, &msg) {
                return;
            }
        }
    }

    /// Drain every session's browse backlog and ask for more chunks of the browses that were
    /// held back while it was long.
    fn tick_browse(&mut self, now: Instant) {
        let waiting: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, s)| !s.backlog.is_empty())
            .map(|(id, _)| *id)
            .collect();
        for id in waiting {
            self.drain_backlog(id);
        }
        let resume: Vec<(Ipv4Addr, Token)> = self
            .tx_out
            .iter()
            .filter(|(_, t)| matches!(&t.kind, TxKind::Browse(b) if b.opened && b.next < b.chunks))
            .map(|(k, _)| *k)
            .collect();
        for key in resume {
            self.browse_request_more(key, now);
        }
    }

    /// The entries of a local user's index in path order (cheap handles, not copies of the
    /// paths).
    fn user_entries(&self, id: SessionId) -> Vec<IndexedFile> {
        self.sessions
            .get(&id)
            .map(|s| s.index.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Bytes of the listings that browse records and the cache hold, each counted once.
    fn browse_bytes_held(&self) -> usize {
        let mut seen = HashSet::new();
        let mut total = 0;
        let lists = self
            .tx_in
            .values()
            .filter_map(|e| match &e.kind {
                InKind::Browse { chunks, .. } => Some(chunks),
                InKind::Pm => None,
            })
            .chain(self.browse_cache.values().map(|(_, c)| c));
        for chunks in lists {
            if seen.insert(Arc::as_ptr(chunks)) {
                total += chunks.iter().map(Bytes::len).sum::<usize>();
            }
        }
        total
    }

    /// The packed listing of local user `id` for a browse by another node. Browses of the same
    /// index version share one listing; a new one is refused (`None`) when the held listings
    /// would pass `max_browse_snapshot_bytes`.
    fn browse_snapshot(&mut self, id: SessionId) -> Option<Arc<Vec<Bytes>>> {
        let version = self.sessions.get(&id)?.index_version;
        if let Some((v, chunks)) = self.browse_cache.get(&id)
            && *v == version
        {
            return Some(Arc::clone(chunks));
        }
        let files: Vec<SharedFile> = self
            .user_entries(id)
            .iter()
            .filter_map(IndexedFile::to_shared)
            .collect();
        let chunks = Arc::new(pack_chunks(&files, CHUNK_BYTES));
        drop(files);
        let size: usize = chunks.iter().map(Bytes::len).sum();
        if self.browse_bytes_held().saturating_add(size) > self.env.cfg.max_browse_snapshot_bytes {
            return None;
        }
        self.browse_cache.insert(id, (version, Arc::clone(&chunks)));
        Some(chunks)
    }
    pub(super) fn on_browse_request(
        &mut self,
        id: SessionId,
        peer: &PeerId,
        user: &UserName,
        now: Instant,
    ) {
        NodeMetrics::inc(&self.metrics().browses_relayed);
        let Some(addr_) = peer.addr() else {
            self.browse_done(id, peer, user);
            return;
        };
        let (ip, port) = (*addr_.ip(), addr_.port());
        if Some(ip) == self.own_ip {
            let running = self.sessions.get(&id).map_or(0, |s| {
                s.backlog
                    .iter()
                    .filter(|p| matches!(p, Pending::Local { .. }))
                    .count()
            });
            if running >= MAX_LOCAL_BROWSES {
                self.browse_done(id, peer, user);
                return;
            }
            let files = self
                .lookup_user(user.0.as_bytes())
                .map(|u| self.user_entries(u))
                .unwrap_or_default();
            let listing = Pending::Local {
                peer: peer.clone(),
                user: user.clone(),
                files: files.into_iter(),
            };
            self.browse_push(id, listing);
            return;
        }
        let pending = self
            .tx_out
            .values()
            .filter(|t| t.family == Family::Browse)
            .count();
        if pending >= MAX_PM_BROWSE {
            self.browse_done(id, peer, user);
            return;
        }
        let tok1 = Self::new_token();
        let Ok(data) = (BrowseOpen { user: user.clone() }).to_bytes() else {
            self.browse_done(id, peer, user);
            return;
        };
        let a = TxPacket::offer(Family::Browse, tok1, data);
        let target = SocketAddrV4::new(ip, port);
        self.tx_out.insert(
            (ip, tok1),
            TxOut {
                family: Family::Browse,
                target,
                tok1,
                tok2: None,
                last: a.clone(),
                last_sent: now,
                resends: 0,
                resend: false,
                expire: None,
                kind: TxKind::Browse(Box::new(BrowseOut {
                    session: id,
                    peer: peer.clone(),
                    user: user.clone(),
                    chunks: 0,
                    opened: false,
                    next: 0,
                    outstanding: HashMap::new(),
                    got: 0,
                    started: now,
                })),
            },
        );
        self.send_udp(target, &UdpMessage::Tx(a));
    }

    /// `0x1B5A`: cancel browses of this secondary for this user.
    pub(super) fn on_browse_end(&mut self, id: SessionId, _peer: &PeerId, user: &UserName) {
        self.tx_out.retain(|_, t| match &t.kind {
            TxKind::Browse(b) => !(b.session == id && b.user == *user),
            TxKind::Pm { .. } => true,
        });
    }

    /// Ask for the next chunks of a browse, within the window.
    fn browse_request_more(&mut self, key: (Ipv4Addr, Token), now: Instant) {
        loop {
            let Some(rec) = self.tx_out.get_mut(&key) else {
                return;
            };
            let (TxKind::Browse(b), Some(tok2)) = (&mut rec.kind, rec.tok2) else {
                return;
            };
            // Hold back while the secondary is behind with what it already has.
            if self
                .sessions
                .get(&b.session)
                .is_some_and(|s| s.backlog.len() >= BACKLOG_HIGH)
            {
                return;
            }
            let mut indices = Vec::new();
            while b.outstanding.len() < WINDOW
                && b.next < b.chunks
                && indices.len() < MAX_CHUNK_REQUEST
            {
                indices.push(b.next);
                b.outstanding.insert(b.next, (now, 1));
                b.next += 1;
            }
            if indices.is_empty() {
                return;
            }
            let (family, target, tok1) = (rec.family, rec.target, rec.tok1);
            self.send_chunk_request(family, target, tok1, tok2, indices);
        }
    }

    fn send_chunk_request(
        &self,
        family: Family,
        target: SocketAddrV4,
        tok1: Token,
        tok2: Token,
        indices: Vec<u16>,
    ) {
        if let Ok(data) = (BrowseChunkRequest { indices }).to_bytes() {
            let c = TxPacket::with_tokens(family, Step::C, tok1, tok2, data);
            self.send_udp(target, &UdpMessage::Tx(c));
        }
    }

    fn finish_browse(&mut self, key: (Ipv4Addr, Token)) {
        if let Some(rec) = self.tx_out.remove(&key)
            && let TxKind::Browse(b) = rec.kind
        {
            self.browse_done(b.session, &b.peer, &b.user);
        }
    }

    // -- generic UDP transactions -----------------------------------------------------------

    pub(super) fn on_tx(&mut self, from: SocketAddrV4, t: &TxPacket, now: Instant) {
        match t.step {
            Step::A => self.tx_a(from, t, now),
            Step::B => self.tx_b(from, t, now),
            Step::C => self.tx_c(from, t, now),
            Step::D => self.tx_d(from, t, now),
        }
    }

    fn b_packet(family: Family, tok1: Token, e: &TxIn) -> TxPacket {
        let data = match &e.kind {
            InKind::Pm => Bytes::new(),
            InKind::Browse { chunks, error, .. } => BrowseOpened {
                chunks: u16::try_from(chunks.len()).unwrap_or(u16::MAX),
                error: error.clone(),
            }
            .to_bytes()
            .unwrap_or_default(),
        };
        TxPacket::with_tokens(family, Step::B, tok1, e.tok2, data)
    }

    /// Responder, step A.
    fn tx_a(&mut self, from: SocketAddrV4, t: &TxPacket, now: Instant) {
        if !udp_token_valid(&t.token1) {
            return;
        }
        let letter = t.family.letter();
        let key = (letter, from, t.token1);
        if let Some(e) = self.tx_in.get_mut(&key) {
            e.touched = now;
            let b = Self::b_packet(t.family, t.token1, e);
            self.send_udp(from, &UdpMessage::Tx(b));
            return;
        }
        // Nothing has proved yet that `from` is the real sender, so a record costs little
        // and is limited per address as well as in total.
        if !self.routable(*from.ip()) {
            return;
        }
        let (mut count, mut from_ip) = (0, 0);
        for k in self.tx_in.keys().filter(|k| k.0 == letter) {
            count += 1;
            from_ip += usize::from(k.1.ip() == from.ip());
        }
        if count >= MAX_PM_BROWSE || from_ip >= MAX_IN_PER_IP {
            return;
        }
        let kind = match t.family {
            Family::Pm => InKind::Pm,
            Family::Browse => {
                let Ok(open) = BrowseOpen::decode(&t.data) else {
                    return;
                };
                let error = |text: &str| InKind::Browse {
                    chunks: Arc::new(Vec::new()),
                    error: Some(Self::raw(text)),
                    served: 0,
                };
                match self.lookup_user(open.user.0.as_bytes()) {
                    Some(u) => match self.browse_snapshot(u) {
                        Some(chunks) => InKind::Browse {
                            chunks,
                            error: None,
                            served: 0,
                        },
                        None => error(BUSY),
                    },
                    None => error(OFFLINE_TEXT),
                }
            }
        };
        let e = TxIn {
            tok2: Self::new_token(),
            touched: now,
            done: false,
            reply: None,
            kind,
        };
        let b = Self::b_packet(t.family, t.token1, &e);
        self.tx_in.insert(key, e);
        self.send_udp(from, &UdpMessage::Tx(b));
    }

    /// Initiator, step B.
    fn tx_b(&mut self, from: SocketAddrV4, t: &TxPacket, now: Instant) {
        let key = (*from.ip(), t.token1);
        let Some(tok2) = t.token2 else {
            return;
        };
        let Some(rec) = self.tx_out.get_mut(&key) else {
            return;
        };
        if rec.family != t.family || !udp_token_valid(&tok2) {
            return;
        }
        if let Some(known) = rec.tok2 {
            // The B was repeated because our C was lost.
            if known == tok2 && rec.resend {
                let c = rec.last.clone();
                self.send_udp(from, &UdpMessage::Tx(c));
            }
            return;
        }
        rec.tok2 = Some(tok2);
        rec.last_sent = now;
        rec.resends = 0;
        match &mut rec.kind {
            TxKind::Pm { c_data, .. } => {
                let c = TxPacket::with_tokens(Family::Pm, Step::C, t.token1, tok2, c_data.clone());
                rec.last = c.clone();
                rec.resend = true;
                self.send_udp(from, &UdpMessage::Tx(c));
            }
            TxKind::Browse(b) => {
                let Ok(opened) = BrowseOpened::decode(&t.data) else {
                    self.finish_browse(key);
                    return;
                };
                if opened.chunks == 0 || opened.error.is_some() {
                    self.finish_browse(key);
                    return;
                }
                b.chunks = opened.chunks;
                b.opened = true;
                b.started = now;
                self.browse_request_more(key, now);
            }
        }
    }

    /// Responder, step C.
    fn tx_c(&mut self, from: SocketAddrV4, t: &TxPacket, now: Instant) {
        let key = (t.family.letter(), from, t.token1);
        let Some(tok2) = t.token2 else {
            return;
        };
        let Some(e) = self.tx_in.get_mut(&key) else {
            return;
        };
        if e.tok2 != tok2 {
            return;
        }
        e.touched = now;
        match (&mut e.kind, t.family) {
            (InKind::Pm, Family::Pm) => {
                if e.done {
                    if let Some(r) = e.reply.clone() {
                        self.send_udp(from, &UdpMessage::Tx(r));
                    }
                    return;
                }
                let Ok(req) = PmRequest::decode(&t.data) else {
                    return;
                };
                // The only `D` is the status reply, as the original sends it (§11.3): it is
                // produced when the recipient has acknowledged (or at once when there is none).
                // A repeated `C` meanwhile is ignored; afterwards it re-sends the status.
                e.done = true;
                self.deliver_remote_pm(from, t.token1, tok2, &req, now);
            }
            (InKind::Browse { chunks, served, .. }, Family::Browse) => {
                if !(2..=242).contains(&t.data.len()) {
                    return;
                }
                let Ok(req) = BrowseChunkRequest::decode(&t.data) else {
                    return;
                };
                // A few full sends of the listing cover every resend a real browser makes.
                let allowed = chunks
                    .iter()
                    .map(Bytes::len)
                    .sum::<usize>()
                    .saturating_mul(3)
                    .saturating_add(BROWSE_SLACK);
                let packets: Vec<TxPacket> = req
                    .indices
                    .iter()
                    .filter_map(|&i| {
                        let data = chunks.get(usize::from(i))?.clone();
                        if *served >= allowed {
                            return None;
                        }
                        *served += data.len();
                        let d = BrowseChunk { index: i, data }.to_bytes().ok()?;
                        Some(TxPacket::with_tokens(
                            Family::Browse,
                            Step::D,
                            t.token1,
                            tok2,
                            d,
                        ))
                    })
                    .collect();
                for p in packets {
                    self.send_udp(from, &UdpMessage::Tx(p));
                }
            }
            _ => {}
        }
    }

    /// The single `J D` of a PM, carrying the status string at offset 14 (§11.3); it is kept so
    /// that a repeated `C` gets it again.
    fn pm_status_reply(&mut self, src: SocketAddrV4, tok1: Token, tok2: Token, status: RawString) {
        let data = PmStatusReply { status }.to_bytes().unwrap_or_default();
        let d = TxPacket::with_tokens(Family::Pm, Step::D, tok1, tok2, data);
        if let Some(e) = self.tx_in.get_mut(&(Family::Pm.letter(), src, tok1)) {
            e.reply = Some(d.clone());
        }
        self.send_udp(src, &UdpMessage::Tx(d));
    }

    /// R performs a PM: deliver `0x13F6` to the target and remember the message.
    fn deliver_remote_pm(
        &mut self,
        src: SocketAddrV4,
        tok1: Token,
        tok2: Token,
        req: &PmRequest,
        now: Instant,
    ) {
        let status = |this: &mut Self, text: &str| {
            this.pm_status_reply(src, tok1, tok2, Self::raw(text));
        };
        match self.lookup_user(req.to.0.as_bytes()) {
            None => status(self, OFFLINE_TEXT),
            Some(target) => {
                let mut message_id = [0u8; 12];
                message_id[..6].copy_from_slice(&tok1);
                message_id[6..].copy_from_slice(&tok2);
                let msg = ToSecondary::PmDelivery(PmDelivery {
                    message_id,
                    peer: PeerId::new(src),
                    user: req.from.clone(),
                    text: req.text.clone(),
                });
                if self.send_to_secondary(target, &msg) {
                    self.pm_waiting.insert(
                        message_id,
                        PmWaiting::Remote {
                            target,
                            src,
                            tok1,
                            tok2,
                            created: now,
                        },
                    );
                } else {
                    status(self, OFFLINE_TEXT);
                }
            }
        }
    }

    /// Initiator, step D.
    fn tx_d(&mut self, from: SocketAddrV4, t: &TxPacket, now: Instant) {
        let key = (*from.ip(), t.token1);
        let Some(rec) = self.tx_out.get_mut(&key) else {
            return;
        };
        if rec.family != t.family || rec.tok2 != t.token2 {
            return;
        }
        match &mut rec.kind {
            TxKind::Pm {
                session,
                peer,
                user,
                ..
            } => {
                if t.data.is_empty() {
                    // Transport acknowledgement; the status follows when the user acknowledges.
                    rec.resend = false;
                    rec.expire = Some(now + self.env.cfg.timers.pm_ack);
                    return;
                }
                let (session, peer, user) = (*session, peer.clone(), user.clone());
                let status = PmStatusReply::decode(&t.data).map(|s| s.status);
                self.tx_out.remove(&key);
                if let Ok(status) = status {
                    let msg = ToSecondary::PmStatus(PmStatus { peer, user, status });
                    self.send_to_secondary(session, &msg);
                }
            }
            TxKind::Browse(b) => {
                let Ok(chunk) = BrowseChunk::decode(&t.data) else {
                    return;
                };
                if b.outstanding.remove(&chunk.index).is_none() {
                    return;
                }
                b.got += 1;
                let (session, peer, user) = (b.session, b.peer.clone(), b.user.clone());
                let complete = b.got >= b.chunks;
                match unpack_chunk(&chunk.data) {
                    Ok(files) => {
                        for f in files {
                            self.browse_entry(session, &peer, &user, f);
                        }
                    }
                    Err(e) => debug!(error = %e, "bad browse chunk"),
                }
                if complete {
                    self.finish_browse(key);
                } else {
                    self.browse_request_more(key, now);
                }
            }
        }
    }

    // -- rename ---------------------------------------------------------------------------------

    /// `0x038E`: tell the primary of the previous name about the rename (§11.6).
    pub(super) fn on_rename_queued(&mut self, id: SessionId, r: &RenameQueued) {
        let Some(l) = self.session_user(id) else {
            return;
        };
        let old_name = UserName(r.previous_name.clone());
        let notice = RenameNotice {
            token: Self::new_token(),
            old_client_id: old_name.client_id().unwrap_or(0),
            old_name,
            new_name: l.name.clone(),
        };
        self.send_udp(
            SocketAddrV4::new(r.ip, r.udp_port),
            &UdpMessage::Rename(notice),
        );
    }

    // -- timers ---------------------------------------------------------------------------------

    pub(super) fn tick_txn(&mut self, now: Instant) {
        let t = self.env.cfg.timers.clone();
        self.tick_browse(now);

        // Whois that nobody answered.
        let late: Vec<Token> = self
            .whois_out
            .iter()
            .filter(|(_, w)| now.saturating_duration_since(w.sent) >= t.whois)
            .map(|(k, _)| *k)
            .collect();
        for k in late {
            if let Some(w) = self.whois_out.remove(&k) {
                self.whois_failed(w.session, &w.peer, &w.user, TIMED_OUT);
            }
        }

        // Initiator records.
        let keys: Vec<(Ipv4Addr, Token)> = self.tx_out.keys().copied().collect();
        for key in keys {
            let Some(rec) = self.tx_out.get_mut(&key) else {
                continue;
            };
            if rec.expire.is_some_and(|e| now >= e) {
                self.tx_out.remove(&key);
                continue;
            }
            match &mut rec.kind {
                TxKind::Browse(b) => {
                    let age = now.saturating_duration_since(b.started);
                    if (!b.opened && age >= t.browse_first) || age >= t.browse_total {
                        self.finish_browse(key);
                        continue;
                    }
                    let mut again = Vec::new();
                    let mut abandon = false;
                    for (idx, (sent, tries)) in &mut b.outstanding {
                        if now.saturating_duration_since(*sent) >= t.tx_resend {
                            if *tries >= CHUNK_TRIES {
                                abandon = true;
                                break;
                            }
                            *sent = now;
                            *tries += 1;
                            again.push(*idx);
                        }
                    }
                    if abandon {
                        self.finish_browse(key);
                        continue;
                    }
                    if let Some(tok2) = rec.tok2 {
                        let (family, target, tok1) = (rec.family, rec.target, rec.tok1);
                        for batch in again.chunks(MAX_CHUNK_REQUEST) {
                            self.send_chunk_request(family, target, tok1, tok2, batch.to_vec());
                        }
                    }
                }
                TxKind::Pm { .. } => {
                    if rec.resend && now.saturating_duration_since(rec.last_sent) >= t.tx_resend {
                        if rec.resends >= 2 {
                            self.tx_out.remove(&key);
                        } else {
                            rec.resends += 1;
                            rec.last_sent = now;
                            let (to, p) = (rec.target, rec.last.clone());
                            self.send_udp(to, &UdpMessage::Tx(p));
                        }
                    }
                }
            }
        }

        // Responder records.
        self.tx_in
            .retain(|_, e| now.saturating_duration_since(e.touched) < t.tx_record);
        // A cached listing lives as long as a record uses it.
        self.browse_cache.retain(|id, (_, chunks)| {
            Arc::strong_count(chunks) > 1 && self.sessions.contains_key(id)
        });
        self.pm_waiting
            .retain(|_, w| now.saturating_duration_since(w.created()) < t.pm_ack);
    }
}
