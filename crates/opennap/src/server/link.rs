//! Server-to-server linking (07 §12): the spanning tree of servers, synchronisation, flooding with
//! split horizon, routed messages, distributed search, nick collisions and netsplits.
//!
//! The handshake itself runs in the connection task (see `conn`); everything here is state
//! handling under the server lock.

use std::collections::HashSet;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::actor::Actor;
use super::config::PeerConfig;
use super::core::{Core, frame, lossy, mode, notice, unix_now};
use super::files::md5_or_zeros;
use super::{LinkId, ServerEvent, UserId};
use crate::proto::{
    Args, Frame, LinkMsg, LinkSpeed, Login, Out, SearchRequest, Text, UserLogin, ty,
};

/// A connected, authenticated peer server.
pub(crate) struct Link {
    pub name: String,
    pub tx: mpsc::Sender<Frame>,
    pub last_rx: Instant,
    pub ping_sent: Option<Instant>,
    pub synced: bool,
}

/// A server somewhere in the tree.
pub(crate) struct ServerInfo {
    pub name: String,
    /// The link towards it; `None` for this server.
    pub via: Option<LinkId>,
    /// Distance in links (a direct neighbour is 1).
    pub hops: u32,
    pub port: u16,
    /// The server it hangs off, when a `10019` told us.
    pub parent: Option<String>,
}

/// Where the answer to a distributed search goes.
#[derive(Clone, Debug)]
pub(crate) enum SearchOrigin {
    /// A local user (`202` closes it).
    Local(UserId),
    /// A peer server that forwarded the search under its own id.
    Link { link: LinkId, id: Text },
}

/// A search id on the wire: 8 uppercase characters (07 §12.5).
fn search_id(id: u32) -> String {
    format!("{id:08X}")
}

fn parse_search_id(w: &[u8]) -> Option<u32> {
    u32::from_str_radix(std::str::from_utf8(w).ok()?, 16).ok()
}

/// A search that has been forwarded and is waiting for the other servers.
pub(crate) struct PendingSearch {
    pub origin: SearchOrigin,
    pub remaining: usize,
    pub waiting: HashSet<LinkId>,
    pub deadline: Instant,
}

/// Messages that are delivered to the user named by their first argument; the sender is trusted
/// because they only ever arrive over a link.
const PASS_THROUGH: [u16; 13] = [
    ty::DOWNLOAD_ACK,
    ty::DOWNLOAD_ERROR,
    ty::BROWSE_ENTRY,
    ty::BROWSE_END,
    ty::USER_OFFLINE,
    ty::PUSH,
    ty::ACCEPT_FAILED,
    ty::LIMIT_NOTICE,
    ty::CANT_CONNECT,
    ty::DIRECT_BROWSE_ACCEPT,
    ty::DIRECT_BROWSE_ERROR,
    ty::NOTICE,
    ty::USER_ONLINE,
];

fn link_failure(reason: &str) -> String {
    format!("link failed: {reason}")
}

impl Core {
    // ---- sending ----

    pub fn link_send(&mut self, l: LinkId, f: Frame) {
        let Some(link) = self.links.get(&l) else {
            return;
        };
        match link.tx.try_send(f) {
            Ok(()) => {
                self.metrics.frames_out.fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.metrics.dropped.fetch_add(1, Ordering::Relaxed);
                self.doomed_links.push(l);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    /// Send a frame to every link except `except`.
    pub fn link_flood(&mut self, f: &Frame, except: Option<LinkId>) {
        let ids: Vec<LinkId> = self
            .links
            .keys()
            .copied()
            .filter(|l| Some(*l) != except)
            .collect();
        for l in ids {
            self.link_send(l, f.clone());
        }
    }

    fn peer_by_name(&self, name: &str) -> Option<&PeerConfig> {
        self.cfg.peers.iter().find(|p| {
            p.name.eq_ignore_ascii_case(name)
                || p.alias
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(name))
        })
    }

    // ---- handshake support ----

    /// Admission check for an incoming link announcing itself as `name`.
    pub fn link_accept_check(&self, name: &str) -> Result<PeerConfig, String> {
        if self.shutting_down {
            return Err(link_failure("server is shutting down"));
        }
        let Some(peer) = self.peer_by_name(name).cloned() else {
            return Err(link_failure("unknown server"));
        };
        self.link_dup_check(name)?;
        Ok(peer)
    }

    fn link_dup_check(&self, name: &str) -> Result<(), String> {
        if name.eq_ignore_ascii_case(&self.cfg.name) {
            return Err(link_failure("same server name"));
        }
        let key = name.to_ascii_lowercase();
        if self
            .links
            .values()
            .any(|l| l.name.eq_ignore_ascii_case(name))
            || self.servers.contains_key(&key)
        {
            return Err(link_failure("already linked"));
        }
        if self.links.len() >= self.cfg.max_links {
            return Err(link_failure("too many links"));
        }
        Ok(())
    }

    /// Admission check before dialing `peer`.
    pub fn link_dial_check(&self, peer: &PeerConfig) -> Result<(), String> {
        self.link_dup_check(&peer.name)
    }

    /// Register an authenticated link and start the synchronisation.
    pub fn link_register(
        &mut self,
        name: &str,
        port: u16,
    ) -> Result<(LinkId, mpsc::Receiver<Frame>), String> {
        self.link_dup_check(name)?;
        let id = LinkId(self.next_link);
        self.next_link += 1;
        let now = Instant::now();
        self.servers.insert(
            name.to_ascii_lowercase(),
            ServerInfo {
                name: name.to_owned(),
                via: Some(id),
                hops: 1,
                port,
                parent: None,
            },
        );
        // the whole burst must fit the queue, so the queue is sized from it
        let burst = self.link_sync_frames();
        let room = self.cfg.send_queue.saturating_mul(16).max(1024);
        let (tx, rx) = mpsc::channel(room.saturating_add(burst.len()));
        self.links.insert(
            id,
            Link {
                name: name.to_owned(),
                tx,
                last_rx: now,
                ping_sent: None,
                synced: false,
            },
        );
        for f in burst {
            self.link_send(id, f);
        }
        let me = self.cfg.name.clone();
        let info = LinkMsg::Info {
            name: Text::from(me.as_str()),
            port: self.listen_port,
            peer: Text::from(name),
            peer_port: port,
            hops: 2,
        }
        .encode();
        self.link_flood(&info, Some(id));
        self.mod_notice(mode::SERVER, &format!("linked to {name}"), false);
        self.event(ServerEvent::LinkUp {
            name: name.to_owned(),
        });
        self.sync_gauges();
        Ok((id, rx))
    }

    /// Everything a new peer needs to know about this side of the network.
    fn link_sync_frames(&self) -> Vec<Frame> {
        let me = self.cfg.name.clone();
        let mut v = vec![
            LinkMsg::Time {
                server: Text::from(me.as_str()),
                unix: unix_now(),
            }
            .encode(),
        ];
        let mut others: Vec<&ServerInfo> = self.servers.values().collect();
        others.sort_by(|a, b| a.name.cmp(&b.name));
        for s in others {
            v.push(
                LinkMsg::Info {
                    name: Text::from(me.as_str()),
                    port: self.listen_port,
                    peer: Text::from(s.name.as_str()),
                    peer_port: s.port,
                    hops: s.hops + 1,
                }
                .encode(),
            );
        }
        let mut ids: Vec<UserId> = self.users.keys().copied().collect();
        ids.sort();
        for id in ids {
            v.extend(self.user_sync_frames(id));
        }
        v.extend(self.channel_sync_frames());
        let now = unix_now();
        for b in self.bans.ips.iter().chain(&self.bans.nicks) {
            if b.timeout != 0 && b.time.saturating_add(b.timeout) <= now {
                continue;
            }
            v.push(frame(
                ty::BAN,
                Out::new()
                    .word(format!(":{me}").as_bytes())
                    .word(b.target.as_bytes())
                    .quoted(b.reason.as_bytes())
                    .num(b.timeout)
                    .num(b.time),
            ));
        }
        v.push(Frame::empty(ty::LINK_SYNC_END));
        v
    }

    /// The frames that announce one user (and the state attached to it) to a peer.
    pub fn user_sync_frames(&self, id: UserId) -> Vec<Frame> {
        let Some(u) = self.users.get(&id) else {
            return Vec::new();
        };
        let mut v = vec![
            LinkMsg::UserLogin(UserLogin {
                login: Login {
                    nick: Text::from(u.nick.as_str()),
                    password: Text::from(if u.secret.is_empty() {
                        "*"
                    } else {
                        u.secret.as_str()
                    }),
                    port: u.port,
                    client: u.client.clone(),
                    speed: LinkSpeed::from_u32(u32::from(u.speed)).unwrap_or_default(),
                    extra: Text::default(),
                },
                email: Text::from("unknown"),
                connect_time: u.connect_time,
                ip: u.ip,
                server: Text::from(u.server.as_str()),
                server_port: u.src_port,
            })
            .encode(),
        ];
        let srv = format!(":{}", u.server);
        if u.level != crate::proto::Level::User {
            v.push(frame(
                ty::SET_LEVEL,
                Out::new()
                    .word(srv.as_bytes())
                    .word(u.nick.as_bytes())
                    .word(u.level.name().as_bytes()),
            ));
        }
        if u.cloaked {
            v.push(frame(
                ty::CLOAK,
                Out::new().word(format!(":{}", u.nick).as_bytes()).num(1),
            ));
        }
        if u.shared_count() > 0 {
            v.push(frame(
                ty::LINK_USER_SHARES,
                Out::new()
                    .word(u.nick.as_bytes())
                    .num(u.shared_count())
                    .num(u.shared_kb()),
            ));
        }
        if u.muzzled {
            v.push(frame(
                ty::MUZZLE,
                Out::new()
                    .word(srv.as_bytes())
                    .word(u.nick.as_bytes())
                    .quoted(b""),
            ));
        }
        if u.friend || u.criminal {
            let mut flags = Vec::new();
            if u.friend {
                flags.push("friend");
            }
            if u.criminal {
                flags.push("criminal");
            }
            v.push(frame(
                ty::USER_FLAGS,
                Out::new()
                    .word(srv.as_bytes())
                    .word(u.nick.as_bytes())
                    .raw(flags.join(" ").as_bytes()),
            ));
        }
        v
    }

    // ---- teardown ----

    /// Remove a link and everything behind it (netsplit).
    pub fn drop_link(&mut self, l: LinkId, reason: &str) {
        let Some(link) = self.links.remove(&l) else {
            return;
        };
        let gone: Vec<UserId> = self
            .users
            .iter()
            .filter(|(_, u)| u.via == Some(l))
            .map(|(i, _)| *i)
            .collect();
        for id in gone {
            self.remove_user(id, false);
        }
        let lost: Vec<String> = self
            .servers
            .iter()
            .filter(|(_, s)| s.via == Some(l))
            .map(|(_, s)| s.name.clone())
            .collect();
        for s in &lost {
            self.servers.remove(&s.to_ascii_lowercase());
        }
        for s in &lost {
            let f = frame(ty::LINK_SERVER_QUIT, Out::new().word(s.as_bytes()));
            self.link_flood(&f, None);
        }
        // searches waiting on this link
        let sids: Vec<u32> = self.searches.keys().copied().collect();
        for sid in sids {
            let Some(s) = self.searches.get_mut(&sid) else {
                continue;
            };
            s.waiting.remove(&l);
            let dead_origin = matches!(s.origin, SearchOrigin::Link { link, .. } if link == l);
            let done = s.waiting.is_empty();
            if dead_origin {
                self.searches.remove(&sid);
            } else if done {
                self.finish_search(sid);
            }
        }
        self.mod_notice(
            mode::SERVER,
            &format!("link to {} lost: {reason}", link.name),
            false,
        );
        self.event(ServerEvent::LinkDown { name: link.name });
        self.sync_gauges();
    }

    // ---- incoming ----

    /// A frame from an authenticated peer.
    pub fn link_frame(&mut self, l: LinkId, f: Frame) {
        let Some(link) = self.links.get_mut(&l) else {
            return;
        };
        link.last_rx = Instant::now();
        link.ping_sent = None;
        self.metrics.frames_in.fetch_add(1, Ordering::Relaxed);
        match f.ty {
            ty::LINK_SYNC_END => self.link_send(l, Frame::empty(ty::LINK_SYNC_ACK)),
            ty::LINK_SYNC_ACK => {
                if let Some(link) = self.links.get_mut(&l) {
                    link.synced = true;
                }
            }
            ty::LINK_INFO => self.on_link_info(l, &f),
            ty::LINK_SERVER_QUIT => self.on_link_server_quit(l, &f.payload),
            ty::LOGIN => self.on_link_login(l, &f),
            ty::LINK_USER_QUIT => {
                let Some(nick) = Args::new(&f.payload).word().map(<[u8]>::to_vec) else {
                    return;
                };
                if let Some(id) = self.find(&nick).filter(|i| self.users[i].via == Some(l)) {
                    self.remove_user(id, false);
                    self.link_flood(&f, Some(l));
                }
            }
            ty::LINK_USER_SHARES => self.on_link_shares(l, &f),
            ty::LINK_SEARCH => self.on_link_search(l, &f),
            ty::LINK_SEARCH_RESULT => self.on_link_search_result(l, &f.payload),
            ty::LINK_SEARCH_END => {
                let Some(id) = Args::new(&f.payload).word().and_then(parse_search_id) else {
                    return;
                };
                if let Some(s) = self.searches.get_mut(&id) {
                    s.waiting.remove(&l);
                    if s.waiting.is_empty() {
                        self.finish_search(id);
                    }
                }
            }
            ty::LINK_ENCAP => self.on_link_encap(l, &f),
            ty::LINK_MOD_NOTICE => self.on_link_mod_notice(l, &f),
            ty::PING_SERVER => self.on_link_ping(l, &f.payload),
            ty::LINK_PONG => self.on_link_pong(l, &f.payload),
            ty::LINK_TIME
            | ty::LINK_REGISTRATION
            | ty::LINK_WHOIS_NOTICE
            | ty::LINK_HELLO
            | ty::LINK_DIGEST => {}
            _ => self.on_link_relay(l, f),
        }
    }

    fn on_link_info(&mut self, l: LinkId, f: &Frame) {
        let Ok(LinkMsg::Info {
            name: reporter,
            peer,
            peer_port,
            hops,
            ..
        }) = LinkMsg::decode(f.ty, &f.payload)
        else {
            return;
        };
        let reporter = reporter.to_string_lossy().into_owned();
        let name = peer.to_string_lossy().into_owned();
        let key = name.to_ascii_lowercase();
        if key == self.cfg.name.to_ascii_lowercase() {
            return;
        }
        match self.servers.get_mut(&key) {
            Some(s) if s.via == Some(l) => {
                s.hops = s.hops.min(hops);
                return;
            }
            Some(_) => {
                self.drop_link(l, &format!("loop detected at {name}"));
                return;
            }
            None => {}
        }
        self.servers.insert(
            key,
            ServerInfo {
                name: name.clone(),
                via: Some(l),
                hops,
                port: peer_port,
                parent: Some(reporter.to_ascii_lowercase()),
            },
        );
        let out = LinkMsg::Info {
            name: Text::from(self.cfg.name.as_str()),
            port: self.listen_port,
            peer: Text::from(name.as_str()),
            peer_port,
            hops: hops + 1,
        }
        .encode();
        self.link_flood(&out, Some(l));
    }

    fn on_link_server_quit(&mut self, l: LinkId, p: &[u8]) {
        let Some(name) = Args::new(p).word().map(lossy) else {
            return;
        };
        let key = name.to_ascii_lowercase();
        if self.servers.get(&key).is_none_or(|s| s.via != Some(l)) {
            return;
        }
        // the server and everything that hangs off it
        let mut gone_servers = vec![key.clone()];
        let mut i = 0;
        while i < gone_servers.len() {
            let parent = gone_servers[i].clone();
            for (k, s) in &self.servers {
                if s.via == Some(l)
                    && s.parent.as_deref() == Some(parent.as_str())
                    && !gone_servers.contains(k)
                {
                    gone_servers.push(k.clone());
                }
            }
            i += 1;
        }
        let gone: Vec<UserId> = self
            .users
            .iter()
            .filter(|(_, u)| {
                u.via == Some(l) && gone_servers.contains(&u.server.to_ascii_lowercase())
            })
            .map(|(i, _)| *i)
            .collect();
        for id in gone {
            self.remove_user(id, false);
        }
        for k in &gone_servers {
            self.servers.remove(k);
        }
        let f = frame(ty::LINK_SERVER_QUIT, Out::new().word(name.as_bytes()));
        self.link_flood(&f, Some(l));
        self.mod_notice(
            mode::SERVER,
            &format!("server {name} left the network"),
            false,
        );
        self.sync_gauges();
    }

    /// `10018 :<server> <nick> <packet>`: a client packet for `<nick>`, or for a user further on.
    fn on_link_encap(&mut self, l: LinkId, f: &Frame) {
        let Some(body) = f.payload.strip_prefix(b":") else {
            return;
        };
        let mut parts = body.splitn(3, |&b| b == b' ');
        let (Some(_server), Some(target), Some(raw)) = (parts.next(), parts.next(), parts.next())
        else {
            return;
        };
        let Ok(inner) = LinkMsg::encap_inner(raw) else {
            return;
        };
        let Some(id) = self.find(target) else { return };
        let u = &self.users[&id];
        if u.is_local() {
            self.send(id, inner);
        } else if let Some(v) = u.via.filter(|v| *v != l) {
            self.link_send(v, f.clone());
        }
    }

    fn on_link_mod_notice(&mut self, l: LinkId, f: &Frame) {
        let mut a = Args::new(&f.payload);
        let Some(origin) = a.word() else { return };
        let Some(mask) = a.number().and_then(|n| u32::try_from(n).ok()) else {
            return;
        };
        let text = a.rest().to_vec();
        let n = notice(&text);
        self.broadcast_local(&n, |u| {
            u.level >= crate::proto::Level::Moderator && u.modes & mask != 0
        });
        let _ = origin;
        self.link_flood(f, Some(l));
    }

    fn on_link_ping(&mut self, l: LinkId, p: &[u8]) {
        // `750 :<sender> <server>`
        let Ok(LinkMsg::Ping { sender, server }) = LinkMsg::decode(ty::PING_SERVER, p) else {
            return;
        };
        if server.eq_ignore_ascii_case(self.cfg.name.as_bytes()) {
            let me = self.cfg.name.clone();
            let f = LinkMsg::Pong {
                server: Text::from(me.as_str()),
                recipient: sender,
            }
            .encode();
            self.link_send(l, f);
        } else if let Some(via) = self
            .servers
            .get(&server.to_string_lossy().to_ascii_lowercase())
            .and_then(|s| s.via)
            && via != l
        {
            self.link_send(via, Frame::new(ty::PING_SERVER, Bytes::copy_from_slice(p)));
        }
    }

    fn on_link_pong(&mut self, l: LinkId, p: &[u8]) {
        let Ok(LinkMsg::Pong { recipient, .. }) = LinkMsg::decode(ty::LINK_PONG, p) else {
            return;
        };
        if recipient.eq_ignore_ascii_case(self.cfg.name.as_bytes()) {
            return;
        }
        if let Some(via) = self
            .servers
            .get(&recipient.to_string_lossy().to_ascii_lowercase())
            .and_then(|s| s.via)
            && via != l
        {
            self.link_send(via, Frame::new(ty::LINK_PONG, Bytes::copy_from_slice(p)));
        }
    }

    fn on_link_shares(&mut self, l: LinkId, f: &Frame) {
        let Ok(LinkMsg::UserShares {
            nick,
            shared,
            size_kb,
        }) = LinkMsg::decode(f.ty, &f.payload)
        else {
            return;
        };
        let Some(id) = self.find(&nick).filter(|i| self.users[i].via == Some(l)) else {
            return;
        };
        if let Some(u) = self.users.get_mut(&id) {
            u.remote_shared = (u32::try_from(shared).unwrap_or(u32::MAX), size_kb);
        }
        self.link_flood(f, Some(l));
    }

    /// An extended login from a peer: a user of another server.
    fn on_link_login(&mut self, l: LinkId, f: &Frame) {
        let Ok(LinkMsg::UserLogin(ul)) = LinkMsg::decode(f.ty, &f.payload) else {
            return;
        };
        let Some(nick) = self.valid_nick(&ul.login.nick) else {
            return;
        };
        let server = ul.server.to_string_lossy().into_owned();
        let skey = server.to_ascii_lowercase();
        if skey == self.cfg.name.to_ascii_lowercase() {
            return; // our own user coming back: a ghost
        }
        match self.servers.get(&skey) {
            Some(s) if s.via == Some(l) => {}
            Some(_) => return,
            None => {
                self.servers.insert(
                    skey,
                    ServerInfo {
                        name: server.clone(),
                        via: Some(l),
                        hops: 2,
                        port: 0,
                        parent: None,
                    },
                );
            }
        }
        if let Some(acct) = self
            .store
            .get(&nick)
            .filter(|a| !super::store::verify_password(&ul.login.password, &a.pass_hash))
        {
            {
                // a registered nick here: the password typed over there is wrong
                let me = self.cfg.name.clone();
                let kill = Out::new()
                    .word(format!(":{me}").as_bytes())
                    .word(nick.as_bytes())
                    .quoted(b"Invalid Password");
                self.link_send(l, frame(ty::KILL, kill));
                let reg = LinkMsg::Registration {
                    server: Text::from(me.as_str()),
                    nick: Text::from(acct.nick.as_str()),
                    password: Text::from(acct.pass_hash.as_str()),
                    email: Text::from(acct.email.as_str()),
                    level: acct.level,
                    created: acct.created,
                };
                self.link_send(l, reg.encode());
                return;
            }
        }
        if let Some(old) = self.find(nick.as_bytes()) {
            let (old_time, old_local, old_via) = {
                let o = &self.users[&old];
                (o.connect_time, o.is_local(), o.via)
            };
            if old_via == Some(l) {
                // The same server re-announcing a nick: replace the stale record.
                self.remove_user(old, false);
            } else {
                match ul.connect_time.cmp(&old_time) {
                    std::cmp::Ordering::Less => {
                        // the new login is older: the existing user loses
                        self.collision_lose_existing(old, old_local, l);
                    }
                    std::cmp::Ordering::Greater => {
                        self.collision_reject_new(l, &nick);
                        // correct the sender with the winner's state
                        for fr in self.user_sync_frames(old) {
                            self.link_send(l, fr);
                        }
                        return;
                    }
                    std::cmp::Ordering::Equal => {
                        self.collision_lose_existing(old, old_local, l);
                        self.collision_reject_new(l, &nick);
                        return;
                    }
                }
            }
        }
        let speed = ul.login.speed.as_u8();
        let id = self.alloc_user();
        let user = super::core::User {
            nick: nick.clone(),
            secret: ul.login.password.to_string_lossy().into_owned(),
            src_port: ul.server_port,
            level: crate::proto::Level::User,
            speed,
            port: ul.login.port,
            client: ul.login.client.clone(),
            email: ul.email.to_string_lossy().into_owned(),
            ip: ul.ip,
            connect_time: ul.connect_time,
            online_since: Instant::now(),
            server,
            via: Some(l),
            conn: None,
            registered: false,
            channels: Vec::new(),
            hotlist: Vec::new(),
            ignores: Vec::new(),
            files: super::index::UserFiles::default(),
            remote_shared: (0, 0),
            muzzled: false,
            cloaked: false,
            friend: false,
            criminal: false,
            modes: 0,
            downloads: 0,
            uploads: 0,
            total_down: 0,
            total_up: 0,
        };
        self.insert_user(id, user);
        self.announce_signon(id);
        self.link_flood(f, Some(l));
    }

    /// The user already here lost a collision: kill it (it may be local or behind another link).
    fn collision_lose_existing(&mut self, old: UserId, old_local: bool, from: LinkId) {
        let nick = self.users[&old].nick.clone();
        if old_local {
            let q = frame(ty::LINK_USER_QUIT, Out::new().word(nick.as_bytes()));
            self.link_flood(&q, Some(from));
            self.send_notice(
                old,
                "Nick collision: another user with your nick connected earlier",
            );
            self.send(old, Frame::new(ty::DISCONNECT, Bytes::from_static(b"0")));
            self.remove_user(old, false);
        } else {
            self.remove_user(old, false);
            let me = self.cfg.name.clone();
            let p = Out::new()
                .word(nick.as_bytes())
                .quoted(b"nick collision")
                .finish();
            self.relay(ty::KILL, &me, &p, Some(from));
        }
        self.mod_notice(
            mode::KILL,
            &format!("nick collision: {nick} removed"),
            false,
        );
    }

    /// The login that arrived lost: tell its server to kill it.
    fn collision_reject_new(&mut self, from: LinkId, nick: &str) {
        let me = self.cfg.name.clone();
        let p = Out::new()
            .word(format!(":{me}").as_bytes())
            .word(nick.as_bytes())
            .quoted(b"nick collision");
        self.link_send(from, frame(ty::KILL, p));
        self.mod_notice(
            mode::KILL,
            &format!("nick collision: {nick} rejected"),
            false,
        );
    }

    // ---- relayed traffic ----

    /// `641 :<target> <browser>`: build the client's `641 <target> <ip> <port>` from our record.
    fn on_relayed_browse_accept(&mut self, target: &str, rest: &[u8]) {
        let Some(browser) = Args::new(rest).word().and_then(|n| self.find(n)) else {
            return;
        };
        let Some(t) = self.find_str(target).and_then(|t| self.users.get(&t)) else {
            return;
        };
        let (nick, text) = (t.nick.clone(), format!("{} {}", t.ip_num(), t.port));
        self.deliver(browser, ty::DIRECT_BROWSE_ACCEPT, &nick, text.as_bytes());
    }

    /// A message of the `:<origin> …` form.
    fn on_link_relay(&mut self, l: LinkId, f: Frame) {
        let Some(body) = f.payload.strip_prefix(b":") else {
            return;
        };
        let end = body.iter().position(|&b| b == b' ').unwrap_or(body.len());
        let origin = lossy(&body[..end]);
        let rest = if end < body.len() {
            body[end + 1..].to_vec()
        } else {
            Vec::new()
        };
        if f.ty == ty::DIRECT_BROWSE_ACCEPT {
            self.on_relayed_browse_accept(&origin, &rest);
            return;
        }
        if PASS_THROUGH.contains(&f.ty) {
            self.pass_through(l, f.ty, &origin, &rest);
            return;
        }
        // a server name wins over a user nick of the same spelling
        let server_known = self
            .servers
            .get(&origin.to_ascii_lowercase())
            .is_some_and(|s| s.via == Some(l));
        let actor = if let Some(id) = self.find_str(&origin).filter(|_| !server_known) {
            if self.users[&id].via != Some(l) {
                return; // a message coming back from the wrong side: a ghost
            }
            match self.actor(id) {
                Some(a) => a,
                None => return,
            }
        } else {
            let known = self
                .servers
                .get(&origin.to_ascii_lowercase())
                .is_some_and(|s| s.via == Some(l));
            if !known {
                return;
            }
            Actor::server(&origin)
        };
        // Messages routed to one user must not be sent back the way they came.
        if matches!(
            f.ty,
            ty::PRIVATE_MSG
                | ty::PING_USER
                | ty::PONG_USER
                | ty::DOWNLOAD_REQUEST
                | ty::PUSH_REQUEST
                | ty::BROWSE
                | ty::DIRECT_BROWSE
        ) && let Some(t) = Args::new(&rest).word().and_then(|n| self.find(n))
            && self.users[&t].via == Some(l)
        {
            return;
        }
        let inner = Frame {
            ty: f.ty,
            payload: Bytes::from(rest),
        };
        self.dispatch_actor(&actor, &inner, Some(l));
    }

    fn pass_through(&mut self, l: LinkId, t: u16, origin: &str, rest: &[u8]) {
        let mut args = Args::new(rest);
        let Some(target) = args.word().map(<[u8]>::to_vec) else {
            return;
        };
        let body = args
            .remaining()
            .strip_prefix(b" ")
            .unwrap_or(args.remaining());
        let Some(id) = self.find(&target) else { return };
        let (local, via) = {
            let u = &self.users[&id];
            (u.is_local(), u.via)
        };
        if local {
            let f = if t == ty::NOTICE || t == ty::USER_ONLINE {
                Frame {
                    ty: t,
                    payload: Bytes::copy_from_slice(body),
                }
            } else {
                frame(t, Out::new().word(origin.as_bytes()).rest(body))
            };
            self.send(id, f);
        } else if let Some(v) = via.filter(|v| *v != l) {
            let f = Frame {
                ty: t,
                payload: Bytes::from([b":", origin.as_bytes(), b" ", rest].concat()),
            };
            self.link_send(v, f);
        }
    }

    // ---- distributed search ----

    /// Forward a search to the peers (all but `except`). `None` when there is nobody to ask.
    pub fn start_link_search(
        &mut self,
        origin: SearchOrigin,
        searcher: &str,
        req: &SearchRequest,
        remaining: usize,
        except: Option<LinkId>,
    ) -> Option<u32> {
        let targets: HashSet<LinkId> = self
            .links
            .keys()
            .copied()
            .filter(|l| Some(*l) != except)
            .collect();
        if targets.is_empty() {
            return None;
        }
        let id = self.next_search;
        self.next_search = self.next_search.wrapping_add(1).max(1);
        let mut req = req.clone();
        req.max_results = Some(u32::try_from(remaining).unwrap_or(u32::MAX));
        let f = LinkMsg::Search {
            origin: Text::from(searcher),
            id: Text::from(search_id(id)),
            request: req,
        }
        .encode();
        for l in &targets {
            self.link_send(*l, f.clone());
        }
        self.searches.insert(
            id,
            PendingSearch {
                origin,
                remaining,
                waiting: targets,
                deadline: Instant::now() + self.cfg.search_timeout,
            },
        );
        Some(id)
    }

    /// Close a pending search towards its origin.
    pub fn finish_search(&mut self, id: u32) {
        let Some(s) = self.searches.remove(&id) else {
            return;
        };
        match s.origin {
            SearchOrigin::Local(u) => self.send_empty(u, ty::SEARCH_END),
            SearchOrigin::Link { link, id } => {
                self.link_send(link, LinkMsg::SearchEnd(id).encode());
            }
        }
    }

    fn on_link_search(&mut self, l: LinkId, f: &Frame) {
        let Ok(LinkMsg::Search {
            origin,
            id,
            request,
        }) = LinkMsg::decode(f.ty, &f.payload)
        else {
            return;
        };
        let searcher = self.find(&origin).filter(|i| self.users[i].via == Some(l));
        let port = searcher.map_or(0, |i| self.users[&i].port);
        let limit = self.result_limit(&request);
        let hits = self
            .local_search(&request, searcher, port, limit)
            .unwrap_or_default();
        let mut rows = Vec::new();
        for h in &hits {
            let Some(u) = self.users.get(&h.key.user) else {
                continue;
            };
            let Some(r) = u.files.get(h.key.id) else {
                continue;
            };
            rows.push(frame(
                ty::LINK_SEARCH_RESULT,
                Out::new()
                    .word(&id)
                    .word(u.nick.as_bytes())
                    .quoted(&r.path)
                    .word(&md5_or_zeros(&r.md5))
                    .num(r.size)
                    .num(r.bitrate)
                    .num(r.freq)
                    .num(r.duration),
            ));
        }
        let n = rows.len();
        for r in rows {
            self.link_send(l, r);
        }
        let remaining = limit.saturating_sub(n);
        if !request.local_only && remaining > 0 && self.links.len() > 1 {
            let started = self.start_link_search(
                SearchOrigin::Link {
                    link: l,
                    id: id.clone(),
                },
                &lossy(&origin),
                &request,
                remaining,
                Some(l),
            );
            if started.is_some() {
                return;
            }
        }
        self.link_send(l, LinkMsg::SearchEnd(id).encode());
    }

    fn on_link_search_result(&mut self, l: LinkId, p: &[u8]) {
        let Some(sid) = Args::new(p).word().and_then(parse_search_id) else {
            return;
        };
        let Some(s) = self.searches.get_mut(&sid) else {
            return;
        };
        if !s.waiting.contains(&l) || s.remaining == 0 {
            return;
        }
        s.remaining -= 1;
        let (origin, remaining) = (s.origin.clone(), s.remaining);
        let mut a = Args::new(p);
        let _ = a.word();
        let Some(nick) = a.word().map(<[u8]>::to_vec) else {
            return;
        };
        let rest = a
            .remaining()
            .strip_prefix(b" ")
            .unwrap_or(a.remaining())
            .to_vec();
        match origin {
            SearchOrigin::Local(uid) => {
                let Some(owner) = self.find(&nick).and_then(|i| self.users.get(&i)) else {
                    return;
                };
                let (ip, speed, onick) = (owner.ip_num(), owner.speed, owner.nick.clone());
                // `<path> <md5> <size> <bitrate> <freq> <duration>` + nick ip speed
                let f = frame(
                    ty::SEARCH_RESULT,
                    Out::new()
                        .raw(&rest)
                        .word(onick.as_bytes())
                        .num(ip)
                        .num(speed),
                );
                self.send(uid, f);
            }
            SearchOrigin::Link { link, id } => {
                let f = frame(
                    ty::LINK_SEARCH_RESULT,
                    Out::new().word(&id).word(&nick).raw(&rest),
                );
                self.link_send(link, f);
            }
        }
        if remaining == 0 {
            self.finish_search(sid);
        }
    }

    // ---- periodic ----

    /// Link keep-alive, search deadlines and automatic linking.
    pub fn link_tick(&mut self) {
        let now = Instant::now();
        let expired: Vec<u32> = self
            .searches
            .iter()
            .filter(|(_, s)| s.deadline <= now)
            .map(|(i, _)| *i)
            .collect();
        for id in expired {
            self.finish_search(id);
        }
        let interval = self.cfg.link_ping_interval;
        let me = self.cfg.name.clone();
        let mut dead = Vec::new();
        let mut pings = Vec::new();
        for (id, l) in &mut self.links {
            if let Some(sent) = l.ping_sent {
                if now.duration_since(sent) >= interval {
                    dead.push(*id);
                }
            } else if now.duration_since(l.last_rx) >= interval {
                l.ping_sent = Some(now);
                pings.push((*id, l.name.clone()));
            }
        }
        for (id, name) in pings {
            let f = LinkMsg::Ping {
                sender: Text::from(me.as_str()),
                server: Text::from(name.as_str()),
            }
            .encode();
            self.link_send(id, f);
        }
        for id in dead {
            self.drop_link(id, "ping timeout");
        }
        if self.shutting_down {
            return;
        }
        let peers: Vec<PeerConfig> = self
            .cfg
            .peers
            .iter()
            .filter(|p| p.auto_link)
            .cloned()
            .collect();
        for p in peers {
            if self.link_dup_check(&p.name).is_err() {
                continue;
            }
            let due = self.dial_state.get(&p.name).is_none_or(|t| *t <= now);
            if due {
                self.dial_state
                    .insert(p.name.clone(), now + self.cfg.link_retry);
                let _ = self.dial.send(super::core::DialRequest { peer: p });
            }
        }
    }
}
