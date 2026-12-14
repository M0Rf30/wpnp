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
use super::core::{Core, after, frame, lossy, mode, notice, unix_now};
use super::files::md5_or_zeros;
use super::{LinkId, NapAccount, ServerEvent, UserId};
use crate::proto::{
    Args, LinkMsg, LinkSpeed, Login, NapFrame, NapSecret, NapText, Out, SearchRequest, UserLogin,
    ty,
};

mod incoming;
mod relay;

/// Servers a network may have as far as this one knows; peers announcing more are cut off.
const MAX_SERVERS: usize = 4096;

/// A connected, authenticated peer server.
pub(crate) struct Link {
    pub name: String,
    pub tx: mpsc::Sender<NapFrame>,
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
    Link { link: LinkId, id: NapText },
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

    pub fn link_send(&mut self, l: LinkId, f: NapFrame) {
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
    pub fn link_flood(&mut self, f: &NapFrame, except: Option<LinkId>) {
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
    ) -> Result<(LinkId, mpsc::Receiver<NapFrame>), String> {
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
            name: NapText::from(me.as_str()),
            port: self.listen_port,
            peer: NapText::from(name),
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
    fn link_sync_frames(&self) -> Vec<NapFrame> {
        let me = self.cfg.name.clone();
        let mut v = vec![
            LinkMsg::Time {
                server: NapText::from(me.as_str()),
                unix: unix_now(),
            }
            .encode(),
        ];
        let mut others: Vec<&ServerInfo> = self.servers.values().collect();
        others.sort_by(|a, b| a.name.cmp(&b.name));
        for s in others {
            v.push(
                LinkMsg::Info {
                    name: NapText::from(me.as_str()),
                    port: self.listen_port,
                    peer: NapText::from(s.name.as_str()),
                    peer_port: s.port,
                    hops: s.hops.saturating_add(1),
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
        v.push(NapFrame::empty(ty::LINK_SYNC_END));
        v
    }

    /// The frames that announce one user (and the state attached to it) to a peer.
    pub fn user_sync_frames(&self, id: UserId) -> Vec<NapFrame> {
        let Some(u) = self.users.get(&id) else {
            return Vec::new();
        };
        let mut v = vec![
            LinkMsg::UserLogin(UserLogin {
                login: Login {
                    nick: NapText::from(u.nick.as_str()),
                    password: NapSecret::from(if u.secret.is_empty() {
                        "*"
                    } else {
                        u.secret.as_str()
                    }),
                    port: u.port,
                    client: u.client.clone(),
                    speed: LinkSpeed::from_u32(u32::from(u.speed)).unwrap_or_default(),
                    extra: NapText::default(),
                },
                email: NapText::from("unknown"),
                connect_time: u.connect_time,
                ip: u.ip,
                server: NapText::from(u.server.as_str()),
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
                sender: NapText::from(me.as_str()),
                server: NapText::from(name.as_str()),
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
                    .insert(p.name.clone(), after(now, self.cfg.link_retry));
                let _ = self.dial.try_send(super::core::DialRequest { peer: p });
            }
        }
    }
}
