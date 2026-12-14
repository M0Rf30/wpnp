//! Messages received from a peer.

use zeroize::Zeroizing;

use super::{
    Args, Bytes, Core, Instant, LinkId, LinkMsg, NapAccount, NapFrame, NapSecret, NapText,
    Ordering, Out, ServerInfo, UserId, frame, lossy, mode, notice, parse_search_id, ty,
};

/// Would adopting a record with `hash` and `level` over `mine` hand out or change staff
/// access: a new or raised account at `Moderator` or above, or a new password or level for
/// one that already has it? See [`ServerConfig::link_adopt_staff`](crate::server::ServerConfig).
fn staff_changes(mine: Option<&NapAccount>, hash: &str, level: crate::proto::Level) -> bool {
    use crate::proto::Level;
    let raised = level >= Level::Moderator && mine.is_none_or(|m| m.level < level);
    let altered = mine
        .is_some_and(|m| m.level >= Level::Moderator && (m.level != level || m.pass_hash != hash));
    raised || altered
}

impl Core {
    // ---- incoming ----

    /// A frame from an authenticated peer.
    pub fn link_frame(&mut self, l: LinkId, f: NapFrame) {
        let Some(link) = self.links.get_mut(&l) else {
            return;
        };
        link.last_rx = Instant::now();
        link.ping_sent = None;
        self.metrics.frames_in.fetch_add(1, Ordering::Relaxed);
        match f.ty {
            ty::LINK_SYNC_END => self.link_send(l, NapFrame::empty(ty::LINK_SYNC_ACK)),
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
            ty::LINK_TIME => self.on_link_time(l, &f),
            ty::LINK_REGISTRATION => self.on_link_registration(l, &f),
            ty::LINK_WHOIS_NOTICE => self.on_link_whois_notice(l, &f),
            ty::LINK_HELLO | ty::LINK_DIGEST => {}
            _ => self.on_link_relay(l, f),
        }
    }

    /// `10023 :<server> <unix>`: compare the peer's clock with ours (07 §12.4). A skew past
    /// `warn_time_delta` is reported to moderators, past `max_time_delta` the link is dropped.
    pub(super) fn on_link_time(&mut self, l: LinkId, f: &NapFrame) {
        let Ok(LinkMsg::Time { unix, .. }) = LinkMsg::decode(f.ty, &f.payload) else {
            return;
        };
        let Some(name) = self.links.get(&l).map(|k| k.name.clone()) else {
            return;
        };
        let delta = crate::server::core::unix_now().abs_diff(unix);
        let max = self.cfg.max_time_delta.as_secs();
        let warn = self.cfg.warn_time_delta.as_secs();
        if max != 0 && delta > max {
            self.mod_notice(
                mode::SERVER,
                &format!("the clock of {name} is {delta} seconds off: link refused"),
                false,
            );
            self.link_send(
                l,
                NapFrame::new(
                    ty::ERROR,
                    Bytes::from_static(b"link refused: the clocks of the servers differ too much"),
                ),
            );
            self.drop_link(l, "clock skew");
        } else if warn != 0 && delta > warn {
            self.mod_notice(
                mode::SERVER,
                &format!("the clock of {name} is {delta} seconds off"),
                false,
            );
        }
    }

    /// `10014 :<server> <nick> <hash> <email> <Level> <created> 0`: an account record of a peer
    /// (07 §12.8). The older record wins: when ours is older we keep it and announce it back;
    /// on a tie or when the peer's is older we adopt it and flood it to our other peers. Only hashes in our own format are adopted: another
    /// server's hash cannot be verified here and would lock the nick out.
    pub(super) fn on_link_registration(&mut self, l: LinkId, f: &NapFrame) {
        let Ok(LinkMsg::Registration {
            nick,
            password,
            email,
            level,
            created,
            ..
        }) = LinkMsg::decode(f.ty, &f.payload)
        else {
            return;
        };
        let Some(nick) = self.valid_nick(&nick) else {
            return;
        };
        let hash = password.to_string_lossy().into_owned();
        let email = email.to_string_lossy().into_owned();
        let mine = self.store.get(&nick);
        if let Some(mine) = &mine
            && mine.created < created
        {
            self.link_send(l, self.registration_frame(mine));
            return;
        }
        if !crate::server::store::is_native_hash(&hash) {
            return;
        }
        if !self.cfg.link_adopt_staff && staff_changes(mine.as_ref(), &hash, level) {
            return;
        }
        let email = if email == "unknown" {
            None
        } else {
            Some(email)
        };
        let exists = mine.is_some();
        let mut account = mine.unwrap_or_else(|| NapAccount::new(nick.as_str(), String::new()));
        if exists
            && account.pass_hash == hash
            && account.level == level
            && account.created == created
        {
            return;
        }
        account.pass_hash = hash;
        account.level = level;
        account.created = created;
        if let Some(e) = email {
            account.email = e;
        }
        let stored = if exists {
            self.store.update(account.clone())
        } else {
            self.store.insert(account.clone()).is_ok()
        };
        if !stored {
            return;
        }
        // adopted: the other peers compare their records with it too (07 §12.8)
        self.link_flood(f, Some(l));
        if let Some(id) = self
            .find_str(&account.nick)
            .filter(|i| self.users[i].is_local())
        {
            self.apply_level(id, account.level);
        }
    }

    /// The `10014` frame that announces `acct` to a peer.
    pub(super) fn registration_frame(&self, acct: &NapAccount) -> NapFrame {
        LinkMsg::Registration {
            server: NapText::from(self.cfg.name.as_str()),
            nick: NapText::from(acct.nick.as_str()),
            password: NapSecret::from(acct.pass_hash.as_str()),
            email: NapText::from(acct.email.as_str()),
            level: acct.level,
            created: acct.created,
        }
        .encode()
    }

    /// `10024 :<sender> <nick>`: a user was looked up; the one it concerns (a moderator with
    /// the `WHOIS` mode) is told, a user of another server gets the notice passed on.
    pub(super) fn on_link_whois_notice(&mut self, l: LinkId, f: &NapFrame) {
        let Ok(LinkMsg::WhoisNotice { sender, nick }) = LinkMsg::decode(f.ty, &f.payload) else {
            return;
        };
        let Some(target) = self.find(&nick) else {
            return;
        };
        let (via, level, modes, tnick) = {
            let u = &self.users[&target];
            (u.via, u.level, u.modes, u.nick.clone())
        };
        if let Some(via) = via {
            if via != l {
                self.link_send(via, f.clone());
            }
            return;
        }
        let who = sender.to_string_lossy().into_owned();
        if level >= crate::proto::Level::Moderator
            && modes & mode::WHOIS != 0
            && !who.eq_ignore_ascii_case(&tnick)
        {
            self.send_notice(target, format!("{who} has requested your info"));
        }
    }

    pub(super) fn on_link_info(&mut self, l: LinkId, f: &NapFrame) {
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
        if self.servers.len() >= super::MAX_SERVERS {
            self.drop_link(l, "too many servers");
            return;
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
            name: NapText::from(self.cfg.name.as_str()),
            port: self.listen_port,
            peer: NapText::from(name.as_str()),
            peer_port,
            hops: hops.saturating_add(1),
        }
        .encode();
        self.link_flood(&out, Some(l));
    }

    pub(super) fn on_link_server_quit(&mut self, l: LinkId, p: &[u8]) {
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
    pub(super) fn on_link_encap(&mut self, l: LinkId, f: &NapFrame) {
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

    pub(super) fn on_link_mod_notice(&mut self, l: LinkId, f: &NapFrame) {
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

    pub(super) fn on_link_ping(&mut self, l: LinkId, p: &[u8]) {
        // `750 :<sender> <server>`
        let Ok(LinkMsg::Ping { sender, server }) = LinkMsg::decode(ty::PING_SERVER, p) else {
            return;
        };
        if server.eq_ignore_ascii_case(self.cfg.name.as_bytes()) {
            let me = self.cfg.name.clone();
            let f = LinkMsg::Pong {
                server: NapText::from(me.as_str()),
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
            self.link_send(
                via,
                NapFrame::new(ty::PING_SERVER, Bytes::copy_from_slice(p)),
            );
        }
    }

    pub(super) fn on_link_pong(&mut self, l: LinkId, p: &[u8]) {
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
            self.link_send(via, NapFrame::new(ty::LINK_PONG, Bytes::copy_from_slice(p)));
        }
    }

    pub(super) fn on_link_shares(&mut self, l: LinkId, f: &NapFrame) {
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

    /// For a link `LOGIN` of a registered nick: the password it carries and the account hash to
    /// check it against, so the (slow) check can run without the state lock.
    pub fn link_login_check(&self, f: &NapFrame) -> Option<(Zeroizing<Vec<u8>>, String)> {
        if f.ty != ty::LOGIN {
            return None;
        }
        let Ok(LinkMsg::UserLogin(ul)) = LinkMsg::decode(f.ty, &f.payload) else {
            return None;
        };
        let nick = self.valid_nick(&ul.login.nick)?;
        let acct = self.store.get(&nick)?;
        Some((Zeroizing::new(ul.login.password.to_vec()), acct.pass_hash))
    }

    /// The password of a `701 :<nick> <password>` flooded by a peer, when this server holds an
    /// account for the nick and so has to hash it before the state lock is taken.
    pub fn link_password_to_hash(&self, f: &NapFrame) -> Option<Zeroizing<Vec<u8>>> {
        if f.ty != ty::CHANGE_PASSWORD {
            return None;
        }
        let body = f.payload.strip_prefix(b":")?;
        let end = body.iter().position(|&b| b == b' ')?;
        let nick = crate::server::core::lossy(&body[..end]);
        let id = self.find_str(&nick)?;
        let user = self.users.get(&id)?;
        if user.is_local() || self.store.get(&user.nick).is_none() {
            return None;
        }
        Some(Zeroizing::new(body[end + 1..].to_vec()))
    }

    /// An extended login from a peer: a user of another server.
    pub(super) fn on_link_login(&mut self, l: LinkId, f: &NapFrame) {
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
                if self.servers.len() >= super::MAX_SERVERS {
                    self.drop_link(l, "too many servers");
                    return;
                }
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
        // The password was checked before the lock was taken (see `link_login_check`). A wrong
        // one gets the user killed and our record sent back (07 §12.8). A check that did not
        // happen (it panicked, or the account changed since) says nothing about the password:
        // the frame is ignored, which neither kills a legitimate user nor reveals the hash.
        let verdict = self.link_verdict.take();
        if let Some(acct) = self.store.get(&nick) {
            match verdict {
                Some((hash, true)) if hash == acct.pass_hash => {}
                Some((hash, false)) if hash == acct.pass_hash => {
                    let me = self.cfg.name.clone();
                    let kill = Out::new()
                        .word(format!(":{me}").as_bytes())
                        .word(nick.as_bytes())
                        .quoted(b"Invalid Password");
                    self.link_send(l, frame(ty::KILL, kill));
                    let reg = self.registration_frame(&acct);
                    self.link_send(l, reg);
                    return;
                }
                _ => return,
            }
        }
        // remote users count towards `max_users`: a peer must not fill the table and lock our
        // own users out, so a login past the limit is refused like a collision loser
        if self.users.len() >= self.cfg.max_users && self.find(nick.as_bytes()).is_none() {
            self.link_send(
                l,
                frame(
                    ty::KILL,
                    Out::new()
                        .word(format!(":{}", self.cfg.name).as_bytes())
                        .word(nick.as_bytes())
                        .quoted(b"server is full"),
                ),
            );
            return;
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
        let user = crate::server::core::User {
            nick: nick.clone(),
            secret: if self.keeps_secrets() {
                crate::server::core::Secret::new(&ul.login.password)
            } else {
                crate::server::core::Secret::default()
            },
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
            files: crate::server::index::UserFiles::default(),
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
    pub(super) fn collision_lose_existing(&mut self, old: UserId, old_local: bool, from: LinkId) {
        let nick = self.users[&old].nick.clone();
        if old_local {
            let q = frame(ty::LINK_USER_QUIT, Out::new().word(nick.as_bytes()));
            self.link_flood(&q, Some(from));
            self.send_notice(
                old,
                "Nick collision: another user with your nick connected earlier",
            );
            self.send(old, NapFrame::new(ty::DISCONNECT, Bytes::from_static(b"0")));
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
    pub(super) fn collision_reject_new(&mut self, from: LinkId, nick: &str) {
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
}
