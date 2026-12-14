//! Hotlist, ignore list, private messages, pings and whois (07 §2.7, §6).

use super::UserId;
use super::actor::Actor;
use super::core::{Core, clip, frame, lossy, mode, notice, unix_now};
use crate::proto::{Args, Level, NapText, Out, ty};

const SERVICES: [&str; 3] = ["NickServ", "ChanServ", "OperServ"];

impl Core {
    // ---- hotlist ----

    /// `207`/`208`.
    pub fn on_hotlist_add(&mut self, id: UserId, p: &[u8]) {
        let Some(nick) = Args::new(p).word().map(<[u8]>::to_vec) else {
            return;
        };
        let nick_s = lossy(&nick);
        let key = nick_s.to_ascii_lowercase();
        let Some(u) = self.users.get(&id) else { return };
        if u.hotlist.contains(&key) {
            return;
        }
        let known = self.valid_nick(&nick).is_some()
            && (self.find(&nick).is_some() || self.store.get(&nick_s).is_some());
        if u.hotlist.len() >= self.cfg.max_hotlist || !known {
            self.send(id, frame(ty::HOTLIST_ERROR, Out::new().word(&nick)));
            return;
        }
        let online = self
            .find(&nick)
            .and_then(|t| self.users.get(&t))
            .map(|t| (t.nick.clone(), t.speed));
        if let Some(u) = self.users.get_mut(&id) {
            u.hotlist.push(key.clone());
        }
        self.watchers.entry(key).or_default().insert(id);
        self.send(id, frame(ty::HOTLIST_ACK, Out::new().word(&nick)));
        if let Some((n, s)) = online {
            self.send(
                id,
                frame(ty::USER_ONLINE, Out::new().word(n.as_bytes()).num(s)),
            );
        }
    }

    /// `303`.
    pub fn on_hotlist_remove(&mut self, id: UserId, p: &[u8]) {
        let Some(nick) = Args::new(p).word().map(lossy) else {
            return;
        };
        let key = nick.to_ascii_lowercase();
        if let Some(u) = self.users.get_mut(&id) {
            u.hotlist.retain(|h| *h != key);
        }
        if let Some(set) = self.watchers.get_mut(&key) {
            set.remove(&id);
            if set.is_empty() {
                self.watchers.remove(&key);
            }
        }
    }

    // ---- ignore ----

    pub fn on_ignore(&mut self, id: UserId, ty: u16, p: &[u8]) {
        let nick = Args::new(p).word().map(<[u8]>::to_vec);
        let Some(u) = self.users.get_mut(&id) else {
            return;
        };
        match ty {
            ty::IGNORE_LIST => {
                let list = u.ignores.clone();
                for n in &list {
                    self.send(id, frame(ty::IGNORE_ENTRY, Out::new().word(n.as_bytes())));
                }
                self.send(id, frame(ty::IGNORE_LIST, Out::new().num(list.len())));
            }
            ty::IGNORE_CLEAR => {
                let n = u.ignores.len();
                u.ignores.clear();
                self.send(id, frame(ty::IGNORE_CLEAR, Out::new().num(n)));
            }
            ty::IGNORE_ADD => {
                let Some(nick) = nick else { return };
                let s = lossy(&nick);
                if u.ignores(&s) {
                    self.send(id, frame(ty::ALREADY_IGNORED, Out::new().word(&nick)));
                } else if u.ignores.len() >= self.cfg.max_ignore {
                    self.send_notice(id, "ignore list is full");
                } else {
                    u.ignores.push(s);
                    self.send(id, frame(ty::IGNORE_ADD, Out::new().word(&nick)));
                }
            }
            _ => {
                let Some(nick) = nick else { return };
                let s = lossy(&nick);
                if u.ignores(&s) {
                    u.ignores.retain(|i| !i.eq_ignore_ascii_case(&s));
                    self.send(id, frame(ty::IGNORE_REMOVE, Out::new().word(&nick)));
                } else {
                    self.send(id, frame(ty::NOT_IGNORED, Out::new().word(&nick)));
                }
            }
        }
    }

    // ---- private messages ----

    /// `205`.
    pub fn on_private(&mut self, a: &Actor, p: &[u8]) {
        let mut args = Args::new(p);
        let Some(nick) = args.word().map(<[u8]>::to_vec) else {
            return;
        };
        let text = args.rest().to_vec();
        let nick_s = lossy(&nick);
        if a.local
            && let Some(svc) = SERVICES.iter().find(|s| s.eq_ignore_ascii_case(&nick_s))
        {
            self.service_reply(a, svc, &lossy(&text));
            return;
        }
        let Some(target) = self.find(&nick) else {
            self.reply_notice(a, "User is not currently online.");
            return;
        };
        let want_queue = text.as_slice() == b"//WantQueue";
        if want_queue && a.local {
            if self.cfg.block_winmx {
                if let Some(id) = a.id {
                    self.set_user_level(id, Level::Leech);
                }
                return;
            }
            if self.cfg.break_mx_queue {
                return;
            }
        }
        let tnick = self.nick_of(target);
        if self.users[&target].ignores(&a.name) {
            self.reply_notice(a, &format!("{tnick} is ignoring you"));
            return;
        }
        let body = &text[..text.len().min(self.cfg.max_pm_length)];
        if !self.users[&target].is_local() {
            let mut fwd = Out::new().word(tnick.as_bytes());
            fwd = fwd.rest(body);
            self.route(a, ty::PRIVATE_MSG, target, &fwd.finish());
            return;
        }
        self.deliver(target, ty::PRIVATE_MSG, &a.name, body);
        if let Some(id) = a.id.filter(|_| a.local) {
            let (from, msg) = (a.name.clone(), lossy(body));
            self.pm_notice(id, &from, &tnick, &msg);
        }
    }

    fn pm_notice(&mut self, _id: UserId, from: &str, to: &str, text: &str) {
        let line = format!("PM {from} -> {to}: {text}");
        let f = notice(line);
        self.broadcast_local(&f, |u| {
            u.level >= Level::Moderator && u.modes & mode::MSG != 0
        });
    }

    fn service_reply(&mut self, a: &Actor, svc: &str, text: &str) {
        let Some(id) = a.id else { return };
        let cmd = text
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        let lines: Vec<String> = match (svc, cmd.as_str()) {
            ("NickServ", "INFO") => {
                let nick = text.split_whitespace().nth(1).unwrap_or(&a.name).to_owned();
                match self.store.get(&nick) {
                    Some(acc) => vec![
                        format!("Nick: {}", acc.nick),
                        format!("Level: {}", acc.level),
                        format!("Last seen: {}", acc.last_seen),
                    ],
                    None => vec![format!("{nick} is not registered")],
                }
            }
            ("NickServ", _) => vec![
                "NickServ commands: HELP, INFO [nick]".to_owned(),
                "Change your password with /701, your e-mail with /702.".to_owned(),
            ],
            ("ChanServ", _) => vec![
                "ChanServ commands: HELP".to_owned(),
                "Channel operators manage channels with the channel commands of the server."
                    .to_owned(),
            ],
            _ if a.level >= Level::Moderator => vec![
                "OperServ commands: HELP, STATS".to_owned(),
                format!("{} users, {} links", self.users.len(), self.links.len()),
            ],
            _ => vec!["permission denied".to_owned()],
        };
        for l in lines {
            self.deliver(id, ty::PRIVATE_MSG, svc, clip(&l, 180).as_bytes());
        }
    }

    // ---- pings ----

    /// `750`.
    pub fn on_ping_server(&mut self, id: UserId, p: &[u8]) {
        let named = Args::new(p).word().map(lossy);
        match named {
            Some(n)
                if !n.eq_ignore_ascii_case(&self.cfg.name)
                    && !self.servers.contains_key(&n.to_ascii_lowercase()) =>
            {
                self.send_notice(id, format!("server {n} is not linked"));
            }
            Some(n) => self.send(id, frame(ty::PING_SERVER, Out::new().word(n.as_bytes()))),
            None => self.send_empty(id, ty::PING_SERVER),
        }
    }

    /// `751` (ping) and `752` (answer), local or relayed.
    pub fn on_ping_user(&mut self, a: &Actor, ty: u16, p: &[u8]) {
        let mut args = Args::new(p);
        let Some(nick) = args.word().map(<[u8]>::to_vec) else {
            return;
        };
        let text = args.rest().to_vec();
        let Some(target) = self.find(&nick) else {
            if ty == ty::PING_USER {
                self.reply_notice(a, &format!("ping failed, {} is not online", lossy(&nick)));
            }
            return;
        };
        let tnick = self.nick_of(target);
        if self.users[&target].ignores(&a.name) {
            if ty == ty::PING_USER {
                self.reply_notice(a, &format!("{tnick} is ignoring you"));
            }
            return;
        }
        if self.users[&target].is_local() {
            self.deliver(target, ty, &a.name, &text);
        } else {
            self.route(a, ty, target, p);
        }
    }

    /// `600`.
    pub fn on_speed_request(&mut self, id: UserId, p: &[u8]) {
        let Some(nick) = Args::new(p).word().map(<[u8]>::to_vec) else {
            return;
        };
        match self.find(&nick).and_then(|t| self.users.get(&t)) {
            Some(t) => {
                let f = frame(
                    ty::SPEED_REPLY,
                    Out::new().word(t.nick.as_bytes()).num(t.speed),
                );
                self.send(id, f);
            }
            None => self.send_notice(id, format!("user {} is not a known user", lossy(&nick))),
        }
    }

    // ---- whois ----

    /// `603`.
    pub fn on_whois(&mut self, id: UserId, p: &[u8]) {
        let Some(nick) = Args::new(p).word().map(<[u8]>::to_vec) else {
            return;
        };
        let nick_s = lossy(&nick);
        let viewer = self.level_of(id);
        let Some(target) = self.find(&nick) else {
            if let Some(acc) = self
                .store
                .get(&nick_s)
                .filter(|_| self.valid_nick(&nick).is_some())
            {
                let f = frame(
                    ty::WHOIS_OFFLINE,
                    Out::new()
                        .word(acc.nick.as_bytes())
                        .quoted(acc.level.name().as_bytes())
                        .num(acc.last_seen),
                );
                self.send(id, f);
            } else {
                self.send_notice(id, format!("user {nick_s} is not a known user"));
                self.send_notice(id, "User is not currently online.");
            }
            return;
        };
        let t = &self.users[&target];
        let hide = t.cloaked && viewer < Level::Moderator;
        let chans = if hide || t.channels.is_empty() {
            " ".to_owned()
        } else {
            format!(" {} ", t.channels.join(" "))
        };
        let mut status: Vec<&str> = Vec::new();
        if t.friend {
            status.push("Friend");
        }
        if t.muzzled {
            status.push("Muzzled");
        }
        if t.criminal {
            status.push("Criminal");
        }
        if t.cloaked {
            status.push("Cloaked");
        }
        let status = if status.is_empty() {
            "Active".to_owned()
        } else {
            status.join(" ")
        };
        let mut out = Out::new()
            .word(t.nick.as_bytes())
            .quoted(t.level.name().as_bytes())
            .num(unix_now().saturating_sub(t.connect_time))
            .quoted(chans.as_bytes())
            .quoted(status.as_bytes())
            .num(t.shared_count())
            .num(t.downloads)
            .num(t.uploads)
            .num(t.speed)
            .quoted(&t.client);
        if viewer >= Level::Moderator {
            out = out
                .num(t.total_down)
                .num(t.total_up)
                .word(t.ip.to_string().as_bytes())
                .num(t.src_port)
                .num(t.port)
                .word(t.email.as_bytes());
        }
        if viewer >= Level::Admin {
            out = out.word(t.server.as_bytes());
        }
        let (tnick, tvia, tlevel, tmodes) = (t.nick.clone(), t.via, t.level, t.modes);
        self.send(id, frame(ty::WHOIS_REPLY, out));
        if target == id || tlevel < Level::Moderator {
            return;
        }
        let me = self.nick_of(id);
        match tvia {
            None if tmodes & mode::WHOIS != 0 => {
                self.send_notice(target, format!("{me} has requested your info"));
            }
            // the moderator is on another server, which knows its modes (07 §12.5)
            Some(via) => {
                let f = crate::proto::LinkMsg::WhoisNotice {
                    sender: NapText::from(me.as_str()),
                    nick: NapText::from(tnick.as_str()),
                }
                .encode();
                self.link_send(via, f);
            }
            None => {}
        }
    }
}
