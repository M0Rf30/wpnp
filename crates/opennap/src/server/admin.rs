//! Moderator and administrator commands (07 §8, §11.3).
//!
//! Each handler runs for a local user and, unchanged, for the same command relayed from a link:
//! the originating server checked permissions, every server applies the effect to the users it
//! knows, and the command is passed on with split horizon.

use std::collections::BTreeMap;

use super::actor::Actor;
use super::bans::{Ban, ip_match, is_ip_pattern, target_matches};
use super::core::{Core, clip, frame, lossy, mode, unix_now};
use super::store::{Account, hash_password};
use super::{LinkId, ServerEvent, UserId};
use crate::proto::{Args, Frame, Level, Out, ty};

/// Cut a reason to the configured length.
fn reason_of(c: &Core, b: &[u8]) -> String {
    clip(&lossy(b), c.cfg.max_reason).to_owned()
}

impl Core {
    /// `true` when `a` may act at `min`; otherwise tells the actor.
    fn require(&mut self, a: &Actor, min: Level) -> bool {
        if a.level >= min {
            return true;
        }
        self.reply_notice(a, "permission denied");
        false
    }

    fn outranks(a: &Actor, target: Level) -> bool {
        a.level == Level::Elite || a.level > target
    }

    /// Change a user's level and tell the user; no relaying.
    pub fn apply_level(&mut self, id: UserId, level: Level) {
        let Some(u) = self.users.get_mut(&id) else {
            return;
        };
        u.level = level;
        let local = u.is_local();
        if level < Level::Moderator {
            u.modes = 0;
            u.cloaked = false;
        } else if u.modes == 0 {
            u.modes = mode::DEFAULT;
        }
        if level == Level::Leech && local {
            let n = self.index.clear_user(id, &mut u.files);
            if n > 0 {
                self.dirty_shares.insert(id);
            }
        }
        if local {
            let text = format!(
                "Server {} set your user level to {} ({}).",
                self.cfg.name,
                level,
                level.as_u8()
            );
            self.send_notice(id, text);
            self.save_account(id);
        }
    }

    /// A level change decided by this server itself (e.g. `block_winmx`).
    pub fn set_user_level(&mut self, id: UserId, level: Level) {
        let nick = self.nick_of(id);
        self.apply_level(id, level);
        let me = self.cfg.name.clone();
        self.relay(
            ty::SET_LEVEL,
            &me,
            format!("{nick} {level}").as_bytes(),
            None,
        );
    }

    /// `606 <nick> <Level>`.
    pub fn on_set_level(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Admin) {
            return;
        }
        let mut args = Args::new(p);
        let (Some(nick), Some(lv)) = (args.word().map(<[u8]>::to_vec), args.word()) else {
            self.reply_notice(a, "parameters are unparsable");
            return;
        };
        let level = Level::from_name(lv).or_else(|| {
            crate::proto::parse_u64(lv)
                .and_then(|n| u8::try_from(n).ok())
                .and_then(Level::from_u8)
        });
        let Some(level) = level else {
            self.reply_notice(a, &format!("{} is not a valid level", lossy(lv)));
            return;
        };
        if a.local && level > a.level && a.level != Level::Elite {
            self.reply_notice(a, "permission denied");
            return;
        }
        let nick_s = lossy(&nick);
        let online = self.find(&nick);
        let known_level = online
            .map(|t| self.level_of(t))
            .or_else(|| self.store.get(&nick_s).map(|acc| acc.level));
        match known_level {
            Some(cur) if a.local && !Self::outranks(a, cur) => {
                self.reply_notice(a, "permission denied");
                return;
            }
            None if a.local => {
                self.reply_notice(a, &format!("user {nick_s} is not a known user"));
                return;
            }
            _ => {}
        }
        if let Some(t) = online {
            self.apply_level(t, level);
        }
        if online.is_none()
            && a.local
            && let Some(mut acc) = self.store.get(&nick_s)
        {
            acc.level = level;
            self.store.update(acc);
        }
        if a.id.is_some() {
            self.mod_notice(
                mode::LEVEL,
                &format!("{} set the level of {nick_s} to {level}", a.name),
                false,
            );
        }
        self.relay(ty::SET_LEVEL, &a.name, p, src);
    }

    /// `610 <nick> ["<reason>"] [<connect-time>]`.
    pub fn on_kill(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Moderator) {
            return;
        }
        let mut args = Args::new(p);
        let Some(nick) = args.word().map(<[u8]>::to_vec) else {
            self.reply_notice(a, "parameters are unparsable");
            return;
        };
        let reason = reason_of(self, args.field_or_rest());
        let Some(t) = self.find(&nick) else {
            self.reply_notice(a, &format!("{} is not online", lossy(&nick)));
            return;
        };
        let (tlevel, tlocal, _, tnick) = {
            let u = &self.users[&t];
            (u.level, u.is_local(), u.connect_time, u.nick.clone())
        };
        if a.local && !Self::outranks(a, tlevel) {
            self.reply_notice(a, "permission denied");
            return;
        }
        if tlocal {
            let text = if reason.is_empty() {
                format!("You were killed by {}", a.name)
            } else {
                format!("You were killed by {}: {reason}", a.name)
            };
            self.kill_user(t, &text);
        }
        self.mod_notice(
            mode::KILL,
            &format!("{} killed {tnick}: {reason}", a.name),
            false,
        );
        self.event(ServerEvent::Kill {
            nick: tnick,
            by: a.name.clone(),
        });
        self.relay(ty::KILL, &a.name, p, src);
    }

    /// `611 <nick> ["<reason>"]`.
    pub fn on_nuke(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Admin) {
            return;
        }
        let mut args = Args::new(p);
        let Some(nick) = args.word().map(lossy) else {
            return;
        };
        let reason = reason_of(self, args.field_or_rest());
        let online = self.find_str(&nick);
        let acct = self.store.get(&nick);
        let cur = online
            .map(|t| self.level_of(t))
            .or(acct.as_ref().map(|x| x.level));
        if let Some(cur) = cur {
            if a.local && !Self::outranks(a, cur) {
                self.reply_notice(a, "permission denied");
                return;
            }
        } else if a.local {
            self.reply_notice(a, &format!("user {nick} is not a known user"));
            return;
        }
        if acct.is_some() {
            self.store.remove(&nick);
        }
        self.nuked.insert(nick.to_ascii_lowercase());
        if let Some(t) = online
            && self.users[&t].is_local()
        {
            self.kill_user(t, &format!("You were nuked by {}: {reason}", a.name));
        }
        self.mod_notice(mode::BAN, &format!("{} nuked {nick}", a.name), false);
        self.relay(ty::NUKE, &a.name, p, src);
    }

    /// `624 <nick>`.
    pub fn on_unnuke(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Admin) {
            return;
        }
        let Some(nick) = Args::new(p).word().map(lossy) else {
            return;
        };
        if !self.nuked.remove(&nick.to_ascii_lowercase()) && a.local {
            self.reply_notice(a, &format!("{nick} is not nuked"));
            return;
        }
        self.mod_notice(mode::BAN, &format!("{} un-nuked {nick}", a.name), false);
        self.relay(ty::UNNUKE, &a.name, p, src);
    }

    /// Kick every local user matched by `target` that `a` outranks.
    fn enforce_ban(&mut self, a: &Actor, target: &str, reason: &str) {
        let victims: Vec<UserId> = self
            .local_users()
            .filter(|(_, u)| {
                let ip = u
                    .conn
                    .as_ref()
                    .map_or_else(|| u.ip.to_string(), |c| c.peer.to_canonical().to_string());
                Self::outranks(a, u.level) && target_matches(target, &u.nick, &ip)
            })
            .map(|(i, _)| i)
            .collect();
        for v in victims {
            let text = if reason.is_empty() {
                "You are banned from this server".to_owned()
            } else {
                format!("You are banned from this server: {reason}")
            };
            self.kill_user(v, &text);
        }
    }

    /// `612 <nick|ip|nick!ip> ["<reason>" [<seconds>]]`.
    pub fn on_ban(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Moderator) {
            return;
        }
        let mut args = Args::new(p);
        let Some(target) = args.word().map(lossy) else {
            self.reply_notice(a, "parameters are unparsable");
            return;
        };
        let target = super::bans::normalise_target(&target);
        let reason = reason_of(self, args.field_or_rest());
        let timeout = Args::new(args.remaining()).number().unwrap_or(0);
        self.bans.add(Ban {
            target: target.clone(),
            setter: a.name.clone(),
            reason: reason.clone(),
            time: unix_now(),
            timeout,
        });
        self.enforce_ban(a, &target, &reason);
        self.mod_notice(
            mode::BAN,
            &format!("{} banned {target}: {reason}", a.name),
            false,
        );
        let (target_b, reason_b) = (target.clone(), reason.clone());
        self.event(ServerEvent::Ban {
            target,
            by: a.name.clone(),
        });
        let q = Out::new()
            .word(target_b.as_bytes())
            .quoted(reason_b.as_bytes())
            .num(timeout)
            .num(unix_now())
            .finish();
        self.relay(ty::BAN, &a.name, &q, src);
    }

    /// `614 <nick|ip>`.
    pub fn on_unban(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Moderator) {
            return;
        }
        let Some(target) = Args::new(p).word().map(lossy) else {
            return;
        };
        let target = super::bans::normalise_target(&target);
        if !self.bans.remove(&target) && a.local {
            self.reply_notice(a, &format!("{target} is not banned"));
            return;
        }
        self.mod_notice(mode::BAN, &format!("{} unbanned {target}", a.name), false);
        self.event(ServerEvent::Unban { target });
        self.relay(ty::UNBAN, &a.name, p, src);
    }

    /// `615`.
    pub fn on_ban_list(&mut self, id: UserId) {
        if !self.is_mod(id) {
            self.send_notice(id, "permission denied");
            return;
        }
        let now = unix_now();
        self.bans.expire(now);
        let mut rows = Vec::new();
        for b in &self.bans.ips {
            rows.push(frame(
                ty::BAN_ENTRY,
                Out::new()
                    .word(b.target.as_bytes())
                    .word(b.setter.as_bytes())
                    .quoted(b.reason.as_bytes())
                    .num(b.time)
                    .num(b.timeout),
            ));
        }
        for b in &self.bans.nicks {
            rows.push(frame(
                ty::BAN_NICK_ENTRY,
                Out::new().word(
                    if b.target.contains('!') {
                        b.target.clone()
                    } else {
                        format!("{}!*", b.target)
                    }
                    .as_bytes(),
                ),
            ));
        }
        for r in rows {
            self.send(id, r);
        }
        self.send_empty(id, ty::BAN_LIST);
    }

    /// `613 <nick> <port> ["<reason>"]`.
    pub fn on_force_port(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Moderator) {
            return;
        }
        let mut args = Args::new(p);
        let (Some(nick), Some(port)) = (
            args.word().map(<[u8]>::to_vec),
            args.number().and_then(|n| u16::try_from(n).ok()),
        ) else {
            self.reply_notice(a, "parameters are unparsable");
            return;
        };
        let Some(t) = self.find(&nick) else {
            self.reply_notice(a, &format!("{} is not online", lossy(&nick)));
            return;
        };
        if a.local && !Self::outranks(a, self.level_of(t)) {
            self.reply_notice(a, "permission denied");
            return;
        }
        let tnick = self.nick_of(t);
        if let Some(u) = self.users.get_mut(&t) {
            u.port = port;
        }
        if self.users[&t].is_local() {
            self.send(t, frame(ty::FORCE_PORT, Out::new().num(port)));
        }
        self.mod_notice(
            mode::PORT,
            &format!("{} set the port of {tnick} to {port}", a.name),
            false,
        );
        self.relay(ty::FORCE_PORT, &a.name, p, src);
    }

    /// `625 <nick> <speed>`.
    pub fn on_set_speed(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Moderator) {
            return;
        }
        let mut args = Args::new(p);
        let (Some(nick), Some(speed)) = (
            args.word().map(<[u8]>::to_vec),
            args.number().filter(|n| *n <= 10),
        ) else {
            self.reply_notice(a, "invalid speed");
            return;
        };
        let Some(t) = self.find(&nick) else {
            self.reply_notice(a, &format!("{} is not online", lossy(&nick)));
            return;
        };
        if a.local && a.id != Some(t) && !Self::outranks(a, self.level_of(t)) {
            self.reply_notice(a, "permission denied");
            return;
        }
        if let Some(u) = self.users.get_mut(&t) {
            u.speed = speed as u8;
        }
        self.relay(ty::SET_USER_SPEED, &a.name, p, src);
    }

    /// `622`/`623 <nick> ["<reason>"]`.
    pub fn on_muzzle(&mut self, a: &Actor, ty: u16, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Moderator) {
            return;
        }
        let mut args = Args::new(p);
        let Some(nick) = args.word().map(<[u8]>::to_vec) else {
            return;
        };
        let reason = reason_of(self, args.field_or_rest());
        let on = ty == ty::MUZZLE;
        let Some(t) = self.find(&nick) else {
            self.reply_notice(a, &format!("{} is not online", lossy(&nick)));
            return;
        };
        if a.local && !Self::outranks(a, self.level_of(t)) {
            self.reply_notice(a, "permission denied");
            return;
        }
        let tnick = self.nick_of(t);
        if let Some(u) = self.users.get_mut(&t) {
            u.muzzled = on;
        }
        if self.users[&t].is_local() {
            let text = match (on, reason.is_empty()) {
                (true, true) => format!("You have been muzzled by {}", a.name),
                (true, false) => format!("You have been muzzled by {}: {reason}", a.name),
                (false, _) => format!("You have been unmuzzled by {}", a.name),
            };
            self.send_notice(t, text);
            self.save_account(t);
        }
        let verb = if on { "muzzled" } else { "unmuzzled" };
        if a.id.is_some() {
            self.mod_notice(mode::MUZZLE, &format!("{} {verb} {tnick}", a.name), false);
        }
        self.relay(ty, &a.name, p, src);
    }

    /// `627`: message to moderators.
    pub fn on_mod_message(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Moderator) {
            return;
        }
        let f = frame(ty::MOD_MESSAGE, Out::new().word(a.name.as_bytes()).rest(p));
        self.broadcast_local(&f, |u| u.level >= Level::Moderator);
        self.relay(ty::MOD_MESSAGE, &a.name, p, src);
    }

    /// `628`: announcement to everyone.
    pub fn on_global_message(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Admin) {
            return;
        }
        let f = frame(
            ty::GLOBAL_MESSAGE,
            Out::new().word(a.name.as_bytes()).rest(p),
        );
        self.broadcast_local(&f, |_| true);
        self.relay(ty::GLOBAL_MESSAGE, &a.name, p, src);
    }

    /// `652 [0|1]`.
    pub fn on_cloak(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Moderator) {
            return;
        }
        let Some(id) = a.id else { return };
        let Some(u) = self.users.get_mut(&id) else {
            return;
        };
        let want = match Args::new(p).word() {
            Some(b"0") => false,
            Some(_) => true,
            None => !u.cloaked,
        };
        u.cloaked = want;
        if a.local {
            let text = if want {
                "You are now cloaked"
            } else {
                "You are no longer cloaked"
            };
            self.send_notice(id, text);
            self.save_account(id);
        }
        let rest = if want { "1" } else { "0" };
        self.mod_notice(
            mode::CLOAK,
            &format!("{} is {}cloaked", a.name, if want { "" } else { "un" }),
            false,
        );
        self.relay(ty::CLOAK, &a.name, rest.as_bytes(), src);
    }

    /// `10050 <nick> <flags>`.
    pub fn on_user_flags(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        let min = self.cfg.level_to_set_flags;
        if !self.require(a, min) {
            return;
        }
        let mut args = Args::new(p);
        let Some(nick) = args.word().map(<[u8]>::to_vec) else {
            return;
        };
        let tokens: Vec<String> = lossy(args.remaining())
            .split([' ', ','])
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .collect();
        let Some(t) = self.find(&nick) else {
            self.reply_notice(a, &format!("{} is not online", lossy(&nick)));
            return;
        };
        if a.local && a.id != Some(t) && !Self::outranks(a, self.level_of(t)) {
            self.reply_notice(a, "permission denied");
            return;
        }
        let Some(u) = self.users.get_mut(&t) else {
            return;
        };
        for tok in &tokens {
            let (on, name) = match tok.strip_prefix('-') {
                Some(n) => (false, n),
                None => (true, tok.strip_prefix('+').unwrap_or(tok)),
            };
            match name.to_ascii_lowercase().as_str() {
                "friend" => u.friend = on,
                "muzzled" => u.muzzled = on,
                "criminal" => u.criminal = on,
                "cloaked" => u.cloaked = on && u.level >= Level::Moderator,
                _ => {}
            }
        }
        if u.is_local() {
            self.save_account(t);
        }
        self.relay(ty::USER_FLAGS, &a.name, p, src);
    }

    /// `753 <nick> <password> ["<reason>"]`: stays on this server (passwords are never relayed).
    pub fn on_set_password(&mut self, id: UserId, p: &[u8]) {
        if self.level_of(id) < Level::Admin {
            self.send_notice(id, "permission denied");
            return;
        }
        let mut args = Args::new(p);
        let (Some(nick), Some(pass)) = (args.word().map(lossy), args.word().map(<[u8]>::to_vec))
        else {
            self.send_notice(id, "parameters are unparsable");
            return;
        };
        match self.store.get(&nick) {
            Some(mut acc) => {
                if acc.level >= self.level_of(id) && self.level_of(id) != Level::Elite {
                    self.send_notice(id, "permission denied");
                    return;
                }
                acc.pass_hash = hash_password(&pass);
                self.store.update(acc);
                self.send_notice(id, format!("password of {nick} changed"));
            }
            None => self.send_notice(id, format!("user {nick} is not a known user")),
        }
    }

    /// `800 <var>`: back to the default.
    pub fn on_config_reset(&mut self, id: UserId, p: &[u8]) {
        if self.level_of(id) < Level::Admin {
            self.send_notice(id, "permission denied");
            return;
        }
        let Some(name) = Args::new(p).word().map(lossy) else {
            self.send_notice(id, "usage: <variable>");
            return;
        };
        let default = crate::server::ServerConfig::default();
        let result = default
            .get_var(&name)
            .ok_or("no such variable")
            .and_then(|v| self.cfg.set_var(&name, &v).map(|()| v));
        match result {
            Ok(v) => self.send_notice(id, format!("{name} reset to {v}")),
            Err(e) => self.send_notice(id, format!("{name}: {e}")),
        }
    }

    /// `801`.
    pub fn on_version(&mut self, id: UserId) {
        let text = format!("{} {}", self.cfg.version, self.cfg.name);
        self.send_notice(id, text);
    }

    /// `810 [<var> [<value>]]`.
    pub fn on_config(&mut self, id: UserId, p: &[u8]) {
        if self.level_of(id) < Level::Admin {
            self.send_notice(id, "permission denied");
            return;
        }
        let mut args = Args::new(p);
        let name = args.word().map(lossy);
        let value = args.field_or_rest().to_vec();
        match name {
            None => {
                for n in crate::server::ServerConfig::variable_names() {
                    let v = self.cfg.get_var(n).unwrap_or_default();
                    self.send_notice(id, format!("{n} = {v}"));
                }
            }
            Some(n) if value.is_empty() => match self.cfg.get_var(&n) {
                Some(v) => self.send_notice(id, format!("{n} = {v}")),
                None => self.send_notice(id, format!("{n}: no such variable")),
            },
            Some(n) => match self.cfg.set_var(&n, &lossy(&value)) {
                Ok(()) => {
                    let v = self.cfg.get_var(&n).unwrap_or_default();
                    self.send_notice(id, format!("{n} = {v}"));
                }
                Err(e) => self.send_notice(id, format!("{n}: {e}")),
            },
        }
    }

    /// `821 <nick> <host> <port>` and `822 <nick> <host>`.
    pub fn on_redirect(&mut self, a: &Actor, ty: u16, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Admin) {
            return;
        }
        let mut args = Args::new(p);
        let (Some(nick), Some(host)) = (
            args.word().map(<[u8]>::to_vec),
            args.word().map(<[u8]>::to_vec),
        ) else {
            self.reply_notice(a, "parameters are unparsable");
            return;
        };
        let port = args.number();
        let Some(t) = self.find(&nick) else {
            self.reply_notice(a, &format!("{} is not online", lossy(&nick)));
            return;
        };
        if self.users[&t].is_local() {
            let mut out = Out::new().word(&host);
            if ty == ty::REDIRECT {
                out = out.num(port.unwrap_or(8888));
            }
            self.send(t, frame(ty, out));
            self.disconnect(t, false);
        }
        self.relay(ty, &a.name, p, src);
    }

    // ---- server control ----

    /// `10100 <server>`: link to a configured peer.
    pub fn on_link_server(&mut self, id: UserId, p: &[u8]) {
        if self.level_of(id) < Level::Admin {
            self.send_notice(id, "permission denied");
            return;
        }
        let Some(name) = Args::new(p).word().map(lossy) else {
            self.send_notice(id, "usage: <server>");
            return;
        };
        let Some(peer) = self
            .cfg
            .peers
            .iter()
            .find(|x| x.name.eq_ignore_ascii_case(&name))
            .cloned()
        else {
            self.send_notice(id, format!("{name} is not a configured peer"));
            return;
        };
        if self
            .links
            .values()
            .any(|l| l.name.eq_ignore_ascii_case(&peer.name))
        {
            self.send_notice(id, format!("already linked to {name}"));
            return;
        }
        let _ = self.dial.send(super::core::DialRequest { peer });
        self.send_notice(id, format!("linking to {name}"));
    }

    /// `10101 <server> ["<reason>"]`.
    pub fn on_unlink_server(&mut self, id: UserId, p: &[u8]) {
        if self.level_of(id) < Level::Admin {
            self.send_notice(id, "permission denied");
            return;
        }
        let Some(name) = Args::new(p).word().map(lossy) else {
            self.send_notice(id, "usage: <server>");
            return;
        };
        let found = self
            .links
            .iter()
            .find(|(_, l)| l.name.eq_ignore_ascii_case(&name))
            .map(|(i, _)| *i);
        match found {
            Some(l) => {
                let me = self.nick_of(id);
                self.drop_link(l, &format!("unlinked by {me}"));
                self.send_notice(id, format!("unlinked {name}"));
            }
            None => self.send_notice(id, format!("{name} is not linked")),
        }
    }

    /// `10110 <server>`: ask a server (maybe this one) to stop.
    pub fn on_kill_server(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Elite) {
            return;
        }
        let Some(name) = Args::new(p).word().map(lossy) else {
            return;
        };
        if name.eq_ignore_ascii_case(&self.cfg.name) {
            self.stop_requested = true;
            return;
        }
        self.relay(ty::KILL_SERVER, &a.name, p, src);
    }

    /// `10111 <server>`: forget a stale server entry.
    pub fn on_remove_server(&mut self, id: UserId, p: &[u8]) {
        if self.level_of(id) < Level::Admin {
            self.send_notice(id, "permission denied");
            return;
        }
        let Some(name) = Args::new(p).word().map(lossy) else {
            return;
        };
        let key = name.to_ascii_lowercase();
        if self
            .links
            .values()
            .any(|l| l.name.eq_ignore_ascii_case(&name))
        {
            self.send_notice(id, format!("{name} is linked; unlink it instead"));
        } else if self.servers.remove(&key).is_some() {
            self.send_notice(id, format!("removed {name}"));
        } else {
            self.send_notice(id, format!("{name} is not known"));
        }
    }

    /// `10112`.
    pub fn on_list_links(&mut self, id: UserId) {
        if self.level_of(id) < Level::Admin {
            self.send_notice(id, "permission denied");
            return;
        }
        let mut rows: Vec<_> = self
            .servers
            .values()
            .map(|s| {
                let via = s
                    .via
                    .and_then(|l| self.links.get(&l))
                    .map_or_else(|| "-".to_owned(), |l| l.name.clone());
                (s.name.clone(), s.hops, s.port, via)
            })
            .collect();
        rows.sort();
        for (name, hops, port, via) in rows {
            let f = frame(
                ty::LIST_LINKS,
                Out::new()
                    .word(name.as_bytes())
                    .num(hops)
                    .num(port)
                    .word(via.as_bytes()),
            );
            self.send(id, f);
        }
        self.send_empty(id, ty::LIST_LINKS);
    }

    // ---- statistics ----

    fn lines(&mut self, id: UserId, lines: impl IntoIterator<Item = String>) {
        for l in lines {
            self.send_notice(id, l);
        }
    }

    /// `10115`..`10125` (read-only reports).
    pub fn on_report(&mut self, id: UserId, ty: u16, p: &[u8]) {
        let level = self.level_of(id);
        let need = if matches!(ty, ty::REHASH | ty::STATS_ADMIN | ty::PING_ALL_SERVERS) {
            Level::Admin
        } else {
            Level::Moderator
        };
        if level < need {
            self.send_notice(id, "permission denied");
            return;
        }
        match ty {
            ty::STATS_USAGE => {
                let m = self.metrics.snapshot();
                let up = unix_now().saturating_sub(self.started);
                let lines = vec![
                    format!("uptime {up}s"),
                    format!(
                        "users {} (local {})",
                        self.users.len(),
                        self.local_users().count()
                    ),
                    format!("files {}", self.index.files()),
                    format!(
                        "connections {} logins {} searches {}",
                        m.connections, m.logins, m.searches
                    ),
                    format!(
                        "links {} channels {}",
                        self.links.len(),
                        self.channels.len()
                    ),
                ];
                self.lines(id, lines);
            }
            ty::STATS_SEARCH_CACHE => {
                let text = format!(
                    "SUM: pending searches {} index words {} index bytes {}",
                    self.searches.len(),
                    self.index.words(),
                    self.index.bytes()
                );
                self.send_notice(id, text);
            }
            ty::REHASH => {
                let days = self.cfg.nick_expire_days;
                let n = if days > 0 {
                    self.store.expire(unix_now().saturating_sub(days * 86400))
                } else {
                    0
                };
                let nick = self.nick_of(id);
                let me = self.cfg.name.clone();
                self.send_notice(
                    id,
                    format!("{nick} reloaded configuration (expired {n} old accounts)"),
                );
                let rest = Out::new().word(me.as_bytes()).finish();
                self.relay(ty::REHASH, &nick, &rest, None);
            }
            ty::STATS_CLIENTS => {
                let mut by: BTreeMap<String, usize> = BTreeMap::new();
                for u in self.users.values() {
                    *by.entry(clip(&u.client.to_string_lossy(), 64).to_owned())
                        .or_default() += 1;
                }
                for (c, n) in by {
                    self.send(
                        id,
                        frame(ty::STATS_CLIENTS, Out::new().quoted(c.as_bytes()).num(n)),
                    );
                }
                self.send_empty(id, ty::STATS_CLIENTS);
            }
            ty::WHICH_SERVER => {
                let Some(nick) = Args::new(p).word().map(<[u8]>::to_vec) else {
                    self.send(
                        id,
                        frame(
                            ty::ERROR,
                            Out::new().rest(b"which server failed: missing nick"),
                        ),
                    );
                    return;
                };
                match self.find(&nick).and_then(|t| self.users.get(&t)) {
                    Some(t) => {
                        let f = frame(
                            ty::WHICH_SERVER,
                            Out::new().word(t.nick.as_bytes()).word(t.server.as_bytes()),
                        );
                        self.send(id, f);
                    }
                    None => self.send_notice(id, format!("{} is not online", lossy(&nick))),
                }
            }
            ty::PING_ALL_SERVERS => {
                let mut lines: Vec<String> = self
                    .servers
                    .values()
                    .map(|s| format!("{} hops {}", s.name, s.hops))
                    .collect();
                lines.sort();
                lines.insert(0, format!("{} (this server)", self.cfg.name));
                self.lines(id, lines);
            }
            ty::WHO_WAS => {
                let Some(nick) = Args::new(p).word().map(<[u8]>::to_vec) else {
                    return;
                };
                let rows: Vec<_> = self
                    .whowas
                    .iter()
                    .rev()
                    .filter(|w| w.nick.as_bytes().eq_ignore_ascii_case(&nick))
                    .map(|w| {
                        frame(
                            ty::WHO_WAS,
                            Out::new()
                                .word(w.nick.as_bytes())
                                .num(crate::proto::ip_to_u32(w.ip))
                                .word(w.server.as_bytes())
                                .num(w.time)
                                .quoted(&w.client),
                        )
                    })
                    .collect();
                if rows.is_empty() {
                    self.send_notice(id, format!("no record of {}", lossy(&nick)));
                }
                for r in rows {
                    self.send(id, r);
                }
            }
            ty::HISTOGRAMS => {
                let rows: Vec<Frame> = self
                    .cmd_stats
                    .iter()
                    .map(|(t, (n, b))| frame(ty::HISTOGRAMS, Out::new().num(*t).num(*n).num(*b)))
                    .collect();
                for r in rows {
                    self.send(id, r);
                }
                let mut by_level: BTreeMap<u8, usize> = BTreeMap::new();
                let mut by_speed: BTreeMap<u8, usize> = BTreeMap::new();
                for u in self.users.values() {
                    *by_level.entry(u.level.as_u8()).or_default() += 1;
                    *by_speed.entry(u.speed).or_default() += 1;
                }
                let mut lines = Vec::new();
                for (l, n) in by_level {
                    lines.push(format!(
                        "level {}: {n}",
                        Level::from_u8(l).map_or("?", Level::name)
                    ));
                }
                for (s, n) in by_speed {
                    lines.push(format!("speed {s}: {n}"));
                }
                self.lines(id, lines);
            }
            _ => {
                let lines = vec![
                    format!("accounts {}", self.store.len()),
                    format!(
                        "ip bans {} nick bans {}",
                        self.bans.ips.len(),
                        self.bans.nicks.len()
                    ),
                    format!("nuked {}", self.nuked.len()),
                    format!(
                        "links {} known servers {}",
                        self.links.len(),
                        self.servers.len()
                    ),
                ];
                self.lines(id, lines);
            }
        }
    }

    /// `10122 <ip-pattern> ["<reason>"]`: kill every local user at an address.
    pub fn on_mass_kill(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Moderator) {
            return;
        }
        let mut args = Args::new(p);
        let Some(pat) = args.word().map(lossy) else {
            return;
        };
        if !is_ip_pattern(&pat) {
            self.reply_notice(a, "expected an address pattern");
            return;
        }
        let reason = reason_of(self, args.field_or_rest());
        let victims: Vec<UserId> = self
            .local_users()
            .filter(|(_, u)| {
                let ip = u
                    .conn
                    .as_ref()
                    .map_or_else(|| u.ip.to_string(), |c| c.peer.to_canonical().to_string());
                Self::outranks(a, u.level) && ip_match(&pat, &ip)
            })
            .map(|(i, _)| i)
            .collect();
        let n = victims.len();
        for v in victims {
            self.kill_user(v, &format!("You were killed by {}: {reason}", a.name));
        }
        self.mod_notice(
            mode::KILL,
            &format!("{} killed {n} users at {pat}", a.name),
            false,
        );
        self.relay(ty::MASS_KILL, &a.name, p, src);
    }

    /// `10200 <nick> <password> <email> [<Level>]`.
    pub fn on_register(&mut self, id: UserId, p: &[u8]) {
        if self.level_of(id) < Level::Admin {
            self.send_notice(id, "permission denied");
            return;
        }
        let mut args = Args::new(p);
        let (Some(nick), Some(pass), Some(email)) = (
            args.word().map(<[u8]>::to_vec),
            args.word().map(<[u8]>::to_vec),
            args.word().map(lossy),
        ) else {
            self.send_notice(id, "usage: <nick> <password> <email> [<level>]");
            return;
        };
        let level = args
            .word()
            .and_then(Level::from_name)
            .unwrap_or(self.cfg.default_level);
        if level > self.level_of(id) && self.level_of(id) != Level::Elite {
            self.send_notice(id, "permission denied");
            return;
        }
        let Some(nick) = self.valid_nick(&nick) else {
            self.send_notice(id, "invalid nick");
            return;
        };
        let now = unix_now();
        let acct = Account {
            nick: nick.clone(),
            pass_hash: hash_password(&pass),
            email: clip(&email, 64).to_owned(),
            level,
            created: now,
            last_seen: now,
            flags: 0,
        };
        match self.store.insert(acct) {
            Ok(()) => {
                self.nuked.remove(&nick.to_ascii_lowercase());
                self.send_notice(id, format!("{nick} registered as {level}"));
            }
            Err(_) => self.send_notice(id, format!("{nick} is already registered")),
        }
    }

    /// `10203 [<mode>…]`.
    pub fn on_user_mode(&mut self, id: UserId, p: &[u8]) {
        if !self.is_mod(id) {
            self.send_notice(id, "permission denied");
            return;
        }
        let words: Vec<String> = lossy(p)
            .split_whitespace()
            .map(str::to_ascii_uppercase)
            .collect();
        let Some(u) = self.users.get_mut(&id) else {
            return;
        };
        let mut modes = u.modes;
        let mut fresh = true;
        for w in &words {
            let (op, name) = match w.as_bytes().first() {
                Some(b'+') => ('+', &w[1..]),
                Some(b'-') => ('-', &w[1..]),
                _ => (' ', w.as_str()),
            };
            let bits = match name {
                "ALL" => (1 << mode::NAMES.len()) - 1,
                "NONE" => 0,
                n => mode::NAMES
                    .iter()
                    .find(|(m, _)| *m == n)
                    .map_or(0, |(_, b)| *b),
            };
            match op {
                '+' => modes |= bits,
                '-' => modes &= !bits,
                _ => {
                    if fresh {
                        modes = 0;
                        fresh = false;
                    }
                    modes |= bits;
                }
            }
        }
        u.modes = modes;
        let names: Vec<&str> = mode::NAMES
            .iter()
            .filter(|(_, b)| modes & b != 0)
            .map(|(n, _)| *n)
            .collect();
        let text = format!(
            "user mode: {}",
            if names.is_empty() {
                "NONE".to_owned()
            } else {
                names.join(" ")
            }
        );
        self.send_notice(id, text);
    }
}
