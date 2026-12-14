//! Statistics reports and registration commands.

use super::{
    Actor, Args, BTreeMap, Core, Level, LinkId, NapAccount, NapFrame, Out, UserId, clip, frame,
    ip_match, is_ip_pattern, lossy, mode, reason_of, ty, unix_now,
};
use crate::server::StoreError;

impl Core {
    // ---- statistics ----

    pub(super) fn lines(&mut self, id: UserId, lines: impl IntoIterator<Item = String>) {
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
                    self.store
                        .expire(unix_now().saturating_sub(days.saturating_mul(86400)))
                } else {
                    0
                };
                let nick = self.nick_of(id);
                let me = self.cfg.name.clone();
                // The configuration lives in memory (changed by 810 or `Server::reload`): there
                // is no file to re-read here, so only the account expiry is redone.
                self.send_notice(
                    id,
                    format!("{nick} requested a rehash: expired {n} old accounts"),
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
                let rows: Vec<NapFrame> = self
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
        let (Some(nick), Some(_), Some(email)) = (
            args.word().map(<[u8]>::to_vec),
            args.word(),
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
        let Some(pass_hash) = self.prehashed.take() else {
            self.send_notice(id, "server busy, try again");
            return;
        };
        let now = unix_now();
        let acct = NapAccount {
            nick: nick.clone(),
            pass_hash,
            email: email
                .chars()
                .filter(|c| !c.is_control() && !c.is_whitespace())
                .take(64)
                .collect(),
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
            Err(StoreError::Exists) => {
                self.send_notice(id, format!("{nick} is already registered"));
            }
            Err(StoreError::Full) => self.send_notice(id, "too many registered users"),
            Err(StoreError::Invalid(what)) => {
                self.send_notice(id, format!("invalid {what}"));
            }
            Err(_) => self.send_notice(id, "the account could not be stored"),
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
