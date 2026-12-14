//! Login, registration and the burst a new user receives (07 §2, §11.1, §11.2, §11.6).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;

use tokio::sync::mpsc;
use tokio::time::Instant;

use super::UserId;
use super::core::{Conn, Core, User, clip, frame, lossy, mode, notice, unix_now};
use super::index::UserFiles;
use super::store::{NapAccount, StoreError};
use crate::proto::{Level, NapFrame, NapText, Out, ty};

const RESERVED: [&str; 4] = ["operserv", "chanserv", "operator", "nickserv"];

/// What a login command carries.
pub(crate) struct LoginReq {
    pub nick: String,
    pub password: zeroize::Zeroizing<Vec<u8>>,
    pub port: u16,
    pub client: NapText,
    pub speed: u8,
    /// `Some` for command 6 (register and log in).
    pub email: Option<String>,
    pub peer: IpAddr,
    pub src_port: u16,
}

/// How the password was settled outside the state lock.
pub(crate) enum Settled {
    /// The nick has an account and the password matched.
    Existing,
    /// A new account with this password hash is to be created (auto-registration or `6`).
    Register(String),
    /// Nobody to authenticate: a transient nick.
    Transient,
}

fn error(text: impl AsRef<[u8]>) -> NapFrame {
    NapFrame::new(ty::ERROR, bytes::Bytes::copy_from_slice(text.as_ref()))
}

/// The IPv4 address of a peer: the protocol carries addresses as 32-bit numbers, so a peer
/// that is not IPv4 (or an IPv4-mapped IPv6 address) cannot log in.
fn ipv4_of(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip.to_canonical() {
        IpAddr::V4(v) => Some(v),
        IpAddr::V6(_) => None,
    }
}

impl Core {
    pub fn valid_nick(&self, nick: &[u8]) -> Option<String> {
        if nick.is_empty() || nick.len() > self.cfg.max_nick_length {
            return None;
        }
        if matches!(nick[0], b'#' | b'&' | b':' | b'-') {
            return None;
        }
        if !nick
            .iter()
            .all(|&c| (b'!'..=b'~').contains(&c) && !b"%$*?.!\",\\".contains(&c))
        {
            return None;
        }
        let s = String::from_utf8(nick.to_vec()).ok()?;
        let l = s.to_ascii_lowercase();
        if RESERVED.contains(&l.as_str()) || l == self.cfg.name.to_ascii_lowercase() {
            return None;
        }
        if self.cfg.peers.iter().any(|p| {
            p.name.eq_ignore_ascii_case(&s)
                || p.alias
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(&s))
        }) {
            return None;
        }
        Some(s)
    }

    /// `7`: answer for a nick check.
    pub fn nick_check(&self, nick: &[u8]) -> NapFrame {
        match self.valid_nick(nick) {
            None => frame(
                ty::NICK_INVALID,
                Out::new()
                    .rest(format!("Invalid nick: {}", String::from_utf8_lossy(nick)).as_bytes()),
            ),
            Some(n) if self.store.get(&n).is_some() => NapFrame::empty(ty::NICK_REGISTERED),
            Some(_) => NapFrame::empty(ty::NICK_FREE),
        }
    }

    /// Checks that need no password. `Ok` carries the account of the nick, if registered.
    pub fn login_precheck(&mut self, req: &LoginReq) -> Result<Option<NapAccount>, Vec<NapFrame>> {
        let now = unix_now();
        let t = Instant::now();
        self.bans.expire(now);
        let fail = |this: &Self, f: Vec<NapFrame>| {
            this.metrics.login_failures.fetch_add(1, Ordering::Relaxed);
            f
        };
        if let Some(b) = self.bans.ip_banned(&req.peer, now) {
            let text = if b.reason.is_empty() {
                "You are banned from this server".to_owned()
            } else {
                format!("You are banned from this server: {}", b.reason)
            };
            return Err(fail(self, vec![error(text)]));
        }
        let Some(nick) = self.valid_nick(req.nick.as_bytes()) else {
            let text = format!("Invalid nick: {}", req.nick);
            return Err(fail(
                self,
                vec![frame(ty::NICK_INVALID, Out::new().rest(text.as_bytes()))],
            ));
        };
        if req.speed > 10 {
            return Err(fail(
                self,
                vec![error(format!("{}: invalid speed", req.speed))],
            ));
        }
        if self.nuked.contains(&nick.to_ascii_lowercase())
            || self
                .bans
                .nick_banned(&nick, &req.peer.to_string(), now)
                .is_some()
        {
            return Err(fail(self, vec![error("You are banned from this server")]));
        }
        let ip_state = self.ips.entry(req.peer).or_default();
        while ip_state
            .bad_logins
            .front()
            .is_some_and(|b| t.duration_since(*b).as_secs() >= 60)
        {
            ip_state.bad_logins.pop_front();
        }
        let too_many_bad =
            self.cfg.max_bad_logins != 0 && ip_state.bad_logins.len() >= self.cfg.max_bad_logins;
        let too_fast = !self.cfg.login_interval.is_zero()
            && ip_state
                .last_login
                .is_some_and(|l| t.duration_since(l) < self.cfg.login_interval);
        let too_many_in_flight = ip_state.hashing >= super::conn::LOGINS_IN_FLIGHT_PER_IP;
        if too_many_bad || too_fast || too_many_in_flight {
            return Err(fail(self, vec![error("reconnecting too fast")]));
        }
        let account = self.store.get(&nick);
        let ghost_candidate = self.find_str(&nick).is_some();
        if self.users.len() >= self.cfg.max_users && !ghost_candidate {
            let friend = account
                .as_ref()
                .is_some_and(|a| a.level >= Level::Moderator);
            if !friend {
                return Err(fail(self, vec![error("server is full")]));
            }
        }
        match (&account, req.email.is_some()) {
            (Some(_), true) => {
                return Err(fail(self, vec![error("Nick registered to another user")]));
            }
            (None, true) => {
                if self.cfg.restrict_registration {
                    return Err(fail(
                        self,
                        vec![error(
                            "Automatic registration is disabled, contact server admin",
                        )],
                    ));
                }
                if !self.cfg.register_interval.is_zero() {
                    let ip_state = self.ips.entry(req.peer).or_default();
                    if ip_state
                        .last_register
                        .is_some_and(|l| t.duration_since(l) < self.cfg.register_interval)
                    {
                        return Err(fail(self, vec![error("reregistering too fast")]));
                    }
                    // counted when attempted: a failed attempt costs a password hash too
                    ip_state.last_register = Some(t);
                }
            }
            (None, false) if self.cfg.registered_only => {
                return Err(fail(self, vec![error("this is a restricted server")]));
            }
            _ => {}
        }
        // Every attempt counts against the address, successful or not: the password check
        // that follows is expensive, so `login_interval` and the in-flight limit have to hold
        // before it starts, not after it succeeded.
        let ip_state = self.ips.entry(req.peer).or_default();
        ip_state.last_login = Some(t);
        ip_state.hashing += 1;
        Ok(account)
    }

    /// Record a failed password attempt from `ip`.
    pub fn note_bad_login(&mut self, ip: IpAddr) {
        self.ips
            .entry(ip)
            .or_default()
            .bad_logins
            .push_back(Instant::now());
        self.metrics.login_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Passwords are kept (wiped on drop) only for servers that link: the link login carries
    /// them to the peers.
    pub fn keeps_secrets(&self) -> bool {
        !self.cfg.peers.is_empty()
    }

    /// May a new account be created right now?
    pub fn may_register(&self, req: &LoginReq) -> bool {
        if self.cfg.restrict_registration {
            return false;
        }
        req.email.is_some() || self.cfg.auto_register
    }

    /// Complete a login once the password is settled. Returns the new user's id.
    pub fn login_finish(
        &mut self,
        req: LoginReq,
        settled: Settled,
        tx: mpsc::Sender<NapFrame>,
    ) -> Result<UserId, Vec<NapFrame>> {
        let fail = |this: &Self, text: String| {
            this.metrics.login_failures.fetch_add(1, Ordering::Relaxed);
            vec![error(text)]
        };
        let Some(nick) = self.valid_nick(req.nick.as_bytes()) else {
            return Err(fail(self, "Invalid nick".into()));
        };
        let key = nick.to_ascii_lowercase();
        let Some(ipv4) = ipv4_of(req.peer) else {
            return Err(fail(self, "Only IPv4 clients are supported".into()));
        };
        if let Some(old) = self.nicks.get(&key).copied() {
            let (old_local, old_ip) = self.users.get(&old).map_or((false, req.peer), |u| {
                (u.is_local(), u.conn.as_ref().map_or(req.peer, |c| c.peer))
            });
            let authed = matches!(settled, Settled::Existing);
            if old_local && self.cfg.ghost_kill && (old_ip == req.peer || authed) {
                self.send(old, NapFrame::empty(ty::DUPLICATE_LOGIN));
                self.send_notice(old, "Someone else is logging in as you");
                self.disconnect(old, true);
            } else {
                return Err(fail(self, format!("{nick} is already active")));
            }
        }
        if self.users.len() >= self.cfg.max_users {
            let privileged = matches!(settled, Settled::Existing)
                && self
                    .store
                    .get(&nick)
                    .is_some_and(|a| a.level >= Level::Moderator);
            if !privileged {
                return Err(fail(self, "server is full".into()));
            }
        }
        let now = unix_now();
        let account = match settled {
            Settled::Existing => self.store.get(&nick),
            Settled::Register(hash) => {
                let acct = NapAccount {
                    nick: nick.clone(),
                    pass_hash: hash,
                    email: req.email.clone().unwrap_or_default(),
                    level: self.cfg.default_level,
                    created: now,
                    last_seen: now,
                    flags: 0,
                };
                let cap = self.cfg.max_accounts_per_ip;
                let at_cap = cap != 0 && self.ips.get(&req.peer).is_some_and(|s| s.accounts >= cap);
                let explicit = req.email.is_some();
                if at_cap && explicit {
                    return Err(fail(
                        self,
                        "too many registrations from your address".into(),
                    ));
                }
                if at_cap {
                    None // an address past its cap logs in without an account
                } else {
                    match self.store.insert(acct.clone()) {
                        Ok(()) => {
                            let s = self.ips.entry(req.peer).or_default();
                            s.last_register = Some(Instant::now());
                            s.accounts += 1;
                            Some(acct)
                        }
                        Err(StoreError::Exists) => {
                            return Err(fail(self, "Nick registered to another user".into()));
                        }
                        Err(_) if explicit => {
                            return Err(fail(self, "too many registered users".into()));
                        }
                        // the table is full: a transient login still works
                        Err(_) => None,
                    }
                }
            }
            Settled::Transient => None,
        };
        let id = self.alloc_user();
        let level = account.as_ref().map_or(self.cfg.default_level, |a| a.level);
        let flags = account.as_ref().map_or(0, |a| a.flags);
        let email = match &account {
            Some(a) if !a.email.is_empty() => a.email.clone(),
            _ => format!("anon@{}", self.cfg.name),
        };
        let t = Instant::now();
        let user = User {
            nick: nick.clone(),
            secret: if self.keeps_secrets() {
                super::core::Secret::new(&req.password)
            } else {
                super::core::Secret::default()
            },
            src_port: req.src_port,
            level,
            speed: req.speed,
            port: req.port,
            client: NapText::from(
                clip(&req.client.to_string_lossy(), self.cfg.max_client_string).to_owned(),
            ),
            email: email.clone(),
            ip: ipv4,
            connect_time: now,
            online_since: t,
            server: self.cfg.name.clone(),
            via: None,
            conn: Some(Conn {
                tx,
                peer: req.peer,
                last_rx: t,
                ping_sent: None,
                flood_start: t,
                flood_count: 0,
                flood_pause: None,
                searches: std::collections::VecDeque::new(),
                search_total: 0,
                share_warned: false,
            }),
            registered: account.is_some(),
            channels: Vec::new(),
            hotlist: Vec::new(),
            ignores: Vec::new(),
            files: UserFiles::default(),
            remote_shared: (0, 0),
            muzzled: flags & super::store::FLAG_MUZZLED != 0,
            cloaked: flags & super::store::FLAG_CLOAKED != 0 && level >= Level::Moderator,
            friend: flags & super::store::FLAG_FRIEND != 0,
            criminal: flags & super::store::FLAG_CRIMINAL != 0,
            modes: if level >= Level::Moderator {
                mode::DEFAULT
            } else {
                0
            },
            downloads: 0,
            uploads: 0,
            total_down: 0,
            total_up: 0,
        };
        self.ips.entry(req.peer).or_default().last_login = Some(t);
        self.insert_user(id, user);
        self.metrics.logins.fetch_add(1, Ordering::Relaxed);

        // 3, MOTD, 214
        self.send(id, frame(ty::LOGIN_ACK, Out::new().rest(email.as_bytes())));
        for f in self.motd_frames(id) {
            self.send(id, f);
        }
        self.send_stats(id);
        if level > Level::User {
            self.send(
                id,
                notice(format!(
                    "Server {} set your user level to {} ({}).",
                    self.cfg.name,
                    level,
                    level.as_u8()
                )),
            );
        }
        self.announce_signon(id);
        let frames = self.user_sync_frames(id);
        for f in &frames {
            self.link_flood(f, None);
        }
        self.event(super::ServerEvent::Login {
            nick,
            addr: req.peer,
        });
        Ok(id)
    }

    /// `209` to everyone who has the new user on a hotlist.
    pub fn announce_signon(&mut self, id: UserId) {
        let Some(u) = self.users.get(&id) else { return };
        let key = u.nick.to_ascii_lowercase();
        let f = frame(
            ty::USER_ONLINE,
            Out::new().word(u.nick.as_bytes()).num(u.speed),
        );
        if let Some(ws) = self.watchers.get(&key).cloned() {
            for w in ws {
                self.send(w, f.clone());
            }
        }
    }

    pub fn motd_frames(&self, id: UserId) -> Vec<NapFrame> {
        let nick = self.nick_of(id);
        let line = |s: &str| frame(ty::MOTD, Out::new().rest(clip(s, 2000).as_bytes()));
        let (users, _, _) = self.stats();
        let mut v = vec![
            line(&format!("VERSION {}", self.cfg.version)),
            line(&format!("SERVER {}", self.cfg.name)),
            line(&format!("Welcome {nick}!")),
            line(""),
            line(&format!(
                "You are user {users} out of {}.",
                self.cfg.max_users
            )),
            line(""),
            line(&format!(
                "{} connections, {} logins, {} searches since start.",
                self.metrics.connections.load(Ordering::Relaxed),
                self.metrics.logins.load(Ordering::Relaxed),
                self.metrics.searches.load(Ordering::Relaxed)
            )),
        ];
        if self.cfg.motd.is_empty() {
            v.push(line("No MOTD set."));
        } else {
            v.extend(self.cfg.motd.iter().map(|l| line(l)));
        }
        v
    }

    /// `214 <users> <files> <gigs>`, unquoted (07 §2.6).
    pub fn stats_frame(&self) -> NapFrame {
        let (u, f, g) = self.stats();
        frame(ty::STATS, Out::new().num(u).num(f).num(g))
    }

    pub fn send_stats(&mut self, id: UserId) {
        let f = self.stats_frame();
        self.send(id, f);
    }

    /// `700`..`703` and the account side of them (local user changing own settings).
    ///
    /// `701` (password, in clear) and `702` (email) are flooded as `<code> :<nick> <value>` to
    /// every peer, also when this server holds no account for the nick; every server that has
    /// one applies the change (07 §12.5). A frame from a peer arrives here with `src` set and is
    /// passed on to the other peers.
    pub fn on_account_change(&mut self, id: UserId, f: &NapFrame, src: Option<super::LinkId>) {
        let word = crate::proto::Args::new(&f.payload)
            .word()
            .map(<[u8]>::to_vec);
        let rest = lossy(&f.payload);
        let Some(nick) = self.users.get(&id).map(|u| u.nick.clone()) else {
            return;
        };
        match f.ty {
            ty::CHANGE_SPEED => {
                let Some(n) = word
                    .as_deref()
                    .and_then(crate::proto::parse_u64)
                    .filter(|n| *n <= 10)
                else {
                    self.send_notice(id, "invalid speed");
                    return;
                };
                if let Some(u) = self.users.get_mut(&id) {
                    u.speed = n as u8;
                }
            }
            ty::CHANGE_PORT => {
                let Some(n) = word
                    .as_deref()
                    .and_then(crate::proto::parse_u64)
                    .and_then(|n| u16::try_from(n).ok())
                else {
                    self.send_notice(id, "invalid port");
                    return;
                };
                if let Some(u) = self.users.get_mut(&id) {
                    u.port = n;
                }
            }
            ty::CHANGE_PASSWORD => {
                let local = self.users.get(&id).is_some_and(super::core::User::is_local);
                if let Some(mut a) = self.store.get(&nick) {
                    let Some(hash) = self.prehashed.take() else {
                        if local {
                            self.send_notice(id, "server busy, try again");
                        }
                        return;
                    };
                    a.pass_hash = hash;
                    self.store.update(a);
                } else if local && self.links.is_empty() {
                    self.send_notice(id, "your nick is not registered");
                    return;
                }
                if local
                    && let Some(u) = self.users.get_mut(&id)
                    && !u.secret.is_empty()
                {
                    u.secret = super::core::Secret::new(&f.payload);
                }
                // flooded in clear to every peer, also when this server holds no account:
                // each server with an account for the nick applies it (07 §12.5)
            }
            ty::CHANGE_EMAIL => {
                let email: String = rest
                    .chars()
                    .filter(|c| !c.is_control() && *c != '\t')
                    .take(64)
                    .collect();
                if let Some(u) = self.users.get_mut(&id) {
                    u.email.clone_from(&email);
                }
                if let Some(mut a) = self.store.get(&nick) {
                    a.email.clone_from(&email);
                    self.store.update(a);
                }
            }
            _ => return,
        }
        self.relay(f.ty, &nick, &f.payload, src);
    }
}
