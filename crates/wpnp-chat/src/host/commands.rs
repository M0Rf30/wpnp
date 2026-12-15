//! Host commands typed as chat text beginning with `/` (06-chat §9.2).
//!
//! The command names, the default level each needs ([`CommandLevels`](super::CommandLevels)) and
//! the quoted reply texts are those of the original host; the replies the spec does not quote are
//! this implementation's wording. Commands that only exist for the original host's files and UI
//! (`/loadcfg`, `/savecfg`, `/raw`, `/ignore`, `/unignore`, `/ssb…`, `/join`,
//! `/part`, `/minlevel`) answer "Unknown /command".

use std::fmt::Write as _;
use std::net::IpAddr;

use wpnp_proto::chat::{ChannelName, HostMessage, MAX_TOPIC};
use wpnp_proto::types::RawString;

use super::HostEvent;
use super::config::{ChatAccount, PasswordCheck, normalize_base};
use super::state::{OWNER_LEVEL, State};
use crate::raw;

const UNKNOWN: &str = "Unknown /command (v3.31 host).";

/// Lowest and highest level a command may set (06-chat §9.2: 5–230).
const LEVEL_RANGE: std::ops::RangeInclusive<u32> = 5..=230;

/// A command line for the event stream with passwords replaced by `***hidden***` (06-chat §4.1).
fn redact(cmd: &[u8], rest: &[u8]) -> Vec<u8> {
    let (name, tail) = split_word(rest);
    let mut out = vec![b'/'];
    out.extend_from_slice(cmd);
    out.push(b' ');
    match cmd {
        b"login" => {
            out.extend_from_slice(name);
            out.extend_from_slice(b" ***hidden***");
        }
        b"mklogin" => {
            out.extend_from_slice(name);
            out.extend_from_slice(b" ***hidden*** ");
            out.extend_from_slice(split_word(tail).1);
        }
        _ => out.extend_from_slice(rest),
    }
    out
}

/// A command line as the watchers of `/watchcmds` see it: the arguments of the login commands
/// are replaced by `***hidden***` (06-chat §4.1, §9.2).
fn watch_line(cmd: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut out = vec![b'/'];
    out.extend_from_slice(cmd);
    let hidden = matches!(cmd, b"login" | b"mklogin") && !rest.is_empty();
    if hidden {
        out.extend_from_slice(b" ***hidden***");
    } else if !rest.is_empty() {
        out.push(b' ');
        out.extend_from_slice(rest);
    }
    out
}

/// Equality that does not stop at the first differing byte.
fn same_secret(a: &[u8], b: &[u8]) -> bool {
    let diff = a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y));
    a.len() == b.len() && diff == 0
}

/// One `/login` comparison, ready to run without the channel's lock.
pub(super) struct LoginJob {
    pub(super) id: u64,
    pub(super) peer: IpAddr,
    check: Option<PasswordCheck>,
    /// The password of the account that has the name typed, else of the first account.
    stored: Option<Vec<u8>>,
    /// The level of the account that has the name typed.
    level: Option<u8>,
    typed: Vec<u8>,
}

impl LoginJob {
    fn new(
        accounts: &[ChatAccount],
        check: Option<PasswordCheck>,
        name: &[u8],
        typed: &[u8],
        id: u64,
        peer: IpAddr,
    ) -> Self {
        // Every name is compared, so the position of the account does not show either.
        let mut found: Option<&ChatAccount> = None;
        for a in accounts {
            if same_secret(a.name.as_bytes(), name) {
                found = Some(a);
            }
        }
        let stand_in = found.or_else(|| accounts.first());
        Self {
            id,
            peer,
            check,
            stored: stand_in.map(|a| a.password.as_bytes().to_vec()),
            level: found.map(|a| a.level),
            typed: typed.to_vec(),
        }
    }

    /// The level to grant: that of the account when the name exists and the password matches.
    pub(super) fn run(&self) -> Option<u8> {
        let stored = self.stored.as_deref()?;
        let ok = match &self.check {
            Some(check) => check.matches(stored, &self.typed),
            None => same_secret(stored, &self.typed),
        };
        self.level.filter(|_| ok)
    }
}

fn parse_num(s: &[u8]) -> Option<u32> {
    std::str::from_utf8(s).ok()?.trim().parse().ok()
}

fn split_word(s: &[u8]) -> (&[u8], &[u8]) {
    let s = s.trim_ascii_start();
    match s.iter().position(|&b| b == b' ') {
        Some(i) => (&s[..i], s[i + 1..].trim_ascii_start()),
        None => (s, &[]),
    }
}

impl State {
    /// The level a command needs, or `None` for a command this host does not have.
    fn required_level(&self, cmd: &[u8]) -> Option<u8> {
        let l = &self.cfg.levels;
        Some(match cmd {
            b"me" | b"action" | b"emote" | b"level" | b"motd" | b"listusers" | b"whois"
            | b"msg" | b"login" => 0,
            b"topic" => l.topic,
            b"setmotd" => l.setmotd,
            b"opmsg" => l.opmsg_send,
            b"kick" => l.kick,
            b"ban" | b"kickban" => l.ban,
            b"banip" | b"unban" => l.banip,
            b"listbans" => l.listbans,
            b"clearbans" => l.clearbans,
            b"setlimit" | b"limit" => l.setlimit,
            b"kickall" => l.kickall,
            b"watchcmds" => l.watchcmds,
            b"redirect" | b"allowincomingredirect" => l.redirect,
            b"setchannelname" => l.setchannelname,
            b"setchannelvisible" => l.setchannelvisible,
            b"clearlogins" => l.clearlogins,
            b"muzzle" | b"unmuzzle" => l.muzzle,
            b"setuserlevel" => l.setuserlevel,
            b"setvoicelevel" | b"setdeflevel" | b"setdefbanmin" => l.settings,
            b"mklogin" | b"rmlogin" | b"lslogin" => l.logins,
            _ => return None,
        })
    }

    pub(super) fn command(&mut self, id: u64, text: &[u8]) {
        let Some(idx) = self.pos(id) else { return };
        let level = self.users[idx].level;
        let (cmd, rest) = split_word(&text[1..]);
        let cmd = cmd.to_ascii_lowercase();
        self.emit(HostEvent::Command {
            name: self.users[idx].entry.name.clone(),
            line: raw(&redact(&cmd, rest)),
        });
        self.echo_to_watchers(id, &watch_line(&cmd, rest));
        match self.required_level(&cmd) {
            None => {
                // The echo of the command line, then the explanation (06-chat §6).
                self.send_to(id, &HostMessage::NameLine(raw(text)));
                self.say(id, UNKNOWN);
            }
            Some(need) if level < need => self.deny(id),
            Some(_) => self.run_command(id, &cmd, rest),
        }
    }

    fn run_command(&mut self, id: u64, cmd: &[u8], rest: &[u8]) {
        let level = self.pos(id).map_or(0, |i| self.users[i].level);
        match cmd {
            b"me" | b"action" | b"emote" => self.action(id, rest),
            b"level" => self.say(id, format!("Your access level is {level}.")),
            b"motd" => self.send_motd(id),
            b"listusers" => self.list_users(id),
            b"whois" => self.whois(id, rest),
            b"msg" | b"opmsg" if !self.pos(id).is_some_and(|i| self.may_talk(i)) => {
                self.say(id, "You don't have a voice.");
            }
            b"msg" => self.private_line(id, rest),
            b"login" => self.login(id, rest),
            b"kick" => self.cmd_kick(id, rest, false),
            b"ban" | b"kickban" => self.cmd_kick(id, rest, true),
            b"banip" => self.cmd_banip(id, rest),
            b"unban" => self.cmd_unban(id, rest),
            b"listbans" => self.cmd_listbans(id),
            b"muzzle" => self.cmd_muzzle(id, rest, true),
            b"unmuzzle" => self.cmd_muzzle(id, rest, false),
            b"topic" => self.cmd_topic(id, rest),
            b"opmsg" => self.cmd_opmsg(id, rest),
            b"redirect" => self.cmd_redirect(id, rest),
            b"setuserlevel" => self.cmd_setuserlevel(id, rest),
            b"limit" | b"setlimit" => self.cmd_limit(id, rest),
            b"kickall" => self.cmd_kickall(id, rest),
            b"watchcmds" => self.cmd_watchcmds(id),
            b"setchannelname" => self.cmd_setchannelname(id, rest),
            b"setchannelvisible" => {
                self.cmd_flag(id, rest, "Channel visibility", |s, v| s.cfg.visible = v);
            }
            b"allowincomingredirect" => self.cmd_flag(id, rest, "Incoming redirects", |s, v| {
                s.cfg.allow_incoming_redirects = v;
            }),
            b"setvoicelevel" => {
                self.cmd_level_setting(id, rest, "Voice level", |s, v| s.cfg.talk_level = v);
            }
            b"setdeflevel" => {
                self.cmd_level_setting(id, rest, "Default level", |s, v| s.cfg.default_level = v);
            }
            b"setdefbanmin" => self.cmd_defban(id, rest),
            b"setmotd" => self.cmd_setmotd(id, rest),
            b"clearbans" => {
                self.clear_bans();
                self.say(id, "Cleared all bans.");
            }
            b"mklogin" => self.cmd_mklogin(id, rest),
            b"rmlogin" => self.cmd_rmlogin(id, rest),
            b"lslogin" => self.cmd_lslogin(id),
            b"clearlogins" => self.cmd_clearlogins(id),
            _ => self.say(id, UNKNOWN),
        }
    }

    // -- helpers -----------------------------------------------------------------------------

    /// The user a command argument names: the full name or the display name, ignoring case, or a
    /// unique prefix of a display name.
    /// The user a command names: an exact display or full name, else the only user whose
    /// display name starts with `q` (ASCII case-insensitive). A display name is a prefix of the
    /// full name, so only users whose full name starts with `q` need their display name.
    fn find_user(&self, q: &[u8]) -> Option<usize> {
        if q.is_empty() {
            return None;
        }
        let candidates: Vec<(usize, RawString)> = (0..self.users.len())
            .filter(|&i| {
                let full = self.users[i].entry.name.as_bytes();
                full.len() >= q.len() && full[..q.len()].eq_ignore_ascii_case(q)
            })
            .map(|i| (i, self.display_name(i)))
            .collect();
        let exact = candidates.iter().find(|(i, d)| {
            d.as_bytes().eq_ignore_ascii_case(q)
                || self.users[*i].entry.name.as_bytes().eq_ignore_ascii_case(q)
        });
        if let Some((i, _)) = exact {
            return Some(*i);
        }
        let mut pre = candidates.iter().filter(|(_, d)| d.len() >= q.len());
        match (pre.next(), pre.next()) {
            (Some((i, _)), None) => Some(*i),
            _ => None,
        }
    }

    fn target(&mut self, id: u64, arg: &[u8]) -> Option<usize> {
        let found = self.find_user(arg);
        if found.is_none() {
            self.say(id, "No such user.");
        }
        found
    }

    /// A command may only act on users of a lower level than the issuer's (the owner included).
    fn may_act_on(&mut self, id: u64, victim: usize, verb: &str) -> bool {
        let me = self.pos(id).map_or(0, |i| self.users[i].level);
        let level = self.users[victim].level;
        if level < me {
            return true;
        }
        if level == OWNER_LEVEL {
            self.say(id, format!("Can't {verb} host."));
        } else {
            let name = self.display_name(victim);
            self.say(id, format!("Your access level is too low to {verb} {name}"));
        }
        false
    }

    fn me(&self, id: u64) -> Option<(usize, wpnp_proto::types::UserName)> {
        let i = self.pos(id)?;
        Some((i, self.users[i].entry.name.clone()))
    }

    // -- everyone ----------------------------------------------------------------------------

    fn send_motd(&mut self, id: u64) {
        let lines: Vec<RawString> = self
            .cfg
            .motd
            .iter()
            .filter(|l| !l.is_empty())
            .cloned()
            .collect();
        for l in lines {
            self.send_to(id, &HostMessage::Motd(l));
        }
    }

    fn list_users(&mut self, id: u64) {
        let names: Vec<String> = (0..self.users.len())
            .map(|i| self.display_name(i).to_string())
            .collect();
        self.say(id, format!("{} user(s) in the channel:", names.len()));
        for chunk in names.chunks(8) {
            self.say(id, chunk.join(", "));
        }
    }

    fn whois(&mut self, id: u64, arg: &[u8]) {
        let Some(t) = self.target(id, arg) else {
            return;
        };
        let Some((me, _)) = self.me(id) else { return };
        let (viewer, u) = (self.users[me].level, &self.users[t]);
        let mut s = format!(
            "{}: {}, {} file(s), port {}, level {}",
            u.entry.name, u.entry.line_type, u.entry.files, u.entry.port, u.level
        );
        if viewer > self.cfg.view_ip_level {
            let _ = write!(s, ", ip {}", u.peer);
        }
        self.say(id, s);
    }

    /// `/msg <user> <text>`: a private line inside the channel.
    fn private_line(&mut self, id: u64, rest: &[u8]) {
        let (who, text) = split_word(rest);
        if text.is_empty() {
            return self.say(id, "Invalid syntax.  try /msg <user> <text>");
        }
        let Some(t) = self.target(id, who) else {
            return;
        };
        let Some((me, _)) = self.me(id) else { return };
        let (from, to) = (self.display_name(me), self.display_name(t));
        let target_id = self.users[t].id;
        self.say(target_id, format!("[{from}] {}", raw(text)));
        self.say(id, format!("[to {to}] {}", raw(text)));
    }

    /// `/login <name> <password>`: checks the attempt limit, counts the attempt, and decides.
    ///
    /// The comparison of a stored digest is slow, so with a [`PasswordCheck`](super::PasswordCheck)
    /// it is not made here (the caller holds the lock of the whole channel): the job is left in
    /// `pending_login` for the session to run on a blocking thread, and [`State::login_done`]
    /// finishes the command. Without a check the comparison is a bytewise one and is made here.
    ///
    /// Exactly one comparison is made per attempt: the account of that name, or when there is
    /// none the first account as a stand-in whose result is discarded, so the time an attempt
    /// takes does not tell whether a name exists (it does tell that the host has no accounts at
    /// all). The attempt is counted before the comparison, so connections that log in in
    /// parallel from one address cannot exceed `login_attempts`; a success clears the count.
    fn login(&mut self, id: u64, rest: &[u8]) {
        let Some(idx) = self.pos(id) else { return };
        let peer = self.users[idx].peer;
        let now = tokio::time::Instant::now();
        let window = self.cfg.login_window;
        if self.login_fails.len() > 1024 {
            self.login_fails
                .retain(|_, (_, t)| now.duration_since(*t) <= window);
        }
        let failed = match self.login_fails.get(&peer) {
            Some(&(n, t)) if now.duration_since(t) <= window => n,
            _ => 0,
        };
        if failed >= self.cfg.login_attempts {
            return self.say(id, "Too many failed logins, try again later.");
        }
        let start = match self.login_fails.get(&peer) {
            Some(&(_, t)) if failed > 0 => t,
            _ => now,
        };
        self.login_fails.insert(peer, (failed + 1, start));
        let (name, pass) = split_word(rest);
        let job = LoginJob::new(
            &self.cfg.accounts,
            self.cfg.password_check.clone(),
            name,
            pass,
            id,
            peer,
        );
        if job.check.is_some() {
            self.pending_login = Some(job);
        } else {
            let level = job.run();
            self.login_done(id, peer, level);
        }
    }

    /// The end of `/login`: `level` is the level of the account that matched, if any.
    pub(super) fn login_done(&mut self, id: u64, peer: IpAddr, level: Option<u8>) {
        let Some(level) = level else {
            return self.say(id, "Invalid login.");
        };
        self.login_fails.remove(&peer);
        if let Some(idx) = self.pos(id) {
            if self.users[idx].level < level {
                self.set_level(idx, level);
            }
            self.say(id, "Login OK!");
        }
    }

    /// The password to store for the one typed in `/mklogin`: the typed one, or what the hash
    /// hook of the host's [`PasswordCheck`](super::PasswordCheck) makes of it. `None` when the
    /// hook declines (nothing is stored then, a clear password never sits next to digests).
    fn stored_password(&self, typed: &[u8]) -> Option<RawString> {
        match &self.cfg.password_check {
            Some(check) if check.hashes() => check.hash(typed),
            _ => Some(raw(typed)),
        }
    }

    // -- moderation --------------------------------------------------------------------------

    fn cmd_kick(&mut self, id: u64, rest: &[u8], ban: bool) {
        let (who, extra) = split_word(rest);
        let Some(t) = self.target(id, who) else {
            return;
        };
        if !self.may_act_on(id, t, if ban { "ban" } else { "kick" }) {
            return;
        }
        let Some((me_idx, me)) = self.me(id) else {
            return;
        };
        let (victim_id, victim, peer) = (
            self.users[t].id,
            self.users[t].entry.name.clone(),
            self.users[t].peer,
        );
        let shown = self.display_name(t);
        if ban {
            let minutes = parse_num(extra).unwrap_or(self.cfg.default_ban_minutes);
            self.ban(peer, minutes);
            self.say_all(format!("Banned user {shown} {peer} for {minutes} minutes."));
        }
        let by = self.display_name(me_idx);
        self.say_all(format!("{shown} was kicked by {by}"));
        self.emit(HostEvent::Kicked {
            name: victim,
            by: Some(me),
        });
        self.remove(victim_id);
    }

    fn cmd_banip(&mut self, id: u64, rest: &[u8]) {
        let (ip, minutes) = split_word(rest);
        let Some(ip) = std::str::from_utf8(ip)
            .ok()
            .and_then(|s| s.parse::<IpAddr>().ok())
        else {
            return self.say(id, "Invalid syntax.  try /banip <ip> [minutes]");
        };
        let minutes = parse_num(minutes).unwrap_or(self.cfg.default_ban_minutes);
        self.ban(ip, minutes);
        self.say(id, format!("Banned {ip} for {minutes} minutes."));
        // Anybody of a lower level connected from that address goes now.
        let me = self.pos(id).map_or(0, |i| self.users[i].level);
        let gone: Vec<u64> = self
            .users
            .iter()
            .filter(|u| u.peer == ip && u.level < me)
            .map(|u| u.id)
            .collect();
        for g in gone {
            self.remove(g);
        }
    }

    fn cmd_unban(&mut self, id: u64, rest: &[u8]) {
        let Some(ip) = std::str::from_utf8(rest.trim_ascii())
            .ok()
            .and_then(|s| s.parse::<IpAddr>().ok())
        else {
            return self.say(id, "Invalid syntax.  try /unban <ip>");
        };
        if self.unban(ip) {
            self.say(id, format!("Unbanned {ip}"));
        } else {
            self.say(id, "User not found in ban list.");
        }
    }

    fn cmd_listbans(&mut self, id: u64) {
        let now = tokio::time::Instant::now();
        let lines: Vec<String> = self
            .bans
            .iter()
            .map(|b| match b.expires {
                Some(e) => format!(
                    "{} ({} min left)",
                    b.ip,
                    e.saturating_duration_since(now).as_secs().div_ceil(60)
                ),
                None => format!("{} (permanent)", b.ip),
            })
            .collect();
        self.say(id, format!("{} ban(s):", lines.len()));
        for l in lines {
            self.say(id, l);
        }
    }

    fn cmd_muzzle(&mut self, id: u64, rest: &[u8], on: bool) {
        let Some(t) = self.target(id, rest.trim_ascii()) else {
            return;
        };
        if on && !self.may_act_on(id, t, "muzzle") {
            return;
        }
        self.set_muzzled(t, on);
        let who = self.display_name(t);
        let state = if on { "muzzled" } else { "no longer muzzled" };
        self.say(id, format!("{who} is {state}."));
    }

    fn cmd_topic(&mut self, id: u64, rest: &[u8]) {
        if rest.len() > MAX_TOPIC {
            return self.say(id, "Topic is too long.");
        }
        let by = self.me(id).map(|(_, n)| n);
        self.set_topic(raw(rest), by);
    }

    fn cmd_opmsg(&mut self, id: u64, rest: &[u8]) {
        let Some((i, _)) = self.me(id) else {
            return;
        };
        let from = self.display_name(i);
        let view = self.cfg.levels.opmsg_view;
        let msg = HostMessage::System(super::state::system_text(
            format!("[ops] {from}: {}", raw(rest)).as_bytes(),
        ));
        self.deliver(&msg, |u| u.level >= view);
    }

    /// `/redirect <full channel name>`: every user below the redirect level except the issuer
    /// moves (06-chat §8).
    fn cmd_redirect(&mut self, id: u64, rest: &[u8]) {
        let target = rest.trim_ascii();
        if ChannelName::parse(target).is_err() {
            return self.say(id, "Invalid syntax.  try /redirect <channelname>");
        }
        let limit = self.cfg.levels.redirect;
        self.deliver(&HostMessage::Redirect(raw(target)), |u| {
            u.id != id && u.level < limit
        });
    }

    // -- settings ----------------------------------------------------------------------------

    fn cmd_setuserlevel(&mut self, id: u64, rest: &[u8]) {
        let (who, lvl) = split_word(rest);
        let Some(level) = parse_num(lvl).filter(|l| LEVEL_RANGE.contains(l)) else {
            return self.say(id, "Invalid syntax.  try /setuserlevel <user> <5-230>");
        };
        let Some(t) = self.target(id, who) else {
            return;
        };
        if !self.may_act_on(id, t, "change") {
            return;
        }
        if level >= u32::from(self.pos(id).map_or(0, |i| self.users[i].level)) {
            return self.say(id, "Your access level is too low to grant that level.");
        }
        self.set_level(t, u8::try_from(level).unwrap_or(u8::MAX));
        self.say(id, format!("Access level set to {level}"));
    }

    fn cmd_limit(&mut self, id: u64, rest: &[u8]) {
        match parse_num(rest) {
            None => self.say(id, format!("Current limit is {}", self.cfg.max_users)),
            Some(n) if (1..=600).contains(&n) => {
                self.cfg.max_users = n as usize;
                self.emit(HostEvent::SettingsChanged);
                self.say(id, format!("Set channel user limit to {n}"));
            }
            Some(_) => self.say(id, "Invalid limit (1-600)."),
        }
    }

    /// `/kickall [level]`: removes everybody at or below `level` (default: the default level)
    /// except the issuer; the level has to be below the issuer's own.
    /// `/watchcmds` toggles the issuer's command watch.
    fn cmd_watchcmds(&mut self, id: u64) {
        let Some(i) = self.pos(id) else { return };
        let on = !self.users[i].watching;
        self.users[i].watching = on;
        self.say(
            id,
            if on {
                "Command watch is on."
            } else {
                "Command watch is off."
            },
        );
    }

    /// Send the command line of user `from` to every other user who watches commands and still
    /// holds the level for it, as a `0xD3` line.
    fn echo_to_watchers(&mut self, from: u64, line: &[u8]) {
        let need = self.cfg.levels.watchcmds;
        let msg = HostMessage::NameLine(raw(line));
        self.deliver(&msg, |u| u.id != from && u.watching && u.level >= need);
    }

    fn cmd_kickall(&mut self, id: u64, rest: &[u8]) {
        let me = self.pos(id).map_or(0, |i| self.users[i].level);
        let limit = parse_num(rest).map_or(self.cfg.default_level, |n| {
            u8::try_from(n).unwrap_or(u8::MAX)
        });
        if limit >= me {
            return self.say(
                id,
                "Your access level is too low for this command to be effective.",
            );
        }
        self.say(
            id,
            format!("Kicking all users with access level at or below {limit}."),
        );
        let gone: Vec<u64> = self
            .users
            .iter()
            .filter(|u| u.id != id && u.level <= limit)
            .map(|u| u.id)
            .collect();
        for g in gone {
            self.remove(g);
        }
    }

    fn cmd_setchannelname(&mut self, id: u64, rest: &[u8]) {
        let base = normalize_base(rest.trim_ascii());
        if base.is_empty() {
            return self.say(id, "New channel name too short, must be 1 or more chars.");
        }
        self.rename_channel(base);
    }

    fn cmd_flag(&mut self, id: u64, rest: &[u8], what: &str, set: impl Fn(&mut Self, bool)) {
        let v = match rest.trim_ascii() {
            b"1" | b"on" | b"true" | b"yes" => true,
            b"0" | b"off" | b"false" | b"no" => false,
            _ => return self.say(id, "Invalid syntax.  try 0 or 1"),
        };
        set(self, v);
        self.emit(HostEvent::SettingsChanged);
        self.say(id, format!("{what} {}.", if v { "on" } else { "off" }));
    }

    fn cmd_level_setting(&mut self, id: u64, rest: &[u8], what: &str, set: impl Fn(&mut Self, u8)) {
        let Some(v) = parse_num(rest).filter(|l| LEVEL_RANGE.contains(l)) else {
            return self.say(id, "Invalid syntax.  try a level from 5 to 230");
        };
        set(self, u8::try_from(v).unwrap_or(u8::MAX));
        self.emit(HostEvent::SettingsChanged);
        self.say(id, format!("{what} set to {v}"));
    }

    fn cmd_defban(&mut self, id: u64, rest: &[u8]) {
        match parse_num(rest) {
            Some(m) => {
                self.cfg.default_ban_minutes = m;
                self.emit(HostEvent::SettingsChanged);
                self.say(id, format!("Default ban set to {m} minutes."));
            }
            None => self.say(id, "Invalid syntax.  try /setdefbanmin <minutes>"),
        }
    }

    /// `/setmotd <line>` replaces the MOTD with one line; an empty argument clears it.
    fn cmd_setmotd(&mut self, id: u64, rest: &[u8]) {
        self.cfg.motd = if rest.trim_ascii().is_empty() {
            Vec::new()
        } else {
            vec![super::state::clip_row(rest)]
        };
        self.emit(HostEvent::SettingsChanged);
        self.say(id, "MOTD set.");
    }

    fn cmd_mklogin(&mut self, id: u64, rest: &[u8]) {
        let (name, rest) = split_word(rest);
        let (pass, lvl) = split_word(rest);
        let Some(level) = parse_num(lvl).filter(|l| LEVEL_RANGE.contains(l)) else {
            return self.say(
                id,
                "Invalid syntax.  try /mklogin <name> <password> <level>",
            );
        };
        if name.is_empty() || pass.is_empty() {
            return self.say(
                id,
                "Invalid syntax.  try /mklogin <name> <password> <level>",
            );
        }
        // An account above one's own level is the way to a level one does not have, whether it
        // is new or replaces an existing one.
        let me = self.issuer_level(id);
        let replaces_higher = self
            .cfg
            .accounts
            .iter()
            .any(|a| a.name.as_bytes() == name && a.level >= me);
        if level >= u32::from(me) || replaces_higher {
            return self.say(id, "Your access level is too low to grant that level.");
        }
        let Some(stored) = self.stored_password(pass) else {
            return self.say(id, "That password cannot be used.");
        };
        let acct = ChatAccount::new(raw(name), stored, u8::try_from(level).unwrap_or(u8::MAX));
        self.set_account(acct);
        self.say(id, format!("Login {} created.", raw(name)));
    }

    fn cmd_rmlogin(&mut self, id: u64, rest: &[u8]) {
        let name = rest.trim_ascii();
        let me = self.issuer_level(id);
        if self
            .cfg
            .accounts
            .iter()
            .any(|a| a.name.as_bytes() == name && a.level >= me)
        {
            return self.say(id, "Your access level is too low to remove that login.");
        }
        let removed = self.remove_account(name);
        self.say(
            id,
            if removed {
                "Login removed."
            } else {
                "No such login."
            },
        );
    }

    /// `/clearlogins` removes the accounts below the issuer's level; the others stay.
    fn cmd_clearlogins(&mut self, id: u64) {
        let me = self.issuer_level(id);
        let before = self.cfg.accounts.len();
        self.cfg.accounts.retain(|a| a.level >= me);
        let kept = self.cfg.accounts.len();
        if kept != before {
            self.emit(HostEvent::AccountsChanged);
        }
        self.say(
            id,
            if kept == 0 {
                "Logins cleared.".to_owned()
            } else {
                format!("Logins cleared, {kept} at your level or above kept.")
            },
        );
    }

    fn issuer_level(&self, id: u64) -> u8 {
        self.pos(id).map_or(0, |i| self.users[i].level)
    }

    fn cmd_lslogin(&mut self, id: u64) {
        let lines: Vec<String> = self
            .cfg
            .accounts
            .iter()
            .map(|a| format!("{} (level {})", a.name, a.level))
            .collect();
        self.say(id, format!("{} login(s):", lines.len()));
        for l in lines {
            self.say(id, l);
        }
    }
}
