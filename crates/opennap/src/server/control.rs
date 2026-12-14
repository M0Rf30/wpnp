//! The programmatic admin API of a running [`Server`]: what a moderator does with `610`, `612`,
//! `614`, `606`, `622`/`623`, `10207`, `810`, but with an answer, plus listings of users, bans,
//! accounts and channels.
//!
//! The operations run as the server itself (the "actor" of every notice, event and link relay is
//! the server's name, with full rights), through the same handlers a moderator's command uses, so
//! the effects are identical: the victim is told, moderators subscribed to the class get the
//! notice, [`ServerEvent`]s fire and linked servers are told. Account changes reach a file store
//! with the next housekeeping tick.

use std::net::Ipv4Addr;

use super::Server;
use super::actor::Actor;
use super::bans::{Ban, normalise_target};
use super::channels::{Channel, ckey};
use super::config::{ChannelDef, ServerConfig};
use super::core::{Core, User, mode};
use super::error::ControlError;
use super::store::NapAccount;
use crate::proto::{Level, LinkSpeed, Out, ty};

/// A user of the network, local or on a linked server ([`Server::users`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NapUserInfo {
    /// Nick.
    pub nick: String,
    /// Access level.
    pub level: Level,
    /// The address the user connects from (as its own server saw it).
    pub ip: Ipv4Addr,
    /// The data port the user announced (0: firewalled).
    pub port: u16,
    /// The client string announced at login.
    pub client: String,
    /// Link speed class.
    pub speed: LinkSpeed,
    /// Files shared.
    pub shared_files: u32,
    /// Kilobytes shared.
    pub shared_kb: u64,
    /// Name of the server the user is connected to.
    pub server: String,
    /// `true` when connected to this server.
    pub local: bool,
    /// The nick belongs to a registered account.
    pub registered: bool,
    /// Unix time of the login.
    pub connected: u64,
    /// Channels the user is in.
    pub channels: Vec<String>,
    /// Muzzled.
    pub muzzled: bool,
    /// A cloaked moderator.
    pub cloaked: bool,
    /// Downloads in progress, as the user reported them.
    pub downloads: u32,
    /// Uploads in progress, as the user reported them.
    pub uploads: u32,
}

/// A server ban ([`Server::bans`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NapBan {
    /// Nick, address pattern, or `nick!pattern`.
    pub target: String,
    /// Who set it.
    pub setter: String,
    /// Reason.
    pub reason: String,
    /// Unix time it was set.
    pub time: u64,
    /// Seconds it lasts; 0 is forever.
    pub timeout: u64,
}

impl From<&Ban> for NapBan {
    fn from(b: &Ban) -> Self {
        Self {
            target: b.target.clone(),
            setter: b.setter.clone(),
            reason: b.reason.clone(),
            time: b.time,
            timeout: b.timeout,
        }
    }
}

/// A channel that exists on this server ([`Server::channels`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChannelSummary {
    /// Name as created.
    pub name: String,
    /// Topic.
    pub topic: String,
    /// Members now.
    pub members: usize,
    /// Minimum level to join.
    pub level: Level,
    /// Member limit (0: none).
    pub limit: u32,
    /// Created by configuration or [`Server::create_channel`]: it stays when empty.
    pub predefined: bool,
}

/// What [`Server::reload`] could not apply.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReloadReport {
    /// Names of the settings that only a restart can change (`name`, `bind`, the index tuning);
    /// they keep their current value.
    pub restart_required: Vec<&'static str>,
}

impl Core {
    fn me(&self) -> Actor {
        Actor::server(&self.cfg.name)
    }

    fn user_info(u: &User) -> NapUserInfo {
        NapUserInfo {
            nick: u.nick.clone(),
            level: u.level,
            ip: u.ip,
            port: u.port,
            client: u.client.to_string_lossy().into_owned(),
            speed: LinkSpeed::from_u32(u32::from(u.speed)).unwrap_or(LinkSpeed::Unknown),
            shared_files: u.shared_count(),
            shared_kb: u.shared_kb(),
            server: u.server.clone(),
            local: u.is_local(),
            registered: u.registered,
            connected: u.connect_time,
            channels: u.channels.clone(),
            muzzled: u.muzzled,
            cloaked: u.cloaked,
            downloads: u.downloads,
            uploads: u.uploads,
        }
    }

    fn online_check(&self, nick: &str) -> Result<(), ControlError> {
        self.find_str(nick)
            .map(|_| ())
            .ok_or_else(|| ControlError::NotOnline(nick.to_owned()))
    }

    pub fn ctl_kick(&mut self, nick: &str, reason: &str) -> Result<(), ControlError> {
        self.online_check(nick)?;
        let p = Out::new()
            .word(nick.as_bytes())
            .quoted(reason.as_bytes())
            .finish();
        let a = self.me();
        self.on_kill(&a, &p, None);
        Ok(())
    }

    pub fn ctl_ban(
        &mut self,
        target: &str,
        reason: &str,
        seconds: u64,
    ) -> Result<(), ControlError> {
        if target.is_empty() || target.contains(char::is_whitespace) {
            return Err(ControlError::InvalidBanTarget);
        }
        let p = Out::new()
            .word(target.as_bytes())
            .quoted(reason.as_bytes())
            .num(seconds)
            .finish();
        let a = self.me();
        self.on_ban(&a, &p, None);
        Ok(())
    }

    pub fn ctl_unban(&mut self, target: &str) -> Result<(), ControlError> {
        let t = normalise_target(target);
        let known = self
            .bans
            .ips
            .iter()
            .chain(&self.bans.nicks)
            .any(|b| b.target.eq_ignore_ascii_case(&t));
        if !known {
            return Err(ControlError::NotBanned(target.to_owned()));
        }
        let a = self.me();
        self.on_unban(&a, t.as_bytes(), None);
        Ok(())
    }

    pub fn ctl_set_level(&mut self, nick: &str, level: Level) -> Result<(), ControlError> {
        let online = self.find_str(nick);
        let account = self.store.get(nick);
        if online.is_none() && account.is_none() {
            return Err(ControlError::UnknownUser(nick.to_owned()));
        }
        match (online, account) {
            (Some(id), _) => self.apply_level(id, level),
            (None, Some(mut acc)) => {
                acc.level = level;
                self.store.update(acc);
            }
            (None, None) => {}
        }
        let me = self.cfg.name.clone();
        self.mod_notice(
            mode::LEVEL,
            &format!("{me} set the level of {nick} to {level}"),
            false,
        );
        self.relay(
            ty::SET_LEVEL,
            &me,
            format!("{nick} {level}").as_bytes(),
            None,
        );
        Ok(())
    }

    pub fn ctl_muzzle(&mut self, nick: &str, on: bool, reason: &str) -> Result<(), ControlError> {
        self.online_check(nick)?;
        let p = Out::new()
            .word(nick.as_bytes())
            .quoted(reason.as_bytes())
            .finish();
        let a = self.me();
        self.on_muzzle(&a, if on { ty::MUZZLE } else { ty::UNMUZZLE }, &p, None);
        Ok(())
    }

    pub fn ctl_remove_account(&mut self, nick: &str) -> Result<(), ControlError> {
        if self.store.remove(nick) {
            Ok(())
        } else {
            Err(ControlError::NotRegistered(nick.to_owned()))
        }
    }

    pub fn ctl_create_channel(&mut self, def: ChannelDef) -> Result<(), ControlError> {
        if !self.valid_channel(&def.name) {
            return Err(ControlError::InvalidChannel(def.name));
        }
        let key = ckey(&def.name);
        if self.channels.contains_key(&key) {
            return Err(ControlError::ChannelExists(def.name));
        }
        self.install_channel(&def);
        self.cfg.channels.push(def);
        Ok(())
    }

    /// Make the channel of `def` exist as a predefined one.
    fn install_channel(&mut self, def: &ChannelDef) {
        let mut c = Channel::new(&def.name, def.topic.clone(), true);
        c.level = def.level;
        c.limit = def.limit;
        self.channels.insert(ckey(&def.name), c);
    }

    pub fn ctl_remove_channel(&mut self, name: &str) -> Result<(), ControlError> {
        let key = ckey(name);
        if !self.channels.contains_key(&key) {
            return Err(ControlError::NoSuchChannel(name.to_owned()));
        }
        let a = self.me();
        self.on_drop_channel(&a, name.as_bytes(), None);
        self.cfg.channels.retain(|d| ckey(&d.name) != key);
        Ok(())
    }

    /// Replace the configuration with `new` where that can take effect on a running server and
    /// return the names of the settings that need a restart (they keep their old value).
    pub fn ctl_reload(&mut self, mut new: ServerConfig) -> ReloadReport {
        let old = &self.cfg;
        let mut restart = Vec::new();
        macro_rules! keep {
            ($($f:ident),*) => {$(
                if new.$f != old.$f {
                    restart.push(stringify!($f));
                    new.$f = old.$f.clone();
                }
            )*};
        }
        keep!(
            name,
            bind,
            index_path_depth,
            index_ignore_suffix,
            file_count_threshold,
            stop_words,
            blocked_names,
            max_total_index_bytes
        );
        let old_defs = std::mem::take(&mut self.cfg.channels);
        self.cfg = new;
        // channels: the ones that left the list go, the others are created or adjusted
        for d in &old_defs {
            let key = ckey(&d.name);
            if !self.cfg.channels.iter().any(|n| ckey(&n.name) == key)
                && self.channels.contains_key(&key)
            {
                let a = self.me();
                self.on_drop_channel(&a, d.name.as_bytes(), None);
            }
        }
        for d in self.cfg.channels.clone() {
            let key = ckey(&d.name);
            let old_topic = old_defs
                .iter()
                .find(|o| ckey(&o.name) == key)
                .map(|o| o.topic.clone());
            match self.channels.get_mut(&key) {
                Some(c) => {
                    c.predefined = true;
                    c.level = d.level;
                    c.limit = d.limit;
                    if old_topic.is_some_and(|t| t != d.topic) {
                        c.topic.clone_from(&d.topic);
                    }
                }
                None => self.install_channel(&d),
            }
        }
        ReloadReport {
            restart_required: restart,
        }
    }
}

impl Server {
    fn control<R>(&self, f: impl FnOnce(&mut Core) -> R) -> R {
        let mut core = self.inner.shared.lock();
        let r = f(&mut core);
        core.flush_doomed();
        r
    }

    /// Everybody online on the network (local and linked), sorted by nick.
    #[must_use]
    pub fn users(&self) -> Vec<NapUserInfo> {
        let core = self.inner.shared.lock();
        let mut v: Vec<NapUserInfo> = core.users.values().map(Core::user_info).collect();
        v.sort_by(|a, b| {
            a.nick
                .to_ascii_lowercase()
                .cmp(&b.nick.to_ascii_lowercase())
        });
        v
    }

    /// One user, by nick (case-insensitive).
    #[must_use]
    pub fn user(&self, nick: &str) -> Option<NapUserInfo> {
        let core = self.inner.shared.lock();
        let id = core.find_str(nick)?;
        core.users.get(&id).map(Core::user_info)
    }

    /// The active bans, address bans first.
    #[must_use]
    pub fn bans(&self) -> Vec<NapBan> {
        let mut core = self.inner.shared.lock();
        core.bans.expire(super::core::unix_now());
        core.bans
            .ips
            .iter()
            .chain(&core.bans.nicks)
            .map(NapBan::from)
            .collect()
    }

    /// Every registered account, sorted by nick; empty for a [`UserStore`](super::UserStore)
    /// that cannot enumerate. Password hashes are included, as in the store.
    #[must_use]
    pub fn accounts(&self) -> Vec<NapAccount> {
        let core = self.inner.shared.lock();
        let mut v = core.store.accounts();
        v.sort_by(|a, b| {
            a.nick
                .to_ascii_lowercase()
                .cmp(&b.nick.to_ascii_lowercase())
        });
        v
    }

    /// Delete the account `nick`. A user that is online with it stays until it leaves.
    ///
    /// # Errors
    /// The nick is not registered.
    pub fn remove_account(&self, nick: &str) -> Result<(), ControlError> {
        self.control(|c| c.ctl_remove_account(nick))
    }

    /// Disconnect `nick` (same as `610`; a user on a linked server is killed there).
    ///
    /// # Errors
    /// Nobody of that nick is online.
    pub fn kick(&self, nick: &str, reason: &str) -> Result<(), ControlError> {
        self.control(|c| c.ctl_kick(nick, reason))
    }

    /// Ban a nick, an address pattern (`a.b.c.d`, `a.b.c.`, `*`/`?` wildcards) or `nick!pattern`
    /// for `seconds` (0: until lifted) and disconnect the users it matches (same as `612`).
    ///
    /// # Errors
    /// The target is empty or contains blanks.
    pub fn ban(&self, target: &str, reason: &str, seconds: u64) -> Result<(), ControlError> {
        self.control(|c| c.ctl_ban(target, reason, seconds))
    }

    /// Lift a ban (same as `614`).
    ///
    /// # Errors
    /// There is no such ban.
    pub fn unban(&self, target: &str) -> Result<(), ControlError> {
        self.control(|c| c.ctl_unban(target))
    }

    /// Set the level of an online user or of a registered account (same as `606`).
    ///
    /// # Errors
    /// The nick is neither online nor registered.
    pub fn set_level(&self, nick: &str, level: Level) -> Result<(), ControlError> {
        self.control(|c| c.ctl_set_level(nick, level))
    }

    /// Muzzle (`on`) or unmuzzle an online user (same as `622`/`623`).
    ///
    /// # Errors
    /// Nobody of that nick is online.
    pub fn muzzle(&self, nick: &str, on: bool, reason: &str) -> Result<(), ControlError> {
        self.control(|c| c.ctl_muzzle(nick, on, reason))
    }

    /// The channels that exist now, sorted by name.
    #[must_use]
    pub fn channels(&self) -> Vec<ChannelSummary> {
        let core = self.inner.shared.lock();
        let mut v: Vec<ChannelSummary> = core
            .channels
            .values()
            .map(|c| ChannelSummary {
                name: c.name.clone(),
                topic: c.topic.clone(),
                members: c.members.len(),
                level: c.level,
                limit: c.limit,
                predefined: c.predefined,
            })
            .collect();
        v.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        });
        v
    }

    /// Create a channel that stays when it is empty, and add it to the configured channels.
    ///
    /// # Errors
    /// The name is not a valid channel name, or the channel exists.
    pub fn create_channel(&self, def: ChannelDef) -> Result<(), ControlError> {
        self.control(|c| c.ctl_create_channel(def))
    }

    /// Remove a channel: its members are parted and it leaves the configured channels (same as
    /// `10207`).
    ///
    /// # Errors
    /// The channel does not exist.
    pub fn remove_channel(&self, name: &str) -> Result<(), ControlError> {
        self.control(|c| c.ctl_remove_channel(name))
    }

    /// The configuration in force, with runtime changes.
    #[must_use]
    pub fn config(&self) -> ServerConfig {
        self.inner.shared.lock().cfg.clone()
    }

    /// Change one `810` variable (see [`ServerConfig::variable_names`]).
    ///
    /// # Errors
    /// The variable is unknown or the value does not parse.
    pub fn set_variable(&self, name: &str, value: &str) -> Result<(), ControlError> {
        self.control(|c| c.cfg.set_var(name, value))
    }

    /// Apply a new configuration to the running server: limits and timers, MOTD, peers, the
    /// channel list (channels that left it are removed, new ones created) and everything else
    /// that is read while serving. The report names the settings that only a restart can
    /// change (`name`, `bind`, the index tuning); they keep their current value. Open links and
    /// connections stay.
    #[allow(clippy::must_use_candidate)]
    pub fn reload(&self, cfg: ServerConfig) -> ReloadReport {
        self.control(|c| c.ctl_reload(cfg))
    }
}
