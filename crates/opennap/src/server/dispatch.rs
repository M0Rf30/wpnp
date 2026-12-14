//! Command dispatch: one table for local clients and for commands relayed over links.

use std::sync::atomic::Ordering;

use tokio::time::Instant;
use zeroize::Zeroizing;

use super::actor::Actor;
use super::core::{Core, after, mode};
use super::{LinkId, UserId};
use crate::proto::{Args, Level, NapFrame, ty};

/// Commands that never count towards the flood limit (bulk share uploads and keep-alive).
const FLOOD_EXEMPT: [u16; 5] = [
    ty::SHARE_ADD,
    ty::SHARE_REMOVE,
    ty::HOTLIST_ADD,
    ty::HOTLIST_ADD2,
    ty::SHARE_ADD_DIR,
];

impl Core {
    /// Until when the connection of `id` must not be read (flood control), once.
    pub fn take_flood_pause(&mut self, id: UserId) -> Option<Instant> {
        self.users.get_mut(&id)?.conn.as_mut()?.flood_pause.take()
    }

    /// A command from a logged-in local user.
    pub fn client_frame(&mut self, id: UserId, f: NapFrame) {
        let now = Instant::now();
        let flood = (self.cfg.flood_commands, self.cfg.flood_time);
        let exempt = FLOOD_EXEMPT.contains(&f.ty) || f.ty == ty::SHARE_ADD_TYPED;
        let Some(c) = self.users.get_mut(&id).and_then(|u| u.conn.as_mut()) else {
            return;
        };
        c.last_rx = now;
        c.ping_sent = None;
        self.metrics.frames_in.fetch_add(1, Ordering::Relaxed);
        let st = self.cmd_stats.entry(f.ty).or_default();
        st.0 += 1;
        st.1 += f.payload.len() as u64;
        let Some(c) = self.users.get_mut(&id).and_then(|u| u.conn.as_mut()) else {
            return;
        };
        if !exempt && flood.0 != 0 {
            if now.duration_since(c.flood_start) >= flood.1 {
                c.flood_start = now;
                c.flood_count = 0;
            }
            c.flood_count += 1;
            if c.flood_count >= flood.0 {
                // the reference server stops reading from the client until the window ends
                c.flood_pause = Some(after(c.flood_start, flood.1));
                let ip = c.peer;
                let nick = self.nick_of(id);
                self.mod_notice(mode::FLOOD, &format!("Flooding from {nick}!{ip}"), false);
            }
        }
        let Some(a) = self.actor(id) else { return };
        let p = f.payload.clone();
        match f.ty {
            ty::SHARE_ADD | ty::SHARE_ADD_DIR | ty::SHARE_ADD_TYPED => self.on_share(id, &f),
            ty::SHARE_REMOVE => self.on_unshare(id, &p),
            ty::UNSHARE_ALL => self.on_unshare_all(id),
            ty::SEARCH => self.on_search(id, &f),
            ty::RESUME_SEARCH => self.on_resume_search(id, &p),
            ty::DOWNLOAD_BEGIN | ty::DOWNLOAD_END | ty::UPLOAD_BEGIN | ty::UPLOAD_END => {
                self.on_counter(id, f.ty);
            }
            ty::HOTLIST_ADD | ty::HOTLIST_ADD2 => self.on_hotlist_add(id, &p),
            ty::HOTLIST_REMOVE => self.on_hotlist_remove(id, &p),
            ty::IGNORE_LIST | ty::IGNORE_ADD | ty::IGNORE_REMOVE | ty::IGNORE_CLEAR => {
                self.on_ignore(id, f.ty, &p);
            }
            ty::SPEED_REQUEST => self.on_speed_request(id, &p),
            ty::WHOIS => self.on_whois(id, &p),
            ty::CHANGE_SPEED | ty::CHANGE_PASSWORD | ty::CHANGE_EMAIL | ty::CHANGE_PORT => {
                self.on_account_change(id, &f, None);
            }
            ty::PING_SERVER => self.on_ping_server(id, &p),
            ty::OPTIONAL_PORTS | ty::LOGIN_OPTIONS | ty::UPGRADE => {}
            ty::VERSION_CHECK => self.send_empty(id, ty::VERSION_CHECK),
            ty::STATS => self.send_stats(id),
            ty::MOTD => {
                for m in self.motd_frames(id) {
                    self.send(id, m);
                }
            }
            ty::NICK_CHECK => {
                let r = self.nick_check(&p);
                self.send(id, r);
            }
            ty::CHANNEL_LIST => self.on_list_channels(id),
            ty::CHANNEL_LIST_EXT => self.on_list_channels_ext(id),
            ty::CHANNEL_USERS => self.on_channel_users(id, &p),
            ty::CHANNEL_BAN_LIST => self.on_chan_ban_list(id, &p),
            ty::CHANNEL_OP_LIST => self.on_op_list(id, &p),
            ty::BAN_LIST => self.on_ban_list(id),
            ty::SET_PASSWORD => self.on_set_password(id, &p),
            ty::CONFIG_RESET => self.on_config_reset(id, &p),
            ty::SERVER_VERSION => self.on_version(id),
            ty::CONFIG => self.on_config(id, &p),
            ty::LINK_SERVER => self.on_link_server(id, &p),
            ty::UNLINK_SERVER => self.on_unlink_server(id, &p),
            ty::REMOVE_SERVER => self.on_remove_server(id, &p),
            ty::LIST_LINKS => self.on_list_links(id),
            ty::STATS_USAGE
            | ty::STATS_SEARCH_CACHE
            | ty::REHASH
            | ty::STATS_CLIENTS
            | ty::WHICH_SERVER
            | ty::PING_ALL_SERVERS
            | ty::WHO_WAS
            | ty::HISTOGRAMS
            | ty::STATS_ADMIN => self.on_report(id, f.ty, &p),
            ty::REGISTER => self.on_register(id, &p),
            ty::USER_MODE => self.on_user_mode(id, &p),
            ty::DISCONNECT => self.disconnect(id, false),
            _ => {
                if !self.dispatch_actor(&a, &f, None) {
                    // the reference server answers a command it does not know (07 §19)
                    self.send_notice(id, format!("Unknown command code {}", f.ty));
                }
            }
        }
        self.flush_doomed();
    }

    /// The password that command `f` of `id` needs hashed before the lock is taken: `701`
    /// (own password), `753` and `10200` (for an admin). `None` when the command does not
    /// hash, is not allowed or does not parse; the handler then answers without hashing.
    pub fn password_to_hash(&self, id: UserId, f: &NapFrame) -> Option<Zeroizing<Vec<u8>>> {
        match f.ty {
            ty::CHANGE_PASSWORD => {
                let u = self.users.get(&id)?;
                (u.is_local() && self.store.get(&u.nick).is_some())
                    .then(|| Zeroizing::new(f.payload.to_vec()))
            }
            ty::SET_PASSWORD | ty::REGISTER => {
                if self.level_of(id) < Level::Admin {
                    return None;
                }
                let mut args = Args::new(&f.payload);
                args.word()?;
                args.word().map(|w| Zeroizing::new(w.to_vec()))
            }
            _ => None,
        }
    }

    /// Commands that act on behalf of a user or server and may cross links. `false` when
    /// `f` is not a command this server knows.
    pub fn dispatch_actor(&mut self, a: &Actor, f: &NapFrame, src: Option<LinkId>) -> bool {
        let p = &f.payload[..];
        let mut known = true;
        match f.ty {
            // messaging and transfers
            ty::PRIVATE_MSG => self.on_private(a, p),
            ty::PING_USER | ty::PONG_USER => self.on_ping_user(a, f.ty, p),
            ty::DOWNLOAD_REQUEST | ty::PUSH_REQUEST => self.on_download_request(a, f.ty, p),
            // a download request relayed over a link arrives as the uploader's `607` (07 §12.5)
            ty::UPLOAD_REQUEST if !a.local => {
                // a 607 for a firewalled uploader of ours is a relayed push request (500)
                let firewalled = Args::new(p)
                    .word()
                    .and_then(|n| self.find(n))
                    .is_some_and(|u| self.users[&u].port == 0);
                let t = if firewalled {
                    ty::PUSH_REQUEST
                } else {
                    ty::DOWNLOAD_REQUEST
                };
                self.on_download_request(a, t, p);
            }
            ty::BROWSE => self.on_browse(a, p),
            ty::DIRECT_BROWSE => self.on_direct_browse(a, p),
            ty::UPLOAD_ACCEPT if a.local => self.on_upload_accept(a, p),
            ty::ACCEPT_FAILED if a.local => self.on_accept_failed(a, p),
            ty::LIMIT_REACHED if a.local => self.on_limit_reached(a, p),
            ty::CANT_CONNECT if a.local => self.on_cant_connect(a, p),
            ty::DIRECT_BROWSE_ACCEPT if a.local => self.on_direct_browse_accept(a, p),
            // channels
            ty::CHANNEL_JOIN => self.on_join(a, p, src),
            ty::CHANNEL_PART => self.on_part(a, p, src),
            ty::CHANNEL_PUBLIC | ty::CHANNEL_EMOTE => self.on_say(a, f, src),
            ty::CHANNEL_TOPIC => self.on_topic(a, p, src),
            ty::CHANNEL_KICK => self.on_kick(a, p, src),
            ty::CHANNEL_CLEAR => self.on_clear_channel(a, p, src),
            ty::CHANNEL_DROP => self.on_drop_channel(a, p, src),
            ty::CHANNEL_LEVEL | ty::CHANNEL_LIMIT => self.on_chan_setting(a, f, src),
            ty::CHANNEL_BAN | ty::CHANNEL_UNBAN | ty::CHANNEL_CLEAR_BANS => {
                self.on_chan_ban(a, f, src);
            }
            ty::CHANNEL_OP
            | ty::CHANNEL_DEOP
            | ty::CHANNEL_VOICE
            | ty::CHANNEL_UNVOICE
            | ty::CHANNEL_MUZZLE
            | ty::CHANNEL_UNMUZZLE => self.on_chan_user_op(a, f, src),
            ty::CHANNEL_WALLOP => self.on_wallop(a, p, src),
            ty::CHANNEL_MODE => self.on_chan_mode(a, p, src),
            ty::CHANNEL_INVITE => self.on_invite(a, p, src),
            // account changes of a user on another server
            ty::CHANGE_SPEED | ty::CHANGE_PORT | ty::CHANGE_PASSWORD | ty::CHANGE_EMAIL
                if !a.local =>
            {
                if let Some(id) = a.id {
                    self.on_account_change(id, f, src);
                }
            }
            // moderation
            ty::SET_LEVEL => self.on_set_level(a, p, src),
            ty::KILL => self.on_kill(a, p, src),
            ty::NUKE => self.on_nuke(a, p, src),
            ty::UNNUKE => self.on_unnuke(a, p, src),
            ty::BAN => self.on_ban(a, p, src),
            ty::UNBAN => self.on_unban(a, p, src),
            ty::FORCE_PORT => self.on_force_port(a, p, src),
            ty::SET_USER_SPEED => self.on_set_speed(a, p, src),
            ty::MUZZLE | ty::UNMUZZLE => self.on_muzzle(a, f.ty, p, src),
            ty::MOD_MESSAGE => self.on_mod_message(a, p, src),
            ty::GLOBAL_MESSAGE => self.on_global_message(a, p, src),
            ty::CLOAK => self.on_cloak(a, p, src),
            ty::USER_FLAGS => self.on_user_flags(a, p, src),
            ty::REDIRECT | ty::RECONNECT => self.on_redirect(a, f.ty, p, src),
            ty::KILL_SERVER => self.on_kill_server(a, p, src),
            ty::MASS_KILL => self.on_mass_kill(a, p, src),
            _ => known = false,
        }
        known
    }
}

impl Core {
    /// Once-a-second housekeeping.
    pub fn tick(&mut self) {
        use crate::proto::{Out, ty};

        let now = Instant::now();
        self.flush_share_totals();
        self.link_tick();

        // keep-alive for local clients
        let (interval, ping_timeout) = (self.cfg.ping_interval, self.cfg.ping_timeout);
        let name = self.cfg.name.clone();
        let mut ping = Vec::new();
        let mut drop_ids = Vec::new();
        for (id, u) in &mut self.users {
            let Some(c) = u.conn.as_mut() else { continue };
            match c.ping_sent {
                Some(t) if now.duration_since(t) >= ping_timeout => drop_ids.push(*id),
                None if now.duration_since(c.last_rx) >= interval => {
                    c.ping_sent = Some(now);
                    ping.push(*id);
                }
                Some(_) | None => {}
            }
        }
        for id in ping {
            let f = super::core::frame(ty::PING_USER, Out::new().word(name.as_bytes()));
            self.send(id, f);
        }
        for id in drop_ids {
            self.send_notice(id, "ping timeout");
            self.disconnect(id, true);
        }

        if now.duration_since(self.last_stats) >= self.cfg.stats_interval {
            self.last_stats = now;
            let f = self.stats_frame();
            self.broadcast_local(&f, |_| true);
        }
        if now.duration_since(self.last_expire) >= std::time::Duration::from_secs(3600) {
            self.last_expire = now;
            if self.cfg.nick_expire_days > 0 {
                let before = super::core::unix_now()
                    .saturating_sub(self.cfg.nick_expire_days.saturating_mul(86400));
                self.store.expire(before);
            }
        }
        let keep = std::time::Duration::from_secs(600);
        self.ips.retain(|_, s| {
            // failed attempts count for a minute only (see `login_precheck`)
            while s
                .bad_logins
                .front()
                .is_some_and(|b| now.duration_since(*b).as_secs() >= 60)
            {
                s.bad_logins.pop_front();
            }
            s.conns > 0
                || s.hashing > 0
                || !s.bad_logins.is_empty()
                || s.last_login.is_some_and(|t| now.duration_since(t) < keep)
                || s.last_register
                    .is_some_and(|t| now.duration_since(t) < keep)
        });
        self.expire_pending(now);
        self.flush_doomed();
    }
}
