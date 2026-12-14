//! Channel operators: kick, bans, modes, invites and the state sent to a new peer.

use super::{
    Actor, Args, ChanBan, Core, Level, LinkId, NapFrame, Out, UserId, ckey, clip, cmode, frame,
    lossy, target_matches, ty, unix_now,
};

impl Core {
    pub(super) fn may_operate(&self, a: &Actor, key: &str) -> bool {
        a.level >= Level::Moderator
            || a.id
                .is_some_and(|i| self.channels.get(key).is_some_and(|c| c.ops.contains(&i)))
    }

    /// `829`: kick.
    pub fn on_kick(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        let mut args = Args::new(p);
        let (Some(name), Some(nick)) = (args.word().map(lossy), args.word()) else {
            return;
        };
        let reason = lossy(args.field_or_rest());
        let key = ckey(&name);
        if !self.channels.contains_key(&key) {
            self.reply_notice(a, "channel does not exist");
            return;
        }
        if !self.may_operate(a, &key) {
            self.reply_notice(a, "permission denied");
            return;
        }
        let Some(target) = self.find(nick) else {
            self.reply_notice(a, "user is not online");
            return;
        };
        if !self.channels[&key].members.contains(&target) {
            self.reply_notice(a, "user is not in that channel");
            return;
        }
        if self.level_of(target) >= Level::Moderator && a.level < self.level_of(target) {
            self.reply_notice(a, "permission denied");
            return;
        }
        let cname = self.channels[&key].name.clone();
        let reason = clip(&reason, self.cfg.max_reason).to_owned();
        if self
            .users
            .get(&target)
            .is_some_and(crate::server::core::User::is_local)
        {
            self.send_notice(
                target,
                format!("{} kicked you from {cname}: {reason}", a.name),
            );
            self.send(
                target,
                frame(ty::CHANNEL_PART, Out::new().word(cname.as_bytes())),
            );
        }
        self.leave_channel_silent(target, &key);
        let tn = self.nick_of(target);
        self.relay(
            ty::CHANNEL_KICK,
            &a.name,
            &Out::new()
                .word(cname.as_bytes())
                .word(tn.as_bytes())
                .quoted(reason.as_bytes())
                .finish(),
            src,
        );
    }

    /// `820`: part everyone.
    pub fn on_clear_channel(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        let Some(name) = Args::new(p).word().map(lossy) else {
            return;
        };
        let key = ckey(&name);
        if !self.channels.contains_key(&key) {
            self.reply_notice(a, "channel does not exist");
            return;
        }
        if !self.may_operate(a, &key) {
            self.reply_notice(a, "permission denied");
            return;
        }
        self.empty_channel(&key);
        self.relay(ty::CHANNEL_CLEAR, &a.name, name.as_bytes(), src);
    }

    pub(super) fn empty_channel(&mut self, key: &str) {
        let Some(c) = self.channels.get(key) else {
            return;
        };
        let (cname, members) = (c.name.clone(), c.members.clone());
        for m in members {
            if self
                .users
                .get(&m)
                .is_some_and(crate::server::core::User::is_local)
            {
                self.send(
                    m,
                    frame(ty::CHANNEL_PART, Out::new().word(cname.as_bytes())),
                );
            }
            if let Some(u) = self.users.get_mut(&m) {
                u.channels.retain(|x| x != key);
            }
        }
        if let Some(c) = self.channels.get_mut(key) {
            c.members.clear();
            c.ops.clear();
            c.voice.clear();
            c.muzzled.clear();
            if !c.predefined {
                self.channels.remove(key);
            }
        }
    }

    /// `10207`: remove a channel altogether.
    pub fn on_drop_channel(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        let Some(name) = Args::new(p).word().map(lossy) else {
            return;
        };
        let key = ckey(&name);
        if a.level < Level::Moderator {
            self.reply_notice(a, "permission denied");
            return;
        }
        if !self.channels.contains_key(&key) {
            self.reply_notice(a, "channel does not exist");
            return;
        }
        self.empty_channel(&key);
        self.channels.remove(&key);
        self.relay(ty::CHANNEL_DROP, &a.name, name.as_bytes(), src);
    }

    /// `823`: min level, `826`: limit.
    pub fn on_chan_setting(&mut self, a: &Actor, f: &NapFrame, src: Option<LinkId>) {
        let mut args = Args::new(&f.payload);
        let Some(name) = args.word().map(lossy) else {
            return;
        };
        let key = ckey(&name);
        let Some(c) = self.channels.get(&key) else {
            self.reply_notice(a, "channel does not exist");
            return;
        };
        let cname = c.name.clone();
        let Some(val) = args.word().map(<[u8]>::to_vec) else {
            let v = if f.ty == ty::CHANNEL_LEVEL {
                c.level.name().to_owned()
            } else {
                c.limit.to_string()
            };
            if let (true, Some(id)) = (a.local, a.id) {
                self.send(
                    id,
                    frame(f.ty, Out::new().word(cname.as_bytes()).word(v.as_bytes())),
                );
            }
            return;
        };
        if !self.may_operate(a, &key) {
            self.reply_notice(a, "permission denied");
            return;
        }
        // an update that came over a link is forwarded with the stamp it was announced with
        let stamp = match src {
            Some(_) => args.number().unwrap_or_else(unix_now),
            None => unix_now(),
        };
        if f.ty == ty::CHANNEL_LEVEL {
            let lvl = Level::from_name(&val).or_else(|| {
                crate::proto::parse_u64(&val)
                    .and_then(|n| u8::try_from(n).ok())
                    .and_then(Level::from_u8)
            });
            let Some(lvl) = lvl else {
                self.reply_notice(a, "invalid level");
                return;
            };
            if lvl > a.level && a.level < Level::Elite {
                self.reply_notice(a, "permission denied");
                return;
            }
            let Some(c) = self.channels.get_mut(&key) else {
                return;
            };
            if src.is_some() && !link_update_wins(c.level_stamp, stamp, c.level == lvl) {
                return;
            }
            c.level = lvl;
            c.level_stamp = (lvl != Level::User).then_some(stamp);
            self.relay(
                f.ty,
                &a.name,
                &Out::new()
                    .word(cname.as_bytes())
                    .word(lvl.name().as_bytes())
                    .num(stamp)
                    .finish(),
                src,
            );
        } else {
            let Some(n) = crate::proto::parse_u64(&val).and_then(|n| u32::try_from(n).ok()) else {
                self.reply_notice(a, "invalid limit");
                return;
            };
            let Some(c) = self.channels.get_mut(&key) else {
                return;
            };
            if src.is_some() && !link_update_wins(c.limit_stamp, stamp, c.limit == n) {
                return;
            }
            c.limit = n;
            c.limit_stamp = (n != 0).then_some(stamp);
            self.relay(
                f.ty,
                &a.name,
                &Out::new().word(cname.as_bytes()).num(n).num(stamp).finish(),
                src,
            );
        }
    }

    /// `420`: ban list.
    pub fn on_chan_ban_list(&mut self, uid: UserId, p: &[u8]) {
        let Some(name) = Args::new(p).word().map(lossy) else {
            return;
        };
        let key = ckey(&name);
        let Some(c) = self.channels.get(&key) else {
            self.send_notice(uid, "channel does not exist");
            return;
        };
        let rows = c.bans.clone();
        for b in rows {
            self.send(
                uid,
                frame(
                    ty::CHANNEL_BAN_ENTRY,
                    Out::new()
                        .word(b.target.as_bytes())
                        .word(b.setter.as_bytes())
                        .quoted(b.reason.as_bytes())
                        .num(b.time)
                        .num(b.timeout),
                ),
            );
        }
        self.send_empty(uid, ty::CHANNEL_BAN_LIST);
    }

    /// `422`/`423`/`424`.
    pub fn on_chan_ban(&mut self, a: &Actor, f: &NapFrame, src: Option<LinkId>) {
        let mut args = Args::new(&f.payload);
        let Some(name) = args.word().map(lossy) else {
            return;
        };
        let key = ckey(&name);
        if !self.channels.contains_key(&key) {
            self.reply_notice(a, "channel does not exist");
            return;
        }
        if !self.may_operate(a, &key) {
            self.reply_notice(a, "permission denied");
            return;
        }
        let cname = self.channels[&key].name.clone();
        match f.ty {
            ty::CHANNEL_BAN => {
                let Some(target) = args.word().map(lossy) else {
                    return;
                };
                let reason = clip(&lossy(args.field_or_rest()), self.cfg.max_reason).to_owned();
                let ban = ChanBan {
                    target: target.clone(),
                    setter: a.name.clone(),
                    reason: reason.clone(),
                    time: unix_now(),
                    timeout: 0,
                };
                let c = self.channels.get_mut(&key).expect("checked");
                if let Some(s) = c
                    .bans
                    .iter_mut()
                    .find(|b| b.target.eq_ignore_ascii_case(&target))
                {
                    *s = ban;
                } else if c.bans.len() < 256 {
                    c.bans.push(ban);
                } else {
                    self.reply_notice(a, "channel ban list full");
                    return;
                }
                // Banned members leave at once.
                let victims: Vec<UserId> = self.channels[&key]
                    .members
                    .iter()
                    .copied()
                    .filter(|m| {
                        self.users.get(m).is_some_and(|u| {
                            u.level < Level::Moderator
                                && target_matches(&target, &u.nick, &u.ip.to_string())
                        })
                    })
                    .collect();
                for v in victims {
                    if self
                        .users
                        .get(&v)
                        .is_some_and(crate::server::core::User::is_local)
                    {
                        self.send_notice(
                            v,
                            format!("{} banned you from {cname}: {reason}", a.name),
                        );
                        self.send(
                            v,
                            frame(ty::CHANNEL_PART, Out::new().word(cname.as_bytes())),
                        );
                    }
                    self.leave_channel_silent(v, &key);
                }
                self.relay(
                    f.ty,
                    &a.name,
                    &Out::new()
                        .word(cname.as_bytes())
                        .word(target.as_bytes())
                        .quoted(reason.as_bytes())
                        .finish(),
                    src,
                );
            }
            ty::CHANNEL_UNBAN => {
                let Some(target) = args.word().map(lossy) else {
                    return;
                };
                if let Some(c) = self.channels.get_mut(&key) {
                    c.bans.retain(|b| !b.target.eq_ignore_ascii_case(&target));
                }
                self.relay(
                    f.ty,
                    &a.name,
                    &Out::new()
                        .word(cname.as_bytes())
                        .word(target.as_bytes())
                        .finish(),
                    src,
                );
            }
            _ => {
                if let Some(c) = self.channels.get_mut(&key) {
                    c.bans.clear();
                }
                self.relay(f.ty, &a.name, cname.as_bytes(), src);
            }
        }
    }

    /// `10204`/`10205`/`10211`..`10214`: operator, voice and channel-muzzle changes.
    pub fn on_chan_user_op(&mut self, a: &Actor, f: &NapFrame, src: Option<LinkId>) {
        let mut args = Args::new(&f.payload);
        let Some(name) = args.word().map(lossy) else {
            return;
        };
        let key = ckey(&name);
        if !self.channels.contains_key(&key) {
            self.reply_notice(a, "channel does not exist");
            return;
        }
        if !self.may_operate(a, &key) {
            self.reply_notice(a, "permission denied");
            return;
        }
        let cname = self.channels[&key].name.clone();
        let mut applied = Vec::new();
        while let Some(n) = args.word() {
            let Some(t) = self.find(n) else { continue };
            let Some(c) = self.channels.get_mut(&key) else {
                return;
            };
            if !c.members.contains(&t) {
                continue;
            }
            // staff is protected from channel operators like in `on_kick`
            let tlevel = self.level_of(t);
            if tlevel >= Level::Moderator && a.level < tlevel {
                self.reply_notice(a, "permission denied");
                continue;
            }
            let Some(c) = self.channels.get_mut(&key) else {
                return;
            };
            let (set, on) = match f.ty {
                ty::CHANNEL_OP => (&mut c.ops, true),
                ty::CHANNEL_DEOP => (&mut c.ops, false),
                ty::CHANNEL_VOICE => (&mut c.voice, true),
                ty::CHANNEL_UNVOICE => (&mut c.voice, false),
                ty::CHANNEL_MUZZLE => (&mut c.muzzled, true),
                _ => (&mut c.muzzled, false),
            };
            let changed = if on { set.insert(t) } else { set.remove(&t) };
            if changed {
                let tn = self.nick_of(t);
                let what = match f.ty {
                    ty::CHANNEL_OP => "made an operator of",
                    ty::CHANNEL_DEOP => "removed as operator of",
                    ty::CHANNEL_VOICE => "given voice on",
                    ty::CHANNEL_UNVOICE => "stripped of voice on",
                    ty::CHANNEL_MUZZLE => "muzzled on",
                    _ => "unmuzzled on",
                };
                if self
                    .users
                    .get(&t)
                    .is_some_and(crate::server::core::User::is_local)
                {
                    self.send_notice(t, format!("{} {what} {cname}: you", a.name));
                }
                applied.push(tn);
            }
        }
        if !applied.is_empty() {
            let mut out = Out::new().word(cname.as_bytes());
            for n in &applied {
                out = out.word(n.as_bytes());
            }
            self.relay(f.ty, &a.name, &out.finish(), src);
        }
    }

    /// `10208`: wallop to channel operators.
    pub fn on_wallop(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        let mut args = Args::new(p);
        let Some(name) = args.word().map(lossy) else {
            return;
        };
        let text = args.rest().to_vec();
        let key = ckey(&name);
        let Some(c) = self.channels.get(&key) else {
            self.reply_notice(a, "channel does not exist");
            return;
        };
        if !self.may_operate(a, &key) {
            self.reply_notice(a, "permission denied");
            return;
        }
        let cname = c.name.clone();
        let ops: Vec<UserId> = c.ops.iter().copied().collect();
        let out = frame(
            ty::CHANNEL_WALLOP,
            Out::new()
                .word(cname.as_bytes())
                .word(a.name.as_bytes())
                .rest(&text),
        );
        for o in ops {
            if self
                .users
                .get(&o)
                .is_some_and(crate::server::core::User::is_local)
            {
                self.send(o, out.clone());
            }
        }
        self.relay(
            ty::CHANNEL_WALLOP,
            &a.name,
            &Out::new().word(cname.as_bytes()).rest(&text).finish(),
            src,
        );
    }

    /// `10209`: channel modes.
    pub fn on_chan_mode(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        let mut args = Args::new(p);
        let Some(name) = args.word().map(lossy) else {
            return;
        };
        let key = ckey(&name);
        let Some(c) = self.channels.get(&key) else {
            self.reply_notice(a, "channel does not exist");
            return;
        };
        let cname = c.name.clone();
        let mut changes: Vec<(bool, u32)> = Vec::new();
        while let Some(w) = args.word() {
            let (on, n) = match w.first() {
                Some(b'-') => (false, &w[1..]),
                Some(b'+') => (true, &w[1..]),
                _ => (true, w),
            };
            if let Some((_, bit)) = cmode::NAMES
                .iter()
                .find(|(nm, _)| nm.as_bytes().eq_ignore_ascii_case(n))
            {
                changes.push((on, *bit));
            }
        }
        if changes.is_empty() {
            let s = c.mode_string();
            if let (true, Some(id)) = (a.local, a.id) {
                self.send(
                    id,
                    frame(
                        ty::CHANNEL_MODE,
                        Out::new().word(cname.as_bytes()).rest(s.as_bytes()),
                    ),
                );
            }
            return;
        }
        if !self.may_operate(a, &key) {
            self.reply_notice(a, "permission denied");
            return;
        }
        let c = self.channels.get_mut(&key).expect("checked");
        for (on, bit) in changes {
            if on {
                c.modes |= bit;
            } else {
                c.modes &= !bit;
            }
        }
        let s = c.mode_string();
        let out = frame(
            ty::CHANNEL_MODE,
            Out::new().word(cname.as_bytes()).rest(s.as_bytes()),
        );
        self.chan_broadcast(&key, &out, None, None);
        self.relay(ty::CHANNEL_MODE, &a.name, p, src);
    }

    /// `10210`: invite.
    pub fn on_invite(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        let mut args = Args::new(p);
        let (Some(name), Some(nick)) = (args.word().map(lossy), args.word()) else {
            return;
        };
        let key = ckey(&name);
        if !self.channels.contains_key(&key) {
            self.reply_notice(a, "channel does not exist");
            return;
        }
        if !self.may_operate(a, &key) {
            self.reply_notice(a, "permission denied");
            return;
        }
        let Some(t) = self.find(nick) else {
            self.reply_notice(a, "user is not online");
            return;
        };
        let tn = self.nick_of(t);
        let cname = self.channels[&key].name.clone();
        if let Some(c) = self.channels.get_mut(&key) {
            c.invited.insert(tn.to_ascii_lowercase());
        }
        if self
            .users
            .get(&t)
            .is_some_and(crate::server::core::User::is_local)
        {
            self.send(
                t,
                frame(
                    ty::CHANNEL_INVITE,
                    Out::new().word(cname.as_bytes()).word(a.name.as_bytes()),
                ),
            );
        }
        self.relay(
            ty::CHANNEL_INVITE,
            &a.name,
            &Out::new()
                .word(cname.as_bytes())
                .word(tn.as_bytes())
                .finish(),
            src,
        );
    }

    /// `10206`: operators of a channel.
    pub fn on_op_list(&mut self, uid: UserId, p: &[u8]) {
        let Some(name) = Args::new(p).word().map(lossy) else {
            return;
        };
        let key = ckey(&name);
        let Some(c) = self.channels.get(&key) else {
            self.send_notice(uid, "channel does not exist");
            return;
        };
        let cname = c.name.clone();
        let mut ops: Vec<String> = c.ops.iter().map(|o| self.nick_of(*o)).collect();
        ops.sort();
        for o in ops {
            self.send(
                uid,
                frame(
                    ty::CHANNEL_OP_LIST,
                    Out::new().word(cname.as_bytes()).word(o.as_bytes()),
                ),
            );
        }
        self.send(
            uid,
            frame(ty::CHANNEL_OP_LIST, Out::new().word(cname.as_bytes())),
        );
    }

    /// Frames that rebuild this server's channel state on a new peer.
    pub fn channel_sync_frames(&self) -> Vec<NapFrame> {
        let server = self.cfg.name.clone();
        let mut out = Vec::new();
        for c in self.channels.values() {
            let n = c.name.as_bytes();
            for m in &c.members {
                let Some(u) = self.users.get(m) else { continue };
                out.push(frame(
                    ty::CHANNEL_JOIN,
                    Out::new().word(format!(":{}", u.nick).as_bytes()).word(n),
                ));
                for (set, t) in [
                    (&c.ops, ty::CHANNEL_OP),
                    (&c.voice, ty::CHANNEL_VOICE),
                    (&c.muzzled, ty::CHANNEL_MUZZLE),
                ] {
                    if set.contains(m) {
                        out.push(frame(
                            t,
                            Out::new()
                                .word(format!(":{server}").as_bytes())
                                .word(n)
                                .word(u.nick.as_bytes())
                                .word(format!(":{}", c.created).as_bytes()),
                        ));
                    }
                }
            }
            if c.limit != 0 {
                out.push(frame(
                    ty::CHANNEL_LIMIT,
                    Out::new()
                        .word(format!(":{server}").as_bytes())
                        .word(n)
                        .num(c.limit)
                        .num(c.limit_stamp.unwrap_or_else(unix_now)),
                ));
            }
            if c.level != Level::User {
                out.push(frame(
                    ty::CHANNEL_LEVEL,
                    Out::new()
                        .word(format!(":{server}").as_bytes())
                        .word(n)
                        .word(c.level.name().as_bytes())
                        .num(c.level_stamp.unwrap_or_else(unix_now)),
                ));
            }
            if c.modes != 0 {
                out.push(frame(
                    ty::CHANNEL_MODE,
                    Out::new()
                        .word(format!(":{server}").as_bytes())
                        .word(n)
                        .rest(c.mode_string().as_bytes()),
                ));
            }
            for b in &c.bans {
                out.push(frame(
                    ty::CHANNEL_BAN,
                    Out::new()
                        .word(format!(":{server}").as_bytes())
                        .word(n)
                        .word(b.target.as_bytes())
                        .quoted(b.reason.as_bytes()),
                ));
            }
        }
        out
    }
}

/// Whether a `823`/`826` announced over a link replaces the local setting: the older stamp wins
/// (07 §12.7), and a repeat of what is already set is neither applied nor passed on, so two
/// servers can never bounce the same update. A refused update is not answered (the spec forbids
/// answering back an update that arrived over a link).
fn link_update_wins(ours: Option<u64>, theirs: u64, same_value: bool) -> bool {
    match ours {
        None => !same_value,
        Some(ours) => theirs < ours,
    }
}
