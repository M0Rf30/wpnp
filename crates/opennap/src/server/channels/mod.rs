//! Channels (07 §7): membership, speech, topics, limits, bans, operators, modes.
//!
//! The same handlers serve local users and users learned over links (`Actor`): remote actors
//! were checked by their own server, are re-checked here against the synced record, and every
//! state change is flooded to the other links.

use std::collections::HashSet;

use super::LinkId;
use super::UserId;
use super::actor::Actor;
use super::bans::target_matches;
use super::core::{Core, clip, frame, lossy, notice, unix_now};
use crate::proto::{Args, Level, NapFrame, Out, ty};

mod operators;

/// Channel mode bits (`10209`).
pub mod cmode {
    /// Hidden from lists of non-members.
    pub const PRIVATE: u32 = 1;
    /// Only operators, voiced users and moderators speak.
    pub const MODERATED: u32 = 2;
    /// Joining needs an invitation.
    pub const INVITE: u32 = 4;
    /// Only operators set the topic.
    pub const TOPIC: u32 = 8;
    /// Only registered nicks join.
    pub const REGISTERED: u32 = 16;
    /// Names for `10209`.
    pub const NAMES: [(&str, u32); 5] = [
        ("PRIVATE", PRIVATE),
        ("MODERATED", MODERATED),
        ("INVITE", INVITE),
        ("TOPIC", TOPIC),
        ("REGISTERED", REGISTERED),
    ];
}

/// A channel ban.
#[derive(Clone, Debug)]
pub struct ChanBan {
    /// `nick`, or `nick!ip-pattern`.
    pub target: String,
    /// Who set it.
    pub setter: String,
    /// Reason.
    pub reason: String,
    /// When.
    pub time: u64,
    /// Seconds (0: forever).
    pub timeout: u64,
}

/// One channel.
#[derive(Debug)]
pub struct Channel {
    pub name: String,
    pub topic: String,
    pub members: Vec<UserId>,
    pub ops: HashSet<UserId>,
    pub voice: HashSet<UserId>,
    pub muzzled: HashSet<UserId>,
    pub bans: Vec<ChanBan>,
    pub level: Level,
    pub limit: u32,
    /// Unix time `level` was set (locally or by the peer that announced it); `None` while it is
    /// the default. Links keep the older stamp (07 §12.7) and the burst carries it.
    pub level_stamp: Option<u64>,
    /// Same for `limit`.
    pub limit_stamp: Option<u64>,
    pub modes: u32,
    pub invited: HashSet<String>,
    pub predefined: bool,
    /// Unix time the channel came into being (synchronised with peers).
    pub created: u64,
}

impl Channel {
    pub fn new(name: &str, topic: String, predefined: bool) -> Self {
        Self {
            name: name.to_owned(),
            topic,
            members: Vec::new(),
            ops: HashSet::new(),
            voice: HashSet::new(),
            muzzled: HashSet::new(),
            bans: Vec::new(),
            level: Level::User,
            limit: 0,
            level_stamp: None,
            limit_stamp: None,
            modes: 0,
            invited: HashSet::new(),
            predefined,
            created: super::core::unix_now(),
        }
    }

    fn mode_string(&self) -> String {
        cmode::NAMES
            .iter()
            .filter(|(_, b)| self.modes & b != 0)
            .map(|(n, _)| format!("+{n}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn default_topic(name: &str) -> String {
    format!("Welcome to the {name} channel.")
}

pub(crate) fn ckey(name: &str) -> String {
    name.to_ascii_lowercase()
}

impl Core {
    pub fn create_predefined_channels(&mut self) {
        for d in self.cfg.channels.clone() {
            let mut c = Channel::new(&d.name, d.topic.clone(), true);
            c.level = d.level;
            c.limit = d.limit;
            self.channels.insert(ckey(&d.name), c);
        }
    }

    pub fn valid_channel(&self, name: &str) -> bool {
        let b = name.as_bytes();
        if b.len() < 2 || b.len() > self.cfg.max_channel_length {
            return false;
        }
        if self.cfg.irc_channels && !(b[0] == b'#' || b[0] == b'&') {
            return false;
        }
        b.iter()
            .all(|&c| (b'!'..=b'~').contains(&c) && !b"%$*?\",".contains(&c))
    }

    /// Frame announcing/listing a member: `<channel> <nick> <shared> <speed>`.
    fn member_payload(&self, chan: &str, uid: UserId) -> Out {
        let (nick, shared, speed) = self.users.get(&uid).map_or((String::new(), 0, 0), |u| {
            (u.nick.clone(), u.shared_count(), u.speed)
        });
        Out::new()
            .word(chan.as_bytes())
            .word(nick.as_bytes())
            .num(shared)
            .num(speed)
    }

    fn hidden_from(&self, member: UserId, viewer: UserId) -> bool {
        let cloaked = self.users.get(&member).is_some_and(|u| u.cloaked);
        cloaked && self.level_of(viewer) < Level::Moderator && member != viewer
    }

    /// Send `f` to local members; cloaked `subject` is only shown to moderators when `hide`.
    fn chan_broadcast(
        &mut self,
        key: &str,
        f: &NapFrame,
        except: Option<UserId>,
        hide: Option<UserId>,
    ) {
        let Some(c) = self.channels.get(key) else {
            return;
        };
        let targets: Vec<UserId> = c
            .members
            .iter()
            .copied()
            .filter(|m| Some(*m) != except)
            .filter(|m| self.users.get(m).is_some_and(super::core::User::is_local))
            .filter(|m| hide.is_none_or(|s| !self.hidden_from(s, *m)))
            .collect();
        for t in targets {
            self.send(t, f.clone());
        }
    }

    /// Join without checks; `uid` may be local or remote. Returns `true` when the user became
    /// the channel's first member (and so its operator).
    fn do_join(&mut self, uid: UserId, key: &str, display: &str) -> bool {
        let created = !self.channels.contains_key(key);
        if created {
            self.channels.insert(
                key.to_owned(),
                Channel::new(display, default_topic(display), false),
            );
        }
        let Some(c) = self.channels.get_mut(key) else {
            return false;
        };
        let first = c.members.is_empty();
        if !c.members.contains(&uid) {
            c.members.push(uid);
        }
        c.invited.remove(
            &self
                .users
                .get(&uid)
                .map(|u| u.nick.to_ascii_lowercase())
                .unwrap_or_default(),
        );
        let name = c.name.clone();
        let op = created || (first && !c.predefined);
        if op {
            c.ops.insert(uid);
        }
        if let Some(u) = self.users.get_mut(&uid)
            && !u.channels.iter().any(|x| x == key)
        {
            u.channels.push(key.to_owned());
        }
        let local = self
            .users
            .get(&uid)
            .is_some_and(super::core::User::is_local);
        if local {
            self.send(
                uid,
                frame(ty::CHANNEL_JOIN_OK, Out::new().word(name.as_bytes())),
            );
            let members: Vec<UserId> = self
                .channels
                .get(key)
                .map(|c| c.members.clone())
                .unwrap_or_default();
            for m in members {
                if self.hidden_from(m, uid) {
                    continue;
                }
                let f = frame(ty::CHANNEL_MEMBER, self.member_payload(&name, m));
                self.send(uid, f);
            }
            self.send(
                uid,
                frame(ty::CHANNEL_MEMBERS_END, Out::new().word(name.as_bytes())),
            );
            let topic = self
                .channels
                .get(key)
                .map(|c| c.topic.clone())
                .unwrap_or_default();
            self.send(
                uid,
                frame(
                    ty::CHANNEL_TOPIC,
                    Out::new().word(name.as_bytes()).rest(topic.as_bytes()),
                ),
            );
        }
        let joined = frame(ty::CHANNEL_USER_JOINED, self.member_payload(&name, uid));
        self.chan_broadcast(key, &joined, Some(uid), Some(uid));
        if op && local {
            let text = format!(
                "Server {} set you as operator on channel {name}",
                self.cfg.name
            );
            self.send(uid, notice(text));
        }
        op
    }

    /// Remove `uid` from a channel without telling links; `407` goes to local members.
    pub fn leave_channel_silent(&mut self, uid: UserId, key: &str) {
        let Some(c) = self.channels.get_mut(key) else {
            return;
        };
        c.members.retain(|m| *m != uid);
        c.ops.remove(&uid);
        c.voice.remove(&uid);
        c.muzzled.remove(&uid);
        let name = c.name.clone();
        let empty = c.members.is_empty() && !c.predefined;
        if let Some(u) = self.users.get_mut(&uid) {
            u.channels.retain(|x| x != key);
        }
        if empty {
            self.channels.remove(key);
        } else {
            let f = frame(ty::CHANNEL_USER_LEFT, self.member_payload(&name, uid));
            self.chan_broadcast(key, &f, Some(uid), Some(uid));
        }
    }

    fn join_refusal(&self, uid: UserId, display: &str, key: &str) -> Option<String> {
        let u = self.users.get(&uid)?;
        if !self.valid_channel(display) {
            return Some("invalid channel".into());
        }
        if u.channels.iter().any(|c| c == key) {
            return Some("already joined channel".into());
        }
        if u.channels.len() >= self.cfg.max_user_channels {
            return Some(format!(
                "you may only join {} channels",
                self.cfg.max_user_channels
            ));
        }
        if u.muzzled {
            return Some("can't join channels while muzzled".into());
        }
        let is_mod = u.level >= Level::Moderator;
        if let Some(c) = self.channels.get(key) {
            if u.level < c.level {
                return Some(format!("requires level {}", c.level));
            }
            if !is_mod {
                let ip = u.ip.to_string();
                let now = unix_now();
                if let Some(b) = c.bans.iter().find(|b| {
                    (b.timeout == 0 || b.time + b.timeout > now)
                        && target_matches(&b.target, &u.nick, &ip)
                }) {
                    return Some(format!("banned: {}", b.reason));
                }
                if c.modes & cmode::INVITE != 0 && !c.invited.contains(&u.nick.to_ascii_lowercase())
                {
                    return Some("invite only".into());
                }
                if c.modes & cmode::REGISTERED != 0 && !u.registered {
                    return Some("permission denied".into());
                }
                if c.limit != 0 && c.members.len() >= c.limit as usize {
                    return Some("channel full".into());
                }
            }
        }
        None
    }

    // ---- handlers ----

    pub fn on_join(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        let Some(uid) = a.id else { return };
        let Some(name) = Args::new(p).word().map(lossy) else {
            return;
        };
        let key = ckey(&name);
        if a.local {
            if let Some(why) = self.join_refusal(uid, &name, &key) {
                self.send_notice(uid, format!("channel join failed: {why}"));
                return;
            }
        } else if self
            .users
            .get(&uid)
            .is_some_and(|u| u.channels.contains(&key))
        {
            return;
        }
        let nick = a.name.clone();
        let op = self.do_join(uid, &key, &name);
        let cname = self.channels.get(&key).map_or(name, |c| c.name.clone());
        self.relay(ty::CHANNEL_JOIN, &nick, cname.as_bytes(), src);
        if op && a.local {
            self.relay(
                ty::CHANNEL_OP,
                &self.cfg.name.clone(),
                Out::new()
                    .word(cname.as_bytes())
                    .word(nick.as_bytes())
                    .finish()
                    .as_ref(),
                src,
            );
        }
    }

    pub fn on_part(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        let Some(uid) = a.id else { return };
        let Some(name) = Args::new(p).word().map(lossy) else {
            return;
        };
        let key = ckey(&name);
        let member = self
            .channels
            .get(&key)
            .is_some_and(|c| c.members.contains(&uid));
        if !member {
            if a.local {
                self.send_notice(uid, "You are not a member of that channel");
            }
            return;
        }
        let cname = self.channels.get(&key).map_or(name, |c| c.name.clone());
        if a.local {
            self.send(
                uid,
                frame(ty::CHANNEL_PART, Out::new().word(cname.as_bytes())),
            );
        }
        self.leave_channel_silent(uid, &key);
        self.relay(ty::CHANNEL_PART, &a.name, cname.as_bytes(), src);
    }

    fn display_name(&self, uid: UserId, viewer: UserId) -> String {
        match self.users.get(&uid) {
            Some(u) if u.cloaked && self.level_of(viewer) < Level::Moderator => "Operator".into(),
            Some(u) => u.nick.clone(),
            None => String::new(),
        }
    }

    /// Public message (`402`) or emote (`824`).
    pub fn on_say(&mut self, a: &Actor, f: &NapFrame, src: Option<LinkId>) {
        let Some(uid) = a.id else { return };
        let emote = f.ty == ty::CHANNEL_EMOTE;
        let mut args = Args::new(&f.payload);
        let Some(name) = args.word().map(lossy) else {
            return;
        };
        let text: Vec<u8> = if emote {
            args.field_or_rest().to_vec()
        } else {
            args.rest().to_vec()
        };
        let key = ckey(&name);
        let Some(c) = self.channels.get(&key) else {
            if a.local {
                self.send_notice(uid, "You are not a member of that channel");
            }
            return;
        };
        if !c.members.contains(&uid) {
            if a.local {
                self.send_notice(uid, "You are not a member of that channel");
            }
            return;
        }
        let u = &self.users[&uid];
        if u.muzzled {
            if a.local {
                self.send_notice(uid, "You are muzzled");
            }
            return;
        }
        let privileged =
            c.ops.contains(&uid) || c.voice.contains(&uid) || u.level >= Level::Moderator;
        if c.modes & cmode::MODERATED != 0 && !privileged {
            if a.local {
                self.send_notice(uid, "permission denied: channel is moderated");
            }
            return;
        }
        if c.muzzled.contains(&uid) {
            if a.local {
                self.send_notice(uid, "permission denied: muzzled on channel");
            }
            return;
        }
        let cname = c.name.clone();
        let text = super::core::clip_bytes(&text, self.cfg.max_public_length).to_vec();
        let members: Vec<UserId> = c.members.clone();
        for m in members {
            if !self.users.get(&m).is_some_and(super::core::User::is_local) {
                continue;
            }
            let shown = self.display_name(uid, m);
            let out = if emote {
                frame(
                    ty::CHANNEL_EMOTE,
                    Out::new()
                        .word(cname.as_bytes())
                        .word(shown.as_bytes())
                        .quoted(&text),
                )
            } else {
                frame(
                    ty::CHANNEL_MESSAGE,
                    Out::new()
                        .word(cname.as_bytes())
                        .word(shown.as_bytes())
                        .rest(&text),
                )
            };
            self.send(m, out);
        }
        let rest = if emote {
            Out::new().word(cname.as_bytes()).quoted(&text)
        } else {
            Out::new().word(cname.as_bytes()).rest(&text)
        };
        self.relay(f.ty, &a.name, &rest.finish(), src);
    }

    pub fn on_topic(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        let mut args = Args::new(p);
        let Some(name) = args.word().map(lossy) else {
            return;
        };
        let topic = lossy(args.rest());
        let key = ckey(&name);
        let Some(c) = self.channels.get(&key) else {
            if let (true, Some(id)) = (a.local, a.id) {
                self.send_notice(id, "channel does not exist");
            }
            return;
        };
        let member = a.id.is_some_and(|i| c.members.contains(&i));
        let op = a.id.is_some_and(|i| c.ops.contains(&i)) || a.level >= Level::Moderator;
        if !member && a.level < Level::Moderator {
            self.reply_notice(a, "You are not a member of that channel");
            return;
        }
        // a muzzled user does not speak, and a topic is speech
        let muzzled = a.id.is_some_and(|i| {
            c.muzzled.contains(&i) || self.users.get(&i).is_some_and(|u| u.muzzled)
        });
        if muzzled {
            self.reply_notice(a, "You are muzzled");
            return;
        }
        if c.modes & cmode::TOPIC != 0 && !op {
            self.reply_notice(a, "permission denied");
            return;
        }
        let topic = clip(&topic, self.cfg.max_topic).to_owned();
        let cname = c.name.clone();
        if let Some(c) = self.channels.get_mut(&key) {
            c.topic.clone_from(&topic);
        }
        let out = frame(
            ty::CHANNEL_TOPIC,
            Out::new().word(cname.as_bytes()).rest(topic.as_bytes()),
        );
        self.chan_broadcast(&key, &out, None, None);
        self.relay(
            ty::CHANNEL_TOPIC,
            &a.name,
            &Out::new()
                .word(cname.as_bytes())
                .rest(topic.as_bytes())
                .finish(),
            src,
        );
    }

    /// `617`: channel list.
    pub fn on_list_channels(&mut self, uid: UserId) {
        let viewer_mod = self.is_mod(uid);
        let mut rows: Vec<(String, usize, String)> = self
            .channels
            .values()
            .filter(|c| viewer_mod || c.modes & cmode::PRIVATE == 0 || c.members.contains(&uid))
            .map(|c| (c.name.clone(), c.members.len(), c.topic.clone()))
            .collect();
        rows.sort();
        for (n, cnt, t) in rows {
            self.send(
                uid,
                frame(
                    ty::CHANNEL_LIST_ENTRY,
                    Out::new().word(n.as_bytes()).num(cnt).rest(t.as_bytes()),
                ),
            );
        }
        self.send_empty(uid, ty::CHANNEL_LIST);
    }

    /// `827`: extended list.
    pub fn on_list_channels_ext(&mut self, uid: UserId) {
        let viewer_mod = self.is_mod(uid);
        let mut rows: Vec<_> = self
            .channels
            .values()
            .filter(|c| viewer_mod || c.modes & cmode::PRIVATE == 0 || c.members.contains(&uid))
            .map(|c| {
                (
                    c.name.clone(),
                    c.members.len(),
                    u8::from(!c.predefined),
                    c.level.as_u8(),
                    c.limit,
                    c.topic.clone(),
                )
            })
            .collect();
        rows.sort();
        for (n, cnt, created, lvl, limit, topic) in rows {
            self.send(
                uid,
                frame(
                    ty::CHANNEL_LIST_EXT_ENTRY,
                    Out::new()
                        .word(n.as_bytes())
                        .num(cnt)
                        .num(created)
                        .num(lvl)
                        .num(limit)
                        .quoted(topic.as_bytes()),
                ),
            );
        }
        self.send_empty(uid, ty::CHANNEL_LIST_EXT);
    }

    /// `830`: members of a channel.
    pub fn on_channel_users(&mut self, uid: UserId, p: &[u8]) {
        let Some(name) = Args::new(p).word().map(lossy) else {
            return;
        };
        let key = ckey(&name);
        let allowed = self.channels.get(&key).is_some_and(|c| {
            self.is_mod(uid) || c.modes & cmode::PRIVATE == 0 || c.members.contains(&uid)
        });
        if !allowed {
            self.send_notice(uid, "channel does not exist");
            return;
        }
        let (cname, members) = {
            let c = &self.channels[&key];
            (c.name.clone(), c.members.clone())
        };
        for m in members {
            if self.hidden_from(m, uid) {
                continue;
            }
            let f = frame(ty::CHANNEL_USER_ENTRY, self.member_payload(&cname, m));
            self.send(uid, f);
        }
        self.send_empty(uid, ty::CHANNEL_USERS);
    }
}
