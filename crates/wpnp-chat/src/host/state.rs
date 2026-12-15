//! The channel state behind the host's lock: users, bans, settings, broadcasting.
//!
//! Everything here is synchronous and never awaits: queueing a frame is a non-blocking send into
//! the user's bounded queue, and a full queue marks the user for removal (06-chat §9.1).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::mpsc;
use tokio::time::{Duration, Instant};
use wpnp_proto::chat::{
    ActionLine, ChannelName, ChatLine, HostMessage, InfoUpdate, Login, MAX_CHAT_TEXT, MAX_SENDER,
    UserEntry, UserEntryReal, UserFlags, UserKey, UserUpdate,
};
use wpnp_proto::frame::Frame;
use wpnp_proto::types::{RawString, UserName};

use super::config::{ChatAccount, HostConfig};
use super::{ChatBan, ChatUserInfo, HostEvent, RejectReason};
use crate::raw;

/// Colour escape of a default system line (`03 08`, 06-chat §7).
const SYSTEM_COLOUR: [u8; 2] = [3, 8];

/// Level of the owner (loopback) connection (06-chat §9.2).
pub(super) const OWNER_LEVEL: u8 = 255;

#[derive(Debug)]
pub(super) struct User {
    pub(super) id: u64,
    pub(super) entry: UserEntry,
    pub(super) peer: IpAddr,
    pub(super) level: u8,
    pub(super) legacy: bool,
    pub(super) muzzled: bool,
    /// Set by `/watchcmds`: other users' command lines are echoed to this user.
    pub(super) watching: bool,
    pub(super) tx: mpsc::Sender<Frame>,
    pub(super) flood: VecDeque<Instant>,
}

#[derive(Debug)]
pub(super) struct Ban {
    pub(super) ip: IpAddr,
    pub(super) expires: Option<Instant>,
}

/// What a joining connection is told to do.
#[derive(Debug)]
pub(super) enum Rejection {
    /// Close silently.
    Close(RejectReason),
    /// Send `0x190` and close.
    Redirect(RawString),
}

/// The result of a successful registration.
pub(super) struct Registered {
    pub(super) id: u64,
    pub(super) rx: mpsc::Receiver<Frame>,
    /// The login sequence up to the user list and MOTD; the user's own `0x71` is queued.
    pub(super) initial: Vec<Frame>,
}

pub(super) struct State {
    pub(super) cfg: HostConfig,
    pub(super) users: Vec<User>,
    pub(super) bans: Vec<Ban>,
    pub(super) next_id: u64,
    pub(super) overflow: Vec<u64>,
    /// Connections still logging in, in total and per peer address.
    pub(super) pending: usize,
    pub(super) pending_by_ip: HashMap<IpAddr, usize>,
    /// Failed `/login` attempts per peer address: count and start of the counting window.
    pub(super) login_fails: HashMap<IpAddr, (u32, Instant)>,
    /// A `/login` whose comparison the session runs outside the lock; taken in the same
    /// critical section that set it.
    pub(super) pending_login: Option<super::commands::LoginJob>,
    pub(super) events: mpsc::Sender<HostEvent>,
    /// Events dropped because the queue was full, reported by `HostEvents` as `Lagged`.
    pub(super) dropped: Arc<AtomicU64>,
}

/// Frames of one message in its two wire forms, encoded on first use.
struct Dual<'a> {
    msg: &'a HostMessage,
    normal: Option<Frame>,
    legacy: Option<Frame>,
}

impl<'a> Dual<'a> {
    fn new(msg: &'a HostMessage) -> Self {
        Self {
            msg,
            normal: None,
            legacy: None,
        }
    }

    fn get(&mut self, legacy: bool) -> Option<&Frame> {
        let (slot, make): (_, fn(&HostMessage) -> _) = if legacy {
            (&mut self.legacy, HostMessage::to_legacy_frame)
        } else {
            (&mut self.normal, HostMessage::to_frame)
        };
        if slot.is_none() {
            *slot = make(self.msg)
                .inspect_err(|e| tracing::warn!(error = %e, "cannot encode chat message"))
                .ok();
        }
        slot.as_ref()
    }
}

pub(super) fn system_text(text: &[u8]) -> RawString {
    let mut v = Vec::with_capacity(text.len() + 2);
    v.extend_from_slice(&SYSTEM_COLOUR);
    // Replace NUL (cannot be on the wire) and cut to a sensible length.
    v.extend(
        text.iter()
            .take(MAX_CHAT_TEXT)
            .map(|&b| if b == 0 { b' ' } else { b }),
    );
    raw(&v)
}

impl State {
    pub(super) fn new(
        cfg: HostConfig,
        events: mpsc::Sender<HostEvent>,
        dropped: Arc<AtomicU64>,
    ) -> Self {
        Self {
            cfg,
            users: Vec::new(),
            bans: Vec::new(),
            next_id: 1,
            overflow: Vec::new(),
            pending: 0,
            pending_by_ip: HashMap::new(),
            login_fails: HashMap::new(),
            pending_login: None,
            events,
            dropped,
        }
    }

    pub(super) fn emit(&self, e: HostEvent) {
        // No receiver is fine: events are optional. A full queue loses the newest event.
        if let Err(mpsc::error::TrySendError::Full(_)) = self.events.try_send(e) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn channel_name(&self) -> ChannelName {
        ChannelName::new(self.cfg.base.clone(), self.cfg.public_addr)
    }

    pub(super) fn has_free_slot(&self) -> bool {
        self.users.len() < self.cfg.max_users
    }

    pub(super) fn pos(&self, id: u64) -> Option<usize> {
        self.users.iter().position(|u| u.id == id)
    }

    // -- levels, flags, names ----------------------------------------------------------------

    pub(super) fn flags_for(&self, level: u8) -> UserFlags {
        if level > self.cfg.op_level {
            UserFlags(UserFlags::OP)
        } else if level > self.cfg.voice_flag_level {
            UserFlags(UserFlags::VOICE)
        } else {
            UserFlags(0)
        }
    }

    /// Whether another user's name takes `name` (06-chat §3.4 rule 2), skipping the user at
    /// `except`; with a high uniqueness mode only users of the same peer IP count.
    fn name_taken(&self, name: &[u8], peer: IpAddr, except: Option<usize>) -> bool {
        let names = self.cfg.names;
        self.users.iter().enumerate().any(|(i, u)| {
            Some(i) != except
                && names.collides(name, u.entry.name.as_bytes())
                && (!names.requires_same_ip() || u.peer == peer)
        })
    }

    pub(super) fn display_name(&self, idx: usize) -> RawString {
        let me = self.users[idx].entry.name.as_bytes();
        let others = self
            .users
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != idx)
            .map(|(_, u)| u.entry.name.as_bytes());
        let d = self.cfg.names.display_name(me, others);
        crate::raw(&d[..d.len().min(MAX_SENDER)])
    }

    pub(super) fn is_banned(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        self.bans.retain(|b| b.expires.is_none_or(|e| e > now));
        self.bans.iter().any(|b| b.ip == ip)
    }

    /// The active bans, expired ones dropped.
    pub(super) fn ban_list(&mut self) -> Vec<ChatBan> {
        let now = Instant::now();
        self.bans.retain(|b| b.expires.is_none_or(|e| e > now));
        self.bans
            .iter()
            .map(|b| ChatBan {
                ip: b.ip,
                remaining: b.expires.map(|e| e.saturating_duration_since(now)),
            })
            .collect()
    }

    pub(super) fn ban(&mut self, ip: IpAddr, minutes: u32) {
        self.bans.retain(|b| b.ip != ip);
        let expires =
            (minutes > 0).then(|| Instant::now() + Duration::from_secs(u64::from(minutes) * 60));
        self.bans.push(Ban { ip, expires });
        self.emit(HostEvent::Banned { ip });
        self.emit(HostEvent::BansChanged);
    }

    /// Lift the ban of an address; false when there was none.
    pub(super) fn unban(&mut self, ip: IpAddr) -> bool {
        let before = self.bans.len();
        self.bans.retain(|b| b.ip != ip);
        let removed = self.bans.len() != before;
        if removed {
            self.emit(HostEvent::BansChanged);
        }
        removed
    }

    pub(super) fn clear_bans(&mut self) {
        if !self.bans.is_empty() {
            self.bans.clear();
            self.emit(HostEvent::BansChanged);
        }
    }

    /// Add a login account or replace the one with the same name.
    pub(super) fn set_account(&mut self, acct: ChatAccount) {
        self.cfg.accounts.retain(|a| a.name != acct.name);
        self.cfg.accounts.push(acct);
        self.emit(HostEvent::AccountsChanged);
    }

    pub(super) fn remove_account(&mut self, name: &[u8]) -> bool {
        let before = self.cfg.accounts.len();
        self.cfg.accounts.retain(|a| a.name.as_bytes() != name);
        let removed = self.cfg.accounts.len() != before;
        if removed {
            self.emit(HostEvent::AccountsChanged);
        }
        removed
    }

    pub(super) fn clear_accounts(&mut self) {
        if !self.cfg.accounts.is_empty() {
            self.cfg.accounts.clear();
            self.emit(HostEvent::AccountsChanged);
        }
    }

    pub(super) fn set_muzzled(&mut self, idx: usize, on: bool) {
        self.users[idx].muzzled = on;
        self.emit(HostEvent::UserChanged {
            name: self.users[idx].entry.name.clone(),
        });
    }

    // -- delivery ----------------------------------------------------------------------------

    fn queue(&mut self, idx: usize, frame: &Frame) {
        let u = &self.users[idx];
        if u.tx.try_send(frame.clone()).is_err() {
            self.overflow.push(u.id);
        }
    }

    /// Queue `msg` to every user for which `pred` holds, in the form the user's client speaks.
    pub(super) fn deliver(&mut self, msg: &HostMessage, pred: impl Fn(&User) -> bool) {
        let mut dual = Dual::new(msg);
        for idx in 0..self.users.len() {
            if !pred(&self.users[idx]) {
                continue;
            }
            let legacy = self.users[idx].legacy;
            if let Some(f) = dual.get(legacy).cloned() {
                self.queue(idx, &f);
            }
        }
    }

    pub(super) fn broadcast(&mut self, msg: &HostMessage) {
        self.deliver(msg, |_| true);
    }

    pub(super) fn send_to(&mut self, id: u64, msg: &HostMessage) {
        self.deliver(msg, |u| u.id == id);
    }

    pub(super) fn say(&mut self, id: u64, text: impl AsRef<[u8]>) {
        self.send_to(id, &HostMessage::System(system_text(text.as_ref())));
    }

    pub(super) fn say_all(&mut self, text: impl AsRef<[u8]>) {
        self.broadcast(&HostMessage::System(system_text(text.as_ref())));
    }

    /// A `0xD2` line to everybody exactly as given (cut to `max` bytes, NUL replaced).
    pub(super) fn say_raw(&mut self, text: &[u8], max: usize) {
        let text = &text[..text.len().min(max)];
        self.broadcast(&HostMessage::System(raw(text)));
    }

    /// A `0xC9` chat line from `name` to everybody, as a sender at the flag level: recipients at
    /// or above `flag_viewer_level` get the flag byte. Colour escapes in `text` are kept.
    pub(super) fn chat_as(&mut self, name: &[u8], text: &[u8]) {
        let sender = raw(&name[..name.len().min(MAX_SENDER)]);
        let text = raw(&text[..text.len().min(MAX_CHAT_TEXT)]);
        let viewer = self.cfg.flag_viewer_level;
        for flag in [false, true] {
            let msg = HostMessage::Chat(ChatLine {
                sender: sender.clone(),
                text: text.clone(),
                flag: flag.then_some(true),
            });
            self.deliver(&msg, |u| (u.level >= viewer) == flag);
        }
    }

    /// "You don't have permission to do that." as a `0xD3` prompt line (06-chat §5.14).
    pub(super) fn deny(&mut self, id: u64) {
        self.send_to(
            id,
            &HostMessage::NameLine(raw(b"You don't have permission to do that.")),
        );
    }

    /// Remove users whose queue overflowed or whose connection is gone.
    pub(super) fn reap(&mut self) {
        while let Some(id) = self.overflow.pop() {
            self.remove(id);
        }
    }

    /// Remove a user and tell the others (`0x73`). Returns the removed user.
    pub(super) fn remove(&mut self, id: u64) -> Option<User> {
        let pos = self.pos(id)?;
        let user = self.users.remove(pos);
        let key = user.entry.key();
        self.broadcast(&HostMessage::UserLeft(key));
        self.emit(HostEvent::Left {
            name: user.entry.name.clone(),
        });
        Some(user)
    }

    pub(super) fn info(u: &User) -> ChatUserInfo {
        ChatUserInfo {
            entry: u.entry.clone(),
            peer: u.peer,
            level: u.level,
            muzzled: u.muzzled,
        }
    }

    // -- login -------------------------------------------------------------------------------

    pub(super) fn register(
        &mut self,
        login: &Login,
        peer: SocketAddr,
        legacy: bool,
        redirected: bool,
    ) -> Result<Registered, Rejection> {
        use RejectReason as R;
        let ip = peer.ip();
        let owner = self.cfg.loopback_owner && ip.is_loopback();
        if !ChannelName::matches_base(login.channel.as_bytes(), self.cfg.base.as_bytes()) {
            return Err(Rejection::Close(R::WrongChannel));
        }
        if !owner && self.is_banned(ip) {
            return Err(Rejection::Close(R::Banned));
        }
        if redirected && !self.cfg.allow_incoming_redirects {
            return Err(Rejection::Close(R::RedirectNotAllowed));
        }
        let name = login.name.as_bytes();
        if !self.cfg.names.valid_shape(name) {
            return Err(Rejection::Close(R::BadName));
        }
        if self.name_taken(name, ip, None) {
            return Err(Rejection::Close(R::NameInUse));
        }
        if !self.has_free_slot() {
            return Err(Rejection::Close(R::Full));
        }
        if !ip.is_loopback()
            && self.users.iter().filter(|u| u.peer == ip).count() >= self.cfg.max_per_ip
        {
            return Err(Rejection::Close(R::TooManyFromAddress));
        }
        let level = if owner {
            OWNER_LEVEL
        } else {
            self.cfg.default_level
        };
        if let Some(to) = &self.cfg.join_redirect
            && level < self.cfg.levels.redirect
        {
            return Err(Rejection::Redirect(to.clone()));
        }

        let id = self.next_id;
        self.next_id += 1;
        let (tx, rx) = mpsc::channel(self.cfg.send_queue);
        let mut entry = UserEntry::new(
            login.name.clone(),
            SocketAddrV4::new(login.ip, login.port),
            login.line_type,
            login.files,
        );
        entry.flags = self.flags_for(level);

        // §4: 0x66, 0x68, topic, user list, MOTD; then 0x71 to everybody including the joiner.
        let mut initial = Vec::with_capacity(self.users.len() + self.cfg.motd.len() + 3);
        let mut seq = vec![
            HostMessage::LoginAccepted,
            HostMessage::LoginMarker,
            HostMessage::Topic(self.cfg.topic.clone()),
        ];
        seq.extend(
            self.users
                .iter()
                .map(|u| HostMessage::UserListed(u.entry.clone())),
        );
        seq.extend(
            self.cfg
                .motd
                .iter()
                .filter(|l| !l.is_empty())
                .cloned()
                .map(HostMessage::Motd),
        );
        for m in &seq {
            let f = if legacy {
                m.to_legacy_frame()
            } else {
                m.to_frame()
            };
            match f {
                Ok(f) => initial.push(f),
                Err(e) => tracing::warn!(error = %e, "cannot encode login sequence message"),
            }
        }

        self.users.push(User {
            id,
            entry: entry.clone(),
            peer: ip,
            level,
            legacy,
            muzzled: false,
            tx,
            watching: false,
            flood: VecDeque::new(),
        });
        self.announce_join(&entry, ip);
        self.emit(HostEvent::Accepted { peer });
        self.emit(HostEvent::Joined {
            name: entry.name.clone(),
            peer: ip,
        });
        self.reap();
        Ok(Registered { id, rx, initial })
    }

    /// `0x71` to everybody, `0x75` (with the real address) to users above the view-IP level.
    fn announce_join(&mut self, entry: &UserEntry, ip: IpAddr) {
        let plain = HostMessage::UserJoined(entry.clone());
        let view = self.cfg.view_ip_level;
        if let IpAddr::V4(real_ip) = ip {
            let real = HostMessage::UserJoinedReal(UserEntryReal {
                entry: entry.clone(),
                real_ip,
            });
            self.deliver(&real, |u| u.level > view);
            self.deliver(&plain, |u| u.level <= view);
        } else {
            self.broadcast(&plain);
        }
    }

    // -- user updates ------------------------------------------------------------------------

    /// Re-announce the user at `idx` after a change of `entry` (`0x74`, 06-chat §5.9).
    fn announce_update(&mut self, idx: usize, old: UserKey) {
        let new = self.users[idx].entry.clone();
        self.broadcast(&HostMessage::UserUpdated(UserUpdate { old, new }));
    }

    pub(super) fn set_level(&mut self, idx: usize, level: u8) {
        let flags = self.flags_for(level);
        let u = &mut self.users[idx];
        u.level = level;
        let name = u.entry.name.clone();
        if u.entry.flags != flags {
            let old = u.entry.key();
            u.entry.flags = flags;
            self.announce_update(idx, old);
        }
        self.emit(HostEvent::UserChanged { name });
    }

    /// `0x65`: returns false when the new name is rejected or the user floods and the
    /// connection must close. Counts towards flood control like a chat line: every change goes
    /// to every user. An update that changes nothing is not announced.
    pub(super) fn info_update(&mut self, id: u64, upd: &InfoUpdate) -> bool {
        let Some(idx) = self.pos(id) else {
            return false;
        };
        if self.flooding(idx) {
            self.flood_kick(id);
            return false;
        }
        let name = upd.name.as_bytes();
        let peer = self.users[idx].peer;
        if !self.cfg.names.valid_shape(name) || self.name_taken(name, peer, Some(idx)) {
            return false;
        }
        let old = self.users[idx].entry.key();
        let flags = self.users[idx].entry.flags;
        let mut entry = UserEntry::new(
            upd.name.clone(),
            SocketAddrV4::new(upd.ip, upd.port),
            upd.line_type,
            upd.files,
        );
        entry.flags = flags;
        if self.users[idx].entry == entry {
            return true;
        }
        self.users[idx].entry = entry;
        self.announce_update(idx, old);
        true
    }

    // -- talking -----------------------------------------------------------------------------

    /// Records one line (chat, action or command) of the user; true when it is above the flood
    /// limit. Only the times inside the window are kept, so any `flood_max` works.
    fn flooding(&mut self, idx: usize) -> bool {
        let (max, window, exempt) = (
            self.cfg.flood_max,
            self.cfg.flood_window,
            self.cfg.flood_level,
        );
        let u = &mut self.users[idx];
        let now = Instant::now();
        while u
            .flood
            .front()
            .is_some_and(|&t| now.duration_since(t) > window)
        {
            u.flood.pop_front();
        }
        u.flood.push_back(now);
        u.level <= exempt && u.flood.len() > max
    }

    /// Kick a flooding user: told to the channel, connection closed.
    fn flood_kick(&mut self, id: u64) {
        if let Some(u) = self.pos(id).map(|i| self.users[i].entry.name.clone()) {
            tracing::debug!(user = %u, "flood kick");
            self.emit(HostEvent::Kicked { name: u, by: None });
        }
        self.remove(id);
    }

    pub(super) fn on_chat(&mut self, id: u64, text: &[u8]) {
        let Some(idx) = self.pos(id) else { return };
        // Flood control counts every line, commands included.
        if self.flooding(idx) {
            self.flood_kick(id);
            return;
        }
        if text.first() == Some(&b'/') {
            self.command(id, text);
            return;
        }
        if !self.may_talk(idx) {
            self.say(id, "You don't have a voice.");
            return;
        }
        let text = clip(text);
        let (display, full) = (self.display_name(idx), self.users[idx].entry.name.clone());
        let full = raw(&full.as_bytes()[..full.as_bytes().len().min(MAX_SENDER)]);
        let flagged = self.users[idx].level >= self.cfg.flag_sender_level;
        self.emit(HostEvent::Chat {
            name: self.users[idx].entry.name.clone(),
            text: text.clone(),
        });
        // One frame per recipient; at most four variants: display or full name, with or
        // without the flag byte (06-chat §5.6).
        let (long_level, viewer_level) = (self.cfg.long_name_level, self.cfg.flag_viewer_level);
        for long in [false, true] {
            for flag in [false, true] {
                if flag && !flagged {
                    continue;
                }
                let msg = HostMessage::Chat(ChatLine {
                    sender: if long { full.clone() } else { display.clone() },
                    text: text.clone(),
                    flag: flag.then_some(true),
                });
                self.deliver(&msg, |u| {
                    (u.level > long_level) == long && (flagged && u.level >= viewer_level) == flag
                });
            }
        }
    }

    /// Whether the user may speak: not muzzled and at the voice level.
    pub(super) fn may_talk(&self, idx: usize) -> bool {
        self.users[idx].level >= self.cfg.talk_level && !self.users[idx].muzzled
    }

    /// An action line sent as `0xCB`.
    pub(super) fn on_action(&mut self, id: u64, text: &[u8]) {
        let Some(idx) = self.pos(id) else { return };
        if self.flooding(idx) {
            self.flood_kick(id);
            return;
        }
        self.action(id, text);
    }

    /// An action line, already counted by flood control (`0xCB` or `/me`).
    pub(super) fn action(&mut self, id: u64, text: &[u8]) {
        let Some(idx) = self.pos(id) else { return };
        if self.users[idx].level < self.cfg.talk_level.saturating_add(10) || self.users[idx].muzzled
        {
            self.deny(id);
            return;
        }
        let text = clip(text);
        self.emit(HostEvent::Action {
            name: self.users[idx].entry.name.clone(),
            text: text.clone(),
        });
        let name = self.display_name(idx);
        self.broadcast(&HostMessage::Action(ActionLine { name, text }));
    }

    // -- settings ----------------------------------------------------------------------------

    pub(super) fn set_topic(&mut self, topic: RawString, by: Option<UserName>) {
        self.cfg.topic = topic.clone();
        self.emit(HostEvent::TopicChanged {
            topic: topic.clone(),
            by,
        });
        self.broadcast(&HostMessage::Topic(topic));
    }

    pub(super) fn rename_channel(&mut self, base: RawString) {
        self.cfg.base = base.clone();
        self.emit(HostEvent::SettingsChanged);
        self.broadcast(&HostMessage::Renamed(base));
    }
}

/// Longest MOTD / text-picture row kept in one frame (06-chat §7.10).
pub(super) const MAX_ROW: usize = 250;

/// Cut a MOTD row to [`MAX_ROW`] bytes. Colour escapes are kept: the MOTD travels in `0x78`.
pub(super) fn clip_row(text: &[u8]) -> RawString {
    crate::raw(&text[..text.len().min(MAX_ROW)])
}

/// User-supplied chat/action text for `0xC9`/`0xCB`: control bytes `00`–`1F` removed (so no colour
/// can be injected, 06-chat §7.10), cut to the host's maximum.
fn clip(text: &[u8]) -> RawString {
    let text = wpnp_proto::chat::format::strip_controls(text);
    crate::raw(&text[..text.len().min(MAX_CHAT_TEXT)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_text_loses_control_bytes_and_rows_are_cut() {
        assert_eq!(clip(b"x\x03Yhi\x01\n").as_bytes(), b"xYhi");
        let long = vec![b'a'; 400];
        assert_eq!(clip_row(&long).as_bytes().len(), MAX_ROW);
        assert_eq!(clip_row(b"\x03\x02hi").as_bytes(), b"\x03\x02hi");
    }
}
