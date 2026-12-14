//! The chat client (06-chat §2–§8): join a channel, report what happens in it, send text and
//! actions, follow redirects.
//!
//! [`ChatClient::connect`] parses the channel name, connects to the host it names, runs the
//! `0x57`/`0x58` handshake, sends `0x13ED` and `0x64` and returns once the host confirmed the
//! join with the client's own `0x71`. The session then runs in its own task; the [`ChatClient`]
//! handle sends and the [`ChatEvents`] stream reports everything the host sends.

mod config;
mod events;

use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep_until, timeout};
use wpnp_cipher::HandshakePair;
use wpnp_net::conn::{self, FrameReader, FrameWriter};
use wpnp_proto::chat::{
    ChannelName, ClientMessage, HostMessage, InfoUpdate, Login, MAX_USERS, Outgoing, UserEntry,
    UserKey,
};
use wpnp_proto::frame::Frame;
use wpnp_proto::types::{LineType, RawString, UserName};

pub use config::ChatClientConfig;
pub use events::{ChatDisconnect, ChatEvent, ChatEvents};

use crate::error::{Error, Result};

#[derive(Debug)]
enum Command {
    Send(Frame),
    Shutdown(oneshot::Sender<()>),
}

/// What the client has learned about the channel so far.
#[derive(Debug)]
struct State {
    channel: ChannelName,
    topic: Option<RawString>,
    motd: Vec<RawString>,
    users: Vec<UserEntry>,
}

impl State {
    /// Record `entry`: replaces the entry with the same key in place, else appends it while the
    /// channel's user limit allows ([`MAX_USERS`]); a host cannot grow the list beyond it.
    fn upsert_user(&mut self, entry: UserEntry) {
        if let Some(slot) = self.users.iter_mut().find(|u| same_user(u, &entry.key())) {
            *slot = entry;
        } else if self.users.len() < MAX_USERS as usize {
            self.users.push(entry);
        }
    }

    /// `old` became `new` (`0x74`): in place, so the list keeps its order of arrival.
    fn update_user(&mut self, old: &UserKey, new: UserEntry) {
        let Some(i) = self.users.iter().position(|u| same_user(u, old)) else {
            self.upsert_user(new);
            return;
        };
        let key = new.key();
        self.users[i] = new;
        if *old != key {
            // The new identity may already be listed: keep one entry.
            let mut seen = false;
            self.users
                .retain(|u| !same_user(u, &key) || !std::mem::replace(&mut seen, true));
        }
    }

    fn push_motd(&mut self, line: RawString, max: usize) {
        self.motd.push(line);
        if self.motd.len() > max {
            let excess = self.motd.len() - max;
            self.motd.drain(..excess);
        }
    }
}

fn same_user(u: &UserEntry, key: &UserKey) -> bool {
    u.name == key.name && u.ip == key.ip && u.port == key.port
}

/// What a session shares with its handles: the state and the user's own name. Not the command
/// sender: the session ends when the last handle (the last sender) is dropped.
#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    me: UserName,
}

/// Handle to a joined channel. Cloning shares the session; it ends when the last handle is
/// dropped or [`shutdown`](Self::shutdown) is called.
#[derive(Clone, Debug)]
pub struct ChatClient {
    cmd: mpsc::Sender<Command>,
    shared: Arc<Shared>,
}

/// What a received frame asks the session to do.
enum Step {
    Continue,
    Redirect(ChannelName),
}

/// Frame interpretation shared by the join phase and the running session.
struct Core {
    tx: mpsc::Sender<ChatEvent>,
    dropped: Arc<AtomicU64>,
    shared: Arc<Shared>,
    peer: SocketAddrV4,
    joined: bool,
    max_motd: usize,
}

impl Core {
    fn emit(&self, e: ChatEvent) {
        match self.tx.try_send(e) {
            // The receiver may be gone while the handle is still in use.
            Ok(()) | Err(TrySendError::Closed(_)) => {}
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// The last event: waited for (up to `limit`) instead of dropped when the queue is full.
    async fn emit_last(&self, e: ChatEvent, limit: Duration) {
        let _ = timeout(limit, self.tx.send(e)).await;
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn user_joined(&mut self, entry: UserEntry, real_ip: Option<std::net::Ipv4Addr>) {
        let own = entry.name == self.shared.me;
        self.state().upsert_user(entry.clone());
        self.emit(ChatEvent::UserJoined { entry, real_ip });
        if own && !self.joined {
            self.joined = true;
            self.emit(ChatEvent::Joined);
        }
    }

    fn user_listed(&mut self, entry: UserEntry) {
        self.state().upsert_user(entry.clone());
        self.emit(ChatEvent::UserListed(entry));
    }

    fn on_frame(&mut self, frame: &Frame) -> Step {
        let msg = match HostMessage::from_frame(frame) {
            Ok(m) => m,
            Err(e) => {
                // A malformed body drops that message only (06-chat §5).
                tracing::debug!(id = frame.id, error = %e, "dropping malformed chat message");
                return Step::Continue;
            }
        };
        match msg {
            HostMessage::LoginAccepted | HostMessage::LoginMarker | HostMessage::Keepalive => {}
            HostMessage::Topic(t) => {
                self.state().topic = Some(t.clone());
                self.emit(ChatEvent::Topic(t));
            }
            HostMessage::Motd(t) => {
                let max = self.max_motd;
                self.state().push_motd(t.clone(), max);
                self.emit(ChatEvent::Motd(t));
            }
            HostMessage::Renamed(base) => {
                let channel = ChannelName::new(base.clone(), self.peer);
                self.state().channel = channel.clone();
                self.emit(ChatEvent::Renamed { base, channel });
            }
            HostMessage::UserJoined(e) | HostMessage::LegacyJoined(e) => self.user_joined(e, None),
            HostMessage::UserJoinedReal(r) => self.user_joined(r.entry, Some(r.real_ip)),
            HostMessage::UserListed(e) | HostMessage::LegacyListed(e) => self.user_listed(e),
            HostMessage::UserLeft(k) => {
                self.state().users.retain(|u| !same_user(u, &k));
                self.emit(ChatEvent::UserLeft(k));
            }
            HostMessage::UserUpdated(u) | HostMessage::LegacyUpdated(u) => {
                self.state().update_user(&u.old, u.new.clone());
                self.emit(ChatEvent::UserUpdated {
                    old: u.old,
                    new: u.new,
                });
            }
            HostMessage::Chat(l) => self.emit(ChatEvent::Chat {
                sender: l.sender,
                text: l.text,
                flag: l.flag,
            }),
            HostMessage::Action(l) => self.emit(ChatEvent::Action {
                name: l.name,
                text: l.text,
            }),
            HostMessage::System(t) => self.emit(ChatEvent::System(t)),
            HostMessage::NameLine(t) => self.emit(ChatEvent::Prompt(t)),
            HostMessage::Redirect(t) => match ChannelName::parse(t.as_bytes()) {
                Ok(ch) => {
                    self.emit(ChatEvent::Redirect(ch.clone()));
                    return Step::Redirect(ch);
                }
                Err(e) => tracing::debug!(error = %e, "ignoring redirect to a malformed name"),
            },
            HostMessage::Unknown(f) => self.emit(ChatEvent::Unknown(f)),
            _ => tracing::debug!(
                id = frame.id,
                "ignoring a message this version does not know"
            ),
        }
        Step::Continue
    }
}

impl ChatClient {
    /// Join the channel named by the full name `channel` (06-chat §1): connect to the host it
    /// names, log in and wait for the join. A host that redirects the joining client is followed
    /// up to [`max_redirects`](ChatClientConfig::max_redirects) times.
    pub async fn connect(channel: &[u8], cfg: ChatClientConfig) -> Result<(Self, ChatEvents)> {
        let mut target = ChannelName::parse(channel)?;
        let mut from: Option<RawString> = None;
        let mut redirects = 0;
        loop {
            match Self::connect_once(&target, from.as_ref(), &cfg).await {
                Err(Error::Redirected(next)) => {
                    redirects += 1;
                    if redirects > cfg.max_redirects {
                        return Err(Error::TooManyRedirects(cfg.max_redirects));
                    }
                    from = Some(target.to_raw());
                    target = next;
                }
                other => return other,
            }
        }
    }

    /// Join `to` after the session in `from` ended with [`ChatDisconnect::Redirected`]: the login
    /// is preceded by the redirect notice `0x13EE` (06-chat §3.2, §8).
    pub async fn connect_redirected(
        from: &ChannelName,
        to: &ChannelName,
        cfg: ChatClientConfig,
    ) -> Result<(Self, ChatEvents)> {
        Self::connect_once(to, Some(&from.to_raw()), &cfg).await
    }

    async fn connect_once(
        channel: &ChannelName,
        redirected_from: Option<&RawString>,
        cfg: &ChatClientConfig,
    ) -> Result<(Self, ChatEvents)> {
        let c = conn::connect_tcp(channel.addr, HandshakePair::Chat, cfg.handshake.clone())
            .await?
            .into_session()?;
        let (_, reader, writer) = c.into_split();
        Self::establish(reader, writer, channel, redirected_from, cfg).await
    }

    /// Like [`connect`](Self::connect) over an already open stream to the host. A redirect while
    /// joining is reported as [`Error::Redirected`] instead of being followed.
    pub async fn connect_stream<S>(
        stream: S,
        channel: &ChannelName,
        redirected_from: Option<&RawString>,
        cfg: ChatClientConfig,
    ) -> Result<(Self, ChatEvents)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let c = conn::connect(stream, HandshakePair::Chat, cfg.handshake.clone())
            .await?
            .into_session()?;
        let (_, reader, writer) = c.into_split();
        Self::establish(reader, writer, channel, redirected_from, &cfg).await
    }

    async fn establish<S>(
        mut reader: FrameReader<S>,
        mut writer: FrameWriter<S>,
        channel: &ChannelName,
        redirected_from: Option<&RawString>,
        cfg: &ChatClientConfig,
    ) -> Result<(Self, ChatEvents)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let login = Login {
            channel: channel.to_raw(),
            line_type: cfg.line_type,
            ip: cfg.ip,
            port: cfg.port,
            files: cfg.files,
            name: cfg.user_name.clone(),
        };
        let mut hello = vec![ClientMessage::NewClient];
        if let Some(from) = redirected_from {
            hello.push(ClientMessage::RedirectNotice(from.clone()));
        }
        hello.push(ClientMessage::Login(login));
        for m in &hello {
            timeout(cfg.write_timeout, writer.send(m.to_frame()?))
                .await
                .map_err(|_| Error::Timeout("write"))??;
        }

        let (cmd_tx, cmd_rx) = mpsc::channel(cfg.send_capacity.max(1));
        let (ev_tx, ev_rx) = mpsc::channel(cfg.event_capacity.max(1));
        let dropped = Arc::new(AtomicU64::new(0));
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                channel: channel.clone(),
                topic: None,
                motd: Vec::new(),
                users: Vec::new(),
            }),
            me: cfg.user_name.clone(),
        });
        let mut core = Core {
            tx: ev_tx,
            dropped: Arc::clone(&dropped),
            shared: Arc::clone(&shared),
            peer: channel.addr,
            joined: false,
            max_motd: cfg.max_motd_lines,
        };

        let join = async {
            while !core.joined {
                let Some(frame) = reader.next().await.transpose()? else {
                    return Err(Error::LoginRejected);
                };
                if let Step::Redirect(to) = core.on_frame(&frame) {
                    return Err(Error::Redirected(to));
                }
            }
            Ok(())
        };
        timeout(cfg.join_timeout, join)
            .await
            .map_err(|_| Error::Timeout("join"))??;

        let actor = Actor {
            reader,
            writer,
            commands: cmd_rx,
            core,
            keepalive: cfg.keepalive_interval,
            idle: cfg.idle_timeout,
            write_timeout: cfg.write_timeout,
        };
        tokio::spawn(actor.run());
        Ok((
            Self {
                cmd: cmd_tx,
                shared,
            },
            ChatEvents::new(ev_rx, dropped),
        ))
    }

    /// The channel as the client knows it (updated by renames).
    #[must_use]
    pub fn channel(&self) -> ChannelName {
        self.state().channel.clone()
    }

    /// This client's full user name.
    #[must_use]
    pub fn user_name(&self) -> &UserName {
        &self.shared.me
    }

    /// The users currently known in the channel, in order of arrival.
    #[must_use]
    pub fn users(&self) -> Vec<UserEntry> {
        self.state().users.clone()
    }

    /// The current topic, once the host has sent one.
    #[must_use]
    pub fn topic(&self) -> Option<RawString> {
        self.state().topic.clone()
    }

    /// The most recent MOTD lines received, at most
    /// [`max_motd_lines`](ChatClientConfig::max_motd_lines).
    #[must_use]
    pub fn motd(&self) -> Vec<RawString> {
        self.state().motd.clone()
    }

    /// True once the session task has ended.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.cmd.is_closed()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn send_msg(&self, msg: &ClientMessage) -> Result<()> {
        self.cmd
            .try_send(Command::Send(msg.to_frame()?))
            .map_err(|e| match e {
                TrySendError::Full(_) => Error::QueueFull,
                TrySendError::Closed(_) => Error::SessionClosed,
            })
    }

    /// Send typed text the way the original client does (06-chat §6): control bytes become
    /// spaces, a leading `\` becomes `/`, at most 450 bytes; `/me`, `/action` and `/emote` send
    /// an action, anything else (host commands included) goes out as a chat line.
    pub fn send_text(&self, text: impl AsRef<[u8]>) -> Result<()> {
        match Outgoing::parse(text.as_ref()) {
            Outgoing::Chat(t) => self.send_msg(&ClientMessage::Text(RawString::new(t)?)),
            Outgoing::Action(t) => self.send_msg(&ClientMessage::Action(RawString::new(t)?)),
        }
    }

    /// Send a chat line (`0xC8`) as is. Fails above 450 bytes or with a NUL.
    pub fn send_chat(&self, text: impl AsRef<[u8]>) -> Result<()> {
        self.send_msg(&ClientMessage::Text(RawString::new(text)?))
    }

    /// Send an action (`0xCA`) as is.
    pub fn send_action(&self, text: impl AsRef<[u8]>) -> Result<()> {
        self.send_msg(&ClientMessage::Action(RawString::new(text)?))
    }

    /// Tell the host about a changed name, line type or file count (`0x65`). The host
    /// re-validates the name and broadcasts the change as `0x74`.
    pub fn update_info(&self, update: InfoUpdate) -> Result<()> {
        self.send_msg(&ClientMessage::InfoUpdate(update))
    }

    /// Update only the line type and file count, keeping the name.
    pub fn update_files(&self, line_type: LineType, files: u32) -> Result<()> {
        let me = self
            .state()
            .users
            .iter()
            .find(|u| u.name == self.shared.me)
            .cloned();
        let (ip, port) = me.map_or((std::net::Ipv4Addr::UNSPECIFIED, 0), |u| (u.ip, u.port));
        self.update_info(InfoUpdate {
            line_type,
            ip,
            port,
            files,
            name: self.shared.me.clone(),
        })
    }

    /// Flush what is queued, close the connection and wait until the session task has ended.
    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self.cmd.send(Command::Shutdown(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

struct Actor<S> {
    reader: FrameReader<S>,
    writer: FrameWriter<S>,
    commands: mpsc::Receiver<Command>,
    core: Core,
    keepalive: Duration,
    idle: Duration,
    write_timeout: Duration,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Actor<S> {
    /// Send a frame; a write that stalls for `write_timeout` ends the connection.
    async fn send(&mut self, frame: Frame) -> std::result::Result<(), ChatDisconnect> {
        match timeout(self.write_timeout, self.writer.send(frame)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(ChatDisconnect::Error(e.into())),
            Err(_) => Err(ChatDisconnect::Timeout),
        }
    }

    async fn run(mut self) {
        let mut ack = None;
        let why = self.drive(&mut ack).await;
        let _ = timeout(self.write_timeout, self.writer.close()).await;
        // A `shutdown()` caller is released first: it must not wait for a consumer that is slow.
        if let Some(tx) = ack {
            let _ = tx.send(());
        }
        self.core
            .emit_last(ChatEvent::Disconnected(why), self.write_timeout)
            .await;
    }

    async fn drive(&mut self, ack: &mut Option<oneshot::Sender<()>>) -> ChatDisconnect {
        let keepalive = match ClientMessage::Keepalive.to_frame() {
            Ok(f) => f,
            Err(e) => return ChatDisconnect::Error(e.into()),
        };
        let mut last_sent = Instant::now();
        let mut last_recv = last_sent;
        loop {
            tokio::select! {
                cmd = self.commands.recv() => match cmd {
                    None => return ChatDisconnect::Shutdown,
                    Some(Command::Shutdown(tx)) => {
                        *ack = Some(tx);
                        return ChatDisconnect::Shutdown;
                    }
                    Some(Command::Send(f)) => {
                        if let Err(d) = self.send(f).await {
                            return d;
                        }
                        last_sent = Instant::now();
                    }
                },
                frame = self.reader.next() => match frame {
                    None => return ChatDisconnect::PeerClosed,
                    Some(Err(e)) => return ChatDisconnect::Error(e.into()),
                    Some(Ok(f)) => {
                        last_recv = Instant::now();
                        if let Step::Redirect(to) = self.core.on_frame(&f) {
                            return ChatDisconnect::Redirected(to);
                        }
                    }
                },
                () = sleep_until(last_sent + self.keepalive) => {
                    if let Err(d) = self.send(keepalive.clone()).await {
                        return d;
                    }
                    last_sent = Instant::now();
                }
                () = sleep_until(last_recv + self.idle) => return ChatDisconnect::Timeout,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use super::*;

    fn entry(n: u32) -> UserEntry {
        UserEntry::new(
            UserName(crate::raw(format!("user{n}").as_bytes())),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 6699),
            LineType::Dsl,
            n,
        )
    }

    fn state() -> State {
        State {
            channel: ChannelName::new(
                crate::raw(b"Lobby"),
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1),
            ),
            topic: None,
            motd: Vec::new(),
            users: Vec::new(),
        }
    }

    #[test]
    fn a_host_cannot_grow_the_user_list_beyond_the_channel_limit() {
        let mut st = state();
        for n in 0..MAX_USERS + 50 {
            st.upsert_user(entry(n));
        }
        assert_eq!(st.users.len(), MAX_USERS as usize);
        // Known users still update in place.
        let mut changed = entry(3);
        changed.files = 999;
        st.upsert_user(changed);
        assert_eq!(
            (st.users.len(), st.users[3].files),
            (MAX_USERS as usize, 999)
        );
    }

    #[test]
    fn updates_keep_the_order_of_arrival() {
        let mut st = state();
        for n in 0..3 {
            st.upsert_user(entry(n));
        }
        // 0x74: user1 becomes user9; it keeps its place.
        st.update_user(&entry(1).key(), entry(9));
        let names: Vec<_> = st.users.iter().map(|u| u.name.to_string()).collect();
        assert_eq!(names, ["user0", "user9", "user2"]);
        // An update to an identity that is listed already leaves one entry.
        st.update_user(&entry(0).key(), entry(2));
        assert_eq!(st.users.len(), 2);
    }

    #[test]
    fn the_motd_keeps_only_the_latest_lines() {
        let mut st = state();
        for n in 0..10 {
            st.push_motd(crate::raw(format!("line {n}").as_bytes()), 4);
        }
        let lines: Vec<_> = st.motd.iter().map(ToString::to_string).collect();
        assert_eq!(lines, ["line 6", "line 7", "line 8", "line 9"]);
    }
}
