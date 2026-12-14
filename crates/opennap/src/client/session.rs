//! The session task: owns the connection, matches replies to pending requests and turns
//! everything else into [`Event`]s.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::{Sender, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use tokio_util::codec::Framed;

use super::config::ClientConfig;
use super::events::{
    Browse, BrowseSummary, ChannelEvent, ChannelJoin, Disconnect, Event, WhoisReply,
};
use super::share::{announce_frames, diff_frames};
use super::shared::{MAX_MOTD_LINES, Shared};
use super::transfer::{
    PendingDownload, Source, answer_upload_request, push_list, run_download, start_push,
};
use crate::error::{Error, Result};
use crate::proto::{
    ChannelInfo, ChannelInfoExt, ChannelMember, ClientMsg, Frame, Login, MAX_SEND_PAYLOAD,
    NapCodec, NewUser, NickPath, PingMsg, SearchHit, SearchRequest, ServerMsg, ShareFile, Text,
};

/// A request from a handle to the session task.
pub(crate) enum Cmd {
    Send(ClientMsg),
    Frame(Frame),
    Search {
        request: SearchRequest,
        tx: Sender<SearchHit>,
    },
    Browse {
        nick: Text,
        max: Option<u32>,
        reply: oneshot::Sender<Result<Browse>>,
    },
    BrowseStream {
        nick: Text,
        max: Option<u32>,
        tx: UnboundedSender<ShareFile>,
        end: oneshot::Sender<BrowseSummary>,
    },
    DirectBrowse {
        nick: Text,
        reply: oneshot::Sender<Result<(Ipv4Addr, u16)>>,
    },
    Whois {
        nick: Text,
        reply: oneshot::Sender<Result<WhoisReply>>,
    },
    Ping {
        nick: Text,
        reply: oneshot::Sender<Result<Duration>>,
    },
    Join {
        channel: Text,
        reply: oneshot::Sender<Result<ChannelJoin>>,
    },
    ListChannels {
        reply: oneshot::Sender<Result<Vec<ChannelInfo>>>,
    },
    ListChannelsExt {
        reply: oneshot::Sender<Result<Vec<ChannelInfoExt>>>,
    },
    ChannelUsers {
        channel: Text,
        reply: oneshot::Sender<Result<Vec<ChannelMember>>>,
    },
    IgnoreList {
        reply: oneshot::Sender<Result<Vec<Text>>>,
    },
    Download(PendingDownload),
    ResyncShares,
}

/// Why the session loop stopped.
enum End {
    Shutdown,
    PeerClosed,
    Error(Error),
}

impl From<Error> for End {
    fn from(e: Error) -> Self {
        Self::Error(e)
    }
}

/// A reply that waits for its answer from the server.
struct Wait<A, R> {
    key: Text,
    acc: A,
    reply: oneshot::Sender<Result<R>>,
    since: Instant,
}

impl<A, R> Wait<A, R> {
    fn new(key: Text, acc: A, reply: oneshot::Sender<Result<R>>) -> Self {
        Self {
            key,
            acc,
            reply,
            since: Instant::now(),
        }
    }
}

/// The oldest wait whose key matches (ASCII case-insensitive); an empty `key` matches anything.
fn position<A, R>(v: &[Wait<A, R>], key: &[u8]) -> Option<usize> {
    v.iter()
        .position(|w| key.is_empty() || w.key.eq_nocase(key))
}

fn take<A, R>(v: &mut Vec<Wait<A, R>>, key: &[u8]) -> Option<Wait<A, R>> {
    position(v, key).map(|i| v.remove(i))
}

/// Collect `x` unless the list already holds `cap` entries: a server cannot make a request grow
/// without bound.
fn push_capped<T>(v: &mut Vec<T>, x: T, cap: usize) {
    if v.len() < cap {
        v.push(x);
    }
}

fn drop_closed<A, R>(v: &mut Vec<Wait<A, R>>) {
    v.retain(|w| !w.reply.is_closed());
}

/// A browse whose files go to a stream as they arrive.
struct BrowseFeed {
    nick: Text,
    tx: UnboundedSender<ShareFile>,
    end: oneshot::Sender<BrowseSummary>,
    files: usize,
    online: bool,
    since: Instant,
}

struct SearchSlot {
    request: SearchRequest,
    tx: Sender<SearchHit>,
    started: Option<Instant>,
}

pub(crate) struct Session<S> {
    io: Framed<S, NapCodec>,
    sh: Arc<Shared>,
    cmds: UnboundedReceiver<Cmd>,
    searches: VecDeque<SearchSlot>,
    browses: Vec<Wait<Browse, Browse>>,
    feeds: Vec<BrowseFeed>,
    direct: Vec<Wait<(), (Ipv4Addr, u16)>>,
    whois: Vec<Wait<(), WhoisReply>>,
    pings: Vec<Wait<(), Duration>>,
    joins: Vec<Wait<Vec<ChannelMember>, ChannelJoin>>,
    chan_lists: Vec<Wait<Vec<ChannelInfo>, Vec<ChannelInfo>>>,
    chan_exts: Vec<Wait<Vec<ChannelInfoExt>, Vec<ChannelInfoExt>>>,
    chan_users: Vec<Wait<Vec<ChannelMember>, Vec<ChannelMember>>>,
    ignores: Vec<Wait<Vec<Text>, Vec<Text>>>,
    downloads: Vec<PendingDownload>,
    /// When a whois was last answered `is not a known user`: the server follows that with a
    /// second notice (`User is not currently online.`) that belongs to the same request.
    unknown_user_at: Option<Instant>,
    last_sent: Instant,
    last_recv: Instant,
    ready: bool,
}

// ---------------------------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------------------------

/// A random 7-character alphanumeric password (07 §14.2).
fn random_password() -> Text {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::rng();
    let p: Vec<u8> = (0..7)
        .map(|_| CHARS[rng.random_range(0..CHARS.len())])
        .collect();
    Text::from(p)
}

/// Send `2` (or `6`) and wait for `3`. Returns the e-mail of the answer and the messages that
/// arrived before it (a server may send MOTD lines first).
pub(crate) async fn login<S>(
    io: &mut Framed<S, NapCodec>,
    cfg: &ClientConfig,
    port: u16,
) -> Result<(Text, Vec<ServerMsg>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let login = Login {
        nick: cfg.nick.clone(),
        password: if cfg.password.is_empty() {
            random_password()
        } else {
            cfg.password.clone()
        },
        port,
        client: cfg.client_info.clone(),
        speed: cfg.speed,
        extra: Text::default(),
    };
    let msg = match &cfg.register_email {
        Some(email) => ClientMsg::NewUser(NewUser {
            login,
            email: email.clone(),
        }),
        None => ClientMsg::Login(login),
    };
    tokio::time::timeout(cfg.write_timeout, io.send(msg.encode()))
        .await
        .map_err(|_| Error::Timeout("sending the login"))??;
    let wait = async {
        let mut early = Vec::new();
        let mut notice: Option<Text> = None;
        loop {
            let Some(frame) = io.next().await else {
                return Err(notice.map_or(Error::Closed, Error::LoginRefused));
            };
            let frame = frame?;
            match ServerMsg::decode(frame.ty, &frame.payload) {
                Ok(ServerMsg::LoginAck { email }) => return Ok((email, early)),
                Ok(ServerMsg::Error(t) | ServerMsg::NickInvalid(t) | ServerMsg::Disconnect(t)) => {
                    return Err(Error::LoginRefused(t));
                }
                Ok(ServerMsg::Notice(t)) => notice = Some(t),
                Ok(m) => early.push(m),
                Err(e) => tracing::debug!("ignoring undecodable message before login: {e}"),
            }
        }
    };
    tokio::time::timeout(cfg.login_timeout, wait)
        .await
        .map_err(|_| Error::Timeout("login"))?
}

// ---------------------------------------------------------------------------------------------
// the loop
// ---------------------------------------------------------------------------------------------

impl<S> Session<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pub(crate) fn new(
        io: Framed<S, NapCodec>,
        sh: Arc<Shared>,
        cmds: UnboundedReceiver<Cmd>,
    ) -> Self {
        let now = Instant::now();
        Self {
            io,
            sh,
            cmds,
            searches: VecDeque::new(),
            browses: Vec::new(),
            feeds: Vec::new(),
            direct: Vec::new(),
            whois: Vec::new(),
            pings: Vec::new(),
            joins: Vec::new(),
            chan_lists: Vec::new(),
            chan_exts: Vec::new(),
            chan_users: Vec::new(),
            ignores: Vec::new(),
            downloads: Vec::new(),
            unknown_user_at: None,
            last_sent: now,
            last_recv: now,
            ready: false,
        }
    }

    /// Run until the session ends; the last event is [`Event::Disconnected`].
    pub(crate) async fn run(mut self, early: Vec<ServerMsg>) {
        let end = self.run_inner(early).await;
        let why = match end {
            End::Shutdown => Disconnect::Shutdown,
            End::PeerClosed => Disconnect::PeerClosed,
            End::Error(e) => Disconnect::Error(e),
        };
        self.sh.token.cancel();
        for d in self.downloads.drain(..) {
            let _ = d.reply.send(Err(Error::Closed));
        }
        self.sh
            .events
            .emit_last(Event::Disconnected(Arc::new(why)))
            .await;
        self.sh.data.detach(self.sh.generation);
        if self.sh.owns_data {
            // the one-shot API: nothing outlives the session
            self.sh.data.token.cancel();
        }
        let _ = self.sh.ended.send(true);
    }

    async fn run_inner(&mut self, early: Vec<ServerMsg>) -> End {
        if let Err(e) = self.announce_shares().await {
            return e;
        }
        for m in early {
            if let Err(e) = self.on_msg(m).await {
                return e;
            }
        }
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let r: Result<(), End> = tokio::select! {
                () = self.sh.token.cancelled() => return End::Shutdown,
                frame = self.io.next() => match frame {
                    None => return End::PeerClosed,
                    Some(Err(e)) => Err(End::Error(e)),
                    Some(Ok(f)) => {
                        self.last_recv = Instant::now();
                        self.on_frame(f).await
                    }
                },
                cmd = self.cmds.recv() => match cmd {
                    None => return End::Shutdown,
                    Some(c) => self.on_cmd(c).await,
                },
                _ = tick.tick() => self.on_tick().await,
            };
            if let Err(e) = r {
                return e;
            }
        }
    }

    async fn send_frame(&mut self, f: Frame) -> Result<(), End> {
        tokio::time::timeout(self.sh.cfg.write_timeout, self.io.send(f))
            .await
            .map_err(|_| End::Error(Error::Timeout("write")))??;
        self.last_sent = Instant::now();
        Ok(())
    }

    async fn send(&mut self, m: ClientMsg) -> Result<(), End> {
        self.send_frame(m.encode()).await
    }

    async fn announce_shares(&mut self) -> Result<(), End> {
        let snap = self.sh.snapshot();
        for f in announce_frames(snap.files(), self.sh.cfg.share_style) {
            self.send_frame(f).await?;
        }
        *self
            .sh
            .announced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = snap;
        Ok(())
    }

    async fn resync_shares(&mut self) -> Result<(), End> {
        let new = self.sh.snapshot();
        let old = Arc::clone(
            &self
                .sh
                .announced
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for f in diff_frames(&old, &new, self.sh.cfg.share_style) {
            self.send_frame(f).await?;
        }
        *self
            .sh
            .announced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = new;
        Ok(())
    }

    // ---- housekeeping ----

    async fn on_tick(&mut self) -> Result<(), End> {
        let now = Instant::now();
        let cfg = &self.sh.cfg;
        if now.duration_since(self.last_recv) >= cfg.idle_timeout {
            return Err(End::Error(Error::Timeout("the server went silent")));
        }
        if now.duration_since(self.last_sent) >= cfg.keepalive_interval {
            self.send(ClientMsg::PingServer(None)).await?;
        }
        drop_closed(&mut self.browses);
        let limit = self.sh.cfg.browse_timeout;
        self.feeds
            .retain(|f| !f.tx.is_closed() && now.duration_since(f.since) < limit);
        drop_closed(&mut self.direct);
        drop_closed(&mut self.whois);
        drop_closed(&mut self.pings);
        drop_closed(&mut self.joins);
        drop_closed(&mut self.chan_lists);
        drop_closed(&mut self.chan_exts);
        drop_closed(&mut self.chan_users);
        drop_closed(&mut self.ignores);
        let stale = self.sh.cfg.request_timeout * 4;
        self.pings.retain(|w| now.duration_since(w.since) < stale);
        self.sh.transfers.expire();

        // The search in front ended without a 202: give up on it.
        let expired = self.searches.front().is_some_and(|f| {
            f.started
                .is_some_and(|s| now.duration_since(s) >= self.sh.cfg.search_timeout)
        });
        if expired {
            self.searches.pop_front();
            self.start_next_search().await?;
        }
        // Downloads whose 204 never came, or that were cancelled meanwhile.
        let mut i = 0;
        while i < self.downloads.len() {
            let d = &self.downloads[i];
            let why = if d.cancel.is_cancelled() {
                Some(Error::Cancelled)
            } else if now >= d.deadline {
                Some(Error::Transfer("the uploader did not answer".into()))
            } else {
                None
            };
            match why {
                Some(e) => {
                    let d = self.downloads.remove(i);
                    self.fail_download(d, e);
                }
                None => i += 1,
            }
        }
        Ok(())
    }

    fn fail_download(&self, d: PendingDownload, e: Error) {
        self.sh.emit(Event::Transfer(
            super::events::TransferEvent::DownloadFailed {
                id: d.id,
                nick: d.req.nick.clone(),
                path: d.req.path.clone(),
                reason: e.to_string(),
            },
        ));
        let _ = d.reply.send(Err(e));
    }

    async fn start_next_search(&mut self) -> Result<(), End> {
        let Some(front) = self.searches.front_mut() else {
            return Ok(());
        };
        if front.started.is_some() {
            return Ok(());
        }
        front.started = Some(Instant::now());
        let frame = ClientMsg::Search(front.request.clone()).encode();
        self.send_frame(frame).await
    }

    // ---- commands ----

    #[allow(clippy::too_many_lines)]
    async fn on_cmd(&mut self, cmd: Cmd) -> Result<(), End> {
        match cmd {
            Cmd::Send(m) => self.send(m).await?,
            Cmd::Frame(f) => self.send_frame(f).await?,
            Cmd::Search { request, tx } => {
                self.searches.push_back(SearchSlot {
                    request,
                    tx,
                    started: None,
                });
                self.start_next_search().await?;
            }
            Cmd::Browse { nick, max, reply } => {
                let acc = Browse {
                    nick: nick.clone(),
                    files: Vec::new(),
                    ip: None,
                    online: true,
                };
                self.browses.push(Wait::new(nick.clone(), acc, reply));
                self.send(ClientMsg::Browse { nick, max }).await?;
            }
            Cmd::BrowseStream { nick, max, tx, end } => {
                self.feeds.push(BrowseFeed {
                    nick: nick.clone(),
                    tx,
                    end,
                    files: 0,
                    online: true,
                    since: Instant::now(),
                });
                self.send(ClientMsg::Browse { nick, max }).await?;
            }
            Cmd::DirectBrowse { nick, reply } => {
                self.direct.push(Wait::new(nick.clone(), (), reply));
                self.send(ClientMsg::DirectBrowse(nick)).await?;
            }
            Cmd::Whois { nick, reply } => {
                self.whois.push(Wait::new(nick.clone(), (), reply));
                self.send(ClientMsg::Whois(nick)).await?;
            }
            Cmd::Ping { nick, reply } => {
                self.pings.push(Wait::new(nick.clone(), (), reply));
                self.send(ClientMsg::PingUser(PingMsg {
                    nick,
                    text: Text::default(),
                }))
                .await?;
            }
            Cmd::Join { channel, reply } => {
                self.joins
                    .push(Wait::new(channel.clone(), Vec::new(), reply));
                self.send(ClientMsg::Join(channel)).await?;
            }
            Cmd::ListChannels { reply } => {
                self.chan_lists
                    .push(Wait::new(Text::default(), Vec::new(), reply));
                self.send(ClientMsg::ListChannels).await?;
            }
            Cmd::ListChannelsExt { reply } => {
                self.chan_exts
                    .push(Wait::new(Text::default(), Vec::new(), reply));
                self.send(ClientMsg::ListChannelsExt).await?;
            }
            Cmd::ChannelUsers { channel, reply } => {
                self.chan_users
                    .push(Wait::new(channel.clone(), Vec::new(), reply));
                self.send(ClientMsg::ChannelUsers(channel)).await?;
            }
            Cmd::IgnoreList { reply } => {
                self.ignores
                    .push(Wait::new(Text::default(), Vec::new(), reply));
                self.send(ClientMsg::IgnoreList).await?;
            }
            Cmd::Download(d) => {
                if self
                    .downloads
                    .iter()
                    .any(|o| o.req.nick.eq_nocase(&d.req.nick) && o.req.path == d.req.path)
                {
                    let _ = d
                        .reply
                        .send(Err(Error::Invalid("that file is already requested")));
                    return Ok(());
                }
                if d.req.queue_probe {
                    self.send(ClientMsg::PrivateMsg {
                        nick: d.req.nick.clone(),
                        text: Text::from("//WantQueue"),
                    })
                    .await?;
                }
                self.send(ClientMsg::DownloadRequest(NickPath {
                    nick: d.req.nick.clone(),
                    path: d.req.path.clone(),
                }))
                .await?;
                self.downloads.push(d);
            }
            Cmd::ResyncShares => self.resync_shares().await?,
        }
        Ok(())
    }

    // ---- server messages ----

    async fn on_frame(&mut self, f: Frame) -> Result<(), End> {
        match ServerMsg::decode(f.ty, &f.payload) {
            Ok(m) => self.on_msg(m).await,
            Err(e) => {
                tracing::debug!("ignoring undecodable message: {e}");
                Ok(())
            }
        }
    }

    fn emit(&self, e: Event) {
        self.sh.emit(e);
    }

    fn channel(&self, e: ChannelEvent) {
        self.sh.emit(Event::Channel(e));
    }

    #[allow(clippy::too_many_lines)]
    async fn on_msg(&mut self, msg: ServerMsg) -> Result<(), End> {
        match msg {
            ServerMsg::Error(t) => self.emit(Event::ServerError(t)),
            ServerMsg::Motd(t) => {
                {
                    let mut info = self.sh.lock_info();
                    if let Some(v) = t.strip_prefix(b"VERSION ") {
                        info.version = Some(Text::copy(v));
                    } else if let Some(n) = t.strip_prefix(b"SERVER ") {
                        info.name = Some(Text::copy(n));
                    }
                    if info.motd.len() < MAX_MOTD_LINES {
                        info.motd.push(t.clone());
                    }
                }
                self.emit(Event::Motd(t));
            }
            ServerMsg::Stats(s) => {
                self.sh.lock_info().stats = Some(s);
                if !self.ready {
                    self.ready = true;
                    self.emit(Event::Ready(s));
                }
                self.emit(Event::Stats(s));
            }
            ServerMsg::Notice(t) => {
                self.on_notice(&t);
                self.emit(Event::Notice(t));
            }
            ServerMsg::SearchResult(h) => match self.searches.front() {
                Some(s) if s.started.is_some() => {
                    // a consumer that does not keep up loses the surplus results
                    let _ = s.tx.try_send(h);
                }
                _ => self.emit(Event::Message(ServerMsg::SearchResult(h))),
            },
            ServerMsg::SearchEnd => {
                if self.searches.front().is_some_and(|s| s.started.is_some()) {
                    self.searches.pop_front();
                    self.start_next_search().await?;
                }
            }
            ServerMsg::DownloadAck(offer) => self.on_offer(offer).await?,
            ServerMsg::Push(offer) => start_push(&self.sh.data, offer),
            ServerMsg::DownloadError(np) => {
                if let Some(i) = self.find_download(&np.nick, &np.path) {
                    let d = self.downloads.remove(i);
                    self.fail_download(d, Error::Refused(Text::from("the file is not available")));
                } else {
                    self.emit(Event::Message(ServerMsg::DownloadError(np)));
                }
            }
            ServerMsg::UploadRequest { nick, path, .. } => {
                answer_upload_request(&self.sh, &NickPath { nick, path });
            }
            ServerMsg::LimitNotice {
                nick,
                path,
                size,
                limit,
            } => {
                if let Some(i) = self.find_download(&nick, &path) {
                    let d = self.downloads.remove(i);
                    self.fail_download(
                        d,
                        Error::Transfer(format!("queue limit of {limit} reached")),
                    );
                }
                let _ = size;
                self.emit(Event::Transfer(super::events::TransferEvent::QueueLimit {
                    nick,
                    path,
                    limit,
                }));
            }
            ServerMsg::PrivateMsg { nick, text } => {
                self.emit(Event::PrivateMessage { from: nick, text });
            }
            ServerMsg::UserOnline { nick, speed } => {
                self.emit(Event::UserOnline { nick, speed });
            }
            ServerMsg::UserOffline(nick) => {
                if let Some(i) = position(&self.browses, &nick) {
                    self.browses[i].acc.online = false;
                }
                if let Some(f) = self.feeds.iter_mut().find(|f| f.nick.eq_nocase(&nick)) {
                    f.online = false;
                }
                self.emit(Event::UserOffline(nick));
            }
            ServerMsg::BrowseEntry { nick, file } => {
                if let Some(f) = self.feeds.iter_mut().find(|f| f.nick.eq_nocase(&nick)) {
                    if f.files < self.sh.cfg.max_browse_entries {
                        f.files += 1;
                        let _ = f.tx.send(file);
                    }
                } else if let Some(i) = position(&self.browses, &nick) {
                    let w = &mut self.browses[i];
                    if w.acc.files.len() < self.sh.cfg.max_browse_entries {
                        w.acc.files.push(file);
                    }
                } else {
                    self.emit(Event::Message(ServerMsg::BrowseEntry { nick, file }));
                }
            }
            ServerMsg::BrowseEnd { nick, ip }
                if self.feeds.iter().any(|f| f.nick.eq_nocase(&nick)) =>
            {
                if let Some(i) = self.feeds.iter().position(|f| f.nick.eq_nocase(&nick)) {
                    let f = self.feeds.remove(i);
                    let _ = f.end.send(BrowseSummary {
                        nick: f.nick,
                        files: f.files,
                        ip,
                        online: f.online,
                    });
                }
            }
            ServerMsg::BrowseEnd { nick, ip } => match take(&mut self.browses, &nick) {
                Some(mut w) => {
                    w.acc.ip = ip;
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(Event::Message(ServerMsg::BrowseEnd { nick, ip })),
            },
            ServerMsg::IgnoreEntry(n) => match position(&self.ignores, b"") {
                Some(i) => push_capped(&mut self.ignores[i].acc, n, self.sh.cfg.max_list_entries),
                None => self.emit(Event::Message(ServerMsg::IgnoreEntry(n))),
            },
            ServerMsg::IgnoreListEnd(c) => match take(&mut self.ignores, b"") {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(Event::Message(ServerMsg::IgnoreListEnd(c))),
            },
            ServerMsg::PartEcho(c) => self.channel(ChannelEvent::Parted(c)),
            ServerMsg::ChannelJoinOk(c) => self.channel(ChannelEvent::Joined(c)),
            ServerMsg::ChannelUserJoined(m) => self.channel(ChannelEvent::UserJoined(m)),
            ServerMsg::ChannelUserLeft(m) => self.channel(ChannelEvent::UserLeft(m)),
            ServerMsg::ChannelMember(m) => {
                if let Some(i) = position(&self.joins, &m.channel) {
                    push_capped(
                        &mut self.joins[i].acc,
                        m.clone(),
                        self.sh.cfg.max_list_entries,
                    );
                }
                self.channel(ChannelEvent::Member(m));
            }
            ServerMsg::ChannelMembersEnd(c) => {
                if let Some(w) = take(&mut self.joins, &c) {
                    let _ = w.reply.send(Ok(ChannelJoin {
                        channel: c.clone(),
                        members: w.acc,
                    }));
                }
                self.channel(ChannelEvent::MembersEnd(c));
            }
            ServerMsg::ChannelTopic { channel, topic } => {
                self.channel(ChannelEvent::Topic { channel, topic });
            }
            ServerMsg::ChannelMessage {
                channel,
                nick,
                text,
            } => self.channel(ChannelEvent::Message {
                channel,
                nick,
                text,
            }),
            ServerMsg::ChannelEmote {
                channel,
                nick,
                text,
            } => self.channel(ChannelEvent::Emote {
                channel,
                nick,
                text,
            }),
            ServerMsg::ChannelListEntry(i) => match position(&self.chan_lists, b"") {
                Some(p) => {
                    push_capped(&mut self.chan_lists[p].acc, i, self.sh.cfg.max_list_entries);
                }
                None => self.emit(Event::Message(ServerMsg::ChannelListEntry(i))),
            },
            ServerMsg::ChannelListEnd => match take(&mut self.chan_lists, b"") {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(Event::Message(ServerMsg::ChannelListEnd)),
            },
            ServerMsg::ChannelListExtEntry(i) => match position(&self.chan_exts, b"") {
                Some(p) => push_capped(&mut self.chan_exts[p].acc, i, self.sh.cfg.max_list_entries),
                None => self.emit(Event::Message(ServerMsg::ChannelListExtEntry(i))),
            },
            ServerMsg::ChannelListExtEnd => match take(&mut self.chan_exts, b"") {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(Event::Message(ServerMsg::ChannelListExtEnd)),
            },
            ServerMsg::ChannelUserEntry(m) => match position(&self.chan_users, &m.channel) {
                Some(p) => {
                    push_capped(&mut self.chan_users[p].acc, m, self.sh.cfg.max_list_entries);
                }
                None => self.emit(Event::Message(ServerMsg::ChannelUserEntry(m))),
            },
            ServerMsg::ChannelUsersEnd => match take(&mut self.chan_users, b"") {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(Event::Message(ServerMsg::ChannelUsersEnd)),
            },
            ServerMsg::Whois(w) => match take(&mut self.whois, &w.nick) {
                Some(p) => {
                    let _ = p.reply.send(Ok(WhoisReply::Online(Box::new(w))));
                }
                None => self.emit(Event::Message(ServerMsg::Whois(w))),
            },
            ServerMsg::WhoisOffline {
                nick,
                level,
                last_seen,
            } => match take(&mut self.whois, &nick) {
                Some(p) => {
                    let _ = p.reply.send(Ok(WhoisReply::Offline {
                        nick,
                        level,
                        last_seen,
                    }));
                }
                None => self.emit(Event::Message(ServerMsg::WhoisOffline {
                    nick,
                    level,
                    last_seen,
                })),
            },
            ServerMsg::DirectBrowse { browser, connect } => {
                if self.sh.cfg.serve_browse && (connect.is_some() || !self.sh.firewalled()) {
                    if connect.is_none() {
                        self.sh
                            .transfers
                            .grant_list(self.sh.cfg.reservation_timeout);
                    }
                    self.send(ClientMsg::DirectBrowseAccept(browser)).await?;
                    if let Some((ip, port)) = connect {
                        push_list(&self.sh.data, ip, port);
                    }
                }
            }
            ServerMsg::DirectBrowseAccepted { nick, ip, port } => {
                match take(&mut self.direct, &nick) {
                    Some(w) => {
                        let _ = w.reply.send(Ok((ip, port)));
                    }
                    None => self.emit(Event::Message(ServerMsg::DirectBrowseAccepted {
                        nick,
                        ip,
                        port,
                    })),
                }
            }
            ServerMsg::DirectBrowseError { nick, text } => match take(&mut self.direct, &nick) {
                Some(w) => {
                    let _ = w.reply.send(Err(Error::Refused(text)));
                }
                None => self.emit(Event::BrowseRefused { nick, text }),
            },
            ServerMsg::PingUser(p) => {
                self.send(ClientMsg::Pong(PingMsg {
                    nick: p.nick,
                    text: p.text,
                }))
                .await?;
            }
            ServerMsg::Pong(p) => match take(&mut self.pings, &p.nick) {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.since.elapsed()));
                }
                None => self.emit(Event::Message(ServerMsg::Pong(p))),
            },
            ServerMsg::PingServer(_)
            | ServerMsg::LoginAck { .. }
            | ServerMsg::NickFree
            | ServerMsg::NickRegistered
            | ServerMsg::VersionReply(_) => {}
            ServerMsg::Redirect { host, port } => self.emit(Event::Redirect { host, port }),
            other => self.emit(Event::Message(other)),
        }
        Ok(())
    }

    /// Text notices that answer a pending request with a failure.
    fn on_notice(&mut self, t: &Text) {
        let l = t.to_lowercase();
        let l = l.as_bytes();
        let find = |needle: &[u8]| l.windows(needle.len()).position(|w| w == needle);
        let has = |needle: &[u8]| find(needle).is_some();
        // the nick a refusal of a transfer names, when the text has one
        let named =
            if let Some(p) = find(b" is ignoring you").or_else(|| find(b" is not firewalled")) {
                Some(&t[..p])
            } else if l.starts_with(b"both you and ")
                && let Some(p) = find(b" are firewalled")
            {
                Some(&t[b"both you and ".len()..p])
            } else {
                None
            };
        if l.starts_with(b"channel join failed") {
            if let Some(w) = take(&mut self.joins, b"") {
                let _ = w.reply.send(Err(Error::Refused(t.clone())));
            }
        } else if named.is_some_and(|n| self.refuse_download(Some(n), t)) {
            // a download (203/500) the server will not carry out
        } else if has(b"permission denied: you are a leech") {
            self.refuse_download(None, t);
        } else if has(b"is not a known user") {
            if let Some(w) = take(&mut self.whois, b"") {
                let _ = w.reply.send(Err(Error::Refused(t.clone())));
                self.unknown_user_at = Some(Instant::now());
            }
        } else if has(b"not currently online") {
            if self
                .unknown_user_at
                .take()
                .is_some_and(|at| at.elapsed() < Duration::from_secs(2))
            {
                return;
            }
            // answers a whois, a direct browse or a download request: the oldest that waits
            let whois = self.whois.first().map(|w| w.since);
            let direct = self.direct.first().map(|w| w.since);
            if direct.is_some_and(|d| whois.is_none_or(|w| d < w)) {
                if let Some(w) = take(&mut self.direct, b"") {
                    let _ = w.reply.send(Err(Error::Refused(t.clone())));
                }
            } else if let Some(w) = take(&mut self.whois, b"") {
                let _ = w.reply.send(Err(Error::Refused(t.clone())));
            } else {
                self.refuse_download(None, t);
            }
        } else if (l.starts_with(b"ping failed") || has(b"is ignoring you"))
            && let Some(w) = take(&mut self.pings, b"")
        {
            let _ = w.reply.send(Err(Error::Refused(t.clone())));
        }
    }

    /// The server refused a download: end the oldest one that waits (for `nick`, when given)
    /// for the `204` or for the push, with the server's text. `true` when one was found.
    fn refuse_download(&mut self, nick: Option<&[u8]>, t: &Text) -> bool {
        let i = self
            .downloads
            .iter()
            .position(|d| nick.is_none_or(|n| d.req.nick.eq_nocase(n)));
        if let Some(i) = i {
            let d = self.downloads.remove(i);
            self.fail_download(d, Error::Refused(t.clone()));
            return true;
        }
        self.sh.transfers.refuse_push(nick, t)
    }

    fn find_download(&self, nick: &Text, path: &Text) -> Option<usize> {
        self.downloads
            .iter()
            .position(|d| d.req.nick.eq_nocase(nick) && d.req.path == *path)
    }

    /// `204`: where to fetch the file.
    async fn on_offer(&mut self, offer: crate::proto::FileOffer) -> Result<(), End> {
        let Some(i) = self.find_download(&offer.nick, &offer.path) else {
            self.emit(Event::Message(ServerMsg::DownloadAck(offer)));
            return Ok(());
        };
        let d = self.downloads.remove(i);
        let source = if offer.port == 0 {
            if self.sh.firewalled() {
                self.fail_download(
                    d,
                    Error::Transfer("both you and the uploader are firewalled".into()),
                );
                return Ok(());
            }
            let wait = self.sh.transfers.expect_push(&d.req.nick, &d.req.path);
            self.send(ClientMsg::PushRequest(NickPath {
                nick: d.req.nick.clone(),
                path: d.req.path.clone(),
            }))
            .await?;
            Source::Push(wait)
        } else {
            Source::Direct(SocketAddr::new(IpAddr::V4(offer.ip), offer.port))
        };
        tokio::spawn(run_download(Arc::clone(&self.sh.data), d, source));
        Ok(())
    }
}

/// Reject a frame that no server accepts before it reaches the session.
pub(crate) fn check_frame(f: &Frame) -> Result<()> {
    if f.payload.len() > MAX_SEND_PAYLOAD {
        return Err(Error::FrameTooLong(f.payload.len()));
    }
    Ok(())
}
