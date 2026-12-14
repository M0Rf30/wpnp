//! The session task: owns the connection, matches replies to pending requests and turns
//! everything else into [`NapEvent`]s.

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

use super::config::NapClientConfig;
use super::events::{
    Browse, BrowseSummary, ChannelEvent, ChannelJoin, NapDisconnect, NapEvent, NapWhoisReply,
};
use super::share::{announce_frames, diff_frames};
use super::shared::{MAX_MOTD_LINES, Shared};
use super::transfer::{
    PendingDownload, Source, answer_upload_request, push_list, run_download, start_push,
};
use crate::error::{Error, Result};
use crate::proto::{
    BanEntry, ChannelInfo, ChannelInfoExt, ChannelMember, ClientMsg, LinkSpeed, Login,
    MAX_SEND_PAYLOAD, NapCodec, NapFrame, NapShareFile, NapText, NewUser, NickPath, PingMsg,
    ResumeHit, SearchHit, SearchRequest, ServerMsg,
};

/// A request from a handle to the session task.
pub(crate) enum Cmd {
    Send(ClientMsg),
    Frame(NapFrame),
    Search {
        request: SearchRequest,
        tx: Sender<SearchHit>,
    },
    Browse {
        nick: NapText,
        max: Option<u32>,
        reply: oneshot::Sender<Result<Browse>>,
    },
    BrowseStream {
        nick: NapText,
        max: Option<u32>,
        tx: UnboundedSender<NapShareFile>,
        end: oneshot::Sender<BrowseSummary>,
    },
    DirectBrowse {
        nick: NapText,
        reply: oneshot::Sender<Result<(Ipv4Addr, u16)>>,
    },
    Whois {
        nick: NapText,
        reply: oneshot::Sender<Result<NapWhoisReply>>,
    },
    Ping {
        nick: NapText,
        reply: oneshot::Sender<Result<Duration>>,
    },
    Join {
        channel: NapText,
        reply: oneshot::Sender<Result<ChannelJoin>>,
    },
    ListChannels {
        reply: oneshot::Sender<Result<Vec<ChannelInfo>>>,
    },
    ListChannelsExt {
        reply: oneshot::Sender<Result<Vec<ChannelInfoExt>>>,
    },
    ChannelUsers {
        channel: NapText,
        reply: oneshot::Sender<Result<Vec<ChannelMember>>>,
    },
    IgnoreList {
        reply: oneshot::Sender<Result<Vec<NapText>>>,
    },
    ResumeSearch {
        md5: NapText,
        size: u64,
        reply: oneshot::Sender<Result<Vec<ResumeHit>>>,
    },
    UserSpeed {
        nick: NapText,
        reply: oneshot::Sender<Result<LinkSpeed>>,
    },
    BanList {
        reply: oneshot::Sender<Result<Vec<BanEntry>>>,
    },
    ChannelBanList {
        channel: NapText,
        reply: oneshot::Sender<Result<Vec<BanEntry>>>,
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
    key: NapText,
    acc: A,
    reply: oneshot::Sender<Result<R>>,
    since: Instant,
    /// Bytes of entries collected so far (browses).
    bytes: usize,
}

impl<A, R> Wait<A, R> {
    fn new(key: NapText, acc: A, reply: oneshot::Sender<Result<R>>) -> Self {
        Self {
            key,
            acc,
            reply,
            since: Instant::now(),
            bytes: 0,
        }
    }
}

/// Rough memory an entry of a browse holds.
pub(super) fn entry_cost(f: &NapShareFile) -> usize {
    f.path.len() + 64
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
    nick: NapText,
    tx: UnboundedSender<NapShareFile>,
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
    whois: Vec<Wait<(), NapWhoisReply>>,
    pings: Vec<Wait<(), Duration>>,
    joins: Vec<Wait<Vec<ChannelMember>, ChannelJoin>>,
    chan_lists: Vec<Wait<Vec<ChannelInfo>, Vec<ChannelInfo>>>,
    chan_exts: Vec<Wait<Vec<ChannelInfoExt>, Vec<ChannelInfoExt>>>,
    chan_users: Vec<Wait<Vec<ChannelMember>, Vec<ChannelMember>>>,
    ignores: Vec<Wait<Vec<NapText>, Vec<NapText>>>,
    resumes: Vec<Wait<Vec<ResumeHit>, Vec<ResumeHit>>>,
    speeds: Vec<Wait<(), LinkSpeed>>,
    bans: Vec<Wait<Vec<BanEntry>, Vec<BanEntry>>>,
    chan_bans: Vec<Wait<Vec<BanEntry>, Vec<BanEntry>>>,
    downloads: Vec<PendingDownload>,
    /// When a whois was last answered `is not a known user`: the server follows that with a
    /// second notice (`User is not currently online.`) that belongs to the same request.
    unknown_user_at: Option<Instant>,
    last_sent: Instant,
    last_recv: Instant,
    ready: bool,
}

mod commands;
mod messages;

// ---------------------------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------------------------

/// A random 7-character alphanumeric password (07 §14.2).
fn random_password() -> NapText {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::rng();
    let p: Vec<u8> = (0..7)
        .map(|_| CHARS[rng.random_range(0..CHARS.len())])
        .collect();
    NapText::from(p)
}

/// What a successful login leaves behind.
pub(crate) struct LoggedIn {
    /// The e-mail of the `3` answer.
    pub email: NapText,
    /// Messages that arrived before it (a server may send MOTD lines first).
    pub early: Vec<ServerMsg>,
    /// The password the client invented, when the configuration had none.
    pub generated_password: Option<NapText>,
}

/// A word of the login line must survive encoding unchanged: [`Out::word`] would turn a space
/// into `_`, and the user would then be logged in with another password than the one given.
fn check_word(w: &[u8], what: &'static str) -> Result<()> {
    if w.is_empty() || !w.iter().copied().all(crate::proto::is_word_byte) {
        return Err(Error::Invalid(what));
    }
    Ok(())
}

/// Send `2` (or `6`) and wait for `3`.
pub(crate) async fn login<S>(
    io: &mut Framed<S, NapCodec>,
    cfg: &NapClientConfig,
    port: u16,
) -> Result<LoggedIn>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    check_word(&cfg.nick, "nick is empty or contains a space or quote")?;
    if cfg.password.contains(&b' ') {
        return Err(Error::Invalid("password contains a space"));
    }
    if !cfg.password.is_empty() {
        check_word(
            &cfg.password,
            "password contains a quote or a control character",
        )?;
    }
    if let Some(email) = &cfg.register_email {
        check_word(
            email,
            "e-mail address contains a space, a quote or is empty",
        )?;
    }
    let generated_password = cfg.password.is_empty().then(random_password);
    let login = Login {
        nick: cfg.nick.clone(),
        password: generated_password
            .clone()
            .unwrap_or_else(|| cfg.password.clone())
            .into(),
        port,
        client: cfg.client_info.clone(),
        speed: cfg.speed,
        extra: NapText::default(),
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
        let mut notice: Option<NapText> = None;
        loop {
            let Some(frame) = io.next().await else {
                return Err(notice.map_or(Error::Closed, Error::LoginRefused));
            };
            let frame = frame?;
            match ServerMsg::decode(frame.ty, &frame.payload) {
                Ok(ServerMsg::LoginAck { email }) => {
                    return Ok(LoggedIn {
                        email,
                        early,
                        generated_password,
                    });
                }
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
            resumes: Vec::new(),
            speeds: Vec::new(),
            bans: Vec::new(),
            chan_bans: Vec::new(),
            downloads: Vec::new(),
            unknown_user_at: None,
            last_sent: now,
            last_recv: now,
            ready: false,
        }
    }

    /// Run until the session ends; the last event is [`NapEvent::Disconnected`].
    pub(crate) async fn run(mut self, early: Vec<ServerMsg>) {
        let end = self.run_inner(early).await;
        let why = match end {
            End::Shutdown => NapDisconnect::Shutdown,
            End::PeerClosed => NapDisconnect::PeerClosed,
            End::Error(e) => NapDisconnect::Error(e),
        };
        self.sh.token.cancel();
        for d in self.downloads.drain(..) {
            let _ = d.reply.send(Err(Error::Closed));
        }
        self.sh
            .events
            .emit_last(NapEvent::Disconnected(Arc::new(why)))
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

    async fn send_frame(&mut self, f: NapFrame) -> Result<(), End> {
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
        drop_closed(&mut self.resumes);
        drop_closed(&mut self.speeds);
        drop_closed(&mut self.bans);
        drop_closed(&mut self.chan_bans);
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
        self.sh.emit(NapEvent::Transfer(
            super::events::NapTransferEvent::DownloadFailed {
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
}

/// Reject a frame that no server accepts before it reaches the session.
pub(crate) fn check_frame(f: &NapFrame) -> Result<()> {
    if f.payload.len() > MAX_SEND_PAYLOAD {
        return Err(Error::FrameTooLong(f.payload.len()));
    }
    Ok(())
}
