//! The OpenNap client (07): login, search, browse, whois, messages, channels, and direct
//! transfers, with the same shape as the WPN secondary client (`wpnp_net::secondary`): a
//! [`Client`] handle that issues requests, an [`Events`] stream for everything unsolicited, and a
//! session task that owns the connection.
//!
//! [`Client::connect_addr`] connects and logs in (`2`, or `6` with a registration e-mail); the
//! returned [`Client`] is usable at once and [`Event::Ready`] marks the first `214`. Shares of the
//! configured [`ShareIndex`](wpnp_transfer::share::ShareIndex) are announced WinMX style
//! (`100 "C:\<path>" <hash>-<size> …`) and served on the data port. Searches are a stream of
//! [`SearchHit`](crate::proto::SearchHit)s that ends at `202`. Downloads follow `203` → `204`
//! (→ `500` for a firewalled uploader) and run as [`Download`] handles; uploads are accepted
//! automatically from the share (`607` → `608`/`609`/`619`).

mod config;
mod data;
mod events;
mod search;
mod session;
mod share;
mod shared;
mod transfer;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::codec::Framed;
use tokio_util::sync::CancellationToken;
use wpnp_transfer::rate::Flow;

pub use config::{ClientConfig, DEFAULT_CLIENT_INFO, ReconnectPolicy, ShareStyle};
pub use data::DataServer;
pub use events::{
    Browse, BrowseStream, BrowseSummary, ChannelEvent, ChannelJoin, Disconnect, Event, Events,
    TransferEvent, WhoisReply,
};
pub use search::SearchStream;
pub use share::{announce_frames, diff_frames, proto_file, virtual_path, wire_path};
pub use shared::ServerInfo;
pub use transfer::{Download, DownloadOutcome, DownloadRequest, Progress, UploadInfo, UploadState};

use self::events::EventTx;
use self::session::{Cmd, Session, check_frame};
use self::shared::Shared;
use self::transfer::{PendingDownload, dial, read_list, read_list_into};
use crate::error::{Error, Result};
use crate::proto::{
    ChannelInfo, ChannelInfoExt, ChannelMember, ClientMsg, Frame, LinkSpeed, NapCodec,
    SearchRequest, ShareFile, Text,
};

/// Facts about the session fixed at login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    /// The nick logged in with.
    pub nick: Text,
    /// The e-mail address of the server's `3` answer.
    pub email: Text,
    /// The data port announced at login; 0 when firewalled.
    pub port: u16,
    /// The address the data port is bound to, when the client listens.
    pub local_addr: Option<SocketAddr>,
}

struct Handle {
    sh: Arc<Shared>,
    data: DataServer,
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.sh.token.cancel();
        // `data` goes with the client; a DataServer shared with other handles lives on
    }
}

/// A logged-in session. Cheap to clone; the session ends when the last clone is dropped or after
/// [`shutdown`](Self::shutdown).
#[derive(Clone)]
pub struct Client {
    h: Arc<Handle>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("nick", &self.h.sh.nick)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl Client {
    /// Log in over an established stream (the TCP connection, or a test double) and start the
    /// session. Binds the data port first when the configuration asks for one; the data side
    /// (listener and transfers) ends with the session.
    pub async fn connect_stream<S>(stream: S, cfg: ClientConfig) -> Result<(Self, Events)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let data = DataServer::bind(cfg.clone()).await?;
        Self::start(stream, cfg, data, true).await
    }

    /// Like [`Client::connect_stream`] on a [`DataServer`] that outlives the session: the session
    /// announces its port and adopts its running transfers; the listener and the transfers are
    /// not stopped when the session ends. `cfg.listen` is ignored; the share index is the
    /// `DataServer`'s.
    pub async fn connect_stream_with<S>(
        stream: S,
        cfg: ClientConfig,
        data: &DataServer,
    ) -> Result<(Self, Events)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::start(stream, cfg, data.clone(), false).await
    }

    async fn start<S>(
        stream: S,
        mut cfg: ClientConfig,
        data: DataServer,
        owns_data: bool,
    ) -> Result<(Self, Events)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // what is announced is what is served
        cfg.share.clone_from(&data.data().cfg.share);
        let port = data.port();
        let mut io = Framed::new(stream, NapCodec::default());
        let (email, early) = session::login(&mut io, &cfg, port).await?;

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ev_tx, events) = EventTx::channel(cfg.event_buffer);
        let (ended, _) = watch::channel(false);
        let generation = data.data().attach(cmd_tx.clone(), ev_tx.clone());
        let sh = Arc::new(Shared {
            nick: cfg.nick.clone(),
            info: std::sync::Mutex::new(ServerInfo {
                email,
                ..ServerInfo::default()
            }),
            data: Arc::clone(data.data()),
            owns_data,
            generation,
            cmd: cmd_tx,
            events: ev_tx,
            token: CancellationToken::new(),
            ended,
            announced: std::sync::Mutex::new(Arc::default()),
            cfg,
        });
        tokio::spawn(Session::new(io, Arc::clone(&sh), cmd_rx).run(early));
        Ok((
            Self {
                h: Arc::new(Handle { sh, data }),
            },
            events,
        ))
    }

    /// Connect to `addr` and log in.
    pub async fn connect_addr(addr: SocketAddr, cfg: ClientConfig) -> Result<(Self, Events)> {
        let stream = tcp(addr, &cfg).await?;
        Self::connect_stream(stream, cfg).await
    }

    /// [`Client::connect_addr`] on a [`DataServer`] that outlives the session (see
    /// [`Client::connect_stream_with`]).
    pub async fn connect_addr_with(
        addr: SocketAddr,
        cfg: ClientConfig,
        data: &DataServer,
    ) -> Result<(Self, Events)> {
        let stream = tcp(addr, &cfg).await?;
        Self::connect_stream_with(stream, cfg, data).await
    }

    /// Try the servers in order, again after a growing pause, until one accepts the login.
    ///
    /// Retried: connection failures, timeouts and refusals whose text says the server is full or
    /// busy (07 §14.2). Any other refusal (bad password, banned, invalid nick) is returned at
    /// once. After [`Event::Disconnected`] this is the way to reconnect.
    pub async fn connect_retry(
        addrs: &[SocketAddr],
        cfg: &ClientConfig,
        policy: ReconnectPolicy,
    ) -> Result<(Self, Events)> {
        Self::retry(addrs, policy, |addr| Self::connect_addr(addr, cfg.clone())).await
    }

    /// [`Client::connect_retry`] on a [`DataServer`] that outlives the session: the way to
    /// reconnect while the transfers go on.
    pub async fn connect_retry_with(
        addrs: &[SocketAddr],
        cfg: &ClientConfig,
        policy: ReconnectPolicy,
        data: &DataServer,
    ) -> Result<(Self, Events)> {
        Self::retry(addrs, policy, |addr| {
            Self::connect_addr_with(addr, cfg.clone(), data)
        })
        .await
    }

    async fn retry<F>(
        addrs: &[SocketAddr],
        policy: ReconnectPolicy,
        mut connect: impl FnMut(SocketAddr) -> F,
    ) -> Result<(Self, Events)>
    where
        F: Future<Output = Result<(Self, Events)>>,
    {
        let mut delay = policy.delay;
        let mut last = Error::Invalid("no server address");
        for attempt in 0..policy.max_attempts.max(1) {
            if attempt > 0 {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(policy.max_delay);
            }
            for &addr in addrs {
                match connect(addr).await {
                    Ok(c) => return Ok(c),
                    Err(Error::LoginRefused(t)) if !is_busy(&t) => {
                        return Err(Error::LoginRefused(t));
                    }
                    Err(e) => last = e,
                }
            }
        }
        Err(last)
    }

    /// The data side this client's session is attached to.
    #[must_use]
    pub fn data_server(&self) -> &DataServer {
        &self.h.data
    }

    // ---- session ----

    /// Facts fixed at login.
    #[must_use]
    pub fn info(&self) -> SessionInfo {
        SessionInfo {
            nick: self.h.sh.nick.clone(),
            email: self.h.sh.lock_info().email.clone(),
            port: self.h.sh.port,
            local_addr: self.h.data.local_addr(),
        }
    }

    /// What the server told about itself so far (version, MOTD, statistics).
    #[must_use]
    pub fn server_info(&self) -> ServerInfo {
        self.h.sh.lock_info().clone()
    }

    /// True once the session has ended.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.h.sh.token.is_cancelled()
    }

    /// End the session and wait (briefly) until its task has finished. Transfers in progress
    /// are interrupted.
    pub async fn shutdown(&self) {
        self.h.sh.token.cancel();
        if self.h.sh.owns_data {
            self.h.data.shutdown();
        }
        let mut rx = self.h.sh.ended.subscribe();
        let _ = tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|e| *e)).await;
    }

    fn cmd(&self, c: Cmd) -> Result<()> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        self.h.sh.cmd.send(c).map_err(|_| Error::Closed)
    }

    /// Send any client message.
    #[allow(clippy::needless_pass_by_value)] // owned: the message is consumed by the caller's intent
    pub fn send(&self, msg: ClientMsg) -> Result<()> {
        self.send_frame(msg.encode())
    }

    /// Send a raw frame (message types this crate has no type for).
    pub fn send_frame(&self, frame: Frame) -> Result<()> {
        check_frame(&frame)?;
        self.cmd(Cmd::Frame(frame))
    }

    async fn request<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<T>>) -> Cmd,
        limit: Duration,
        what: &'static str,
    ) -> Result<T> {
        let (tx, rx) = oneshot::channel();
        self.cmd(make(tx))?;
        tokio::time::timeout(limit, rx)
            .await
            .map_err(|_| Error::Timeout(what))?
            .map_err(|_| Error::Closed)?
    }

    fn limit(&self) -> Duration {
        self.h.sh.cfg.request_timeout
    }

    // ---- search ----

    /// Start a search (`200`). Searches run one after the other.
    pub fn search(&self, request: SearchRequest) -> Result<SearchStream> {
        let (tx, rx) = mpsc::channel(self.h.sh.cfg.search_buffer.max(1));
        self.cmd(Cmd::Search { request, tx })?;
        Ok(SearchStream::new(rx))
    }

    /// WinMX's search: one `FILENAME CONTAINS` clause per word.
    pub fn search_words(&self, words: &str) -> Result<SearchStream> {
        self.search(SearchRequest::words(words))
    }

    // ---- browse ----

    /// Browse a user through the server (`211` → `212` … `213`).
    pub async fn browse(&self, nick: impl Into<Text>) -> Result<Browse> {
        let nick = nick.into();
        self.request(
            |reply| Cmd::Browse {
                nick,
                max: None,
                reply,
            },
            self.h.sh.cfg.browse_timeout,
            "browse",
        )
        .await
    }

    /// Browse a user through the server and receive the files as they arrive (`211` → `212` …
    /// `213`). See [`BrowseStream`].
    pub fn browse_stream(&self, nick: impl Into<Text>) -> Result<BrowseStream> {
        let (tx, rx) = mpsc::unbounded_channel();
        let (end, end_rx) = oneshot::channel();
        self.cmd(Cmd::BrowseStream {
            nick: nick.into(),
            max: None,
            tx,
            end,
        })?;
        Ok(BrowseStream::new(rx, end_rx))
    }

    /// Browse a user directly (`640`/`641`, then `GETLIST` or the target's `SENDLIST`).
    pub async fn browse_direct(&self, nick: impl Into<Text>) -> Result<Browse> {
        let nick = nick.into();
        let cfg = &self.h.sh.cfg;
        let conn = self.open_direct(&nick).await?;
        tokio::time::timeout(
            cfg.browse_timeout,
            read_list(conn, nick, cfg.max_browse_entries, cfg.data_idle_timeout),
        )
        .await
        .map_err(|_| Error::Timeout("browse"))?
    }

    /// Browse a user directly and receive the files as they arrive. The connection is set up
    /// first (an error here is returned); read errors and the browse timeout end the stream
    /// without a [`summary`](BrowseStream::summary). See [`BrowseStream`].
    pub async fn browse_direct_stream(&self, nick: impl Into<Text>) -> Result<BrowseStream> {
        let nick = nick.into();
        let conn = self.open_direct(&nick).await?;
        let sh = Arc::clone(&self.h.sh);
        let (tx, rx) = mpsc::unbounded_channel();
        let (end, end_rx) = oneshot::channel();
        tokio::spawn(async move {
            let cfg = &sh.cfg;
            let mut files = 0;
            let read = tokio::time::timeout(
                cfg.browse_timeout,
                read_list_into(
                    conn,
                    nick,
                    cfg.max_browse_entries,
                    cfg.data_idle_timeout,
                    |f| {
                        files += 1;
                        let _ = tx.send(f);
                    },
                ),
            );
            tokio::select! {
                r = read => {
                    if let Ok(Ok(nick)) = r {
                        let _ = end.send(BrowseSummary { nick, files, ip: None, online: true });
                    }
                }
                () = tx.closed() => {}
                () = sh.token.cancelled() => {}
            }
        });
        Ok(BrowseStream::new(rx, end_rx))
    }

    /// The data connection of a direct browse, ready to read the list from.
    async fn open_direct(&self, nick: &Text) -> Result<transfer::Conn> {
        let cfg = &self.h.sh.cfg;
        let mut wait = self.h.sh.transfers.expect_list(nick);
        let (ip, port) = self
            .request(
                |reply| Cmd::DirectBrowse {
                    nick: nick.clone(),
                    reply,
                },
                cfg.request_timeout,
                "direct browse",
            )
            .await?;
        if port == 0 {
            // The target is firewalled and connects to us.
            if self.h.sh.firewalled() {
                return Err(Error::Transfer(
                    "both you and the target are firewalled".into(),
                ));
            }
            tokio::time::timeout(cfg.request_timeout, &mut wait.rx)
                .await
                .map_err(|_| Error::Timeout("the target's connection"))?
                .map_err(|_| Error::Closed)
        } else {
            let lim = cfg.data_connect_timeout;
            let stream = dial(SocketAddr::new(ip.into(), port), lim).await?;
            let mut conn = BufReader::new(stream);
            conn.write_all(b"GETLIST").await?;
            conn.flush().await?;
            Ok(conn)
        }
    }

    // ---- users ----

    /// Who is `nick` (`603` → `604`/`605`).
    pub async fn whois(&self, nick: impl Into<Text>) -> Result<WhoisReply> {
        let nick = nick.into();
        self.request(|reply| Cmd::Whois { nick, reply }, self.limit(), "whois")
            .await
    }

    /// Send a private message (`205`). Refusals arrive as [`Event::Notice`].
    pub fn send_pm(&self, nick: impl Into<Text>, text: impl Into<Text>) -> Result<()> {
        self.send(ClientMsg::PrivateMsg {
            nick: nick.into(),
            text: text.into(),
        })
    }

    /// Ping a user (`751` → `752`) and measure the round trip.
    pub async fn ping(&self, nick: impl Into<Text>) -> Result<Duration> {
        let nick = nick.into();
        self.request(|reply| Cmd::Ping { nick, reply }, self.limit(), "ping")
            .await
    }

    /// Ping the server (`750`).
    pub fn ping_server(&self) -> Result<()> {
        self.send(ClientMsg::PingServer(None))
    }

    /// Add a user to the hotlist (`207`); `209`/`210` events follow.
    pub fn hotlist_add(&self, nick: impl Into<Text>) -> Result<()> {
        self.send(ClientMsg::HotlistAdd(nick.into()))
    }

    /// Remove a user from the hotlist (`303`).
    pub fn hotlist_remove(&self, nick: impl Into<Text>) -> Result<()> {
        self.send(ClientMsg::HotlistRemove(nick.into()))
    }

    /// Ignore a user (`322`).
    pub fn ignore(&self, nick: impl Into<Text>) -> Result<()> {
        self.send(ClientMsg::IgnoreAdd(nick.into()))
    }

    /// Stop ignoring a user (`323`).
    pub fn unignore(&self, nick: impl Into<Text>) -> Result<()> {
        self.send(ClientMsg::IgnoreRemove(nick.into()))
    }

    /// Clear the ignore list (`326`).
    pub fn ignore_clear(&self) -> Result<()> {
        self.send(ClientMsg::IgnoreClear)
    }

    /// The ignore list (`320` → `321` … `320`).
    pub async fn ignore_list(&self) -> Result<Vec<Text>> {
        self.request(
            |reply| Cmd::IgnoreList { reply },
            self.limit(),
            "ignore list",
        )
        .await
    }

    /// Change the announced link speed (`700`).
    pub fn set_speed(&self, speed: LinkSpeed) -> Result<()> {
        self.send(ClientMsg::ChangeSpeed(speed))
    }

    /// Ask for the MOTD again (`621`).
    pub fn request_motd(&self) -> Result<()> {
        self.send(ClientMsg::MotdRequest)
    }

    /// Ask for the statistics again (`214`).
    pub fn request_stats(&self) -> Result<()> {
        self.send(ClientMsg::StatsRequest)
    }

    // ---- channels ----

    /// Join a channel (`400`); returns the member list when `409` arrives. A refusal
    /// (`404 "channel join failed: …"`) is an [`Error::Refused`].
    pub async fn join(&self, channel: impl Into<Text>) -> Result<ChannelJoin> {
        let channel = channel.into();
        self.request(|reply| Cmd::Join { channel, reply }, self.limit(), "join")
            .await
    }

    /// Leave a channel (`401`); [`ChannelEvent::Parted`] follows.
    pub fn part(&self, channel: impl Into<Text>) -> Result<()> {
        self.send(ClientMsg::Part(channel.into()))
    }

    /// Say something in a channel (`402`).
    pub fn say(&self, channel: impl Into<Text>, text: impl Into<Text>) -> Result<()> {
        self.send(ClientMsg::Public {
            channel: channel.into(),
            text: text.into(),
        })
    }

    /// Emote in a channel (`824`).
    pub fn emote(&self, channel: impl Into<Text>, text: impl Into<Text>) -> Result<()> {
        self.send(ClientMsg::Emote {
            channel: channel.into(),
            text: text.into(),
        })
    }

    /// Set a channel's topic (`410`).
    pub fn set_topic(&self, channel: impl Into<Text>, topic: impl Into<Text>) -> Result<()> {
        self.send(ClientMsg::SetTopic {
            channel: channel.into(),
            topic: topic.into(),
        })
    }

    /// List the channels (`617` → `618` … `617`).
    pub async fn list_channels(&self) -> Result<Vec<ChannelInfo>> {
        self.request(
            |reply| Cmd::ListChannels { reply },
            self.limit(),
            "channel list",
        )
        .await
    }

    /// List the channels with limits and levels (`827` → `828` … `827`).
    pub async fn list_channels_ext(&self) -> Result<Vec<ChannelInfoExt>> {
        self.request(
            |reply| Cmd::ListChannelsExt { reply },
            self.limit(),
            "channel list",
        )
        .await
    }

    /// The members of a channel (`830` → `825` … `830`).
    pub async fn channel_users(&self, channel: impl Into<Text>) -> Result<Vec<ChannelMember>> {
        let channel = channel.into();
        self.request(
            |reply| Cmd::ChannelUsers { channel, reply },
            self.limit(),
            "channel users",
        )
        .await
    }

    // ---- shares ----

    /// Bring the server up to date after the share index changed (call after
    /// [`ShareIndex::rescan`](wpnp_transfer::share::ShareIndex::rescan)): `102` for vanished
    /// files, `100`/`870`/`10300` for new ones.
    pub fn resync_shares(&self) -> Result<()> {
        self.cmd(Cmd::ResyncShares)
    }

    /// Announce one file with an explicit share line (`100`).
    pub fn share_file(&self, file: ShareFile) -> Result<()> {
        self.send(ClientMsg::ShareAdd(file))
    }

    /// Stop sharing one path (`102`); the path in announced form (`C:\…`).
    pub fn unshare_file(&self, path: impl Into<Text>) -> Result<()> {
        self.send(ClientMsg::ShareRemove(path.into()))
    }

    /// Stop sharing everything (`110`).
    pub fn unshare_all(&self) -> Result<()> {
        self.send(ClientMsg::UnshareAll)
    }

    // ---- uploads ----

    /// The uploads that hold a slot; see [`DataServer::uploads`].
    #[must_use]
    pub fn uploads(&self) -> Vec<UploadInfo> {
        self.h.data.uploads()
    }

    /// Withdraw or stop an upload; see [`DataServer::cancel_upload`].
    #[allow(clippy::must_use_candidate)]
    pub fn cancel_upload(&self, id: u64) -> bool {
        self.h.data.cancel_upload(id)
    }

    // ---- downloads ----

    /// Request a file (`203`) and download it when the server answers. Several downloads can
    /// run at once.
    pub fn download(&self, req: DownloadRequest) -> Result<Download> {
        let sh = &self.h.sh;
        let (tx, rx) = oneshot::channel();
        let (ptx, prx) = watch::channel(Progress::default());
        let cancel = CancellationToken::new();
        let flow = Arc::new(Flow::new(Arc::clone(&sh.transfers.download_limit)));
        let id = sh.id();
        self.cmd(Cmd::Download(PendingDownload {
            id,
            req,
            reply: tx,
            progress: ptx,
            cancel: cancel.clone(),
            flow: Arc::clone(&flow),
            deadline: Instant::now() + sh.cfg.offer_timeout,
        }))?;
        Ok(Download {
            id,
            rx,
            progress: prx,
            cancel,
            flow,
        })
    }
}

async fn tcp(addr: SocketAddr, cfg: &ClientConfig) -> Result<TcpStream> {
    let stream = tokio::time::timeout(cfg.connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout("connect"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn is_busy(t: &Text) -> bool {
    let l = t.to_lowercase();
    let b = l.as_bytes();
    [&b"full"[..], b"busy"]
        .iter()
        .any(|n| b.windows(n.len()).any(|w| w == *n))
}
