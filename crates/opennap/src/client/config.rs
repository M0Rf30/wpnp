//! Configuration of an OpenNap client session.

use std::net::SocketAddrV4;
use std::time::Duration;

use wpnp_share::share::ShareIndex;

use crate::proto::{LinkSpeed, NapText};

/// The client string of the login unless [`NapClientConfig::client_info`] changes it:
/// `opennap-rs <version>`.
pub const DEFAULT_CLIENT_INFO: &str = concat!("opennap-rs ", env!("CARGO_PKG_VERSION"));

/// The client string WinMX 3.54 beta 4 sends at login (07 §14.1). Use it only where a server
/// accepts nothing else: it makes the client claim to be a program it is not.
pub const WINMX_CLIENT_INFO: &str = "WinMX v3.54 beta 4";

/// Which commands announce the shared files (07 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ShareStyle {
    /// One `100` per file: what WinMX 3.54 sends, and the one command every server accepts.
    #[default]
    Legacy100,
    /// `870`: one frame per batch of files of the same directory, each frame at most 2044 bytes.
    Batched870,
    /// Audio files with `100`, everything else with `10300` and its media type.
    Typed10300,
}

/// How [`NapClient::connect_retry`](super::NapClient::connect_retry) behaves after a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReconnectPolicy {
    /// Total attempts, the first one included.
    pub max_attempts: usize,
    /// Pause before the second attempt; it doubles for each further one, up to `max_delay`.
    pub delay: Duration,
    /// Upper bound of the pause.
    pub max_delay: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(60),
        }
    }
}

/// Parameters of a session. Every timer has a default that suits a public server.
///
/// Start from [`NapClientConfig::new`] and use the builder methods, or assign the public
/// fields; the struct grows with the protocol, so it cannot be built by a literal.
#[derive(Clone)]
#[non_exhaustive]
pub struct NapClientConfig {
    /// Login name (07 §11.1).
    pub nick: NapText,
    /// Password; empty makes the client invent a random 7-character one like WinMX does, which
    /// registers a new nick on servers with automatic registration (07 §14.2).
    pub password: NapText,
    /// The quoted client string of the login. Default: [`DEFAULT_CLIENT_INFO`]
    /// (`opennap-rs <version>`); [`WINMX_CLIENT_INFO`] is the WinMX override.
    pub client_info: NapText,
    /// Connection speed announced at login.
    pub speed: LinkSpeed,
    /// Where to accept data connections (uploads, pushes, browse). `None` means firewalled: the
    /// client logs in with port 0 and can only fetch from users that can accept (07 §9.3).
    pub listen: Option<SocketAddrV4>,
    /// Port to announce instead of the port actually bound (port forwarding). `Some(0)` forces
    /// the firewalled announcement.
    pub advertise_port: Option<u16>,
    /// Send `6` (register and log in) with this e-mail address instead of `2` (07 §2.2).
    pub register_email: Option<NapText>,
    /// The shared files. Announced after login; uploads are served from it.
    pub share: Option<ShareIndex>,
    /// Which share commands to use.
    pub share_style: ShareStyle,
    /// Answer other users' direct browse requests (07 §5.2) and serve `GETLIST`.
    pub serve_browse: bool,
    /// Time limit of the TCP connect.
    pub connect_timeout: Duration,
    /// Time from sending the login to receiving `3`.
    pub login_timeout: Duration,
    /// How long `whois`, `ping`, `join` and the list requests wait for the server.
    pub request_timeout: Duration,
    /// Overall deadline of one browse, from the request to the end marker.
    pub browse_timeout: Duration,
    /// A search that gets no `202` this long is ended (the reference server's own limit is 180 s).
    pub search_timeout: Duration,
    /// Send `750` after this much sending silence.
    pub keepalive_interval: Duration,
    /// Drop the connection after this much receiving silence.
    pub idle_timeout: Duration,
    /// Limit for writing one frame.
    pub write_timeout: Duration,
    /// How long a download waits for the server's `204` after `203`.
    pub offer_timeout: Duration,
    /// How long a download of a firewalled uploader waits for its push after `500`.
    pub push_timeout: Duration,
    /// Connect and greeting limit of a data connection.
    pub data_connect_timeout: Duration,
    /// A data connection that moves no byte for this long is dropped.
    pub data_idle_timeout: Duration,
    /// How long an accepted upload (`608`) waits for the downloader to arrive.
    pub reservation_timeout: Duration,
    /// Uploads running or waiting at the same time. Changed at run time with
    /// [`DataServer::set_max_uploads`](super::DataServer::set_max_uploads).
    pub max_uploads: usize,
    /// Uploads per downloader; more are answered `619` (07 §9.1). Changed at run time with
    /// [`DataServer::set_max_uploads_per_user`](super::DataServer::set_max_uploads_per_user).
    pub max_uploads_per_user: u32,
    /// Most entries one browse collects.
    pub max_browse_entries: usize,
    /// Most bytes of file names one browse collects (about; the entries are counted by their
    /// path length plus a fixed overhead).
    pub max_browse_bytes: usize,
    /// Most entries one channel list, channel member list or ignore list request collects.
    pub max_list_entries: usize,
    /// Events queued for the consumer of [`NapEvents`](super::NapEvents); further events are dropped
    /// (and counted) while it lags.
    pub event_buffer: usize,
    /// Results queued per search stream; further results are dropped while the consumer lags.
    pub search_buffer: usize,
    /// Inbound data connections served at once; further ones are closed at once.
    pub max_data_connections: usize,
    /// How often a running upload reports [`NapTransferEvent::UploadProgress`](super::NapTransferEvent);
    /// zero turns the progress events off.
    pub progress_interval: Duration,
    /// Bytes per second all uploads together may send; `None` is unlimited. Changed at run time
    /// with [`DataServer::set_upload_limit`](super::DataServer::set_upload_limit).
    pub max_upload_rate: Option<u64>,
    /// Bytes per second all downloads together may receive; `None` is unlimited. Changed at run
    /// time with [`DataServer::set_download_limit`](super::DataServer::set_download_limit).
    pub max_download_rate: Option<u64>,
}

impl std::fmt::Debug for NapClientConfig {
    /// The secret fields are not printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NapClientConfig")
            .field("nick", &self.nick)
            .field("password", &"<redacted>")
            .field("client_info", &self.client_info)
            .field("speed", &self.speed)
            .field("listen", &self.listen)
            .field("advertise_port", &self.advertise_port)
            .field("register_email", &self.register_email)
            .field("share", &self.share)
            .field("share_style", &self.share_style)
            .field("serve_browse", &self.serve_browse)
            .field("connect_timeout", &self.connect_timeout)
            .field("login_timeout", &self.login_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("browse_timeout", &self.browse_timeout)
            .field("search_timeout", &self.search_timeout)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("idle_timeout", &self.idle_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("offer_timeout", &self.offer_timeout)
            .field("push_timeout", &self.push_timeout)
            .field("data_connect_timeout", &self.data_connect_timeout)
            .field("data_idle_timeout", &self.data_idle_timeout)
            .field("reservation_timeout", &self.reservation_timeout)
            .field("max_uploads", &self.max_uploads)
            .field("max_uploads_per_user", &self.max_uploads_per_user)
            .field("max_browse_entries", &self.max_browse_entries)
            .field("max_browse_bytes", &self.max_browse_bytes)
            .field("max_list_entries", &self.max_list_entries)
            .field("event_buffer", &self.event_buffer)
            .field("search_buffer", &self.search_buffer)
            .field("max_data_connections", &self.max_data_connections)
            .field("progress_interval", &self.progress_interval)
            .field("max_upload_rate", &self.max_upload_rate)
            .field("max_download_rate", &self.max_download_rate)
            .finish_non_exhaustive()
    }
}

impl NapClientConfig {
    /// A firewalled client called `nick` with an empty share and the defaults of the fields.
    #[must_use]
    pub fn new(nick: impl Into<NapText>) -> Self {
        Self {
            nick: nick.into(),
            password: NapText::default(),
            client_info: NapText::from(DEFAULT_CLIENT_INFO),
            speed: LinkSpeed::Dsl,
            listen: None,
            advertise_port: None,
            register_email: None,
            share: None,
            share_style: ShareStyle::default(),
            serve_browse: true,
            connect_timeout: Duration::from_secs(15),
            login_timeout: Duration::from_secs(15),
            request_timeout: Duration::from_secs(15),
            browse_timeout: Duration::from_secs(120),
            search_timeout: Duration::from_secs(180),
            keepalive_interval: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(360),
            write_timeout: Duration::from_secs(30),
            offer_timeout: Duration::from_secs(60),
            push_timeout: Duration::from_secs(60),
            data_connect_timeout: Duration::from_secs(15),
            data_idle_timeout: Duration::from_secs(60),
            reservation_timeout: Duration::from_secs(60),
            max_uploads: 4,
            max_uploads_per_user: 2,
            max_browse_entries: 100_000,
            max_browse_bytes: 64 << 20,
            max_list_entries: 10_000,
            event_buffer: 8192,
            search_buffer: 8192,
            max_data_connections: 64,
            progress_interval: Duration::from_millis(500),
            max_upload_rate: None,
            max_download_rate: None,
        }
    }

    /// Set the password. An empty one makes the client invent a random one (see
    /// [`NapSessionInfo::password`](super::NapSessionInfo)).
    #[must_use]
    pub fn password(mut self, password: impl Into<NapText>) -> Self {
        self.password = password.into();
        self
    }

    /// Accept data connections on `addr` (port 0 picks a free port).
    #[must_use]
    pub fn listen(mut self, addr: SocketAddrV4) -> Self {
        self.listen = Some(addr);
        self
    }

    /// Serve and announce this index.
    #[must_use]
    pub fn share(mut self, index: ShareIndex) -> Self {
        self.share = Some(index);
        self
    }

    /// The client string of the login, e.g. [`WINMX_CLIENT_INFO`].
    #[must_use]
    pub fn client_info(mut self, info: impl Into<NapText>) -> Self {
        self.client_info = info.into();
        self
    }

    /// The connection speed announced at login.
    #[must_use]
    pub fn speed(mut self, speed: LinkSpeed) -> Self {
        self.speed = speed;
        self
    }

    /// Register the nick (`6`) with this e-mail address instead of logging in (`2`).
    #[must_use]
    pub fn register_email(mut self, email: impl Into<NapText>) -> Self {
        self.register_email = Some(email.into());
        self
    }

    /// Announce this port instead of the bound one (`0`: firewalled).
    #[must_use]
    pub fn advertise_port(mut self, port: u16) -> Self {
        self.advertise_port = Some(port);
        self
    }

    /// Which share commands to use.
    #[must_use]
    pub fn share_style(mut self, style: ShareStyle) -> Self {
        self.share_style = style;
        self
    }

    /// Answer direct browse requests (default on).
    #[must_use]
    pub fn serve_browse(mut self, on: bool) -> Self {
        self.serve_browse = on;
        self
    }

    /// Uploads running or waiting at the same time.
    #[must_use]
    pub fn max_uploads(mut self, n: usize) -> Self {
        self.max_uploads = n;
        self
    }

    /// Bytes per second all uploads together may send.
    #[must_use]
    pub fn max_upload_rate(mut self, bytes_per_sec: Option<u64>) -> Self {
        self.max_upload_rate = bytes_per_sec;
        self
    }

    /// Bytes per second all downloads together may receive.
    #[must_use]
    pub fn max_download_rate(mut self, bytes_per_sec: Option<u64>) -> Self {
        self.max_download_rate = bytes_per_sec;
        self
    }

    /// Time from sending the login to receiving `3`.
    #[must_use]
    pub fn login_timeout(mut self, t: Duration) -> Self {
        self.login_timeout = t;
        self
    }

    /// Time limit of the TCP connect.
    #[must_use]
    pub fn connect_timeout(mut self, t: Duration) -> Self {
        self.connect_timeout = t;
        self
    }

    /// How long `whois`, `ping`, `join` and the list requests wait for the server.
    #[must_use]
    pub fn request_timeout(mut self, t: Duration) -> Self {
        self.request_timeout = t;
        self
    }

    /// Events queued for the consumer; see [`NapClientConfig::event_buffer`].
    #[must_use]
    pub fn event_buffer(mut self, n: usize) -> Self {
        self.event_buffer = n;
        self
    }
}
