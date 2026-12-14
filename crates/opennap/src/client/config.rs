//! Configuration of an OpenNap client session.

use std::net::SocketAddr;
use std::time::Duration;

use wpnp_transfer::share::ShareIndex;

use crate::proto::{LinkSpeed, Text};

/// The client string WinMX 3.54 beta 4 sends at login (07 §14.1).
pub const DEFAULT_CLIENT_INFO: &str = "WinMX v3.54 beta 4";

/// Which commands announce the shared files (07 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ShareStyle {
    /// One `100` per file: what WinMX 3.54 sends, and the one command every server accepts.
    #[default]
    Legacy100,
    /// `870`: one frame per batch of files of the same directory, each frame at most 2044 bytes.
    Batched870,
    /// Audio files with `100`, everything else with `10300` and its media type.
    Typed10300,
}

/// How [`Client::connect_retry`](super::Client::connect_retry) behaves after a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// Login name (07 §11.1).
    pub nick: Text,
    /// Password; empty makes the client invent a random 7-character one like WinMX does, which
    /// registers a new nick on servers with automatic registration (07 §14.2).
    pub password: Text,
    /// The quoted client string of the login. Default: `WinMX v3.54 beta 4`.
    pub client_info: Text,
    /// Connection speed announced at login.
    pub speed: LinkSpeed,
    /// Where to accept data connections (uploads, pushes, browse). `None` means firewalled: the
    /// client logs in with port 0 and can only fetch from users that can accept (07 §9.3).
    pub listen: Option<SocketAddr>,
    /// Port to announce instead of the port actually bound (port forwarding). `Some(0)` forces
    /// the firewalled announcement.
    pub advertise_port: Option<u16>,
    /// Send `6` (register and log in) with this e-mail address instead of `2` (07 §2.2).
    pub register_email: Option<Text>,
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
    /// Uploads running or waiting at the same time.
    pub max_uploads: usize,
    /// Uploads per downloader; more are answered `619` (07 §9.1).
    pub max_uploads_per_user: u32,
    /// Most entries one browse collects.
    pub max_browse_entries: usize,
    /// Most entries one channel list, channel member list or ignore list request collects.
    pub max_list_entries: usize,
    /// Events queued for the consumer of [`Events`](super::Events); further events are dropped
    /// (and counted) while it lags.
    pub event_buffer: usize,
    /// Results queued per search stream; further results are dropped while the consumer lags.
    pub search_buffer: usize,
    /// Inbound data connections served at once; further ones are closed at once.
    pub max_data_connections: usize,
    /// How often a running upload reports [`TransferEvent::UploadProgress`](super::TransferEvent);
    /// zero turns the progress events off.
    pub progress_interval: Duration,
    /// Bytes per second all uploads together may send; `None` is unlimited. Changed at run time
    /// with [`DataServer::set_upload_limit`](super::DataServer::set_upload_limit).
    pub max_upload_rate: Option<u64>,
    /// Bytes per second all downloads together may receive; `None` is unlimited. Changed at run
    /// time with [`DataServer::set_download_limit`](super::DataServer::set_download_limit).
    pub max_download_rate: Option<u64>,
}

impl ClientConfig {
    /// A firewalled client called `nick` with an empty share and the WinMX defaults.
    #[must_use]
    pub fn new(nick: impl Into<Text>) -> Self {
        Self {
            nick: nick.into(),
            password: Text::default(),
            client_info: Text::from(DEFAULT_CLIENT_INFO),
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
            max_list_entries: 10_000,
            event_buffer: 8192,
            search_buffer: 8192,
            max_data_connections: 64,
            progress_interval: Duration::from_millis(500),
            max_upload_rate: None,
            max_download_rate: None,
        }
    }

    /// Set the password.
    #[must_use]
    pub fn password(mut self, password: impl Into<Text>) -> Self {
        self.password = password.into();
        self
    }

    /// Accept data connections on `addr` (port 0 picks a free port).
    #[must_use]
    pub fn listen(mut self, addr: SocketAddr) -> Self {
        self.listen = Some(addr);
        self
    }

    /// Serve and announce this index.
    #[must_use]
    pub fn share(mut self, index: ShareIndex) -> Self {
        self.share = Some(index);
        self
    }
}
