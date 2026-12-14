//! `wpnp nap`: the OpenNap client commands.

mod chat;
mod get;
mod search;
mod share;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use opennap::Error as NapError;
use opennap::client::{
    DataServer, NapClient, NapClientConfig, NapDisconnect, NapEvent, NapEvents, NapTransferEvent,
    NapWhoisReply,
};
use opennap::proto::{LinkSpeed, NapShareFile, NapText, Stats};
use rand::RngExt;
use serde_json::{Value, json};
use tokio::net::{TcpListener, lookup_host};
use tokio::time::{Instant, timeout_at};
use wpnp_share::share::ShareIndex;

use crate::cli::{NapArgs, NapCmd, NapPmArgs, NapWhoisArgs};
use crate::cmd::share::{build_index, scan};
use crate::retry::{Retry, reconnect};
use crate::settings::Settings;
use crate::util::{
    clean, clock, human_size, read_secret_file, shutdown_signal, split_host_port, ts, uptime,
    wire_text,
};

/// The port OpenNap servers listen on when none is given.
const DEFAULT_SERVER_PORT: u16 = 8888;
/// The TCP port `share` and `get` accept transfers on unless told otherwise.
const DEFAULT_DATA_PORT: u16 = 6699;
/// Refusals in a row after which a reconnect stops (a wrong password does not heal).
const MAX_REFUSALS: u32 = 5;

/// Where and as whom to log in. Kept for reconnecting.
pub struct Login {
    pub server: String,
    pub addrs: Vec<SocketAddrV4>,
    pub cfg: NapClientConfig,
    /// The data side that outlives the sessions of a long run (`share`); otherwise each
    /// session owns its own.
    pub data: Option<DataServer>,
}

impl Login {
    /// Resolve the server and prepare the session configuration. `default_port` is the data port
    /// when neither the command line nor the config file names one; with `probe` an unusable
    /// port means "firewalled" instead of a failure at login.
    async fn new(
        s: &Settings,
        a: &NapArgs,
        default_port: u16,
        probe: bool,
        share: Option<ShareIndex>,
    ) -> Result<Self> {
        let (host, port) = split_host_port(&a.server, DEFAULT_SERVER_PORT)?;
        // the protocol numbers addresses with 32 bits: IPv4 only
        let addrs: Vec<SocketAddrV4> = lookup_host((host.as_str(), port))
            .await
            .with_context(|| format!("cannot resolve `{host}`"))?
            .filter_map(|a| match a {
                std::net::SocketAddr::V4(a) => Some(a),
                std::net::SocketAddr::V6(_) => None,
            })
            .collect();
        if addrs.is_empty() {
            bail!("`{host}` has no IPv4 address");
        }

        let o = &a.opts;
        let nick = match o.nick.clone().or_else(|| s.nap.user.clone()) {
            Some(n) => n,
            None => format!("{}{:03}", s.name, rand::rng().random_range(0..1000)),
        };
        let password = match &o.password_file {
            Some(path) => Some(read_secret_file(path)?),
            None => o
                .password
                .clone()
                .or_else(|| {
                    std::env::var("WPNP_NAP_PASSWORD")
                        .ok()
                        .filter(|p| !p.is_empty())
                })
                .or_else(|| s.nap.password.clone()),
        };
        let mut cfg = NapClientConfig::new(NapText::from(wire_text(&nick)));
        // Without a password the library invents one for every login, and a server that
        // registered the nick at the first login would refuse the next. One password for the
        // whole run keeps the reconnects of a long run working.
        cfg.password = NapText::from(match &password {
            Some(p) => wire_text(p),
            None => rand::rng()
                .sample_iter(rand::distr::Alphanumeric)
                .take(12)
                .collect::<Vec<u8>>(),
        });
        cfg.speed = LinkSpeed::from_u32_lossy(u32::from(s.line_type.to_u8()));
        if o.new_user {
            if password.is_none() {
                bail!(
                    "--new-user needs a password (--password, --password-file or WPNP_NAP_PASSWORD): an invented one would be lost"
                );
            }
            let email = o
                .email
                .clone()
                .or_else(|| s.nap.email.clone())
                .unwrap_or_else(|| format!("{nick}@wpnp.invalid"));
            cfg.register_email = Some(NapText::from(wire_text(&email)));
        }
        let mut data_port = o.data_port.or(s.nap.data_port).unwrap_or(default_port);
        if probe && data_port != 0 && TcpListener::bind(("0.0.0.0", data_port)).await.is_err() {
            tracing::warn!(data_port, "cannot listen; continuing as firewalled");
            data_port = 0;
        }
        if data_port != 0 {
            cfg.listen = Some(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, data_port));
        }
        cfg.share = share;
        Ok(Self {
            server: a.server.clone(),
            addrs,
            cfg,
            data: None,
        })
    }

    /// Bind the data port once for all sessions: uploads running when the server connection
    /// drops go on, and the port does not have to be bound again after a reconnect.
    async fn with_lasting_data(mut self) -> Result<Self> {
        let data = DataServer::bind(self.cfg.clone())
            .await
            .context("cannot listen for transfers (try another --data-port)")?;
        self.data = Some(data);
        Ok(self)
    }
}

/// What the server said while the session came up.
#[derive(Default)]
pub struct Hello {
    pub motd: Vec<NapText>,
    pub stats: Option<Stats>,
    /// Events that are none of the above (a private message can arrive this early).
    pub pending: Vec<NapEvent>,
}

/// A logged-in session with what the server said at the start.
pub struct Conn {
    pub client: NapClient,
    pub events: NapEvents,
    pub hello: Hello,
}

/// A sentence for the end of a session.
pub fn lost_reason(d: &NapDisconnect) -> String {
    match d {
        NapDisconnect::Shutdown => "the session was closed".to_owned(),
        NapDisconnect::PeerClosed => "the server closed the connection".to_owned(),
        NapDisconnect::Error(e) => e.to_string(),
        _ => "the session ended".to_owned(),
    }
}

/// Read the events that follow a login: the MOTD and the first statistics (which mark the
/// session as ready), then whatever comes in the next moment.
async fn hello(events: &mut NapEvents) -> Result<Hello> {
    const SETTLE: Duration = Duration::from_millis(300);
    let mut h = Hello::default();
    let mut limit = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while let Ok(next) = timeout_at(limit, events.recv()).await {
        match next {
            None => bail!("the server closed the connection"),
            Some(NapEvent::Ready(st)) => {
                h.stats = Some(st);
                ready = true;
            }
            Some(NapEvent::Motd(line)) => h.motd.push(line),
            Some(NapEvent::Stats(st)) => h.stats = Some(st),
            Some(NapEvent::Disconnected(d)) => bail!("{}", lost_reason(&d)),
            Some(other) => h.pending.push(other),
        }
        if ready {
            limit = Instant::now() + SETTLE;
        }
    }
    Ok(h)
}

/// Log in at the first address that accepts.
async fn login(l: &Login) -> Result<(NapClient, NapEvents)> {
    let mut last = None;
    for &addr in &l.addrs {
        let attempt = match &l.data {
            Some(data) => NapClient::connect_addr_with(addr, l.cfg.clone(), data).await,
            None => NapClient::connect_addr(addr, l.cfg.clone()).await,
        };
        match attempt {
            Ok(v) => return Ok(v),
            Err(e @ NapError::LoginRefused(_)) => {
                return Err(e).with_context(|| format!("{} refused the login", l.server));
            }
            Err(e) => last = Some(anyhow::Error::from(e).context(format!("cannot reach {addr}"))),
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("no server address")))
}

/// Log in and wait for the session to be ready.
pub async fn open(l: &Login) -> Result<Conn> {
    let (client, mut events) = login(l).await?;
    let hello = hello(&mut events).await?;
    tracing::info!(nick = %client.info().nick, port = client.info().port, "logged in");
    Ok(Conn {
        client,
        events,
        hello,
    })
}

/// Log in again after a lost session, waiting with the usual backoff. A server that keeps
/// refusing the login is taken at its word.
pub async fn relogin(
    s: &Settings,
    l: &Login,
    ctrl_c: &mut (impl Future<Output = ()> + Unpin),
) -> Retry<Conn> {
    let mut refusals = 0u32;
    reconnect(
        s,
        ctrl_c,
        || open(l),
        |e| {
            if matches!(
                e.root_cause().downcast_ref::<NapError>(),
                Some(NapError::LoginRefused(_))
            ) {
                refusals += 1;
                refusals >= MAX_REFUSALS
            } else {
                false
            }
        },
    )
    .await
}

pub async fn run(s: &Settings, a: NapArgs) -> Result<()> {
    match &a.command {
        NapCmd::Share(sa) => {
            let index = build_index(s, &sa.dirs, sa.hash_cache.clone(), sa.include_hidden)?;
            scan(&index).await?;
            let l = Login::new(s, &a, DEFAULT_DATA_PORT, false, Some(index.clone()))
                .await?
                .with_lasting_data()
                .await?;
            share::run(s, &l, &index, sa).await
        }
        NapCmd::Get(g) => {
            let l = Login::new(s, &a, DEFAULT_DATA_PORT, true, None)
                .await?
                .with_lasting_data()
                .await?;
            get::run(s, &l, g).await
        }
        other => {
            let l = Login::new(s, &a, 0, false, None).await?;
            match other {
                NapCmd::Search(x) => search::run(s, &l, x).await,
                NapCmd::Browse(x) => browse(&l, x).await,
                NapCmd::Whois(x) => whois(&l, x).await,
                NapCmd::Pm(x) => pm(s, &l, x).await,
                NapCmd::Chat(c) => chat::run(s, &l, c).await,
                NapCmd::Motd => motd(&l).await,
                NapCmd::Stats => stats(&l).await,
                NapCmd::Share(_) | NapCmd::Get(_) => unreachable!("handled above"),
            }
        }
    }
}

// ---- motd, stats ----

async fn motd(l: &Login) -> Result<()> {
    let conn = open(l).await?;
    let info = conn.client.server_info();
    for (what, v) in [("server", &info.name), ("version", &info.version)] {
        if let Some(v) = v {
            println!("{what}: {}", clean(v));
        }
    }
    if conn.hello.motd.is_empty() {
        println!("(no message of the day)");
    }
    for line in &conn.hello.motd {
        println!("{}", clean(line));
    }
    conn.client.shutdown().await;
    Ok(())
}

async fn stats(l: &Login) -> Result<()> {
    let mut conn = open(l).await?;
    let mut stats = conn.hello.stats.take();
    if stats.is_none() {
        conn.client.request_stats()?;
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Ok(Some(ev)) = timeout_at(deadline, conn.events.recv()).await {
            if let NapEvent::Stats(st) = ev {
                stats = Some(st);
                break;
            }
        }
    }
    let st = stats.ok_or_else(|| anyhow!("the server sent no statistics"))?;
    println!("users: {}", st.users);
    println!("files: {}", st.files);
    println!("gigabytes: {}", st.gigs);
    conn.client.shutdown().await;
    Ok(())
}

// ---- browse, whois ----

/// A share line as JSON.
pub fn file_json(f: &NapShareFile) -> Value {
    json!({
        "path": clean(&f.path),
        "hash": clean(&f.md5),
        "size": f.size,
        "bitrate": f.audio.bitrate,
        "frequency": f.audio.freq,
        "duration": f.audio.duration,
    })
}

async fn browse(l: &Login, a: &crate::cli::NapBrowseArgs) -> Result<()> {
    let conn = open(l).await?;
    let nick = NapText::from(wire_text(&a.user));
    let listing = if a.direct {
        conn.client.browse_direct(nick).await
    } else {
        conn.client.browse(nick).await
    }
    .with_context(|| format!("cannot browse {}", a.user))?;
    if !listing.online {
        bail!("{} is not online", a.user);
    }
    if !a.json {
        println!("{:>10} {:>4} {:>7} FILE", "SIZE", "KBPS", "TIME");
    }
    for f in &listing.files {
        if a.json {
            println!("{}", file_json(f));
        } else {
            println!(
                "{:>10} {:>4} {:>7} {}",
                f.size,
                f.audio.bitrate,
                clock(f.audio.duration),
                clean(&f.path)
            );
        }
    }
    conn.client.shutdown().await;
    Ok(())
}

async fn whois(l: &Login, a: &NapWhoisArgs) -> Result<()> {
    let conn = open(l).await?;
    let reply = conn
        .client
        .whois(NapText::from(wire_text(&a.user)))
        .await
        .with_context(|| format!("whois {} failed", a.user))?;
    match reply {
        NapWhoisReply::Online(w) => {
            println!("nick:      {}", clean(&w.nick));
            println!("level:     {}", w.level);
            println!(
                "online:    {}",
                uptime(u32::try_from(w.online_secs).unwrap_or(u32::MAX))
            );
            println!("status:    {}", clean(&w.status));
            println!("speed:     {}", w.speed);
            println!("client:    {}", clean(&w.client));
            println!(
                "shares:    {} file(s), {} download(s), {} upload(s)",
                w.shared, w.downloads, w.uploads
            );
            let channels: Vec<String> = w.channels.iter().map(clean).collect();
            println!("channels:  {}", channels.join(" "));
        }
        NapWhoisReply::Offline {
            nick,
            level,
            last_seen,
        } => {
            let when = i64::try_from(last_seen)
                .ok()
                .and_then(|t| jiff::Timestamp::from_second(t).ok())
                .map_or_else(|| last_seen.to_string(), |t| t.to_string());
            println!(
                "{} is offline (level {level}, last seen {when})",
                clean(&nick)
            );
        }
        _ => println!("the server sent a reply this version does not know"),
    }
    conn.client.shutdown().await;
    Ok(())
}

// ---- pm ----

async fn pm(s: &Settings, l: &Login, a: &NapPmArgs) -> Result<()> {
    if a.listen {
        return listen(s, l).await;
    }
    let (Some(user), text) = (a.user.as_deref(), a.text.join(" ")) else {
        bail!("a user and a text are required");
    };
    let mut conn = open(l).await?;
    conn.client.send_pm(
        NapText::from(wire_text(user)),
        NapText::from(wire_text(&text)),
    )?;
    // A refusal (unknown user, ignored, muzzled) comes back as a notice.
    let deadline = Instant::now() + Duration::from_millis(800);
    while let Ok(Some(ev)) = timeout_at(deadline, conn.events.recv()).await {
        match ev {
            NapEvent::Notice(t) | NapEvent::ServerError(t) => {
                bail!("message to {user} not delivered: {}", clean(&t));
            }
            NapEvent::Disconnected(d) => bail!("{}", lost_reason(&d)),
            _ => {}
        }
    }
    if !s.quiet {
        eprintln!("sent");
    }
    conn.client.shutdown().await;
    Ok(())
}

fn print_pm(from: &NapText, text: &NapText) {
    println!("{} <{}> {}", ts(), clean(from), clean(text));
}

/// Print private messages until Ctrl-C; log in again when the session drops.
async fn listen(s: &Settings, l: &Login) -> Result<()> {
    let mut conn = open(l).await?;
    println!("{} listening as {}", ts(), clean(&conn.client.info().nick));
    for ev in std::mem::take(&mut conn.hello.pending) {
        if let NapEvent::PrivateMessage { from, text } = ev {
            print_pm(&from, &text);
        }
    }
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    loop {
        let reason = loop {
            tokio::select! {
                () = &mut ctrl_c => {
                    conn.client.shutdown().await;
                    return Ok(());
                }
                ev = conn.events.recv() => match ev {
                    Some(NapEvent::PrivateMessage { from, text }) => print_pm(&from, &text),
                    Some(NapEvent::Disconnected(d)) => break lost_reason(&d),
                    None => break "the session ended".to_owned(),
                    Some(_) => {}
                },
            }
        };
        conn.client.shutdown().await;
        println!("{} lost the server ({reason})", ts());
        match relogin(s, l, &mut ctrl_c).await {
            Retry::Connected(new) => {
                println!("{} reconnected as {}", ts(), clean(&new.client.info().nick));
                conn = new;
                for ev in std::mem::take(&mut conn.hello.pending) {
                    if let NapEvent::PrivateMessage { from, text } = ev {
                        print_pm(&from, &text);
                    }
                }
            }
            Retry::Interrupted => return Ok(()),
            Retry::GaveUp(e) => return Err(e.context("cannot log in again")),
        }
    }
}

// ---- shared output ----

/// A transfer event as one timestamped line.
pub fn print_transfer(ev: &NapTransferEvent) {
    let t = ts();
    match ev {
        NapTransferEvent::DownloadStarted {
            id,
            nick,
            path,
            size,
            offset,
        } => println!(
            "{t} download #{id} {} {}: started at {} of {}",
            clean(nick),
            clean(path),
            human_size(*offset),
            human_size(*size)
        ),
        NapTransferEvent::DownloadDone {
            id,
            nick,
            path,
            dest,
        } => println!(
            "{t} download #{id} {} {}: done: {}",
            clean(nick),
            clean(path),
            dest.display()
        ),
        NapTransferEvent::DownloadFailed {
            id,
            nick,
            path,
            reason,
        } => println!(
            "{t} download #{id} {} {}: failed: {reason}",
            clean(nick),
            clean(path)
        ),
        NapTransferEvent::UploadStarted {
            id,
            nick,
            path,
            size,
            offset,
        } => println!(
            "{t} upload #{id} {} {}: started at {} of {}",
            clean(nick),
            clean(path),
            human_size(*offset),
            human_size(*size)
        ),
        NapTransferEvent::UploadDone {
            id,
            nick,
            path,
            bytes,
        } => println!(
            "{t} upload #{id} {} {}: done, sent {}",
            clean(nick),
            clean(path),
            human_size(*bytes)
        ),
        NapTransferEvent::UploadFailed {
            id,
            nick,
            path,
            reason,
        } => println!(
            "{t} upload #{id} {} {}: failed: {reason}",
            clean(nick),
            clean(path)
        ),
        NapTransferEvent::UploadRefused { nick, path, reason } => println!(
            "{t} upload {} {}: refused ({reason})",
            clean(nick),
            clean(path)
        ),
        NapTransferEvent::QueueLimit { nick, path, limit } => println!(
            "{t} download {} {}: the uploader allows {limit} at a time",
            clean(nick),
            clean(path)
        ),
        _ => {}
    }
}
