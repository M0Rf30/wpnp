//! `wpnp share`.

use std::collections::{HashMap, HashSet};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use indicatif::ProgressBar;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};
use tokio::time::Instant;
use wpnp_net::listener::{ClassifyOptions, classify};
use wpnp_net::secondary::{Secondary, SecondaryDisconnect as Disconnect, SecondaryEvent as Event};
use wpnp_share::share::{ShareConfig, ShareIndex, ShareRoot};
use wpnp_transfer::{
    DownloadEvent, TransferConfig, TransferEvent, TransferManager, UploadConfig, UploadEvent,
};

use crate::cli::ShareArgs;
use crate::cmd::get::{Pick, local_name, lookup, unique_dest};
use crate::net;
use crate::retry::Backoff;
use crate::settings::{Settings, default_hash_cache};
use crate::util::{clean, human_size, shutdown_signal, spawn_stdin, ts};

/// A login to the primary, with the events of its session.
struct Session {
    sec: Secondary,
    events: mpsc::Receiver<Event>,
}

/// Connections the listener serves at once (handshakes and transfers); more are closed.
const MAX_INCOMING: usize = 256;

type Current = Arc<Mutex<Option<TransferManager>>>;

fn current_manager(current: &Current) -> Option<TransferManager> {
    current
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Log in with the current share index and attach a new transfer manager to the session. The
/// manager of the previous session is stopped; uploads it has already started run to their end.
async fn login(
    s: &Settings,
    a: &ShareArgs,
    port: u16,
    index: &ShareIndex,
    current: &Current,
    transfers: &mpsc::Sender<TransferEvent>,
) -> Result<Session> {
    let mut cfg = net::secondary_config(s, port)?;
    cfg.share = index.snapshot().index_entries();
    let (sec, events) = net::connect(s, &cfg).await?;
    let skipped = sec.info().skipped_index_entries;
    if skipped > 0 {
        eprintln!("{skipped} file(s) could not be indexed (a protocol limit)");
    }
    let mut upload = UploadConfig::default();
    if let Some(slots) = a.slots {
        upload.slots = slots.max(1);
    }
    let mut transfer = TransferConfig::default();
    transfer.port = port;
    transfer.upload = upload;
    transfer.rescan_interval = (!a.rescan.is_zero()).then_some(a.rescan);
    let (mgr, mut tevents) = TransferManager::attach(transfer, &sec, index.clone());
    let events = mgr.spawn_event_pump(events);
    let transfers = transfers.clone();
    tokio::spawn(async move {
        // Ends when the manager and its transfers are gone.
        while let Some(ev) = tevents.recv().await {
            if transfers.send(ev).await.is_err() {
                break;
            }
        }
    });
    let old = current
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .replace(mgr);
    if let Some(old) = old {
        old.shutdown();
    }
    Ok(Session { sec, events })
}

/// Serve `GET` and `SEND` connections with whichever manager belongs to the live session, so the
/// listener outlives reconnects.
fn spawn_accept(listener: TcpListener, current: Current) {
    let slots = Arc::new(Semaphore::new(MAX_INCOMING));
    tokio::spawn(async move {
        let mut failures = 0u32;
        loop {
            let (sock, peer) = match listener.accept().await {
                Ok(v) => {
                    failures = 0;
                    v
                }
                Err(e) => {
                    // Descriptors exhausted and the like: back off instead of spinning.
                    failures = failures.saturating_add(1);
                    if failures == 1 {
                        tracing::warn!(error = %e, "accept failed");
                    }
                    let pause = Duration::from_millis(100) * 2u32.pow(failures.min(6) - 1);
                    tokio::time::sleep(pause).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                tracing::debug!(%peer, "too many open connections; refused");
                continue;
            };
            let current = Arc::clone(&current);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = sock.set_nodelay(true);
                match classify(sock, ClassifyOptions::default()).await {
                    Ok(incoming) => {
                        if let Some(mgr) = current_manager(&current) {
                            // Anything that is not a transfer is closed.
                            let _ = mgr.handle_incoming(incoming).await;
                        }
                    }
                    Err(e) => tracing::debug!(%peer, error = %e, "connection not classified"),
                }
            });
        }
    });
}

async fn next_event(session: &mut Option<Session>) -> Option<Event> {
    match session {
        Some(s) => s.events.recv().await,
        None => std::future::pending().await,
    }
}

/// Why the session is over, if `ev` says so.
fn lost_reason(ev: Option<&Event>) -> Option<String> {
    match ev {
        None => Some("the session ended".to_owned()),
        Some(Event::Disconnected(d)) => Some(match d {
            Disconnect::Shutdown => "the session was closed".to_owned(),
            Disconnect::PeerClosed => "the primary closed the connection".to_owned(),
            Disconnect::Error(e) => e.to_string(),
            _ => "the session ended".to_owned(),
        }),
        Some(_) => None,
    }
}

fn announce(sec: &Secondary, files: usize, port: u16, verb: &str) {
    println!(
        "{} {verb} as {}: sharing {files} file(s) on port {port}",
        ts(),
        clean(&sec.info().user_name)
    );
}

pub async fn run(s: &Settings, a: ShareArgs) -> Result<()> {
    let index = build_index(s, &a.dirs, a.hash_cache.clone(), a.include_hidden)?;
    scan(&index).await?;
    let total = index.snapshot().len();

    let port = s.port_or(Settings::DEFAULT_PORT);
    let current: Current = Arc::new(Mutex::new(None));
    if port == 0 {
        eprintln!("port 0: running firewalled; uploads work only when the downloader is reachable");
    } else {
        let listener = TcpListener::bind(("0.0.0.0", port))
            .await
            .with_context(|| format!("cannot listen on TCP port {port}"))?;
        spawn_accept(listener, Arc::clone(&current));
    }

    let (transfers, mut transfer_events) = mpsc::channel(256);
    // The first login must work: a wrong address or no network is for the user to see.
    let first = login(s, &a, port, &index, &current, &transfers).await?;
    announce(&first.sec, total, port, "sharing");
    let mut session = Some(first);
    let mut backoff = Backoff::new(s);
    let mut retry_at = Instant::now();

    let download_dir = a
        .download_dir
        .clone()
        .or_else(|| s.download_dir.clone())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut commands = spawn_stdin();
    let mut stdin_open = true;
    let mut log = EventLog::default();
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    loop {
        tokio::select! {
            () = &mut ctrl_c => break,
            Some(ev) = transfer_events.recv() => log.print(&ev),
            ev = next_event(&mut session) => {
                let Some(reason) = lost_reason(ev.as_ref()) else { continue };
                if let Some(old) = session.take() {
                    old.sec.shutdown().await;
                }
                let delay = backoff.next_delay();
                retry_at = Instant::now() + delay;
                println!(
                    "{} lost the primary ({reason}); uploads in progress continue; reconnecting in {}s",
                    ts(),
                    delay.as_secs().max(1)
                );
            }
            () = tokio::time::sleep_until(retry_at), if session.is_none() => {
                let attempt = tokio::select! {
                    () = &mut ctrl_c => break,
                    r = login(s, &a, port, &index, &current, &transfers) => r,
                };
                match attempt {
                    Ok(new) => {
                        backoff.reset();
                        announce(&new.sec, index.snapshot().len(), port, "reconnected");
                        session = Some(new);
                    }
                    Err(e) => {
                        let delay = backoff.next_delay();
                        retry_at = Instant::now() + delay;
                        println!(
                            "{} reconnect failed: {e:#}; next try in {}s",
                            ts(),
                            delay.as_secs().max(1)
                        );
                    }
                }
            }
            line = commands.recv(), if stdin_open => match line {
                Some(line) => {
                    if line.trim() == "quit" {
                        break;
                    }
                    match (session.as_ref(), current_manager(&current)) {
                        (Some(up), Some(manager)) => {
                            // A browse can take long; Ctrl-C and the session stay served.
                            let (sec, dir) = (up.sec.clone(), download_dir.clone());
                            tokio::spawn(async move { command(&line, &sec, &manager, &dir).await });
                        }
                        _ => eprintln!("not connected to a primary; try again after the reconnect"),
                    }
                }
                None => stdin_open = false,
            },
        }
    }
    println!("{} shutting down", ts());
    if let Some(mgr) = current_manager(&current) {
        mgr.shutdown();
    }
    if let Some(live) = session {
        live.sec.shutdown().await;
    }
    Ok(())
}

/// The share index of `dirs` and the `share` folders of the config file, with the hash cache
/// `wpnp share` and `wpnp nap share` have in common (unless `hash_cache` names another one).
pub fn build_index(
    s: &Settings,
    dirs: &[PathBuf],
    hash_cache: Option<PathBuf>,
    include_hidden: bool,
) -> Result<ShareIndex> {
    let mut seen = HashSet::new();
    let mut roots = Vec::new();
    for dir in dirs.iter().chain(&s.share) {
        let real = std::fs::canonicalize(dir)
            .with_context(|| format!("cannot share {}", dir.display()))?;
        if !real.is_dir() {
            bail!("{} is not a folder", dir.display());
        }
        if seen.insert(real.clone()) {
            roots.push(ShareRoot::from_dir(real)?);
        }
    }
    if roots.is_empty() {
        bail!("nothing to share: give folders or set `share` in the config file");
    }
    let cache_file = hash_cache.or_else(default_hash_cache);
    if let Some(dir) = cache_file.as_deref().and_then(std::path::Path::parent) {
        // A cache that cannot be created only costs rehashing next time.
        let _ = std::fs::create_dir_all(dir);
    }
    let mut config = ShareConfig::new(roots);
    config.cache_file = cache_file;
    config.include_hidden = include_hidden;
    Ok(ShareIndex::new(config)?)
}

pub async fn scan(index: &ShareIndex) -> Result<()> {
    let spinner = std::io::stderr().is_terminal().then(|| {
        let bar = ProgressBar::new_spinner();
        bar.set_message("scanning and hashing the shared folders");
        bar.enable_steady_tick(Duration::from_millis(120));
        bar
    });
    if spinner.is_none() {
        eprintln!("scanning and hashing the shared folders");
    }
    let diff = index.rescan().await;
    if let Some(bar) = spinner {
        bar.finish_and_clear();
    }
    let diff = diff.context("scanning the shared folders failed")?;
    eprintln!(
        "scanned {} file(s), {} hash(es) from cache, {} skipped",
        diff.added.len(),
        diff.cache_hits,
        diff.skipped_count()
    );
    Ok(())
}

/// A line typed into a running share: `get USER PATH`, `help`.
async fn command(line: &str, sec: &Secondary, mgr: &TransferManager, dir: &std::path::Path) {
    let line = line.trim();
    let (verb, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    match verb {
        "" => {}
        "get" => match rest.trim().split_once(char::is_whitespace) {
            Some((user, path)) => {
                if let Err(e) = start_get(sec, mgr, dir, user, path.trim()).await {
                    eprintln!("{} get: {e:#}", ts());
                }
            }
            None => eprintln!("usage: get USER[@IP[:UDP]] PATH"),
        },
        _ => eprintln!("commands: get USER[@IP[:UDP]] PATH | quit"),
    }
}

async fn start_get(
    sec: &Secondary,
    mgr: &TransferManager,
    dir: &std::path::Path,
    user: &str,
    path: &str,
) -> Result<()> {
    let user = net::parse_user(user, sec)?;
    let pick: Pick = lookup(sec, &user, path, None, None).await?;
    tokio::fs::create_dir_all(dir)
        .await
        .with_context(|| format!("cannot create {}", dir.display()))?;
    let handle = mgr.download(pick.request(unique_dest(dir, &local_name(&pick.path))))?;
    tokio::spawn(async move {
        // The outcome is also reported through the transfer events.
        let _ = handle.wait().await;
    });
    Ok(())
}

/// Prints transfer events as timestamped lines; progress only every 10 %.
#[derive(Default)]
struct EventLog {
    decile: HashMap<(bool, u64), u64>,
}

impl EventLog {
    fn progress(&mut self, key: (bool, u64), done: u64, total: u64) -> bool {
        if total == 0 {
            return false;
        }
        let d = done * 10 / total;
        let last = self.decile.entry(key).or_insert(0);
        if d > *last {
            *last = d;
            true
        } else {
            false
        }
    }

    fn print(&mut self, ev: &TransferEvent) {
        let t = ts();
        match ev {
            TransferEvent::Upload {
                id,
                user,
                path,
                event,
            } => {
                let what = match event {
                    UploadEvent::Refused(st) => format!("refused ({})", clean(st.text())),
                    UploadEvent::Queued { position } => format!("queued at position {position}"),
                    UploadEvent::Ready => "slot reserved, waiting for the downloader".to_owned(),
                    UploadEvent::Started { offset, size } => {
                        format!(
                            "started at {} of {}",
                            human_size(*offset),
                            human_size(*size)
                        )
                    }
                    UploadEvent::Progress { sent, size } => {
                        if !self.progress((true, *id), *sent, *size) {
                            return;
                        }
                        format!("{}%", sent * 100 / (*size).max(1))
                    }
                    UploadEvent::Completed { bytes } => {
                        self.decile.remove(&(true, *id));
                        format!("done, sent {}", human_size(*bytes))
                    }
                    UploadEvent::Failed { reason } => {
                        self.decile.remove(&(true, *id));
                        format!("failed: {reason}")
                    }
                    UploadEvent::Cancelled => "cancelled".to_owned(),
                    UploadEvent::Expired => "expired, nobody connected".to_owned(),
                    _ => return,
                };
                println!("{t} upload #{id} {} {}: {what}", clean(user), clean(path));
            }
            TransferEvent::Download {
                id,
                user,
                path,
                event,
            } => {
                let what = match event {
                    DownloadEvent::Requested => "requested".to_owned(),
                    DownloadEvent::Queued { position } => format!("queued at position {position}"),
                    DownloadEvent::Connecting => "connecting".to_owned(),
                    DownloadEvent::WaitingForPush => {
                        "waiting for the uploader to connect".to_owned()
                    }
                    DownloadEvent::Started { offset, total } => {
                        format!(
                            "started at {} of {}",
                            human_size(*offset),
                            human_size(*total)
                        )
                    }
                    DownloadEvent::Progress { received, total } => {
                        if !self.progress((false, *id), *received, *total) {
                            return;
                        }
                        format!("{}%", received * 100 / (*total).max(1))
                    }
                    DownloadEvent::Completed { path } => {
                        self.decile.remove(&(false, *id));
                        format!("done: {}", path.display())
                    }
                    DownloadEvent::Failed(e) => {
                        self.decile.remove(&(false, *id));
                        format!("failed: {e}")
                    }
                    _ => return,
                };
                println!("{t} download #{id} {} {}: {what}", clean(user), clean(path));
            }
            TransferEvent::Scan(sum) => println!(
                "{t} rescan: {} added, {} changed, {} removed, {} shared",
                sum.added, sum.changed, sum.removed, sum.total
            ),
            TransferEvent::Lagged { missed } => {
                println!("{t} {missed} transfer event(s) were dropped (slow output)");
            }
            _ => {}
        }
    }
}
