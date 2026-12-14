//! `wpnp nap get`, and the download helpers `wpnp nap share` uses for its `get` command.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use indicatif::{ProgressBar, ProgressStyle};
use opennap::client::{
    Download, NapClient, NapDownloadRequest, NapEvent, NapTransferEvent, virtual_path,
};
use opennap::proto::NapText;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until};
use wpnp_share::names::safe_file_name;

use super::{Login, lost_reason, open, search};
use crate::cli::NapGetArgs;
use crate::cmd::get::unique_dest;
use crate::settings::Settings;
use crate::util::{clean, human_size, shutdown_signal, wire_text};

/// The file to fetch.
pub struct Target {
    pub nick: NapText,
    /// The path as the uploader knows it.
    pub path: NapText,
    pub size: Option<u64>,
}

/// Resolve a user's file. Without `size` the user's list is browsed to find the file (the
/// path with or without its `C:\`, ignoring ASCII case) and to learn its size. A server that
/// will not browse is no reason to give up: the download then runs without the size.
pub async fn lookup(
    client: &NapClient,
    nick: &str,
    path: &str,
    size: Option<u64>,
) -> Result<Target> {
    let wanted = wire_text(path);
    let nick = NapText::from(wire_text(nick));
    if size.is_some() {
        return Ok(Target {
            nick,
            path: NapText::from(wanted),
            size,
        });
    }
    let listing = match client.browse(nick.clone()).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(error = %e, "cannot browse the user; the size is unknown");
            return Ok(Target {
                nick,
                path: NapText::from(wanted),
                size: None,
            });
        }
    };
    if !listing.online {
        bail!("{} is not online", clean(&nick));
    }
    let same = |p: &NapText| p.as_bytes().eq_ignore_ascii_case(&wanted);
    let same_virtual =
        |p: &NapText| virtual_path(p.as_bytes()).eq_ignore_ascii_case(virtual_path(&wanted));
    let found = listing
        .files
        .iter()
        .find(|f| f.path.as_bytes() == wanted.as_slice())
        .or_else(|| listing.files.iter().find(|f| same(&f.path)))
        .or_else(|| listing.files.iter().find(|f| same_virtual(&f.path)))
        .ok_or_else(|| {
            anyhow!(
                "{path} is not among the {} file(s) {} shares; check the path or give --size",
                listing.files.len(),
                clean(&nick)
            )
        })?;
    Ok(Target {
        nick,
        path: found.path.clone(),
        size: Some(found.size),
    })
}

/// Ask for the file; it goes to `dir` under a harmless name that is not taken yet.
pub fn start(
    client: &NapClient,
    dir: &Path,
    t: &Target,
    resume: bool,
) -> Result<(Download, PathBuf)> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let dest = unique_dest(dir, &safe_file_name(t.path.as_bytes()));
    let mut req = NapDownloadRequest::new(t.nick.clone(), t.path.clone(), dest.clone());
    req.size = t.size;
    req.resume = resume;
    Ok((client.download(req)?, dest))
}

/// Progress on stderr: a bar on a terminal, a line per 10 % otherwise.
struct Meter {
    pb: Option<ProgressBar>,
    quiet: bool,
    total: u64,
    last_decile: u64,
}

impl Meter {
    fn new(quiet: bool) -> Self {
        let bar = (!quiet && std::io::stderr().is_terminal()).then(|| {
            let bar = ProgressBar::new_spinner();
            bar.enable_steady_tick(Duration::from_millis(120));
            bar.set_message("requesting");
            bar
        });
        Self {
            pb: bar,
            quiet,
            total: 0,
            last_decile: 0,
        }
    }

    fn started(&mut self, offset: u64, total: u64) {
        self.total = total;
        if let Some(bar) = &self.pb {
            bar.disable_steady_tick();
            bar.set_style(
                ProgressStyle::with_template(
                    "{bar:30.cyan/blue} {bytes}/{total_bytes} {bytes_per_sec} eta {eta}",
                )
                .unwrap_or_else(|_| ProgressStyle::default_bar()),
            );
            bar.set_length(total);
            bar.set_position(offset);
        } else if !self.quiet {
            if offset > 0 {
                eprintln!(
                    "resuming at {} of {}",
                    human_size(offset),
                    human_size(total)
                );
            } else {
                eprintln!("receiving {}", human_size(total));
            }
        }
    }

    fn at(&mut self, done: u64) {
        if let Some(bar) = &self.pb {
            if self.total > 0 {
                bar.set_position(done);
            }
        } else if !self.quiet && self.total > 0 {
            let decile = done * 10 / self.total;
            if decile > self.last_decile {
                self.last_decile = decile;
                eprintln!("{}%", decile * 10);
            }
        }
    }

    fn finish(&mut self) {
        if let Some(bar) = self.pb.take() {
            bar.finish_and_clear();
        }
    }
}

pub async fn run(settings: &Settings, login: &Login, a: &NapGetArgs) -> Result<()> {
    let mut conn = open(login).await?;
    let target = match (&a.from_search, &a.user, &a.path) {
        (Some(terms), ..) => {
            let hit = search::pick(&conn.client, terms, a.timeout, a.pick.unwrap_or(1)).await?;
            Target {
                nick: hit.nick,
                path: hit.file.path,
                size: Some(hit.file.size),
            }
        }
        (None, Some(user), Some(path)) => lookup(&conn.client, user, path, a.size).await?,
        _ => bail!("give USER and PATH, or --from-search WORDS"),
    };
    let dir = a
        .output_dir
        .clone()
        .or_else(|| settings.download_dir.clone())
        .unwrap_or_else(|| PathBuf::from("."));
    let (handle, dest) = start(&conn.client, &dir, &target, !a.no_resume)?;
    if !settings.quiet {
        eprintln!(
            "downloading {}{} from {} to {}",
            clean(&target.path),
            target
                .size
                .map_or_else(String::new, |n| format!(" ({})", human_size(n))),
            clean(&target.nick),
            dest.display()
        );
    }

    let id = handle.id();
    let mut bar = Meter::new(settings.quiet);
    let mut tick = interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    let mut interrupted_at: Option<Instant> = None;
    let outcome: Result<PathBuf> = loop {
        tokio::select! {
            () = &mut ctrl_c, if interrupted_at.is_none() => {
                handle.cancel();
                // The failure event follows at once; this only guards a stuck session.
                interrupted_at = Some(Instant::now() + Duration::from_secs(5));
            }
            () = sleep_until(interrupted_at.unwrap_or_else(Instant::now)), if interrupted_at.is_some() => {
                break Err(anyhow!("cancelled"));
            }
            _ = tick.tick() => bar.at(handle.progress().done),
            ev = conn.events.recv() => match ev {
                Some(NapEvent::Transfer(ev)) => match ev {
                    NapTransferEvent::DownloadStarted { id: got, size, offset, .. } if got == id => {
                        bar.started(offset, size);
                    }
                    NapTransferEvent::DownloadDone { id: got, dest, .. } if got == id => break Ok(dest),
                    NapTransferEvent::DownloadFailed { id: got, reason, .. } if got == id => {
                        break Err(anyhow!(reason));
                    }
                    NapTransferEvent::QueueLimit { limit, .. } => {
                        eprintln!("the uploader allows {limit} download(s) at a time");
                    }
                    _ => {}
                },
                Some(NapEvent::Notice(text)) => eprintln!("server: {}", clean(&text)),
                Some(NapEvent::Disconnected(d)) if bar.total > 0 => {
                    // The transfer runs on its own connection and outlives the session.
                    if !settings.quiet {
                        eprintln!("lost the server ({}); the download goes on", lost_reason(&d));
                    }
                    tokio::select! {
                        done = handle.wait() => break done.map(|o| o.path).map_err(anyhow::Error::from),
                        () = &mut ctrl_c => break Err(anyhow!("cancelled")),
                    }
                }
                Some(NapEvent::Disconnected(d)) => break Err(anyhow!(lost_reason(&d))),
                Some(_) => {}
                None => break Err(anyhow!("the session ended")),
            },
        }
    };
    bar.finish();
    conn.client.shutdown().await;
    if let Some(data) = &login.data {
        data.shutdown();
    }
    match outcome {
        Ok(path) => {
            println!("{}", path.display());
            Ok(())
        }
        Err(e) if interrupted_at.is_some() => Err(e).context(format!(
            "interrupted; the partial file {}.wpnp-part is kept for a later resume",
            dest.display()
        )),
        Err(e) => Err(e.context("download failed")),
    }
}
