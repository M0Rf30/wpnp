//! `wpnp get`.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use indicatif::{ProgressBar, ProgressStyle};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;
use wpnp_net::secondary::{Secondary, UserRef};
use wpnp_proto::search::MediaCode;
use wpnp_proto::types::{FileHash, LineType, PeerId, RawString, UserName};
use wpnp_share::names::safe_file_name;
use wpnp_share::share::{ShareConfig, ShareIndex};
use wpnp_transfer::{
    DownloadEvent, DownloadRequest, TransferConfig, TransferEvent, TransferManager,
};

use crate::cli::GetArgs;
use crate::cmd::search;
use crate::net;
use crate::settings::Settings;
use crate::util::{clean, human_size, raw, shutdown_signal};

/// The file to fetch: who has it, under which name, and what it should hash to.
pub struct Pick {
    pub peer: PeerId,
    pub user: UserName,
    pub path: RawString,
    pub hash: FileHash,
}

impl Pick {
    pub fn request(&self, dest: PathBuf) -> DownloadRequest {
        DownloadRequest::new(
            self.peer.clone(),
            self.user.clone(),
            self.path.clone(),
            self.hash,
            dest,
        )
    }
}

/// Resolve a user's file for download. Without `size` the user's listing is browsed to find the
/// file (byte-exact first, then ignoring ASCII case) and to learn its size and digest.
pub async fn lookup(
    sec: &Secondary,
    user: &UserRef,
    path: &str,
    size: Option<u32>,
    digest: Option<[u8; 16]>,
) -> Result<Pick> {
    let wanted = raw(path)?;
    let (size, digest) = if let Some(size) = size {
        if digest.is_none() {
            // An all-zero digest means "do not verify"; say so, whatever the log level.
            eprintln!(
                "warning: --size without --hash: the downloaded file is not checked against a digest"
            );
        }
        (size, digest.unwrap_or([0; 16]))
    } else {
        let files = sec
            .browse(user)
            .await
            .with_context(|| format!("cannot browse {} to find the file", user.user))?;
        let found = files
            .iter()
            .find(|f| f.path == wanted)
            .or_else(|| {
                files
                    .iter()
                    .find(|f| f.path.as_bytes().eq_ignore_ascii_case(wanted.as_bytes()))
            })
            .ok_or_else(|| {
                anyhow!(
                    "{} is not among the {} file(s) {} shares; check the path or give --size",
                    path,
                    files.len(),
                    clean(&user.user)
                )
            })?;
        (found.size, digest.unwrap_or(found.hash.digest))
    };
    Ok(Pick {
        peer: user.peer.clone(),
        user: user.user.clone(),
        path: wanted,
        hash: FileHash { digest, size },
    })
}

/// Local file name for a protocol path. The uploader chooses the path, so only the last
/// component is used, and `wpnp_share::names::safe_file_name` makes it harmless.
pub fn local_name(path: &RawString) -> String {
    safe_file_name(path.as_bytes())
}

/// `dir/name`, or `dir/stem (N).ext` with the smallest `N` that names nothing yet: a download
/// never replaces a file that exists. A leftover `.wpnp-part` of the chosen name is a download
/// to resume, so it does not count as taken.
pub fn unique_dest(dir: &Path, name: &str) -> PathBuf {
    let taken = |p: &Path| p.symlink_metadata().is_ok();
    let first = dir.join(name);
    if !taken(&first) {
        return first;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    let mut n = 1u32;
    loop {
        let candidate = dir.join(format!("{stem} ({n}){ext}"));
        if !taken(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

/// Listen on `port` for the uploader's pushes. A busy port is no reason to give up on a
/// download: without a listener the session is announced as firewalled.
async fn bind_optional(port: u16) -> (Option<TcpListener>, u16) {
    if port == 0 {
        return (None, 0);
    }
    match TcpListener::bind(("0.0.0.0", port)).await {
        Ok(l) => (Some(l), port),
        Err(e) => {
            tracing::warn!(port, error = %e, "cannot listen; continuing as firewalled");
            (None, 0)
        }
    }
}

pub async fn run(s: &Settings, a: GetArgs) -> Result<()> {
    let (listener, port) = bind_optional(s.port_or(Settings::DEFAULT_PORT)).await;
    let cfg = net::secondary_config(s, port)?;
    let (sec, events) = net::connect(s, &cfg).await?;
    let mut transfer = TransferConfig::default();
    transfer.port = port;
    let (mgr, mut tevents) =
        TransferManager::attach(transfer, &sec, ShareIndex::new(ShareConfig::default())?);
    let _session_events = mgr.spawn_event_pump(events);
    if let Some(l) = listener {
        let (other, _) = mpsc::channel(16);
        mgr.serve(l, other);
    }

    let pick = match (&a.from_search, &a.user, &a.path) {
        (Some(terms), ..) => from_search(&sec, terms, &a).await?,
        (None, Some(user), Some(path)) => {
            let user = net::parse_user(user, &sec)?;
            lookup(&sec, &user, path, a.size, a.hash).await?
        }
        _ => bail!("give USER and PATH, or --from-search TERMS"),
    };
    let dir = a
        .output_dir
        .clone()
        .or_else(|| s.download_dir.clone())
        .unwrap_or_else(|| PathBuf::from("."));
    tokio::fs::create_dir_all(&dir)
        .await
        .with_context(|| format!("cannot create {}", dir.display()))?;
    let dest = unique_dest(&dir, &local_name(&pick.path));
    if !s.quiet {
        eprintln!(
            "downloading {} ({}) from {} to {}",
            clean(&pick.path),
            human_size(u64::from(pick.hash.size)),
            clean(&pick.user),
            dest.display()
        );
    }

    let handle = mgr.download(pick.request(dest.clone()))?;
    let id = handle.id();
    let mut progress = Progress::new(s.quiet);
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    let mut interrupted = false;
    loop {
        tokio::select! {
            () = &mut ctrl_c => {
                if interrupted {
                    // The cancel is stuck (connecting, waiting for a push): a second Ctrl-C
                    // ends the process; the partial file is kept.
                    eprintln!("interrupted again; exiting");
                    std::process::exit(130);
                }
                interrupted = true;
                handle.cancel();
                ctrl_c.set(shutdown_signal());
            }
            ev = tevents.recv() => match ev {
                Some(TransferEvent::Download { id: i, event, .. }) if i == id => {
                    progress.update(&event);
                    if matches!(event, DownloadEvent::Completed { .. } | DownloadEvent::Failed(_)) {
                        break;
                    }
                }
                Some(_) => {}
                None => break,
            },
        }
    }
    progress.finish();
    let result = handle.wait().await;
    mgr.shutdown();
    sec.shutdown().await;
    match result {
        Ok(path) => {
            println!("{}", path.display());
            Ok(())
        }
        Err(e) if interrupted => Err(anyhow!(e)).context(format!(
            "interrupted; the partial file {}.wpnp-part is kept for a later resume",
            dest.display()
        )),
        Err(e) => Err(anyhow!(e)).context("download failed"),
    }
}

async fn from_search(sec: &Secondary, terms: &str, a: &GetArgs) -> Result<Pick> {
    let nth = a.pick.unwrap_or(1);
    if nth == 0 {
        bail!("--pick counts from 1");
    }
    let words: Vec<String> = terms.split_whitespace().map(str::to_owned).collect();
    let mut stream = search::start(
        sec,
        &words,
        None,
        MediaCode::Any,
        LineType::Unknown,
        a.timeout,
    )?;
    let mut seen = std::collections::HashSet::new();
    let mut found = 0usize;
    // The search ends by itself after its timeout; the extra deadline only guards a stalled
    // session.
    while let Ok(Some(r)) = timeout(a.timeout + Duration::from_secs(5), stream.next()).await {
        if !seen.insert((r.user.clone(), r.file.path.clone())) {
            continue;
        }
        found += 1;
        if found == nth {
            return Ok(Pick {
                peer: PeerId::new(r.primary_addr()),
                user: r.user.clone(),
                path: r.file.path.clone(),
                hash: r.file.hash,
            });
        }
    }
    bail!("the search found only {found} result(s), cannot pick #{nth}")
}

/// Download progress on stderr: a bar on a terminal, a line per step otherwise.
pub struct Progress {
    bar: Option<ProgressBar>,
    quiet: bool,
    last_decile: u64,
}

impl Progress {
    pub fn new(quiet: bool) -> Self {
        let bar = (!quiet && std::io::stderr().is_terminal()).then(|| {
            let bar = ProgressBar::new_spinner();
            bar.enable_steady_tick(Duration::from_millis(120));
            bar
        });
        Self {
            bar,
            quiet,
            last_decile: 0,
        }
    }

    fn say(&self, msg: &str) {
        if let Some(bar) = &self.bar {
            bar.set_message(msg.to_owned());
        } else if !self.quiet {
            eprintln!("{msg}");
        }
    }

    pub fn update(&mut self, ev: &DownloadEvent) {
        match ev {
            DownloadEvent::Requested => self.say("requested"),
            DownloadEvent::Queued { position } => {
                self.say(&format!("queued at position {position}"));
            }
            DownloadEvent::Connecting => self.say("connecting"),
            DownloadEvent::WaitingForPush => self.say("waiting for the uploader to connect"),
            DownloadEvent::Started { offset, total } => {
                if let Some(bar) = &self.bar {
                    bar.disable_steady_tick();
                    bar.set_style(
                        ProgressStyle::with_template(
                            "{bar:30.cyan/blue} {bytes}/{total_bytes} {bytes_per_sec} eta {eta}",
                        )
                        .unwrap_or_else(|_| ProgressStyle::default_bar()),
                    );
                    bar.set_length(*total);
                    bar.set_position(*offset);
                    bar.set_message(String::new());
                } else if !self.quiet {
                    if *offset > 0 {
                        eprintln!(
                            "resuming at {} of {}",
                            human_size(*offset),
                            human_size(*total)
                        );
                    } else {
                        eprintln!("receiving {}", human_size(*total));
                    }
                }
            }
            DownloadEvent::Progress { received, total } => {
                if let Some(bar) = &self.bar {
                    bar.set_position(*received);
                } else if !self.quiet && *total > 0 {
                    let decile = received * 10 / total;
                    if decile > self.last_decile {
                        self.last_decile = decile;
                        eprintln!("{}%", decile * 10);
                    }
                }
            }
            _ => {}
        }
    }

    pub fn finish(&mut self) {
        if let Some(bar) = self.bar.take() {
            bar.finish_and_clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> String {
        local_name(&raw(s).unwrap())
    }

    #[test]
    fn uploader_names_are_made_harmless() {
        assert_eq!(name("Music\\Artist\\song.mp3"), "song.mp3");
        assert_eq!(name("a\\.bashrc"), "bashrc");
        assert_eq!(name("a\\..\\..\\x"), "x");
        assert_eq!(name("a\\.."), "download");
        assert_eq!(name("a\\"), "download");
        assert_eq!(name("dir/evil.sh"), "evil.sh");
        assert_eq!(name("a\\nul.txt"), "_nul.txt");
        assert_eq!(name("a\\CON"), "_CON");
        assert_eq!(name("a\\x<y>:z|?.txt"), "x_y__z__.txt");
        assert_eq!(name("a\\file. . "), "file");
        assert!(name(&format!("a\\{}", "x".repeat(500))).len() <= 200);
        assert!(!name("a\\x.wpnp-part").ends_with(".wpnp-part"));
    }

    #[test]
    fn downloads_never_replace_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        assert_eq!(unique_dest(dir.path(), "a.mkv"), p("a.mkv"));
        std::fs::write(p("a.mkv"), b"x").unwrap();
        assert_eq!(unique_dest(dir.path(), "a.mkv"), p("a (1).mkv"));
        std::fs::write(p("a (1).mkv"), b"x").unwrap();
        assert_eq!(unique_dest(dir.path(), "a.mkv"), p("a (2).mkv"));
        // A partial download of the same name is resumed, not renamed.
        std::fs::write(p("b.bin.wpnp-part"), b"x").unwrap();
        assert_eq!(unique_dest(dir.path(), "b.bin"), p("b.bin"));
        // No extension, and a name that only starts with a dot-less stem.
        std::fs::write(p("README"), b"x").unwrap();
        assert_eq!(unique_dest(dir.path(), "README"), p("README (1)"));
        // A dangling symlink counts as taken.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/nonexistent/target", p("link")).unwrap();
            assert_eq!(unique_dest(dir.path(), "link"), p("link (1)"));
        }
    }
}
