//! `wpnp nap share`.

use std::path::PathBuf;

use anyhow::Result;
use opennap::client::NapEvent;
use tokio::time::{Instant, MissedTickBehavior, interval_at};
use wpnp_share::share::ShareIndex;

use super::get::{lookup, start};
use super::{Conn, Login, lost_reason, open, print_transfer, relogin};
use crate::cli::NapShareArgs;
use crate::retry::Retry;
use crate::settings::Settings;
use crate::util::{clean, shutdown_signal, spawn_stdin, ts};

fn announce(conn: &Conn, index: &ShareIndex, verb: &str) {
    let info = conn.client.info();
    println!(
        "{} {verb} as {}: sharing {} file(s) on port {}",
        ts(),
        clean(&info.nick),
        index.snapshot().len(),
        info.port
    );
    if info.port == 0 {
        eprintln!(
            "port 0: running firewalled; uploads work only for downloaders that accept connections"
        );
    }
}

/// A line typed into a running share: `get USER PATH`.
async fn command(line: &str, conn: &Conn, dir: &std::path::Path) {
    let line = line.trim();
    let (verb, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    match verb {
        "" => {}
        "get" => match rest.trim().split_once(char::is_whitespace) {
            Some((user, path)) => {
                let started = async {
                    let target = lookup(&conn.client, user, path.trim(), None).await?;
                    start(&conn.client, dir, &target, true)
                }
                .await;
                match started {
                    Ok((handle, _)) => {
                        tokio::spawn(async move {
                            // The outcome is also reported through the transfer events.
                            let _ = handle.wait().await;
                        });
                    }
                    Err(e) => eprintln!("{} get: {e:#}", ts()),
                }
            }
            None => eprintln!("usage: get USER PATH"),
        },
        _ => eprintln!("commands: get USER PATH | quit"),
    }
}

pub async fn run(s: &Settings, l: &Login, index: &ShareIndex, a: &NapShareArgs) -> Result<()> {
    // The first login must work: a wrong address or password is for the user to see.
    let mut conn = open(l).await?;
    announce(&conn, index, "logged in");

    let download_dir = a
        .download_dir
        .clone()
        .or_else(|| s.download_dir.clone())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut commands = spawn_stdin();
    let mut stdin_open = true;
    let mut rescan = (!a.rescan.is_zero()).then(|| {
        let mut i = interval_at(Instant::now() + a.rescan, a.rescan);
        i.set_missed_tick_behavior(MissedTickBehavior::Delay);
        i
    });
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    loop {
        tokio::select! {
            () = &mut ctrl_c => break,
            ev = conn.events.recv() => {
                let reason = match ev {
                    Some(NapEvent::Disconnected(d)) => lost_reason(&d),
                    None => "the session ended".to_owned(),
                    Some(NapEvent::Transfer(t)) => {
                        print_transfer(&t);
                        continue;
                    }
                    Some(NapEvent::Notice(t)) => {
                        println!("{} server: {}", ts(), clean(&t));
                        continue;
                    }
                    Some(NapEvent::Redirect { host, port }) => {
                        println!("{} the server suggests {}:{port}; staying here", ts(), clean(&host));
                        continue;
                    }
                    Some(_) => continue,
                };
                conn.client.shutdown().await;
                println!(
                    "{} lost the server ({reason}); transfers in progress go on; reconnecting",
                    ts()
                );
                match relogin(s, l, &mut ctrl_c).await {
                    Retry::Connected(new) => {
                        conn = new;
                        announce(&conn, index, "reconnected");
                    }
                    Retry::Interrupted => break,
                    Retry::GaveUp(e) => return Err(e.context("cannot log in again")),
                }
            }
            line = commands.recv(), if stdin_open => match line {
                Some(line) if line.trim() == "quit" => break,
                Some(line) => command(&line, &conn, &download_dir).await,
                None => stdin_open = false,
            },
            () = async {
                match rescan.as_mut() {
                    Some(i) => { i.tick().await; }
                    None => std::future::pending().await,
                }
            } => {
                match index.rescan().await {
                    Ok(diff) if diff.added.is_empty() && diff.changed.is_empty() && diff.removed.is_empty() => {}
                    Ok(diff) => {
                        println!(
                            "{} rescan: {} added, {} changed, {} removed, {} shared",
                            ts(),
                            diff.added.len(),
                            diff.changed.len(),
                            diff.removed.len(),
                            index.snapshot().len()
                        );
                        if let Err(e) = conn.client.resync_shares() {
                            eprintln!("{} cannot tell the server: {e}", ts());
                        }
                    }
                    Err(e) => eprintln!("{} rescan failed: {e}", ts()),
                }
            }
        }
    }
    println!("{} shutting down", ts());
    conn.client.shutdown().await;
    if let Some(data) = &l.data {
        data.shutdown();
    }
    Ok(())
}
