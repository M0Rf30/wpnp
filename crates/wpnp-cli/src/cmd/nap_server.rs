//! `wpnp nap-server`: an OpenNap server, optionally linked with others.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use opennap::server::{
    ChannelDef, FileStore, MemoryStore, PeerConfig, Server, ServerConfig, ServerEvent, UserStore,
    ensure_admin, read_motd,
};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::{MissedTickBehavior, interval};

use crate::cli::NapServerArgs;
use crate::settings::Settings;
use crate::util::{read_secret_file, shutdown_signal, ts, warn_if_readable_by_others};

const DEFAULT_BIND: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8888);
const DEFAULT_NAME: &str = "opennap.local";

/// The administrator accounts asked for, as (nick, password): `NICK:PASSWORD` from the
/// config file or the command line, `NICK` with the password of `WPNP_NAP_ADMIN_PASSWORD`, and
/// the lines of `--admin-file`. Nothing of a password goes into an error message.
fn admin_accounts(specs: &[&str], file: Option<&Path>) -> Result<Vec<(String, String)>> {
    let from_env = || {
        std::env::var("WPNP_NAP_ADMIN_PASSWORD")
            .ok()
            .filter(|p| !p.is_empty())
    };
    let mut out = Vec::new();
    for spec in specs {
        match spec.split_once(':') {
            Some((nick, password)) if !nick.is_empty() && !password.is_empty() => {
                out.push((nick.to_owned(), password.to_owned()));
            }
            Some(_) => bail!("an --admin entry is not NICK[:PASSWORD]"),
            None => {
                let password = from_env().ok_or_else(|| {
                    anyhow!("--admin {spec} has no password: set WPNP_NAP_ADMIN_PASSWORD or use --admin-file")
                })?;
                out.push(((*spec).to_owned(), password));
            }
        }
    }
    if let Some(path) = file {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        warn_if_readable_by_others(path);
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match line.split_once(':') {
                Some((nick, password)) if !nick.is_empty() && !password.is_empty() => {
                    out.push((nick.to_owned(), password.to_owned()));
                }
                _ => bail!("{} line {}: not NICK:PASSWORD", path.display(), n + 1),
            }
        }
    }
    Ok(out)
}

/// The access and abuse options of the command line over the config file's: only what was
/// given changes anything, so `[variables]` entries survive flags that were left out.
fn overlay_limits(cfg: &mut ServerConfig, a: &NapServerArgs) {
    if a.registered_only {
        cfg.registered_only = true;
    }
    if a.no_auto_register {
        cfg.auto_register = false;
    }
    if let Some(every) = a.login_interval {
        cfg.login_interval = every;
    }
    // Not one of the file's `[variables]`: the flag's default (30s) applies.
    cfg.register_interval = a.register_interval;
    if let Some(n) = a.max_accounts_per_ip {
        cfg.max_accounts_per_ip = n;
    }
    if let Some(every) = a.link_retry {
        cfg.link_retry = every;
    }
}

pub async fn run(s: &Settings, a: NapServerArgs) -> Result<()> {
    let file = &s.nap_server;
    let link_password = match &a.link_password_file {
        Some(path) => Some(read_secret_file(path)?),
        None => a
            .link_password
            .clone()
            .or_else(|| {
                std::env::var("WPNP_NAP_LINK_PASSWORD")
                    .ok()
                    .filter(|p| !p.is_empty())
            })
            .or_else(|| file.link_password.clone()),
    };
    // The file's entries (and their validation) come from the library; the flags go on top.
    let mut cfg = file.config_with_link_password(link_password.as_deref())?;
    if let Some(name) = s.name_flag.clone() {
        cfg.name = name;
    } else if file.name.is_none() {
        DEFAULT_NAME.clone_into(&mut cfg.name);
    }
    cfg.bind = a.bind.or(file.bind).unwrap_or(DEFAULT_BIND);
    if let Some(path) = &a.motd {
        cfg.motd = read_motd(path)?;
    }
    if let Some(n) = a.max_users {
        cfg.max_users = n;
    }
    if let Some(n) = a.max_clones {
        cfg.max_clones = n;
    }
    overlay_limits(&mut cfg, &a);
    if let Some(level) = a.link_compression {
        if level > 9 {
            bail!("link_compression must be 0-9");
        }
        cfg.link_compression = level;
    }
    for peer in &mut cfg.peers {
        peer.auto_link = !a.no_auto_link;
    }
    for spec in &a.link {
        let mut peer = PeerConfig::from_spec(spec, link_password.as_deref())?;
        peer.auto_link = !a.no_auto_link;
        cfg.peers.push(peer);
    }
    for spec in &a.channel {
        cfg.channels.push(ChannelDef::from_spec(spec)?);
    }
    let specs: Vec<&str> = file
        .admin
        .iter()
        .chain(&a.admin)
        .map(String::as_str)
        .collect();
    let accounts = admin_accounts(&specs, a.admin_file.as_deref())?;

    let capacity = cfg.max_accounts;
    let users = a.users.as_ref().or(file.users.as_ref());
    let mut store: Box<dyn UserStore> = match users {
        Some(path) => Box::new(
            FileStore::open(path, capacity)
                .with_context(|| format!("cannot open the user file {}", path.display()))?,
        ),
        None => Box::new(MemoryStore::new(capacity)),
    };
    // Before the listener exists; a failure stops the start.
    for (nick, password) in &accounts {
        ensure_admin(store.as_mut(), nick, password, cfg.max_nick_length)?;
    }

    let server = Server::start(cfg.clone(), store)
        .await
        .with_context(|| format!("cannot listen on {}", cfg.bind))?;
    // Before anything else is done, so that no link coming up is missed.
    let events = server.events();
    println!(
        "{} nap server {} listening on {}",
        ts(),
        server.name(),
        server.local_addr()
    );
    for peer in &cfg.peers {
        println!(
            "{} link {} at {} ({})",
            ts(),
            peer.name,
            peer.addr,
            if peer.auto_link {
                "dialing"
            } else {
                "accepting"
            }
        );
    }
    supervise(&server, events, a.status_interval).await;
    println!("{} shutting down", ts());
    server.shutdown().await;
    Ok(())
}

async fn supervise(server: &Server, mut events: broadcast::Receiver<ServerEvent>, every: Duration) {
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    let mut tick = interval(if every.is_zero() {
        Duration::from_secs(3600)
    } else {
        every
    });
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            () = &mut ctrl_c => return,
            _ = tick.tick(), if !every.is_zero() => println!("{}", status_line(server)),
            ev = events.recv() => match ev {
                Ok(ev) => print_event(&ev),
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return,
            },
        }
    }
}

fn status_line(server: &Server) -> String {
    let m = server.metrics();
    format!(
        "{} status: {} user(s), {} file(s), {} link(s); {} login(s) ({} refused), {} search(es), {} connection(s) so far",
        ts(),
        m.users,
        m.files,
        m.links,
        m.logins,
        m.login_failures,
        m.searches,
        m.connections
    )
}

fn print_event(ev: &ServerEvent) {
    let t = ts();
    match ev {
        ServerEvent::Login { nick, addr } => println!("{t} login: {nick} from {addr}"),
        ServerEvent::Logout { nick } => println!("{t} logout: {nick}"),
        ServerEvent::Kill { nick, by } => println!("{t} {by} killed {nick}"),
        ServerEvent::Ban { target, by } => println!("{t} {by} banned {target}"),
        ServerEvent::Unban { target } => println!("{t} unbanned {target}"),
        ServerEvent::LinkUp { name } => println!("{t} link up with {name}"),
        ServerEvent::LinkDown { name } => println!("{t} link down with {name}"),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(flags: &[&str]) -> NapServerArgs {
        use clap::Parser;
        let mut argv = vec!["wpnp", "nap-server"];
        argv.extend(flags);
        match crate::cli::Cli::try_parse_from(argv).unwrap().command {
            crate::cli::Command::NapServer(a) => a,
            _ => unreachable!(),
        }
    }

    #[test]
    fn flags_left_out_keep_the_config_files_variables() {
        let file = opennap::server::ServerFile::from_toml(
            "[variables]\nregistered_only = true\nauto_register = false\nlogin_interval = 7\n\
             max_accounts_per_ip = 3\n",
        )
        .unwrap();
        let mut cfg = file.config().unwrap();
        overlay_limits(&mut cfg, &args(&[]));
        assert!(cfg.registered_only);
        assert!(!cfg.auto_register);
        assert_eq!(cfg.login_interval, Duration::from_secs(7));
        assert_eq!(cfg.max_accounts_per_ip, 3);

        overlay_limits(
            &mut cfg,
            &args(&["--login-interval", "2s", "--max-accounts-per-ip", "0"]),
        );
        assert_eq!(cfg.login_interval, Duration::from_secs(2));
        assert_eq!(cfg.max_accounts_per_ip, 0);
    }

    #[test]
    fn flags_given_turn_the_restrictions_on() {
        let mut cfg = ServerConfig::default();
        overlay_limits(
            &mut cfg,
            &args(&["--registered-only", "--no-auto-register"]),
        );
        assert!(cfg.registered_only);
        assert!(!cfg.auto_register);
    }

    #[test]
    fn errors_do_not_echo_passwords() {
        let e = admin_accounts(&[":hunter2"], None).unwrap_err().to_string();
        assert!(!e.contains("hunter2"), "{e}");
    }

    #[test]
    fn account_specs() {
        let got = admin_accounts(&["root:a:b"], None).unwrap();
        assert_eq!(got, [("root".to_owned(), "a:b".to_owned())]);
        assert!(admin_accounts(&[":pw"], None).is_err());
    }
}
