//! `wpnp nap-server`: an OpenNap server, optionally linked with others.

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use opennap::proto::Level;
use opennap::server::{
    Account, ChannelDef, FileStore, MemoryStore, PeerConfig, Server, ServerConfig, ServerEvent,
    UserStore, hash_password, verify_password,
};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::{MissedTickBehavior, interval};

use crate::cli::NapServerArgs;
use crate::settings::Settings;
use crate::util::{read_secret_file, shutdown_signal, ts};

const DEFAULT_BIND: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 8888);
const DEFAULT_NAME: &str = "opennap.local";

/// `NAME@HOST:PORT[:PASSWORD]`. The password is proven both ways; without one in the spec,
/// `default_password` is used.
fn parse_link(spec: &str, default_password: Option<&str>) -> Result<PeerConfig> {
    // The spec may hold a password: it never goes into a message.
    let shown = spec.split(':').take(2).collect::<Vec<_>>().join(":");
    let bad = || anyhow!("`{shown}` is not NAME@HOST:PORT[:PASSWORD]");
    let (name, rest) = spec.split_once('@').ok_or_else(bad)?;
    let mut parts = rest.splitn(3, ':');
    let host = parts.next().filter(|h| !h.is_empty()).ok_or_else(bad)?;
    let port: u16 = parts.next().and_then(|p| p.parse().ok()).ok_or_else(bad)?;
    let password = parts
        .next()
        .or(default_password)
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            anyhow!("link `{shown}` names no password; give one or --link-password[-file]")
        })?;
    if name.is_empty() {
        return Err(bad());
    }
    Ok(PeerConfig::new(name, format!("{host}:{port}"), password))
}

/// `#NAME` or `#NAME:TOPIC`.
fn parse_channel(spec: &str) -> Result<ChannelDef> {
    let (name, topic) = spec.split_once(':').unwrap_or((spec, ""));
    if !name.starts_with(['#', '&']) || name.len() < 2 {
        bail!("channel `{spec}` must look like #NAME or #NAME:TOPIC");
    }
    Ok(ChannelDef {
        name: name.to_owned(),
        level: Level::User,
        limit: 0,
        topic: topic.to_owned(),
    })
}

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

/// Make `nick` an administrator with `password` in the store: a new account, or the existing
/// one raised to `Admin` with the password reset. Done before the server listens, so that
/// nobody can log in as the nick first.
fn create_admin(
    store: &mut dyn UserStore,
    nick: &str,
    password: &str,
    max_nick: usize,
) -> Result<()> {
    if nick.is_empty() || nick.len() > max_nick || !nick.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("`{nick}` is not a usable nick for an administrator");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    match store.get(nick) {
        Some(acc)
            if acc.level == Level::Admin
                && verify_password(password.as_bytes(), &acc.pass_hash) =>
        {
            Ok(())
        }
        Some(mut acc) => {
            acc.pass_hash = hash_password(password.as_bytes());
            acc.level = Level::Admin;
            if store.update(acc) {
                Ok(())
            } else {
                bail!("cannot update the account of {nick}")
            }
        }
        None => store
            .insert(Account {
                nick: nick.to_owned(),
                pass_hash: hash_password(password.as_bytes()),
                email: String::new(),
                level: Level::Admin,
                created: now,
                last_seen: now,
                flags: 0,
            })
            .with_context(|| format!("cannot create the administrator {nick}")),
    }
}

fn read_motd(path: &Path) -> Result<Vec<String>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read the MOTD file {}", path.display()))?;
    Ok(text.lines().map(str::to_owned).collect())
}

pub async fn run(s: &Settings, a: NapServerArgs) -> Result<()> {
    let file = &s.nap_server;
    let mut cfg = ServerConfig {
        name: s
            .name_flag
            .clone()
            .or_else(|| file.name.clone())
            .unwrap_or_else(|| DEFAULT_NAME.to_owned()),
        bind: a.bind.or(file.bind).unwrap_or(DEFAULT_BIND),
        ..ServerConfig::default()
    };
    if let Some(path) = a.motd.as_ref().or(file.motd.as_ref()) {
        cfg.motd = read_motd(path)?;
    }
    if let Some(n) = a.max_users.or(file.max_users) {
        cfg.max_users = n;
    }
    if let Some(n) = a.max_clones {
        cfg.max_clones = n;
    }
    cfg.registered_only = a.registered_only;
    cfg.auto_register = !a.no_auto_register;
    cfg.link_retry = a.link_retry;
    if let Some(level) = a.link_compression.or(file.link_compression) {
        if level > 9 {
            bail!("link_compression must be 0-9");
        }
        cfg.link_compression = level;
    }
    cfg.login_interval = a.login_interval;
    cfg.register_interval = a.register_interval;
    cfg.max_accounts_per_ip = a.max_accounts_per_ip;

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
    for spec in file.link.iter().chain(&a.link) {
        let mut peer = parse_link(spec, link_password.as_deref())?;
        peer.auto_link = !a.no_auto_link;
        cfg.peers.push(peer);
    }
    for spec in file.channel.iter().chain(&a.channel) {
        cfg.channels.push(parse_channel(spec)?);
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
        create_admin(store.as_mut(), nick, password, cfg.max_nick_length)?;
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

    #[test]
    fn link_specs() {
        let p = parse_link("beta.nap@10.0.0.2:8888:s3:cret", None).unwrap();
        assert_eq!(
            (p.name.as_str(), p.addr.as_str(), p.password_in.as_str()),
            ("beta.nap", "10.0.0.2:8888", "s3:cret")
        );
        let p = parse_link("beta.nap@host.example:9000", Some("pw")).unwrap();
        assert_eq!(
            (p.addr.as_str(), p.password_out.as_str()),
            ("host.example:9000", "pw")
        );
        assert!(parse_link("beta.nap@host:9000", None).is_err());
        assert!(parse_link("host:9000:pw", None).is_err());
        assert!(parse_link("@host:9000:pw", None).is_err());
        assert!(parse_link("n@host:port:pw", None).is_err());
    }

    #[test]
    fn errors_do_not_echo_passwords() {
        let e = parse_link("beta@host:notaport:hunter2", None)
            .unwrap_err()
            .to_string();
        assert!(!e.contains("hunter2"), "{e}");
        let e = admin_accounts(&[":hunter2"], None).unwrap_err().to_string();
        assert!(!e.contains("hunter2"), "{e}");
    }

    #[test]
    fn administrators_are_made_before_the_server_starts() {
        let mut store = MemoryStore::new(10);
        create_admin(&mut store, "root", "first", 19).unwrap();
        let acc = store.get("root").unwrap();
        assert_eq!(acc.level, Level::Admin);
        assert!(verify_password(b"first", &acc.pass_hash));
        // An account that exists is raised and gets the new password.
        let mut acc = store.get("root").unwrap();
        acc.level = Level::User;
        assert!(store.update(acc));
        create_admin(&mut store, "ROOT", "second", 19).unwrap();
        let acc = store.get("root").unwrap();
        assert_eq!(acc.level, Level::Admin);
        assert!(verify_password(b"second", &acc.pass_hash));
        // A full store or a bad nick stops the start.
        let mut full = MemoryStore::new(1);
        create_admin(&mut full, "a", "pw", 19).unwrap();
        assert!(create_admin(&mut full, "b", "pw", 19).is_err());
        assert!(create_admin(&mut store, "two words", "pw", 19).is_err());
    }

    #[test]
    fn channel_and_account_specs() {
        let c = parse_channel("#lobby:Welcome: all").unwrap();
        assert_eq!(
            (c.name.as_str(), c.topic.as_str()),
            ("#lobby", "Welcome: all")
        );
        assert!(parse_channel("lobby").is_err());
        let got = admin_accounts(&["root:a:b"], None).unwrap();
        assert_eq!(got, [("root".to_owned(), "a:b".to_owned())]);
        assert!(admin_accounts(&[":pw"], None).is_err());
    }
}
