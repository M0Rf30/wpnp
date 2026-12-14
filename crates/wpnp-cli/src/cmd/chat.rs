//! `wpnp chat`.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rand::RngExt;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::time::{Instant, timeout_at};
use wpnp_chat::{
    ChannelLister, ChatAccount, ChatClient, ChatClientConfig, ChatDisconnect, ChatEvent,
    ChatEvents, Host, HostConfig, HostEvent, RejectReason,
};
use wpnp_net::secondary::SecondaryEvent as SessionEvent;
use wpnp_proto::chat::{ChannelName, InfoUpdate};
use wpnp_proto::types::{RawString, UserName};

use crate::cli::{ChatHostArgs, ChatJoinArgs, ChatListArgs};
use crate::net;
use crate::retry::{Retry, reconnect};
use crate::settings::Settings;
use crate::util::{
    clean, local_ipv4, raw, read_secret_file, shutdown_signal, spawn_stdin, ts, wire_text,
};

// -- chat list -------------------------------------------------------------------------------

pub async fn list(s: &Settings, a: ChatListArgs) -> Result<()> {
    let cfg = net::secondary_config(s, 0)?;
    let (sec, mut events) = net::connect(s, &cfg).await?;
    ChannelLister::new()
        .request(&sec)
        .context("cannot request the channel list")?;
    if !s.quiet {
        eprintln!(
            "collecting channel announcements for {}s (Ctrl-C to stop early)",
            a.wait.as_secs()
        );
    }
    if !a.json {
        println!("USERS     CHANNEL  [TOPIC]");
    }
    let deadline = Instant::now() + a.wait;
    let mut seen = HashSet::new();
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    loop {
        tokio::select! {
            () = &mut ctrl_c => break,
            ev = timeout_at(deadline, events.recv()) => {
                let Ok(Some(ev)) = ev else { break };
                if let Some(e) = ChannelLister::entry_of(&ev) {
                    if !seen.insert(channel_key(&e.name)) {
                        continue;
                    }
                    if a.json {
                        println!(
                            "{}",
                            json!({
                                "channel": clean(&e.name),
                                "users": e.users,
                                "max": e.max,
                                "topic": clean(&e.topic),
                            })
                        );
                    } else {
                        println!(
                            "{:>4}/{:<4} {}  {}",
                            e.users,
                            e.max,
                            clean(&e.name),
                            clean(&e.topic)
                        );
                    }
                } else if let SessionEvent::Disconnected(d) = ev {
                    bail!("session ended while listing: {d:?}");
                }
            }
        }
    }
    if !s.quiet {
        eprintln!("{} channel(s)", seen.len());
    }
    sec.shutdown().await;
    Ok(())
}

/// What identifies a listed channel: the address of its host. One host serves one channel, so a
/// second announcement from the same address (a rename in flight, a differently cased base) is
/// the same channel; the first one seen is shown. Names without a valid suffix stand for
/// themselves.
fn channel_key(name: &RawString) -> String {
    ChannelName::parse(name.as_bytes()).map_or_else(
        |_| format!("name:{}", clean(name)),
        |c| format!("addr:{}", c.addr),
    )
}

// -- chat join -------------------------------------------------------------------------------

/// The full WPN name chat hosts expect: nick, three digits, `_`, five-digit ID.
fn chat_name(nick: &str, client_id: u16) -> Result<UserName> {
    let mut rng = rand::rng();
    Ok(UserName::assign(&raw(nick)?, client_id, |lo, hi| {
        rng.random_range(lo..=hi)
    }))
}

fn print_event(ev: &ChatEvent) {
    let t = ts();
    match ev {
        ChatEvent::Joined => println!("{t} -- joined"),
        ChatEvent::UserJoined { entry, .. } => println!("{t} -- {} joined", clean(&entry.name)),
        ChatEvent::UserListed(entry) => println!("{t} -- here: {}", clean(&entry.name)),
        ChatEvent::UserLeft(key) => println!("{t} -- {} left", clean(&key.name)),
        ChatEvent::UserUpdated { old, new } => {
            if old.name != new.name {
                println!("{t} -- {} is now {}", clean(&old.name), clean(&new.name));
            }
        }
        ChatEvent::Topic(topic) => println!("{t} -- topic: {}", clean(topic)),
        ChatEvent::Motd(line) => println!("{t} -- motd: {}", clean(line)),
        ChatEvent::Renamed { channel, .. } => println!("{t} -- channel renamed to {channel}"),
        ChatEvent::Chat { sender, text, .. } => println!("{t} <{}> {}", clean(sender), clean(text)),
        ChatEvent::Action { name, text } => println!("{t} * {} {}", clean(name), clean(text)),
        ChatEvent::System(text) => println!("{t} -- {}", clean(text)),
        ChatEvent::Redirect(to) => println!("{t} -- redirected to {to}"),
        _ => {}
    }
}

const HELP: &str = "/me TEXT  action | /nick NAME  change nick | /users  list users | /quit  leave\n\
other /commands go to the host; anything else is said in the channel";

pub async fn join(s: &Settings, a: ChatJoinArgs) -> Result<()> {
    let channel_bytes = wire_text(&a.channel);
    let target = ChannelName::parse(&channel_bytes).with_context(|| {
        format!(
            "`{}` is not a full channel name (base + `_` + 12 hex digits of address and port)",
            a.channel
        )
    })?;
    let client_id = rand::rng().random_range(10_000..=64_999);
    let mut cfg = ChatClientConfig::new(chat_name(&s.name, client_id)?);
    cfg.line_type = s.line_type;
    cfg.port = s.port_or(0);

    let (mut client, mut events) = ChatClient::connect(target.to_raw().as_bytes(), cfg.clone())
        .await
        .with_context(|| format!("cannot join {target}"))?;
    println!(
        "{} joined {} as {}",
        ts(),
        client.channel(),
        clean(client.user_name())
    );

    let mut lines = spawn_stdin();
    let mut hops = 0u8;
    // Set when the host removed us: it then closes the connection, and coming back would only
    // repeat the kick.
    let mut removed = false;
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    let outcome = loop {
        tokio::select! {
            () = &mut ctrl_c => break Ok(()),
            ev = events.recv() => match ev {
                Some(ChatEvent::Disconnected(ChatDisconnect::Redirected(to))) => {
                    hops += 1;
                    if hops > MAX_REDIRECTS {
                        break Err(anyhow!("gave up after {MAX_REDIRECTS} redirects, the last one to {to}"));
                    }
                    println!("{} -- moving to {to}", ts());
                    let from = client.channel();
                    match ChatClient::connect_redirected(&from, &to, cfg.clone()).await {
                        Ok((c, e)) => (client, events) = (c, e),
                        Err(e) => break Err(anyhow!(e).context(format!("cannot follow the redirect to {to}"))),
                    }
                }
                Some(ChatEvent::Disconnected(ChatDisconnect::Shutdown)) | None => break Ok(()),
                Some(ChatEvent::Disconnected(gone)) => {
                    let why = match gone {
                        ChatDisconnect::Timeout => "the host went silent".to_owned(),
                        ChatDisconnect::Error(e) => e.to_string(),
                        _ => "the host closed the connection".to_owned(),
                    };
                    if removed {
                        break Err(anyhow!("removed from the channel by the host ({why})"));
                    }
                    println!("{} -- connection lost ({why})", ts());
                    let join = rejoin(s, &cfg, &client, &mut ctrl_c).await;
                    match join {
                        Retry::Connected((new_client, new_events)) => {
                            (client, events) = (new_client, new_events);
                            hops = 0;
                            println!("{} -- rejoined {}", ts(), client.channel());
                        }
                        Retry::Interrupted => {
                            // The old client is already shut down; the final shutdown is a no-op.
                            break Ok(());
                        }
                        Retry::GaveUp(e) => break Err(e.context("cannot rejoin")),
                    }
                }
                Some(ev) => {
                    if let ChatEvent::UserLeft(key) = &ev
                        && key.name == *client.user_name()
                    {
                        removed = true;
                    }
                    print_event(&ev);
                }
            },
            line = lines.recv() => match line {
                None => {
                    // Scripted input ended: let the last answers arrive, then leave.
                    drain(&mut events, Duration::from_millis(500)).await;
                    break Ok(());
                }
                Some(line) => {
                    if handle_line(&client, &cfg, &line) == Flow::Quit {
                        break Ok(());
                    }
                }
            },
        }
    };
    client.shutdown().await;
    outcome
}

/// Join the channel the dead `client` was in again, keeping its nick as it is now (`/nick` may
/// have changed it) and the channel its session ended in (a redirect may have moved it).
async fn rejoin(
    s: &Settings,
    cfg: &ChatClientConfig,
    client: &ChatClient,
    ctrl_c: &mut (impl Future<Output = ()> + Unpin),
) -> Retry<(ChatClient, ChatEvents)> {
    let mut again = cfg.clone();
    again.user_name = client.user_name().clone();
    let channel = client.channel().to_raw();
    client.shutdown().await;
    let mut rejected = 0u32;
    reconnect(
        s,
        ctrl_c,
        || {
            let (channel, again) = (&channel, &again);
            async move {
                ChatClient::connect(channel.as_bytes(), again.clone())
                    .await
                    .map_err(anyhow::Error::from)
            }
        },
        |e| rejoin_is_hopeless(e, &mut rejected),
    )
    .await
}

/// The host never says why it refuses a join (06-chat §3.3), so a name that is still in use from
/// the dead connection looks like a ban: give the host a few tries before assuming a ban.
fn rejoin_is_hopeless(e: &anyhow::Error, rejected: &mut u32) -> bool {
    match e.downcast_ref::<wpnp_chat::Error>() {
        Some(wpnp_chat::Error::TooManyRedirects(_)) => true,
        Some(wpnp_chat::Error::LoginRejected) => {
            *rejected += 1;
            *rejected >= MAX_REJECTED_REJOINS
        }
        _ => false,
    }
}

async fn drain(events: &mut ChatEvents, wait: Duration) {
    let deadline = Instant::now() + wait;
    while let Ok(Some(ev)) = timeout_at(deadline, events.recv()).await {
        print_event(&ev);
    }
}

#[derive(PartialEq, Eq)]
enum Flow {
    Continue,
    Quit,
}

fn handle_line(client: &ChatClient, cfg: &ChatClientConfig, line: &str) -> Flow {
    let line = line.trim();
    if line.is_empty() {
        return Flow::Continue;
    }
    let (cmd, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    let rest = rest.trim();
    match cmd {
        "/quit" | "/exit" => return Flow::Quit,
        "/help" => println!("{HELP}"),
        "/users" => {
            let users = client.users();
            println!("{} {} user(s):", ts(), users.len());
            for u in users {
                let op = if u.flags.op() { "@" } else { "" };
                println!("  {op}{}", clean(&u.name));
            }
        }
        "/nick" => {
            if rest.is_empty() {
                eprintln!("usage: /nick NEWNAME");
            } else if let Err(e) = change_nick(client, cfg, rest) {
                eprintln!("{} /nick: {e:#}", ts());
            }
        }
        _ => {
            if let Err(e) = client.send_text(wire_text(line)) {
                eprintln!("{} not sent: {e}", ts());
            }
        }
    }
    Flow::Continue
}

fn change_nick(client: &ChatClient, cfg: &ChatClientConfig, nick: &str) -> Result<()> {
    let id = client
        .user_name()
        .client_id()
        .ok_or_else(|| anyhow!("own name has no client ID"))?;
    let name = chat_name(nick, id)?;
    client.update_info(InfoUpdate {
        line_type: cfg.line_type,
        ip: cfg.ip,
        port: cfg.port,
        files: cfg.files,
        name,
    })?;
    Ok(())
}

/// Redirects `chat join` follows before it gives up.
const MAX_REDIRECTS: u8 = 5;
/// Refused rejoins in a row after which the refusal is taken for a ban.
const MAX_REJECTED_REJOINS: u32 = 3;

/// The highest level a login account may carry: every command of the host is allowed.
const OP_ACCOUNT_LEVEL: u8 = 230;

// -- chat host -------------------------------------------------------------------------------

pub async fn host(s: &Settings, a: ChatHostArgs) -> Result<()> {
    let listener = TcpListener::bind((a.bind, s.port_or(Settings::DEFAULT_PORT)))
        .await
        .with_context(|| {
            format!(
                "cannot listen on {}:{}",
                a.bind,
                s.port_or(Settings::DEFAULT_PORT)
            )
        })?;
    let port = listener.local_addr()?.port();
    let ip = a
        .advertise
        .or_else(|| (!a.bind.is_unspecified()).then_some(a.bind))
        .or_else(local_ipv4)
        .unwrap_or(Ipv4Addr::LOCALHOST);

    let mut cfg = HostConfig::new(raw(&a.room)?, SocketAddrV4::new(ip, port));
    if let Some(topic) = &a.topic {
        cfg.topic = raw(topic)?;
    }
    cfg.motd = a
        .motd
        .iter()
        .map(|l| raw(l))
        .collect::<Result<Vec<RawString>>>()?;
    cfg.max_users = a.limit;
    let op_password = match &a.op_password_file {
        Some(path) => Some(read_secret_file(path)?),
        None => a.op_password.clone().or_else(|| {
            std::env::var("WPNP_CHAT_OP_PASSWORD")
                .ok()
                .filter(|p| !p.is_empty())
        }),
    };
    if let Some(password) = &op_password {
        cfg.accounts.push(ChatAccount::new(
            raw("op")?,
            raw(password)?,
            OP_ACCOUNT_LEVEL,
        ));
    }
    let (host, mut events) = Host::new(cfg).context("cannot create the channel")?;
    let channel = host.channel_name();
    println!("channel: {channel}");
    println!(
        "{} hosting on {}:{port}; share the channel name above",
        ts(),
        a.bind
    );
    if a.advertise.is_none() && a.bind.is_unspecified() {
        eprintln!(
            "the channel name carries {ip}; pass --advertise with your public address for users elsewhere"
        );
    }
    let mut serving = tokio::spawn({
        let host = host.clone();
        async move { host.run(listener).await }
    });
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    let outcome = loop {
        tokio::select! {
            () = &mut ctrl_c => break Ok(()),
            done = &mut serving => {
                break match done {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) => Err(anyhow!(e).context("the listener failed")),
                    Err(e) => Err(anyhow!(e).context("the listener task failed")),
                };
            }
            ev = events.recv() => match ev {
                Some(ev) => print_host_event(&ev),
                None => break Ok(()),
            },
        }
    };
    host.close_all();
    outcome
}

/// Log-in commands carry passwords; only the command word is shown.
fn redact(line: &str) -> String {
    let word = line.split_whitespace().next().unwrap_or_default();
    if matches!(word.to_ascii_lowercase().as_str(), "/login" | "/mklogin") {
        format!("{word} ***hidden***")
    } else {
        line.to_owned()
    }
}

pub fn print_host_event(ev: &HostEvent) {
    let t = ts();
    match ev {
        HostEvent::Joined { name, peer } => println!("{t} -- {} joined from {peer}", clean(name)),
        HostEvent::Left { name } => println!("{t} -- {} left", clean(name)),
        HostEvent::Rejected { peer, reason } => {
            let why = match reason {
                RejectReason::WrongChannel => "wrong channel name",
                RejectReason::Banned => "banned",
                RejectReason::BadName => "bad user name",
                RejectReason::NameInUse => "name in use",
                RejectReason::RedirectNotAllowed => "redirect not allowed",
                RejectReason::Full => "channel full",
                RejectReason::Malformed => "malformed login",
                RejectReason::Redirected => "redirected elsewhere",
                RejectReason::TooManyFromAddress => "too many connections from this address",
                _ => "refused",
            };
            println!("{t} -- refused {peer}: {why}");
        }
        HostEvent::Chat { name, text } => println!("{t} <{}> {}", clean(name), clean(text)),
        HostEvent::Action { name, text } => println!("{t} * {} {}", clean(name), clean(text)),
        HostEvent::Command { name, line } => {
            println!("{t} -- {} ran {}", clean(name), redact(&clean(line)));
        }
        HostEvent::TopicChanged { topic, by } => match by {
            Some(by) => println!("{t} -- {} set the topic: {}", clean(by), clean(topic)),
            None => println!("{t} -- topic: {}", clean(topic)),
        },
        HostEvent::Kicked { name, by } => match by {
            Some(by) => println!("{t} -- {} kicked {}", clean(by), clean(name)),
            None => println!("{t} -- {} was kicked", clean(name)),
        },
        HostEvent::Banned { ip } => println!("{t} -- banned {ip}"),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_channel_per_host_address() {
        let key = |s: &str| channel_key(&raw(s).unwrap());
        assert_eq!(key("Old Name_0E112736DEAD"), key("New Name_0E112736DEAD"));
        assert_ne!(key("Room_0E112736DEAD"), key("Room_0E112736DEAE"));
        assert_eq!(key("no suffix"), key("no suffix"));
        assert_ne!(key("no suffix"), key("other"));
    }

    #[test]
    fn passwords_are_not_echoed() {
        assert_eq!(redact("/login op hunter2"), "/login ***hidden***");
        assert_eq!(redact("/MKLOGIN a b 5"), "/MKLOGIN ***hidden***");
        assert_eq!(redact("/kick bob"), "/kick bob");
    }
}
