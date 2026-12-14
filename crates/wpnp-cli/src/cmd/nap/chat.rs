//! `wpnp nap chat`.

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use opennap::Error as NapError;
use opennap::client::{ChannelEvent, ChannelJoin, NapClient, NapEvent, NapWhoisReply};
use opennap::proto::{ChannelMember, NapText};
use serde_json::json;
use tokio::time::{Instant, timeout_at};

use super::{Conn, Login, lost_reason, open};
use crate::cli::{NapChatCmd, NapChatJoinArgs, NapChatListArgs};
use crate::retry::{Retry, reconnect};
use crate::settings::Settings;
use crate::util::{clean, shutdown_signal, spawn_stdin, ts, wire_text};

/// Logins that fail in a row (before the join) after which a rejoin stops.
const MAX_REFUSALS: u32 = 5;

pub async fn run(s: &Settings, l: &Login, c: &NapChatCmd) -> Result<()> {
    match c {
        NapChatCmd::List(a) => list(l, a).await,
        NapChatCmd::Join(a) => join(s, l, a).await,
    }
}

async fn list(l: &Login, a: &NapChatListArgs) -> Result<()> {
    let conn = open(l).await?;
    let mut channels = conn
        .client
        .list_channels()
        .await
        .context("cannot list the channels")?;
    channels.sort_by(|x, y| {
        y.users
            .cmp(&x.users)
            .then_with(|| x.channel.cmp(&y.channel))
    });
    if !a.json {
        println!("{:<32} {:>5} TOPIC", "CHANNEL", "USERS");
    }
    for c in &channels {
        if a.json {
            println!(
                "{}",
                json!({"channel": clean(&c.channel), "users": c.users, "topic": clean(&c.topic)})
            );
        } else {
            println!(
                "{:<32} {:>5} {}",
                clean(&c.channel),
                c.users,
                clean(&c.topic)
            );
        }
    }
    conn.client.shutdown().await;
    Ok(())
}

fn print_joined(nick: &NapText, j: &ChannelJoin) {
    let names: Vec<String> = j.members.iter().map(|m| clean(&m.nick)).collect();
    println!(
        "{} joined {} as {} ({} here: {})",
        ts(),
        clean(&j.channel),
        clean(nick),
        names.len(),
        names.join(" ")
    );
}

fn print_channel_event(ev: &ChannelEvent) {
    let t = ts();
    match ev {
        ChannelEvent::UserJoined(m) => println!("{t} -- {} joined", clean(&m.nick)),
        ChannelEvent::UserLeft(m) => println!("{t} -- {} left", clean(&m.nick)),
        ChannelEvent::Topic { topic, .. } => println!("{t} -- topic: {}", clean(topic)),
        ChannelEvent::Message { nick, text, .. } => {
            println!("{t} <{}> {}", clean(nick), clean(text));
        }
        ChannelEvent::Emote { nick, text, .. } => println!("{t} * {} {}", clean(nick), clean(text)),
        _ => {}
    }
}

const HELP: &str = "/me TEXT  action | /topic TEXT  set the topic | /users  list the members\n\
/msg NICK TEXT  private message | /whois NICK | /quit  leave\n\
anything else is said in the channel";

/// A typed line. `Quit` ends the session.
#[derive(PartialEq, Eq)]
enum Flow {
    Continue,
    Quit,
}

async fn handle_line(client: &NapClient, channel: &NapText, line: &str) -> Flow {
    let line = line.trim();
    if line.is_empty() {
        return Flow::Continue;
    }
    let (cmd, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    let rest = rest.trim();
    let sent = match cmd {
        "/quit" | "/exit" => return Flow::Quit,
        "/help" => {
            println!("{HELP}");
            Ok(())
        }
        "/users" => {
            match client.channel_users(channel.clone()).await {
                Ok(users) => {
                    println!("{} {} user(s):", ts(), users.len());
                    for ChannelMember {
                        nick,
                        shared,
                        speed,
                        ..
                    } in users
                    {
                        println!("  {} ({shared} file(s), {speed})", clean(&nick));
                    }
                }
                Err(e) => eprintln!("{} /users: {e}", ts()),
            }
            Ok(())
        }
        "/me" if !rest.is_empty() => client.emote(channel.clone(), NapText::from(wire_text(rest))),
        "/topic" if !rest.is_empty() => {
            client.set_topic(channel.clone(), NapText::from(wire_text(rest)))
        }
        "/msg" => {
            if let Some((nick, text)) = rest.split_once(char::is_whitespace) {
                client.send_pm(
                    NapText::from(wire_text(nick)),
                    NapText::from(wire_text(text.trim())),
                )
            } else {
                eprintln!("usage: /msg NICK TEXT");
                Ok(())
            }
        }
        "/whois" if !rest.is_empty() => {
            match client.whois(NapText::from(wire_text(rest))).await {
                Ok(NapWhoisReply::Online(w)) => println!(
                    "{} {} is online: {}, {} file(s), in {}",
                    ts(),
                    clean(&w.nick),
                    w.level,
                    w.shared,
                    w.channels.iter().map(clean).collect::<Vec<_>>().join(" ")
                ),
                Ok(NapWhoisReply::Offline { nick, .. }) => {
                    println!("{} {} is offline", ts(), clean(&nick));
                }
                Ok(_) => println!("{} /whois: unknown reply", ts()),
                Err(e) => eprintln!("{} /whois: {e}", ts()),
            }
            Ok(())
        }
        c if c.starts_with('/') && !c.starts_with("//") => {
            eprintln!("unknown command {c} (try /help)");
            Ok(())
        }
        _ => client.say(channel.clone(), NapText::from(wire_text(line))),
    };
    if let Err(e) = sent {
        eprintln!("{} not sent: {e}", ts());
    }
    Flow::Continue
}

/// Log in and join `channel`; a refusal of the join is final.
async fn login_and_join(l: &Login, channel: &NapText) -> Result<(Conn, ChannelJoin)> {
    let conn = open(l).await?;
    let joined = conn
        .client
        .join(channel.clone())
        .await
        .with_context(|| format!("cannot join {}", clean(channel)))?;
    Ok((conn, joined))
}

/// Whether a failed rejoin attempt should end the retries: a refused join (banned, full,
/// invalid) will not change by itself, and neither will a login the server keeps refusing.
fn hopeless(e: &anyhow::Error, refusals: &mut u32) -> bool {
    match e.chain().find_map(|c| c.downcast_ref::<NapError>()) {
        Some(NapError::Refused(_)) => true,
        Some(NapError::LoginRefused(_)) => {
            *refusals += 1;
            *refusals >= MAX_REFUSALS
        }
        _ => false,
    }
}

async fn drain(conn: &mut Conn, wait: Duration) {
    let deadline = Instant::now() + wait;
    while let Ok(Some(ev)) = timeout_at(deadline, conn.events.recv()).await {
        if let NapEvent::Channel(c) = &ev {
            print_channel_event(c);
        }
    }
}

async fn join(settings: &Settings, login: &Login, args: &NapChatJoinArgs) -> Result<()> {
    let wanted = NapText::from(wire_text(&args.channel));
    let (mut conn, joined) = login_and_join(login, &wanted).await?;
    let mut channel = joined.channel.clone();
    print_joined(&conn.client.info().nick, &joined);

    let mut lines = spawn_stdin();
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    let outcome: Result<()> = loop {
        tokio::select! {
            () = &mut ctrl_c => break Ok(()),
            ev = conn.events.recv() => {
                let reason = match ev {
                    Some(NapEvent::Channel(chan)) => {
                        let nick = conn.client.info().nick;
                        match &chan {
                            ChannelEvent::UserLeft(m) if m.nick.as_bytes().eq_ignore_ascii_case(nick.as_bytes()) => {
                                break Err(anyhow!("removed from {}", clean(&channel)));
                            }
                            ChannelEvent::Parted(_) => {
                                break Err(anyhow!("removed from {}", clean(&channel)));
                            }
                            _ => print_channel_event(&chan),
                        }
                        continue;
                    }
                    Some(NapEvent::PrivateMessage { from, text }) => {
                        println!("{} [{}] {}", ts(), clean(&from), clean(&text));
                        continue;
                    }
                    Some(NapEvent::Notice(t)) => {
                        println!("{} -- server: {}", ts(), clean(&t));
                        continue;
                    }
                    Some(NapEvent::Disconnected(d)) => lost_reason(&d),
                    None => "the session ended".to_owned(),
                    Some(_) => continue,
                };
                conn.client.shutdown().await;
                println!("{} -- connection lost ({reason})", ts());
                let mut refusals = 0u32;
                let again = reconnect(
                    settings,
                    &mut ctrl_c,
                    || login_and_join(login, &wanted),
                    |e| hopeless(e, &mut refusals),
                )
                .await;
                match again {
                    Retry::Connected((new, joined)) => {
                        conn = new;
                        channel = joined.channel.clone();
                        println!("{} -- rejoined {}", ts(), clean(&channel));
                    }
                    Retry::Interrupted => break Ok(()),
                    Retry::GaveUp(e) => break Err(e.context("cannot rejoin")),
                }
            }
            line = lines.recv() => match line {
                None => {
                    // Scripted input ended: let the last answers arrive, then leave.
                    drain(&mut conn, Duration::from_millis(500)).await;
                    break Ok(());
                }
                Some(line) => {
                    if handle_line(&conn.client, &channel, &line).await == Flow::Quit {
                        break Ok(());
                    }
                }
            },
        }
    };
    if outcome.is_ok() {
        // A courtesy; the session ends right after.
        let _ = conn.client.part(channel);
    }
    conn.client.shutdown().await;
    outcome
}
