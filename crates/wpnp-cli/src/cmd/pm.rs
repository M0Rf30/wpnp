//! `wpnp pm`.

use anyhow::{Context, Result, bail};
use wpnp_net::secondary::{
    Secondary, SecondaryConfig, SecondaryDisconnect, SecondaryEvent, SecondaryEvents,
};

use crate::cli::PmArgs;
use crate::net;
use crate::retry::{Retry, reconnect};
use crate::settings::Settings;
use crate::util::{clean, shutdown_signal, ts, wire_text};

pub async fn run(s: &Settings, a: PmArgs) -> Result<()> {
    let cfg = net::secondary_config(s, 0)?;
    let (sec, events) = net::connect(s, &cfg).await?;
    if a.listen {
        return listen(s, &cfg, sec, events).await;
    }
    let (Some(user), text) = (a.user.as_deref(), a.text.join(" ")) else {
        bail!("a user and a text are required");
    };
    let to = net::parse_user(user, &sec)?;
    sec.send_pm(&to, wire_text(&text))
        .await
        .with_context(|| format!("message to {user} not delivered"))?;
    if !s.quiet {
        eprintln!("delivered");
    }
    sec.shutdown().await;
    Ok(())
}

/// Print private messages until Ctrl-C; when the session drops, log in again.
async fn listen(
    s: &Settings,
    cfg: &SecondaryConfig,
    mut sec: Secondary,
    mut events: SecondaryEvents,
) -> Result<()> {
    println!("{} listening as {}", ts(), clean(&sec.info().user_name));
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    loop {
        let reason = loop {
            tokio::select! {
                () = &mut ctrl_c => {
                    sec.shutdown().await;
                    return Ok(());
                }
                ev = events.recv() => match ev {
                    Some(SecondaryEvent::PrivateMessage(pm)) => {
                        let origin = pm
                            .from
                            .peer
                            .addr()
                            .map_or_else(String::new, |a| format!("@{a}"));
                        println!("{} <{}{origin}> {}", ts(), clean(&pm.from.user), clean(&pm.text));
                    }
                    Some(SecondaryEvent::Disconnected(SecondaryDisconnect::Shutdown)) | None => {
                        break "the session ended".to_owned();
                    }
                    Some(SecondaryEvent::Disconnected(SecondaryDisconnect::PeerClosed)) => {
                        break "the primary closed the connection".to_owned();
                    }
                    Some(SecondaryEvent::Disconnected(SecondaryDisconnect::Error(e))) => break e.to_string(),
                    Some(_) => {}
                },
            }
        };
        sec.shutdown().await;
        println!("{} lost the primary ({reason})", ts());
        match reconnect(s, &mut ctrl_c, || net::connect(s, cfg), |_| false).await {
            Retry::Connected((new_sec, new_events)) => {
                println!(
                    "{} reconnected as {}",
                    ts(),
                    clean(&new_sec.info().user_name)
                );
                (sec, events) = (new_sec, new_events);
            }
            Retry::Interrupted | Retry::GaveUp(_) => return Ok(()),
        }
    }
}
