//! `wpnp whois`.

use anyhow::{Context, Result};

use crate::cli::WhoisArgs;
use crate::net;
use crate::settings::Settings;
use crate::util::{clean, uptime};

pub async fn run(s: &Settings, a: WhoisArgs) -> Result<()> {
    let cfg = net::secondary_config(s, 0)?;
    let (sec, _events) = net::connect(s, &cfg).await?;
    let user = net::parse_user(&a.user, &sec)?;
    let reply = sec
        .whois(&user)
        .await
        .with_context(|| format!("whois {} failed", a.user))?;
    let peer = reply
        .peer
        .addr()
        .map_or_else(|| clean(&reply.peer), |(ip, udp)| format!("{ip}:{udp}"));
    println!("user:   {}", clean(&reply.user));
    println!("peer:   {peer}");
    println!("line:   {}", reply.line_type);
    println!("online: {}", uptime(reply.online_secs));
    println!("files:  {}", reply.file_count);
    println!("queue:  {}", clean(&reply.queue_status));
    sec.shutdown().await;
    Ok(())
}
