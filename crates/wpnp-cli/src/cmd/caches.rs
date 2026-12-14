//! `wpnp caches`.

use std::net::{SocketAddr, SocketAddrV4};

use anyhow::{Context, Result, bail};
use serde_json::json;
use tokio::net::lookup_host;
use wpnp_net::cache::{BLOCKLIST_PORT, CACHE_TIMEOUT, PRIMARY_CACHE_HOST, query_blocklist};
use wpnp_proto::cache::Blocklist;

use crate::cli::CachesArgs;
use crate::net;
use crate::settings::Settings;
use crate::util::{clean, split_host_port};

pub async fn run(s: &Settings, a: CachesArgs) -> Result<()> {
    let nodes = net::find_nodes(&s.caches).await?;
    if a.json {
        for n in &nodes {
            println!(
                "{}",
                json!({
                    "ip": n.ip.to_string(),
                    "tcp_port": n.tcp_port,
                    "udp_port": n.udp_port,
                    "spare_primary": n.spare_primary,
                    "spare_secondary": n.spare_secondary,
                    "age_s": n.age_s,
                })
            );
        }
    } else {
        println!(
            "{:<22} {:>5} {:>3} {:>3} {:>6}",
            "ADDRESS", "UDP", "PRI", "SEC", "AGE"
        );
        for n in &nodes {
            println!(
                "{:<22} {:>5} {:>3} {:>3} {:>5}s",
                format!("{}:{}", n.ip, n.tcp_port),
                n.udp_port,
                n.spare_primary,
                n.spare_secondary,
                n.age_s
            );
        }
    }
    if a.blocklist {
        let list = fetch_blocklist(s).await?;
        if !a.json {
            println!("\nblocklist: {} range(s)", list.len());
        }
        for r in list.ranges() {
            if a.json {
                println!(
                    "{}",
                    json!({
                        "label": clean(&r.label),
                        "first": r.first.to_string(),
                        "last": r.last.to_string(),
                    })
                );
            } else {
                println!("{}-{}  {}", r.first, r.last, clean(&r.label));
            }
        }
    }
    Ok(())
}

async fn fetch_blocklist(s: &Settings) -> Result<Blocklist> {
    let host = match s.caches.first() {
        Some(spec) => split_host_port(spec, 0)?.0,
        None => PRIMARY_CACHE_HOST.to_owned(),
    };
    let addrs: Vec<SocketAddrV4> = lookup_host((host.as_str(), BLOCKLIST_PORT))
        .await
        .with_context(|| format!("cannot resolve `{host}`"))?
        .filter_map(|a| match a {
            SocketAddr::V4(a) => Some(a),
            SocketAddr::V6(_) => None,
        })
        .collect();
    let mut failure = None;
    for addr in addrs {
        match query_blocklist(addr, CACHE_TIMEOUT).await {
            Ok(list) => return Ok(list),
            Err(e) => {
                tracing::warn!(%addr, error = %e, "blocklist download failed");
                failure = Some(e);
            }
        }
    }
    match failure {
        Some(e) => Err(e).with_context(|| format!("cannot download the blocklist from {host}")),
        None => bail!("`{host}` has no IPv4 address"),
    }
}
