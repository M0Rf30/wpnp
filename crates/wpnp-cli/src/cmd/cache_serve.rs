//! `wpnp cache-serve`.

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::net::TcpListener;
use wpnp_net::cache::CacheServer;
use wpnp_proto::cache::NodeRecord;

use crate::cli::CacheServeArgs;
use crate::net;
use crate::settings::Settings;
use crate::util::{shutdown_signal, ts};

const DEFAULT_CACHE_PORT: u16 = 7950;

/// Parse a node file: `IP[:TCP[:UDP]]` per line; ports default to 6699 and 6257.
fn parse_nodes(text: &str) -> Result<Vec<NodeRecord>> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let bad = |what: &str| anyhow::anyhow!("line {}: {what} in `{line}`", n + 1);
        let mut parts = line.split(':');
        let ip: Ipv4Addr = parts
            .next()
            .unwrap_or_default()
            .parse()
            .map_err(|_| bad("not an IPv4 address"))?;
        let tcp_port = match parts.next() {
            Some(p) => p.parse().map_err(|_| bad("bad TCP port"))?,
            None => Settings::DEFAULT_PORT,
        };
        let udp_port = match parts.next() {
            Some(p) => p.parse().map_err(|_| bad("bad UDP port"))?,
            None => Settings::DEFAULT_UDP_PORT,
        };
        if parts.next().is_some() {
            return Err(bad("too many fields"));
        }
        let rec = NodeRecord {
            ip,
            udp_port,
            tcp_port,
            c1: NodeRecord::COUNTER_MAX,
            c2: NodeRecord::COUNTER_MAX,
            age_s: 0,
        };
        if !rec.is_usable() {
            return Err(bad("unusable node (zero address or port)"));
        }
        out.push(rec);
    }
    Ok(out)
}

fn load_file(path: &Path) -> Result<Vec<NodeRecord>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    parse_nodes(&text).with_context(|| format!("bad node file {}", path.display()))
}

/// The configured nodes first, then the fetched ones that are not among them.
fn merge(fixed: &[NodeRecord], fetched: Vec<NodeRecord>) -> Vec<NodeRecord> {
    let mut all = fixed.to_vec();
    for n in fetched {
        if !all
            .iter()
            .any(|f| (f.ip, f.tcp_port, f.udp_port) == (n.ip, n.tcp_port, n.udp_port))
        {
            all.push(n);
        }
    }
    all
}

async fn refresh_loop(
    pool: Arc<Mutex<Vec<NodeRecord>>>,
    fixed: Vec<NodeRecord>,
    caches: Vec<String>,
    every: Duration,
) {
    let mut interval = tokio::time::interval(every);
    interval.tick().await;
    loop {
        interval.tick().await;
        match net::find_nodes(&caches).await {
            Ok(nodes) => {
                tracing::info!(nodes = nodes.len(), "refreshed the node pool");
                *pool.lock().unwrap_or_else(PoisonError::into_inner) = merge(&fixed, nodes);
            }
            Err(e) => tracing::warn!(error = %e, "cache refresh failed"),
        }
    }
}

pub async fn run(s: &Settings, a: CacheServeArgs) -> Result<()> {
    let fixed = match &a.nodes {
        Some(path) => load_file(path)?,
        None => Vec::new(),
    };
    let pool = Arc::new(Mutex::new(fixed.clone()));
    if a.from_caches {
        let fetched = net::find_nodes(&s.caches).await?;
        *pool.lock().unwrap_or_else(PoisonError::into_inner) = merge(&fixed, fetched);
        tokio::spawn(refresh_loop(
            Arc::clone(&pool),
            fixed,
            s.caches.clone(),
            a.refresh.max(Duration::from_secs(1)),
        ));
    }
    let count = pool.lock().unwrap_or_else(PoisonError::into_inner).len();
    if count == 0 {
        bail!("no nodes to serve");
    }
    let port = s.port_or(DEFAULT_CACHE_PORT);
    let listener = TcpListener::bind((a.bind, port))
        .await
        .with_context(|| format!("cannot listen on {}:{port}", a.bind))?;
    let local = listener.local_addr()?;
    let source = Arc::clone(&pool);
    let server = CacheServer::new(move || {
        source
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    })
    .records(a.records)
    .udp_ports(if a.no_udp {
        Vec::new()
    } else {
        a.udp_ports.clone()
    });
    println!("{} cache serving {count} node(s) on {local}", ts());
    if a.no_udp {
        println!("{} UDP seed exchange off", ts());
    } else {
        let ports: Vec<_> = a.udp_ports.iter().map(u16::to_string).collect();
        println!("{} seed exchange on UDP {}", ts(), ports.join(","));
    }
    tokio::select! {
        r = server.run(listener) => r.context("the cache server failed")?,
        () = shutdown_signal() => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_keeps_the_configured_nodes() {
        let fixed = parse_nodes("10.0.0.1\n10.0.0.2:7000:7001").unwrap();
        let fetched = parse_nodes("10.0.0.2:7000:7001\n10.0.0.3").unwrap();
        let all = merge(&fixed, fetched);
        let ips: Vec<_> = all.iter().map(|n| n.ip.to_string()).collect();
        assert_eq!(ips, ["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
        assert_eq!(merge(&fixed, Vec::new()).len(), 2);
    }

    #[test]
    fn node_files() {
        let nodes = parse_nodes("# comment\n10.0.0.1\n10.0.0.2:7000:7001  # inline\n\n").unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!((nodes[0].tcp_port, nodes[0].udp_port), (6699, 6257));
        assert_eq!((nodes[1].tcp_port, nodes[1].udp_port), (7000, 7001));
        assert!(parse_nodes("not-an-ip").is_err());
        assert!(parse_nodes("1.2.3.4:x").is_err());
        assert!(parse_nodes("0.0.0.0:1").is_err());
        assert!(parse_nodes("1.2.3.4:1:2:3").is_err());
    }
}
