//! Finding nodes and logging in, shared by the subcommands that act as a secondary.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use anyhow::{Context, Result, anyhow, bail};
use tokio::net::lookup_host;
use wpnp_net::cache::{CACHE_PORTS, CacheClient, rank_nodes};
use wpnp_net::secondary::{Events, Secondary, SecondaryConfig, UserRef};
use wpnp_proto::cache::NodeRecord;
use wpnp_proto::types::{PeerId, UserName};

use crate::settings::Settings;
use crate::util::{raw, split_host_port};

/// A secondary configuration from the settings. `port` is the TCP port we accept transfers on
/// (0 = firewalled).
pub fn secondary_config(s: &Settings, port: u16) -> Result<SecondaryConfig> {
    let mut cfg = SecondaryConfig::new(raw(&s.name)?);
    cfg.line_type = s.line_type;
    cfg.port = port;
    Ok(cfg)
}

/// Resolve `HOST[:PORT]` to an IPv4 socket address.
pub async fn resolve_v4(spec: &str, default_port: u16) -> Result<SocketAddrV4> {
    let (host, port) = split_host_port(spec, default_port)?;
    let found = lookup_host((host.as_str(), port))
        .await
        .with_context(|| format!("cannot resolve `{host}`"))?;
    found
        .into_iter()
        .find_map(|a| match a {
            SocketAddr::V4(v4) => Some(v4),
            SocketAddr::V6(_) => None,
        })
        .ok_or_else(|| anyhow!("`{host}` has no IPv4 address"))
}

/// The node record for `--primary`.
pub async fn primary_record(s: &Settings, spec: &str) -> Result<NodeRecord> {
    let addr = resolve_v4(spec, Settings::DEFAULT_PORT).await?;
    Ok(NodeRecord {
        ip: *addr.ip(),
        udp_port: s.primary_udp,
        tcp_port: addr.port(),
        c1: 0,
        c2: 0,
        age_s: 0,
    })
}

/// Ask the caches (`--cache` ones, or the community ones) for nodes, best first.
pub async fn find_nodes(caches: &[String]) -> Result<Vec<NodeRecord>> {
    if caches.is_empty() {
        return CacheClient::community()
            .fetch_nodes()
            .await
            .context("the community caches gave no usable node");
    }
    let mut all = Vec::new();
    let mut last_err = None;
    for spec in caches {
        let (host, port) = split_host_port(spec, 0)?;
        let ports = if port == 0 {
            CACHE_PORTS.to_vec()
        } else {
            vec![port]
        };
        match CacheClient::with_hosts(vec![host], ports)
            .fetch_nodes()
            .await
        {
            Ok(nodes) => all.extend(nodes),
            Err(e) => {
                tracing::warn!(cache = %spec, error = %e, "cache gave no nodes");
                last_err = Some(e);
            }
        }
    }
    if all.is_empty() {
        let e = last_err.map_or_else(|| anyhow!("no cache given"), anyhow::Error::new);
        return Err(e.context("none of the caches gave a usable node"));
    }
    Ok(rank_nodes(all))
}

/// Log in as a secondary: to `--primary` when given, else to the first node of the caches that
/// accepts.
pub async fn connect(s: &Settings, cfg: &SecondaryConfig) -> Result<(Secondary, Events)> {
    let nodes = match &s.primary {
        Some(spec) => vec![primary_record(s, spec).await?],
        None => find_nodes(&s.caches).await?,
    };
    let (sec, events) = Secondary::connect_nodes(nodes, cfg)
        .await
        .context("cannot log in to a primary")?;
    let info = sec.info();
    tracing::info!(
        primary = ?info.primary_addr,
        user = %info.user_name,
        "logged in"
    );
    Ok((sec, events))
}

/// Parse `NAME`, `NAME@IP` or `NAME@IP:UDP`. A bare name lives on the primary we are logged in to.
pub fn parse_user(spec: &str, session: &Secondary) -> Result<UserRef> {
    let (name, peer) = match spec.rsplit_once('@') {
        Some((name, addr)) => {
            let (ip, udp) = match addr.rsplit_once(':') {
                Some((ip, udp)) => (
                    ip,
                    udp.parse::<u16>()
                        .map_err(|_| anyhow!("`{udp}` is not a UDP port"))?,
                ),
                None => (addr, Settings::DEFAULT_UDP_PORT),
            };
            let ip: Ipv4Addr = ip
                .parse()
                .map_err(|_| anyhow!("`{ip}` is not an IPv4 address"))?;
            (name, PeerId::new(ip, udp))
        }
        None => (
            spec,
            session.info().primary_peer.clone().ok_or_else(|| {
                anyhow!("`{spec}`: the user's primary is unknown; write NAME@IP[:UDP]")
            })?,
        ),
    };
    if name.is_empty() {
        bail!("empty user name in `{spec}`");
    }
    Ok(UserRef::new(peer, UserName(raw(name)?)))
}

/// `NAME@IP:UDP`, the form [`parse_user`] reads back.
pub fn user_label(user: &UserName, ip: Ipv4Addr, udp: u16) -> String {
    format!("{}@{ip}:{udp}", crate::util::clean(user))
}
