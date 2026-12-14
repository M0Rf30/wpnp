//! `wpnp primary`.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::{MissedTickBehavior, interval};
use wpnp_net::cache::{CACHE_PORTS, CacheClient};
use wpnp_net::listener::Incoming;
use wpnp_primary::{NodeConfig, NodeEvent, NodeHandle, PrimaryNode, SlotLimits};

use crate::cli::PrimaryArgs;
use crate::cmd::chat::print_host_event;
use crate::net;
use crate::settings::Settings;
use crate::util::{clean, local_ipv4, raw, shutdown_signal, split_host_port, ts};
use wpnp_chat::{Host, HostConfig};

/// The peer-cache client the node asks while it knows no peers.
fn cache_client(caches: &[String]) -> Result<CacheClient> {
    if caches.is_empty() {
        return Ok(CacheClient::community());
    }
    let mut hosts = Vec::new();
    let mut ports = Vec::new();
    for spec in caches {
        let (host, port) = split_host_port(spec, 0)?;
        hosts.push(host);
        if port != 0 && !ports.contains(&port) {
            ports.push(port);
        }
    }
    if ports.is_empty() {
        ports = CACHE_PORTS.to_vec();
    }
    Ok(CacheClient::with_hosts(hosts, ports))
}

fn node_config(s: &Settings, a: &PrimaryArgs, tcp_port: u16) -> NodeConfig {
    let mut cfg = NodeConfig::new(s.name.clone());
    cfg.line_type = s.line_type;
    cfg.tcp_bind = SocketAddrV4::new(a.bind, tcp_port);
    cfg.udp_bind = SocketAddrV4::new(a.bind, s.udp_port_or_default());
    cfg.advertised_ip = a.advertise;
    // Someone who binds a private address on purpose wants a private mesh.
    let private = |ip: Ipv4Addr| ip.is_loopback() || ip.is_private() || ip.is_link_local();
    cfg.allow_private_own_ip = private(a.bind) || a.advertise.is_some_and(private);
    cfg.bandwidth = a.bandwidth;
    if let Some(max) = a.max_secondaries {
        let base = cfg.slot_limits();
        cfg.limits = Some(SlotLimits {
            sec_adv: base.sec_adv.min(max),
            sec_max: max,
            ..base
        });
    }
    cfg
}

pub async fn run(s: &Settings, a: PrimaryArgs) -> Result<()> {
    let mut tcp_port = s.port_or(Settings::DEFAULT_PORT);
    if tcp_port == 0 && a.host_room.is_some() {
        // The room's name carries the port, so it has to be known before the node binds.
        tcp_port = std::net::TcpListener::bind((a.bind, 0))
            .and_then(|l| l.local_addr())
            .context("cannot pick a free TCP port")?
            .port();
    }
    let mut cfg = node_config(s, &a, tcp_port);
    if let Some(spec) = &s.primary {
        cfg.peers.push(net::primary_record(s, spec).await?);
    }
    if !a.no_caches && (s.primary.is_none() || !s.caches.is_empty()) {
        cfg.cache = Some(Arc::new(cache_client(&s.caches)?));
    }
    let mut builder = PrimaryNode::builder(cfg);

    let mut room = None;
    if let Some(name) = &a.host_room {
        let ip = a
            .advertise
            .or_else(|| (!a.bind.is_unspecified()).then_some(a.bind))
            .or_else(local_ipv4)
            .unwrap_or(Ipv4Addr::LOCALHOST);
        let mut hc = HostConfig::new(raw(name)?, SocketAddrV4::new(ip, tcp_port));
        if let Some(topic) = &a.topic {
            hc.topic = raw(topic)?;
        }
        let (host, events) = Host::new(hc).context("cannot create the room")?;
        let for_handler = host.clone();
        builder = builder
            .channel_announcer(Arc::new(host.clone()))
            .connection_handler(move |incoming: Incoming<tokio::net::TcpStream>, peer| {
                if let Incoming::KeyBlock {
                    stream,
                    block,
                    id: 0x57,
                    ..
                } = incoming
                    && for_handler.wants_connection()
                {
                    let host = for_handler.clone();
                    tokio::spawn(async move {
                        if let Err(e) = host.serve_block(stream, block, peer).await {
                            tracing::debug!(%peer, error = %e, "chat session ended");
                        }
                    });
                }
            });
        room = Some((host, events));
    }

    let node = builder
        .bind()
        .await
        .context("cannot start the primary node")?;
    let handle = node.spawn();
    println!(
        "primary listening: tcp {} udp {}",
        handle.tcp_addr(),
        handle.udp_addr()
    );
    if let Some((host, events)) = room {
        println!("channel: {}", host.channel_name());
        tokio::spawn(async move {
            let mut events = events;
            while let Some(ev) = events.recv().await {
                print_host_event(&ev);
            }
        });
        if a.advertise.is_none() && a.bind.is_unspecified() {
            // The node learns its public address from the mesh; the room's name follows it.
            tokio::spawn(follow_own_ip(handle.clone(), host));
        }
    }
    supervise(&handle, a.status_interval).await;
    handle.shutdown().await;
    Ok(())
}

/// Keep the hosted room's public address in step with the address the node learns.
async fn follow_own_ip(handle: NodeHandle, host: Host) {
    let mut last = None;
    loop {
        let Some(status) = handle
            .wait_status(
                |st| st.own_ip.is_some() && st.own_ip != last,
                std::time::Duration::from_secs(3600),
            )
            .await
        else {
            if handle.status().own_ip == last {
                continue;
            }
            return;
        };
        if let Some(ip) = status.own_ip {
            host.set_public_ip(ip);
            println!(
                "{} public address {ip}; channel: {}",
                ts(),
                host.channel_name()
            );
            last = Some(ip);
        }
    }
}

/// Print events and the periodic status line until interrupted.
async fn supervise(handle: &NodeHandle, every: std::time::Duration) {
    let mut events = handle.subscribe();
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    let mut tick = interval(if every.is_zero() {
        std::time::Duration::from_secs(3600)
    } else {
        every
    });
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            () = &mut ctrl_c => return,
            _ = tick.tick(), if !every.is_zero() => println!("{}", status_line(handle)),
            ev = events.recv() => match ev {
                Ok(ev) => print_event(&ev),
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return,
            },
        }
    }
}

fn status_line(handle: &NodeHandle) -> String {
    let st = handle.status();
    let m = handle.metrics();
    format!(
        "{} status: {} link(s), {} secondar{}, {} known node(s), own address {}; searches {} flooded / {} received, {} result(s) sent, {} delivered",
        ts(),
        st.links.len(),
        st.secondaries,
        if st.secondaries == 1 { "y" } else { "ies" },
        st.known_nodes,
        st.own_ip
            .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string()),
        m.searches_flooded,
        m.searches_received,
        m.results_sent,
        m.results_delivered,
    )
}

fn print_event(ev: &NodeEvent) {
    let t = ts();
    match ev {
        NodeEvent::LinkUp { peer, outgoing } => {
            println!(
                "{t} link up with {peer} ({})",
                if *outgoing { "outgoing" } else { "incoming" }
            );
        }
        NodeEvent::LinkDown { peer } => println!("{t} link down with {peer}"),
        NodeEvent::SecondaryLogin { name, addr } => {
            println!("{t} secondary {} logged in from {addr}", clean(name));
        }
        NodeEvent::SecondaryGone { name } => println!("{t} secondary {} left", clean(name)),
        NodeEvent::PrivateMessage { from, text } => {
            println!(
                "{t} message for this node from {}: {}",
                clean(from),
                clean(wpnp_share::names::decode_cp1252(text))
            );
        }
        NodeEvent::ChannelSeen { name, from } => {
            println!("{t} channel {} announced by {from}", clean(name));
        }
        _ => {}
    }
}
