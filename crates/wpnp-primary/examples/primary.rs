//! Runs a primary node until Ctrl-C. Binds loopback ports chosen by the OS by default:
//! `cargo run -p wpnp-primary --example primary -- [name] [tcp-addr] [udp-addr]`.
//! Pass `0.0.0.0:6699 0.0.0.0:6257` to accept connections from other machines.

use std::net::SocketAddrV4;

use wpnp_primary::{NodeConfig, PrimaryNode};
use wpnp_proto::types::RawString;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let name = args.next().unwrap_or_else(|| "example".to_owned());
    let mut cfg = NodeConfig::new(RawString::new(name)?);
    cfg.tcp_bind = args.next().map_or_else(
        || Ok(SocketAddrV4::new([127, 0, 0, 1].into(), 0)),
        |a| a.parse(),
    )?;
    cfg.udp_bind = args.next().map_or_else(
        || Ok(SocketAddrV4::new([127, 0, 0, 1].into(), 0)),
        |a| a.parse(),
    )?;
    // Loopback addresses are not adopted as the node's public address unless allowed.
    cfg.allow_private_own_ip = true;

    let node = PrimaryNode::builder(cfg).bind().await?;
    let handle = node.spawn();
    println!("tcp {} udp {}", handle.tcp_addr(), handle.udp_addr());
    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
