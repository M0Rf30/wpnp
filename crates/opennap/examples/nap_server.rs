//! Run an OpenNap server on 127.0.0.1:8888 with its accounts in memory until Ctrl-C.
//!
//! `cargo run -p opennap --example nap_server`

use opennap::server::{MemoryStore, Server, ServerConfig};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut cfg = ServerConfig::default();
    cfg.name = "example.nap".into();
    cfg.bind = "127.0.0.1:8888".parse().expect("an IPv4 address");
    let server = Server::start(cfg, MemoryStore::new(1000)).await?;
    println!("listening on {}", server.local_addr());
    tokio::signal::ctrl_c().await?;
    server.shutdown().await;
    Ok(())
}
