//! Logs in to a primary and runs one search.
//! `cargo run -p wpnp-net --example secondary_search -- <primary-ip:port> [query]`
//! Without arguments it only prints the usage, so it never touches the network by accident.

use std::net::SocketAddrV4;

use futures_util::StreamExt;
use wpnp_net::secondary::{SearchOptions, Secondary, SecondaryConfig};
use wpnp_proto::types::RawString;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let Some(addr) = args.next() else {
        eprintln!("usage: secondary_search <primary-ip:port> [query]");
        return Ok(());
    };
    let addr: SocketAddrV4 = addr.parse()?;
    let query = args.next().unwrap_or_else(|| "music".to_owned());

    let cfg = SecondaryConfig::new(RawString::new("wpnpexample")?);
    let (sec, _events) = Secondary::connect_addr(addr, cfg).await?;
    println!("logged in as {}", sec.info().user_name);

    let mut results = sec.search(query, SearchOptions::default())?;
    while let Some(r) = results.next().await {
        println!("{} ({} bytes) from {}", r.file.path, r.file.size, r.user);
    }
    Ok(())
}
