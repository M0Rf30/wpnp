//! Log in at an OpenNap server, search once and print what comes back.
//!
//! `cargo run -p opennap --example nap_client -- 127.0.0.1:8888 alice secret "some words"`

use std::net::SocketAddrV4;

use futures_util::StreamExt;
use opennap::client::{NapClient, NapClientConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let addr: SocketAddrV4 = args
        .next()
        .unwrap_or_else(|| "127.0.0.1:8888".into())
        .parse()?;
    let nick = args.next().unwrap_or_else(|| "alice".into());
    let password = args.next().unwrap_or_else(|| "secret".into());
    let words = args.next().unwrap_or_else(|| "music".into());

    let cfg = NapClientConfig::new(nick.as_str()).password(password.as_str());
    let (client, _events) = NapClient::connect_addr(addr, cfg).await?;
    println!("logged in as {}", client.info().nick);

    let mut results = client.search_words(&words)?;
    while let Some(hit) = results.next().await {
        println!("{hit:?}");
    }
    client.shutdown().await;
    Ok(())
}
