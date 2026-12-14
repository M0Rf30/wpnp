//! A channel host and a client in one process, over loopback.
//!
//! `cargo run -p wpnp-chat --example chat_host`

use std::time::Duration;

use tokio::net::TcpListener;
use wpnp_chat::{ChatClient, ChatClientConfig, ChatEvent, Host, HostConfig, HostEvent};
use wpnp_proto::types::{RawString, UserName};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The host: a channel called "Lobby" on a free loopback port. The default level of a joiner
    // is a plain user's; nobody is the owner because of where the connection comes from.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let mut cfg = HostConfig::local(RawString::try_from("Lobby")?, port);
    cfg.topic = RawString::try_from("a loopback demo")?;
    let (host, mut host_events) = Host::new(cfg)?;
    let serving = host.clone();
    tokio::spawn(async move { serving.run(listener).await });
    let channel = host.channel_name();
    println!("hosting {channel}");

    // The client joins by channel name and prints what the channel shows it.
    let me = UserName(RawString::try_from("alice123_10001")?);
    let (client, mut events) =
        ChatClient::connect(channel.to_raw().as_bytes(), ChatClientConfig::new(me)).await?;
    client.send_chat("hello from the client")?;
    host.say(b"welcome to the channel");

    let mut seen_chat = false;
    let mut seen_system = false;
    while !(seen_chat && seen_system) {
        let Ok(Some(event)) = tokio::time::timeout(Duration::from_secs(5), events.recv()).await
        else {
            break;
        };
        match &event {
            ChatEvent::Topic(topic) => println!("topic: {topic}"),
            ChatEvent::Chat { sender, text, .. } => {
                println!("<{sender}> {text}");
                seen_chat = true;
            }
            ChatEvent::System(text) => {
                println!("-- {text}");
                seen_system = true;
            }
            // A slow consumer would be told here that events were dropped.
            ChatEvent::Lagged { missed } => println!("missed {missed} events"),
            _ => {}
        }
    }

    // The host program sees the same channel from its side.
    while let Some(event) = host_events.try_recv() {
        if let HostEvent::Joined { name, peer } = event {
            println!("host: {name} joined from {peer}");
        }
    }

    client.shutdown().await;
    Ok(())
}
