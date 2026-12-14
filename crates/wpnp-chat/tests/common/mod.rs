//! Shared helpers: a host on a loopback listener and joined clients.
#![allow(dead_code)]

use std::time::Duration;

use tokio::net::TcpListener;
use wpnp_chat::{
    ChatClient, ChatClientConfig, ChatEvent, ChatEvents, Host, HostConfig, HostEvents,
};
use wpnp_proto::chat::ChannelName;
use wpnp_proto::types::{RawString, UserName};

pub fn raw(s: &str) -> RawString {
    RawString::new(s).unwrap()
}

pub fn user(s: &str) -> UserName {
    UserName(raw(s))
}

/// A host that listens on a fresh loopback port. Loopback is not the owner, so levels are the
/// default ones unless a test changes them.
pub async fn start_host(
    base: &str,
    configure: impl FnOnce(&mut HostConfig),
) -> (Host, HostEvents, ChannelName) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut cfg = HostConfig::local(raw(base), port);
    cfg.loopback_owner = false;
    configure(&mut cfg);
    let (host, events) = Host::new(cfg).unwrap();
    let h = host.clone();
    tokio::spawn(async move {
        let _ = h.run(listener).await;
    });
    let channel = host.channel_name();
    (host, events, channel)
}

pub fn client_cfg(name: &str) -> ChatClientConfig {
    ChatClientConfig::new(user(name))
}

pub async fn join(channel: &ChannelName, name: &str) -> (ChatClient, ChatEvents) {
    ChatClient::connect(channel.to_raw().as_bytes(), client_cfg(name))
        .await
        .unwrap_or_else(|e| panic!("{name} cannot join: {e}"))
}

pub async fn recv(ev: &mut ChatEvents) -> ChatEvent {
    tokio::time::timeout(Duration::from_secs(5), ev.recv())
        .await
        .expect("no event within 5 s")
        .expect("event stream ended")
}

/// Consume events until `pick` accepts one; returns what it extracted.
pub async fn until<T>(ev: &mut ChatEvents, mut pick: impl FnMut(&ChatEvent) -> Option<T>) -> T {
    loop {
        let e = recv(ev).await;
        if let Some(v) = pick(&e) {
            return v;
        }
    }
}

pub fn text(e: &ChatEvent) -> Option<(String, String)> {
    match e {
        ChatEvent::Chat { sender, text, .. } => Some((sender.to_string(), text.to_string())),
        _ => None,
    }
}

pub fn system(e: &ChatEvent) -> Option<String> {
    match e {
        // Skip the colour escape.
        ChatEvent::System(t) | ChatEvent::Prompt(t) => Some(
            t.to_string()
                .trim_start_matches(['\u{3}', '\u{8}'])
                .to_string(),
        ),
        _ => None,
    }
}

pub fn vectors() -> Vec<serde_json::Value> {
    let path = format!("{}/tests/data/chat.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap()
}

pub fn vector(name: &str) -> serde_json::Value {
    vectors()
        .into_iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no vector {name}"))
}

pub fn hex_field(case: &serde_json::Value, key: &str) -> Vec<u8> {
    hex::decode(case[key].as_str().unwrap_or_else(|| panic!("no {key}"))).unwrap()
}
