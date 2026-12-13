//! The live handshake capture and the derived session continuation (vectors/chat.json), played
//! against the client over an in-memory link with this side's key block pinned.

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use bytes::BytesMut;
use common::{hex_field, user, vector};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use wpnp_chat::{Client, ClientConfig, Event};
use wpnp_crypto::{HandshakePair, KeyBlock, SessionKeys};
use wpnp_proto::chat::{ChannelName, HostMessage, UserEntry, UserFlags};
use wpnp_proto::types::LineType;

fn block(v: &[u8]) -> KeyBlock {
    KeyBlock(v.try_into().unwrap())
}

#[tokio::test(start_paused = true)]
async fn live_capture_and_continuation() {
    let live = vector("chat-handshake-live");
    let cont = vector("session-continuation-client");
    let client_block = block(&hex_field(&live, "client_block"));
    let host_block = block(&hex_field(&live, "host_block"));
    let client_cipher = hex_field(&live, "client_cipher");
    let host_plain = hex_field(&live, "host_plain");
    let host_cipher = hex_field(&live, "host_cipher");
    let next_cipher = hex_field(&cont, "next_cipher");
    assert_eq!(
        hex_field(&cont, "prior_client_plain"),
        hex_field(&live, "client_plain")
    );

    let channel = ChannelName::parse(b"WinMxWorld.Com_BABA1354BABE").unwrap();
    let mut cfg = ClientConfig::new(user("wpnpobs123_43302"));
    cfg.line_type = LineType::Isdn128k;
    cfg.port = 6699;
    cfg.handshake.local_block = Some(client_block);

    let expect_next = next_cipher.clone();
    let (ours, mut wire) = duplex(8192);
    let host = tokio::spawn(async move {
        wire.write_all(b"1").await.unwrap();
        let mut got = [0u8; 16];
        wire.read_exact(&mut got).await.unwrap();
        assert_eq!(got, client_block.0);
        wire.write_all(&host_block.0).await.unwrap();

        // The two frames of the login: 0x13ED and 0x64, bit-exact.
        let mut got = vec![0u8; client_cipher.len()];
        wire.read_exact(&mut got).await.unwrap();
        assert_eq!(got, client_cipher);

        // The host's captured plaintext, then (with the continuing A->H state) the confirmation
        // of the join, which the capture was truncated before.
        wire.write_all(&host_cipher).await.unwrap();
        let mut keys = SessionKeys::for_acceptor(HandshakePair::Alt, &host_block);
        let mut check = host_plain.clone();
        keys.send.encrypt_in_place(&mut check);
        assert_eq!(check, host_cipher, "A->C stream state of the vector");
        let own = HostMessage::UserJoined(UserEntry {
            name: user("wpnpobs123_43302"),
            ip: Ipv4Addr::UNSPECIFIED,
            port: 6699,
            line_type: LineType::Isdn128k,
            files: 0,
            flags: UserFlags(0),
        })
        .to_frame()
        .unwrap();
        let mut buf = BytesMut::new();
        own.encode(&mut buf).unwrap();
        let mut bytes = buf.to_vec();
        keys.send.encrypt_in_place(&mut bytes);
        wire.write_all(&bytes).await.unwrap();

        // Then the client's chat line (0xC8 "hello world") and, 300 s later, its keepalive.
        let mut got = vec![0u8; next_cipher.len()];
        wire.read_exact(&mut got).await.unwrap();
        got
    });

    let (client, mut events) = Client::connect_stream(ours, &channel, None, &cfg)
        .await
        .unwrap();
    // 0x3400 and 0x9905 are not modelled (06 §12), then the topic, the own join, Joined.
    let mut kinds = Vec::new();
    loop {
        let e = events.recv().await.unwrap();
        let done = matches!(e, Event::Joined);
        kinds.push(match e {
            Event::Unknown(f) => format!("unknown {:#x}", f.id),
            Event::Topic(t) => format!("topic {t}"),
            Event::UserJoined { .. } => "join".to_string(),
            Event::Joined => "joined".to_string(),
            other => panic!("unexpected {other:?}"),
        });
        if done {
            break;
        }
    }
    assert_eq!(
        kinds,
        [
            "unknown 0x3400",
            "unknown 0x9905",
            "topic Welcome to the WinMXWorld.com Room!",
            "join",
            "joined"
        ]
    );
    assert_eq!(client.users().len(), 1);

    client.send_chat("hello world").unwrap();
    tokio::time::sleep(Duration::from_secs(301)).await;
    assert_eq!(host.await.unwrap(), expect_next);
}
