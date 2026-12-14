//! Host and client behaviours over in-memory links: legacy clients, timers, the shared-port
//! listener hand-off, and the channel list query against a scripted primary.

#![allow(clippy::many_single_char_names)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use common::{raw, user};
use futures_util::StreamExt;
use tokio::io::duplex;
use wpnp_chat::{ChannelLister, ChatClient, ChatClientConfig, ChatEvent, Error, Host, HostConfig};
use wpnp_cipher::HandshakePair;
use wpnp_net::conn::{self, HandshakeOptions};
use wpnp_net::listener::{ClassifyOptions, Incoming, classify};
use wpnp_net::secondary::{Secondary, SecondaryConfig, SecondaryEvent as SecEvent};
use wpnp_proto::Payload;
use wpnp_proto::chat::{ChannelName, ClientMessage, ListEntry, Login, id};
use wpnp_proto::frame::Frame;
use wpnp_proto::secondary::ClientId;
use wpnp_proto::session::FromPrimary;
use wpnp_proto::types::{LineType, RawString};

const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 5000);

fn host(base: &str) -> Host {
    let mut cfg = HostConfig::local(raw(base), 6699);
    cfg.loopback_owner = false;
    cfg.topic = raw("hi");
    Host::new(cfg).unwrap().0
}

fn login(name: &str, channel: RawString) -> Login {
    Login {
        channel,
        line_type: LineType::Dsl,
        ip: Ipv4Addr::UNSPECIFIED,
        port: 6699,
        files: 0,
        name: user(name),
    }
}

#[tokio::test(start_paused = true)]
async fn legacy_client_gets_legacy_frames() {
    let host = host("Lobby");
    let channel = host.channel_name().to_raw();
    let (a, b) = duplex(16 * 1024);
    let h = host.clone();
    tokio::spawn(async move { h.serve(b, PEER).await });
    let mut c = conn::connect(a, HandshakePair::Chat, &HandshakeOptions::default())
        .await
        .unwrap()
        .into_session()
        .unwrap();

    // No 0x13ED before the login: a legacy client.
    let l = login("old123_10001", channel);
    c.send(ClientMessage::Login(l).to_frame().unwrap())
        .await
        .unwrap();
    let mut ids = Vec::new();
    loop {
        let f = c.recv().await.unwrap().unwrap();
        ids.push(f.id);
        if f.id == id::LEGACY_JOINED {
            break;
        }
    }
    // 0x66, 0x68, topic, then the own join as 0x6E instead of 0x71.
    assert_eq!(
        ids,
        [
            id::LOGIN_ACCEPTED,
            id::LOGIN_MARKER,
            id::TOPIC,
            id::LEGACY_JOINED
        ]
    );

    // A system line reaches it as an action line with an empty name (§4.1).
    host.say(b"hello");
    let f = c.recv().await.unwrap().unwrap();
    assert_eq!(f.id, id::ACTION_LINE);
    assert_eq!(&f.payload[..1], b"\0");
}

#[tokio::test(start_paused = true)]
async fn host_keepalives_and_drops_silent_clients() {
    let host = host("Lobby");
    let channel = host.channel_name();
    let (a, b) = duplex(16 * 1024);
    let h = host.clone();
    tokio::spawn(async move { h.serve(b, PEER).await });
    let mut cfg = ChatClientConfig::new(user("quiet123_10001"));
    // The client never speaks and ignores the host's silence: only the host's timers act.
    cfg.keepalive_interval = Duration::from_secs(100_000);
    cfg.idle_timeout = Duration::from_secs(100_000);
    let (client, mut events) = ChatClient::connect_stream(a, &channel, None, cfg)
        .await
        .unwrap();
    assert_eq!(host.user_count(), 1);

    // The host sends 0xFDE8 every 60 s; the Keepalive frames are not surfaced as events, so
    // wait on the host side: after 360 s without a frame from the client it hangs up.
    tokio::time::sleep(Duration::from_secs(400)).await;
    assert_eq!(host.user_count(), 0);
    assert!(matches!(
        loop {
            match events.next().await {
                Some(ChatEvent::Disconnected(d)) => break format!("{d:?}"),
                Some(_) => {}
                None => break "ended".into(),
            }
        }
        .as_str(),
        "PeerClosed"
    ));
    assert!(client.is_closed());
}

#[tokio::test(start_paused = true)]
async fn keepalive_from_client_keeps_it_in_the_channel() {
    let host = host("Lobby");
    let channel = host.channel_name();
    let (a, b) = duplex(16 * 1024);
    let h = host.clone();
    tokio::spawn(async move { h.serve(b, PEER).await });
    let mut cfg = ChatClientConfig::new(user("alive123_10001"));
    cfg.keepalive_interval = Duration::from_secs(300);
    let (_client, _events) = ChatClient::connect_stream(a, &channel, None, cfg)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2000)).await;
    assert_eq!(host.user_count(), 1);
}

#[tokio::test(start_paused = true)]
async fn shared_listener_hand_off() {
    let host = host("Lobby");
    let channel = host.channel_name();
    let (a, b) = duplex(16 * 1024);
    let h = host.clone();
    let server = tokio::spawn(async move {
        // What a primary node's port-sharing listener does for a 0x57 block.
        match classify(b, &ClassifyOptions::default()).await.unwrap() {
            Incoming::KeyBlock {
                stream, block, id, ..
            } => {
                assert_eq!(id, 0x57);
                assert!(h.wants_connection());
                h.serve_block(stream, block, PEER).await
            }
            other => panic!("unexpected {other:?}"),
        }
    });
    let (client, mut events) = ChatClient::connect_stream(
        a,
        &channel,
        None,
        ChatClientConfig::new(user("share123_10001")),
    )
    .await
    .unwrap();
    assert!(matches!(events.recv().await, Some(ChatEvent::Topic(_))));
    assert_eq!(host.user_count(), 1);
    client.shutdown().await;
    server.await.unwrap().unwrap();
    assert_eq!(host.user_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn full_channel_does_not_answer() {
    let mut cfg = HostConfig::local(raw("Lobby"), 6699);
    cfg.loopback_owner = false;
    cfg.max_users = 1;
    let (host, _) = Host::new(cfg).unwrap();
    let channel = host.channel_name();
    let mut keep = Vec::new();
    for (i, expect_ok) in [(1, true), (2, false)] {
        let (a, b) = duplex(16 * 1024);
        let h = host.clone();
        tokio::spawn(async move { h.serve(b, PEER).await });
        let r = ChatClient::connect_stream(
            a,
            &channel,
            None,
            ChatClientConfig::new(user(&format!("user{i}23_1000{i}"))),
        )
        .await;
        assert_eq!(r.is_ok(), expect_ok, "{:?}", r.as_ref().err());
        keep.push(r);
    }
    assert!(!host.wants_connection());
}

#[tokio::test(start_paused = true)]
async fn channel_list_query_and_rate_limit() {
    let (ours, theirs) = duplex(64 * 1024);
    let lobby =
        ChannelName::new(raw("Lobby"), SocketAddrV4::new(Ipv4Addr::LOCALHOST, 6699)).to_raw();
    let other = ChannelName::new(
        raw("Other"),
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 0xA2B0),
    )
    .to_raw();
    let entry = |users, name: &RawString, topic: &str| ListEntry {
        users,
        max: 500,
        name: name.clone(),
        topic: raw(topic),
    };
    let primary = tokio::spawn(async move {
        let mut c = conn::accept(
            theirs,
            &[HandshakePair::Secondary],
            &HandshakeOptions::default(),
        )
        .await
        .unwrap();
        let first = c.recv().await.unwrap().unwrap();
        assert_eq!(first.id, 0x03E9);
        c.send(
            FromPrimary::ClientId(ClientId { client_id: 5 })
                .to_frame()
                .unwrap(),
        )
        .await
        .unwrap();
        loop {
            let f = c.recv().await.unwrap().unwrap();
            if f.id == id::LIST_REQUEST {
                assert_eq!(&f.payload[..], &[0u8; 4]);
                break;
            }
        }
        for e in [
            entry(3, &lobby, "first"),
            entry(9, &other, "second"),
            // The same room again with fresh numbers replaces the earlier row.
            entry(4, &lobby, "first, newer"),
        ] {
            c.send(Frame::new(id::LIST_ENTRY, e.to_bytes().unwrap()))
                .await
                .unwrap();
        }
        // Keep the link open until the test is done.
        while c.recv().await.ok().flatten().is_some() {}
    });

    let cfg = SecondaryConfig::new(raw("lister123_10001"));
    let (session, mut events) = Secondary::connect_stream(ours, cfg, None).await.unwrap();
    let lister = ChannelLister::new();
    let mut others = 0;
    let list = lister
        .collect(
            &session,
            &mut events,
            Duration::from_secs(45),
            |_: SecEvent| others += 1,
        )
        .await
        .unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(
        (list[0].users, list[0].topic.as_bytes()),
        (4, &b"first, newer"[..])
    );
    let ch = list[1].channel().unwrap();
    assert_eq!(
        (ch.base.as_bytes(), ch.addr.port()),
        (&b"Other"[..], 0xA2B0)
    );
    assert_eq!(ch.addr.ip(), &Ipv4Addr::new(192, 0, 2, 1));

    // At most one request per 300 s.
    tokio::time::sleep(Duration::from_secs(100)).await;
    let Err(Error::RateLimited { retry_in }) = lister.request(&session) else {
        panic!("second request was not limited")
    };
    assert!(retry_in <= Duration::from_secs(300) && retry_in > Duration::from_secs(100));
    // 45 s of collecting, 100 s and 160 s of sleeping: past 300 s, before the idle timeout.
    tokio::time::sleep(Duration::from_secs(160)).await;
    lister.request(&session).unwrap();

    session.shutdown().await;
    primary.await.unwrap();
}

/// A stream whose reads stop once `stall` is set, like a host that stopped reading.
struct Gate {
    inner: tokio::io::DuplexStream,
    stall: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl tokio::io::AsyncRead for Gate {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.stall.load(std::sync::atomic::Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Gate {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test(start_paused = true)]
async fn client_write_to_a_stalled_host_times_out_and_shutdown_returns() {
    let host = host("Lobby");
    let channel = host.channel_name();
    let (a, b) = duplex(256);
    let stall = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = Gate {
        inner: b,
        stall: stall.clone(),
    };
    let h = host.clone();
    tokio::spawn(async move { h.serve(gate, PEER).await });
    let mut cfg = ChatClientConfig::new(user("stuck123_10001"));
    cfg.write_timeout = Duration::from_secs(10);
    let (client, mut events) = ChatClient::connect_stream(a, &channel, None, cfg)
        .await
        .unwrap();
    stall.store(true, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..50 {
        client.send_text("x".repeat(200)).unwrap();
    }
    // The pending write is given up on and the connection ends.
    let why = loop {
        if let ChatEvent::Disconnected(d) = events.recv().await.unwrap() {
            break d;
        }
    };
    assert!(matches!(why, wpnp_chat::ChatDisconnect::Timeout), "{why:?}");
    tokio::time::timeout(Duration::from_secs(60), client.shutdown())
        .await
        .unwrap();
}

/// Send a line as the original client does (`0x1450`, raw text without NUL) and read one frame.
async fn raw_line<S>(c: &mut conn::Connection<S>, text: &str) -> Frame
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    c.send(Frame::new(0x1450, text.as_bytes().to_vec()))
        .await
        .unwrap();
    c.recv().await.unwrap().unwrap()
}

#[tokio::test(start_paused = true)]
async fn raw_0x1450_lines_are_chat_actions_and_commands() {
    let host = host("Lobby");
    let channel = host.channel_name().to_raw();
    let (a, b) = duplex(16 * 1024);
    let h = host.clone();
    tokio::spawn(async move { h.serve(b, PEER).await });
    let mut c = conn::connect(a, HandshakePair::Chat, &HandshakeOptions::default())
        .await
        .unwrap()
        .into_session()
        .unwrap();
    for m in [
        ClientMessage::NewClient,
        ClientMessage::Login(login("raw123_10001", channel)),
    ] {
        c.send(m.to_frame().unwrap()).await.unwrap();
    }
    while c.recv().await.unwrap().unwrap().id != id::USER_JOINED {}

    // As the original client sends them: raw text, no NUL.
    let f = raw_line(&mut c, "hello mx host").await;
    assert_eq!(
        (f.id, &f.payload[..]),
        (id::CHAT_LINE, &b"raw123\0hello mx host\0"[..])
    );
    let f = raw_line(&mut c, "/me waves at mx").await;
    assert_eq!(
        (f.id, &f.payload[..]),
        (id::ACTION_LINE, &b"raw123\0waves at mx\0"[..])
    );
    // A host command works; an unknown one is echoed (0xD3) and explained (0xD2).
    let f = raw_line(&mut c, "/level").await;
    assert_eq!(f.id, id::SYSTEM_LINE);
    let f = raw_line(&mut c, "/frobnicate now").await;
    assert_eq!(
        (f.id, &f.payload[..]),
        (id::NAME_LINE, &b"/frobnicate now\0"[..])
    );
    let f = c.recv().await.unwrap().unwrap();
    assert_eq!(f.id, id::SYSTEM_LINE);
    assert!(f.payload.ends_with(b"Unknown /command (v3.31 host).\0"));

    // The voice level applies to this form, too.
    assert!(host.set_level(b"raw123_10001", 40));
    let f = raw_line(&mut c, "hello?").await;
    assert_eq!(f.id, id::SYSTEM_LINE);
    assert!(f.payload.ends_with(b"You don't have a voice.\0"));
}
