//! Helpers for the server tests: a raw scripted client and server start-up.
#![allow(
    dead_code,
    clippy::field_reassign_with_default,
    clippy::implicit_clone,
    clippy::assigning_clones
)]

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use opennap::proto::{NapCodec, NapFrame, ty};
use opennap::server::{MemoryStore, Server, ServerConfig};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_util::codec::Framed;

/// Upper bound for anything a test waits for.
pub const LIMIT: Duration = Duration::from_secs(10);

pub fn cfg(name: &str) -> ServerConfig {
    let mut c = ServerConfig::default();
    c.name = name.to_owned();
    c.bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    c.max_clones = 50;
    c.login_timeout = Duration::from_secs(5);
    c.login_interval = Duration::ZERO;
    c.register_interval = Duration::ZERO;
    c.max_accounts_per_ip = 0;
    c
}

pub async fn start_with(tweak: impl FnOnce(&mut ServerConfig)) -> Server {
    let mut c = cfg("nsrv.nap");
    tweak(&mut c);
    Server::start(c, MemoryStore::new(0))
        .await
        .expect("server starts")
}

pub async fn start() -> Server {
    start_with(|_| {}).await
}

/// A raw protocol peer.
pub struct Raw {
    io: Framed<TcpStream, NapCodec>,
    pub nick: String,
}

impl Raw {
    pub async fn connect(addr: SocketAddrV4) -> Self {
        let s = TcpStream::connect(addr).await.expect("connect");
        Self {
            io: Framed::new(s, NapCodec::default()),
            nick: String::new(),
        }
    }

    pub async fn send(&mut self, ty: u16, payload: &str) {
        self.io
            .send(NapFrame::new(
                ty,
                Bytes::copy_from_slice(payload.as_bytes()),
            ))
            .await
            .expect("send");
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) {
        let s = self.io.get_mut();
        s.write_all(bytes).await.expect("raw write");
        s.flush().await.expect("flush");
    }

    /// The next frame, or `None` once the server closed the connection.
    pub async fn next_opt(&mut self) -> Option<(u16, String)> {
        let r = tokio::time::timeout(LIMIT, self.io.next())
            .await
            .unwrap_or_else(|_| panic!("{}: timed out waiting for a frame", self.nick));
        match r {
            Some(Ok(f)) => Some((f.ty, String::from_utf8_lossy(&f.payload).into_owned())),
            _ => None,
        }
    }

    pub async fn next(&mut self) -> (u16, String) {
        let n = self.nick.clone();
        self.next_opt()
            .await
            .unwrap_or_else(|| panic!("{n}: connection closed while waiting for a frame"))
    }

    /// Read until a frame of type `want` arrives, discarding anything else.
    pub async fn wait(&mut self, want: u16) -> String {
        let mut skipped = Vec::new();
        loop {
            let Some((t, p)) = self.next_opt().await else {
                panic!(
                    "{}: closed while waiting for {want}; saw {skipped:?}",
                    self.nick
                );
            };
            if t == want {
                return p;
            }
            skipped.push((t, p));
            assert!(
                skipped.len() < 200,
                "{}: too many frames while waiting for {want}",
                self.nick
            );
        }
    }

    /// Wait for a `404` notice containing `text`.
    pub async fn wait_notice(&mut self, text: &str) -> String {
        let mut skipped = Vec::new();
        loop {
            let Some((t, p)) = self.next_opt().await else {
                panic!(
                    "{}: closed while waiting for notice {text:?}; saw {skipped:?}",
                    self.nick
                );
            };
            if t == ty::NOTICE && p.contains(text) {
                return p;
            }
            skipped.push((t, p));
            assert!(
                skipped.len() < 200,
                "{}: no notice {text:?}; saw {skipped:?}",
                self.nick
            );
        }
    }

    /// Everything the server has already queued for us when a ping to itself comes back.
    pub async fn barrier(&mut self) -> Vec<(u16, String)> {
        self.send(ty::PING_SERVER, "").await;
        let mut seen = Vec::new();
        loop {
            let Some((t, p)) = self.next_opt().await else {
                panic!("{}: closed during barrier; saw {seen:?}", self.nick);
            };
            if t == ty::PING_SERVER {
                return seen;
            }
            seen.push((t, p));
        }
    }

    /// The server has answered what we sent with a `404` containing `text`.
    pub async fn expect_notice(&mut self, text: &str) {
        let seen = self.barrier().await;
        assert!(
            seen.iter()
                .any(|(t, p)| *t == ty::NOTICE && p.contains(text)),
            "{}: expected a notice containing {text:?}, saw {seen:?}",
            self.nick
        );
    }

    /// Assert nothing of type `t` is pending.
    pub async fn assert_none(&mut self, t: u16) {
        let seen = self.barrier().await;
        assert!(
            !seen.iter().any(|(x, _)| *x == t),
            "{}: unexpected {t} in {seen:?}",
            self.nick
        );
    }

    pub async fn closed(&mut self) -> Vec<(u16, String)> {
        let mut seen = Vec::new();
        while let Some(f) = self.next_opt().await {
            seen.push(f);
        }
        seen
    }

    /// Log in as `nick` (registering it on the fly) with a WinMX-style client string.
    pub async fn login(addr: SocketAddrV4, nick: &str) -> Self {
        Self::login_with(addr, nick, "pw", 6699, 8).await
    }

    pub async fn login_with(
        addr: SocketAddrV4,
        nick: &str,
        pass: &str,
        port: u16,
        speed: u8,
    ) -> Self {
        let mut c = Self::connect(addr).await;
        c.nick = nick.to_owned();
        c.send(
            ty::LOGIN,
            &format!("{nick} {pass} {port} \"WinMX v3.54 beta 4\" {speed}"),
        )
        .await;
        c.wait(ty::LOGIN_ACK).await;
        c.barrier().await;
        c
    }

    /// Log in and expect an error text back instead.
    pub async fn login_fail(addr: SocketAddrV4, payload: &str) -> String {
        let mut c = Self::connect(addr).await;
        c.send(ty::LOGIN, payload).await;
        let (t, p) = c.next().await;
        assert_eq!(t, ty::ERROR, "expected an error, got {t} {p}");
        c.closed().await;
        p
    }

    /// Share a file the WinMX way (`100`).
    pub async fn share(&mut self, path: &str, size: u64, br: u32, freq: u32, dur: u32) {
        let hash = "db2f5df4a83809fbf232507d946c9a61";
        self.send(
            ty::SHARE_ADD,
            &format!("\"{path}\" {hash}-{size} {size} {br} {freq} {dur}"),
        )
        .await;
    }
}

/// Look up a vector of `docs/spec/vectors/opennap.json`.
pub struct Vector {
    pub ty: u16,
    pub payload: String,
    pub frame: Vec<u8>,
}

pub fn vector(name: &str) -> Vector {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/opennap.json"
    ))
    .expect("vectors file");
    let all: serde_json::Value = serde_json::from_str(&text).expect("vectors json");
    let v = all
        .as_array()
        .expect("array")
        .iter()
        .find(|v| v["name"] == name)
        .unwrap_or_else(|| panic!("no vector {name}"));
    Vector {
        ty: u16::try_from(v["type"].as_u64().expect("type")).expect("u16"),
        payload: v["payload_ascii"].as_str().unwrap_or_default().to_owned(),
        frame: hex::decode(v["frame_hex"].as_str().expect("hex")).expect("valid hex"),
    }
}
