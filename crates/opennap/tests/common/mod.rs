//! A scripted fake server for client tests: a loopback listener that speaks the framing and
//! lets the test play the server's part message by message.
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use opennap::client::{DataServer, NapClient, NapClientConfig, NapEvent, NapEvents};
use opennap::proto::{ClientMsg, Login, NapCodec, NapFrame, NapText, ServerMsg};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::Framed;
use wpnp_share::share::{ShareConfig, ShareIndex, ShareRoot};

/// Upper bound for anything the tests wait for.
pub const LIMIT: Duration = Duration::from_secs(10);

pub fn t(s: &str) -> NapText {
    NapText::from(s)
}

/// The IPv4 address of a listener bound with [`lo`].
pub fn v4(a: std::net::SocketAddr) -> SocketAddrV4 {
    match a {
        std::net::SocketAddr::V4(a) => a,
        std::net::SocketAddr::V6(_) => panic!("bound to IPv4"),
    }
}

pub fn lo() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
}

pub struct Fake {
    pub io: Framed<TcpStream, NapCodec>,
}

impl Fake {
    pub fn new(stream: TcpStream) -> Self {
        Self {
            io: Framed::new(stream, NapCodec::default()),
        }
    }

    pub async fn recv_frame(&mut self) -> NapFrame {
        tokio::time::timeout(LIMIT, self.io.next())
            .await
            .expect("timed out waiting for the client")
            .expect("client closed the connection")
            .expect("bad frame from the client")
    }

    pub async fn recv(&mut self) -> ClientMsg {
        let f = self.recv_frame().await;
        ClientMsg::decode(f.ty, &f.payload).expect("undecodable client message")
    }

    /// The next frame, or `None` when the client closed the connection.
    pub async fn recv_opt(&mut self) -> Option<ClientMsg> {
        let f = tokio::time::timeout(LIMIT, self.io.next())
            .await
            .expect("timed out waiting for the client")?
            .ok()?;
        Some(ClientMsg::decode(f.ty, &f.payload).expect("undecodable client message"))
    }

    pub async fn send(&mut self, m: ServerMsg) {
        self.io.send(m.encode()).await.expect("send to the client");
    }

    pub async fn send_raw(&mut self, ty: u16, payload: &[u8]) {
        self.io
            .send(NapFrame::new(ty, payload.to_vec()))
            .await
            .expect("send to the client");
    }

    /// Assert that the client sends nothing for a moment.
    pub async fn quiet(&mut self, ms: u64) {
        if let Ok(f) = tokio::time::timeout(Duration::from_millis(ms), self.io.next()).await {
            panic!("unexpected traffic from the client: {f:?}");
        }
    }
}

pub async fn accept_raw(l: &TcpListener) -> (Fake, ClientMsg) {
    let (s, _) = tokio::time::timeout(LIMIT, l.accept())
        .await
        .expect("no client connected")
        .expect("accept");
    let mut f = Fake::new(s);
    let first = f.recv().await;
    (f, first)
}

/// Accept one client, read its `2`, answer `3`.
pub async fn accept_login(l: &TcpListener) -> (Fake, Login) {
    let (mut f, m) = accept_raw(l).await;
    let ClientMsg::Login(login) = m else {
        panic!("expected a login, got {m:?}");
    };
    f.send(ServerMsg::LoginAck {
        email: t("nobody@example.org"),
    })
    .await;
    (f, login)
}

/// A connected client with its fake server end.
pub async fn connect(cfg: NapClientConfig) -> (NapClient, NapEvents, Fake, Login) {
    let l = TcpListener::bind(lo()).await.expect("bind");
    let addr = v4(l.local_addr().expect("addr"));
    let (c, s) = tokio::join!(NapClient::connect_addr(addr, cfg), accept_login(&l));
    let (client, events) = c.expect("login");
    (client, events, s.0, s.1)
}

/// Like [`connect`] on a [`DataServer`] that outlives the session.
pub async fn connect_with(
    cfg: NapClientConfig,
    data: &DataServer,
) -> (NapClient, NapEvents, Fake, Login) {
    let l = TcpListener::bind(lo()).await.expect("bind");
    let addr = v4(l.local_addr().expect("addr"));
    let (c, s) = tokio::join!(
        NapClient::connect_addr_with(addr, cfg, data),
        accept_login(&l)
    );
    let (client, events) = c.expect("login");
    (client, events, s.0, s.1)
}

/// The first event `f` maps to something, skipping the others.
pub async fn event<R>(ev: &mut NapEvents, mut f: impl FnMut(NapEvent) -> Option<R>) -> R {
    loop {
        let e = tokio::time::timeout(LIMIT, ev.recv())
            .await
            .expect("timed out waiting for an event")
            .expect("event stream ended");
        if let Some(r) = f(e) {
            return r;
        }
    }
}

/// A folder `music` with the given files, indexed and hashed.
pub struct Shares {
    pub dir: TempDir,
    pub index: ShareIndex,
}

impl Shares {
    pub async fn new(files: &[(&str, &[u8])]) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let music = dir.path().join("music");
        std::fs::create_dir(&music).expect("mkdir");
        for (name, data) in files {
            std::fs::write(music.join(name), data).expect("write file");
        }
        let index = ShareIndex::new(ShareConfig::new(vec![
            ShareRoot::from_dir(&music).expect("root"),
        ]))
        .expect("index");
        index.rescan().await.expect("rescan");
        Self { dir, index }
    }

    /// The path of a shared file as announced on the wire.
    pub fn wire(name: &str) -> NapText {
        t(&format!("C:\\music\\{name}"))
    }

    /// A scratch path for a downloaded file.
    pub fn scratch(&self, name: &str) -> PathBuf {
        let d = self.dir.path().join("down");
        std::fs::create_dir_all(&d).expect("mkdir");
        d.join(name)
    }
}

/// Deterministic file content of `n` bytes starting with `head`.
pub fn content(n: usize, head: &[u8]) -> Vec<u8> {
    let mut v = head.to_vec();
    let mut x: u32 = 0x1234_5678;
    while v.len() < n {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        v.push((x >> 24) as u8);
    }
    v.truncate(n);
    v
}
