//! Server-to-server linking (07 §12): a scripted peer for the wire formats, and real server pairs
//! and chains for behaviour.
#![allow(
    clippy::assert_is_empty,
    clippy::many_single_char_names,
    clippy::too_many_lines
)]

mod srv;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::codec::{Decoder, Encoder};

use opennap::proto::UserLogin;
use opennap::proto::{
    Level, LinkMsg, LinkSpeed, Login, NapCodec, NapFrame, NapText, link_digest, ty,
};
use opennap::server::{PeerConfig, Server, ServerEvent, hash_password};
use srv::{Raw, start_with, vector};

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting until {what}");
}

async fn named(name: &str) -> Server {
    let name = name.to_owned();
    start_with(move |c| c.name = name).await
}

/// A server that accepts any peer clock: the captured streams carry the time of the capture.
async fn unchecked_clock(name: &str) -> Server {
    let name = name.to_owned();
    start_with(move |c| {
        c.name = name;
        c.max_time_delta = Duration::ZERO;
        c.warn_time_delta = Duration::ZERO;
    })
    .await
}

/// Let `a` and `b` know each other (symmetric password) without connecting them yet.
fn introduce(a: &Server, b: &Server) {
    let (an, bn) = (a.name(), b.name());
    a.add_peer(PeerConfig::new(&bn, b.local_addr().to_string(), "linkpass"));
    b.add_peer(PeerConfig::new(&an, a.local_addr().to_string(), "linkpass"));
}

/// Link `a` → `b` and wait until the synchronisation is done on both sides.
async fn connect(a: &Server, b: &Server) {
    introduce(a, b);
    a.link_to(&b.name()).expect("configured");
    let (an, bn) = (a.name(), b.name());
    until("linked", || {
        a.known_servers().contains(&bn) && b.known_servers().contains(&an)
    })
    .await;
}

async fn pair() -> (Server, Server) {
    let a = named("alpha.nap").await;
    let b = named("beta.nap").await;
    connect(&a, &b).await;
    (a, b)
}

fn words(s: &str) -> Vec<&str> {
    s.split(' ').collect()
}

// ---- wire level, against a scripted peer ----

/// A scripted peer server: plain handshake frames, then one zlib stream per direction.
struct ZPeer {
    sock: TcpStream,
    plain: BytesMut,
    packed: BytesMut,
    zin: Option<Decompress>,
    zout: Option<Compress>,
}

impl ZPeer {
    async fn connect(addr: SocketAddrV4) -> Self {
        Self {
            sock: TcpStream::connect(addr).await.expect("connect"),
            plain: BytesMut::new(),
            packed: BytesMut::new(),
            zin: None,
            zout: None,
        }
    }

    async fn send(&mut self, ty: u16, payload: &str) {
        self.send_frame(NapFrame::new(
            ty,
            Bytes::copy_from_slice(payload.as_bytes()),
        ))
        .await;
    }

    async fn send_frame(&mut self, f: NapFrame) {
        let mut buf = BytesMut::new();
        NapCodec::default().encode(f, &mut buf).expect("encode");
        self.write(&buf).await;
    }

    async fn write(&mut self, data: &[u8]) {
        if let Some(z) = self.zout.as_mut() {
            let mut out = Vec::with_capacity(data.len() + 64);
            let mut input = data;
            loop {
                let before = z.total_in();
                z.compress_vec(input, &mut out, FlushCompress::Sync)
                    .expect("deflate");
                let used = usize::try_from(z.total_in() - before).expect("fits");
                input = &input[used..];
                if input.is_empty() && out.len() < out.capacity() {
                    break;
                }
                out.reserve(256);
            }
            self.sock.write_all(&out).await.expect("write");
        } else {
            self.sock.write_all(data).await.expect("write");
        }
    }

    fn start_zlib_in(&mut self) {
        let rest = self.plain.split();
        self.packed.extend_from_slice(&rest);
        self.zin = Some(Decompress::new(true));
    }

    fn start_zlib_out(&mut self) {
        self.zout = Some(Compress::new(Compression::new(1), true));
    }

    fn pump(&mut self) {
        let Some(z) = self.zin.as_mut() else { return };
        while !self.packed.is_empty() {
            let mut out = vec![0u8; 16384];
            let (i0, o0) = (z.total_in(), z.total_out());
            z.decompress(&self.packed, &mut out, FlushDecompress::None)
                .expect("inflate");
            let used = usize::try_from(z.total_in() - i0).expect("fits");
            let made = usize::try_from(z.total_out() - o0).expect("fits");
            let _ = self.packed.split_to(used);
            self.plain.extend_from_slice(&out[..made]);
            if used == 0 && made == 0 {
                break;
            }
        }
    }

    async fn try_next(&mut self) -> Option<(u16, String)> {
        let f = self.try_frame().await?;
        Some((f.ty, String::from_utf8_lossy(&f.payload).into_owned()))
    }

    async fn wait_frame(&mut self, ty: u16) -> NapFrame {
        loop {
            let f = self.try_frame().await.expect("link closed");
            if f.ty == ty {
                return f;
            }
        }
    }

    async fn try_frame(&mut self) -> Option<NapFrame> {
        loop {
            if let Some(f) = NapCodec::default().decode(&mut self.plain).expect("frame") {
                return Some(f);
            }
            let mut chunk = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(10), self.sock.read(&mut chunk))
                .await
                .expect("timed out waiting for a link frame")
                .unwrap_or(0);
            if n == 0 {
                return None;
            }
            if self.zin.is_some() {
                self.packed.extend_from_slice(&chunk[..n]);
                self.pump();
            } else {
                self.plain.extend_from_slice(&chunk[..n]);
            }
        }
    }

    async fn next(&mut self) -> (u16, String) {
        self.try_next().await.expect("link closed")
    }

    async fn wait(&mut self, ty: u16) -> String {
        loop {
            let (t, p) = self.next().await;
            if t == ty {
                return p;
            }
        }
    }
}

/// Make `srv` know `raw.nap` and run the handshake as its initiator.
async fn raw_peer(srv: &Server) -> ZPeer {
    raw_peer_named(srv, "raw.nap", "in-pass", "out-pass").await
}

/// `password_in` is what the server demands of us, `password_out` what it proves to us.
async fn raw_peer_named(srv: &Server, name: &str, password_in: &str, password_out: &str) -> ZPeer {
    let mut peer = PeerConfig::new(name, "127.0.0.1:9", password_in);
    peer.password_out = password_out.into();
    srv.add_peer(peer);
    let mut p = ZPeer::connect(srv.local_addr()).await;
    let nonce = "0123456789ABCDEF";
    p.send(ty::LINK_HELLO, &format!("{name} {nonce} 0")).await;
    let hello = p.wait(ty::LINK_HELLO).await;
    let w = words(&hello);
    assert_eq!(w[0], srv.name());
    let theirs = w[1].to_owned();
    assert_eq!(theirs.len(), 16);
    let digest = p.wait(ty::LINK_DIGEST).await;
    assert_eq!(
        digest,
        link_digest(nonce.as_bytes(), theirs.as_bytes(), password_out.as_bytes())
    );
    p.send(
        ty::LINK_DIGEST,
        &link_digest(theirs.as_bytes(), nonce.as_bytes(), password_in.as_bytes()),
    )
    .await;
    // everything after the second 10011 is zlib, in both directions
    p.start_zlib_in();
    p.start_zlib_out();
    p
}

#[tokio::test]
async fn handshake_accepts_the_right_digest_and_syncs_state() {
    let srv = named("nsrv.nap").await;
    let mut alice = Raw::login_with(srv.local_addr(), "alice", "pw", 6699, 8).await;
    alice.send(ty::CHANNEL_JOIN, "#sync").await;
    alice.barrier().await;
    alice
        .share("C:\\a\\sync song.mp3", 123_000, 128, 44100, 200)
        .await;
    alice.barrier().await;
    let mut p = raw_peer(&srv).await;

    // the sync burst: users, channels, then the end marker
    let mut burst = Vec::new();
    loop {
        let (t, body) = p.next().await;
        if t == ty::LINK_SYNC_END {
            break;
        }
        burst.push((t, body));
    }
    let login = burst
        .iter()
        .find(|(t, _)| *t == ty::LOGIN)
        .unwrap_or_else(|| panic!("no user login in {burst:?}"));
    let Ok(LinkMsg::UserLogin(u)) = LinkMsg::decode(login.0, login.1.as_bytes()) else {
        panic!("undecodable login {login:?}");
    };
    assert_eq!(u.login.nick.to_string_lossy(), "alice");
    assert_eq!(u.login.port, 6699);
    assert_eq!(u.login.client.to_string_lossy(), "WinMX v3.54 beta 4");
    assert_eq!(u.ip, Ipv4Addr::LOCALHOST);
    assert_eq!(u.server.to_string_lossy(), "nsrv.nap");
    assert!(
        burst
            .iter()
            .any(|(t, b)| *t == ty::LINK_USER_SHARES && b.starts_with("alice 1 ")),
        "share totals missing: {burst:?}"
    );
    assert!(
        burst.iter().any(|(_, b)| b.contains("#sync")),
        "channel state missing: {burst:?}"
    );
    p.send(ty::LINK_SYNC_END, "").await;
    p.wait(ty::LINK_SYNC_ACK).await;
    until("linked", || srv.links() == ["raw.nap"]).await;

    // the peer announces a user; local users can then reach it
    let rem = LinkMsg::UserLogin(UserLogin {
        login: Login {
            nick: NapText::from("remote"),
            password: NapText::from("*").into(),
            port: 7000,
            client: NapText::from("peerclient 1.0"),
            speed: LinkSpeed::from_u32(5).expect("speed"),
            extra: NapText::from(""),
        },
        email: NapText::from("r@example.org"),
        connect_time: 1_700_000_000,
        ip: Ipv4Addr::new(10, 1, 2, 3),
        server: NapText::from("raw.nap"),
        server_port: 8888,
    })
    .encode();
    p.send(rem.ty, &String::from_utf8_lossy(&rem.payload)).await;
    until("remote user visible", || {
        srv.online().contains(&"remote".to_owned())
    })
    .await;

    // a private message toward a remote user is routed with the sender
    alice.send(ty::PRIVATE_MSG, "remote hello over there").await;
    assert_eq!(
        p.wait(ty::PRIVATE_MSG).await,
        ":alice remote hello over there"
    );
    // and one coming back is delivered like a local one
    p.send(ty::PRIVATE_MSG, ":remote alice hi back").await;
    assert_eq!(alice.wait(ty::PRIVATE_MSG).await, "remote hi back");

    // whois answers from the synchronised record
    alice.send(ty::WHOIS, "remote").await;
    let w = alice.wait(ty::WHOIS_REPLY).await;
    assert!(w.starts_with("remote \"User\""), "{w}");
    assert!(w.contains("peerclient 1.0"), "{w}");

    // a search is forwarded to the peer and its answers come back as 201 ... 202
    p.send(ty::LINK_USER_SHARES, "remote 1 10").await;
    alice
        .send(ty::SEARCH, "FILENAME CONTAINS \"tune\" TYPE any")
        .await;
    let q = p.wait(ty::LINK_SEARCH).await;
    assert_eq!(words(&q)[1].len(), 8, "8-character search id: {q}");
    let Ok(LinkMsg::Search {
        origin,
        id,
        request,
    }) = LinkMsg::decode(ty::LINK_SEARCH, q.as_bytes())
    else {
        panic!("undecodable search {q}");
    };
    let id = id.to_string_lossy().into_owned();
    assert_eq!(origin.to_string_lossy(), "alice");
    assert_eq!(request.contains.len(), 1);
    p.send(
        ty::LINK_SEARCH_RESULT,
        &format!(
            "{id} remote \"C:\\r\\tune.mp3\" ffffffffffffffffffffffffffffffff 10240 128 44100 60"
        ),
    )
    .await;
    p.send(ty::LINK_SEARCH_END, &id).await;
    let r = alice.wait(ty::SEARCH_RESULT).await;
    let w = words(&r);
    assert_eq!(w[w.len() - 3], "remote", "{r}");
    assert_eq!(
        w[w.len() - 2],
        u32::from_le_bytes([10, 1, 2, 3]).to_string(),
        "{r}"
    );
    assert_eq!(w[w.len() - 1], "5", "{r}");
    alice.wait(ty::SEARCH_END).await;

    // the peer quits one of its users; a netsplit removes the rest
    p.send(ty::LINK_USER_QUIT, "remote").await;
    until("remote user gone", || {
        !srv.online().contains(&"remote".to_owned())
    })
    .await;
    drop(p);
    until("link gone", || srv.links().is_empty()).await;
    srv.shutdown().await;
}

#[tokio::test]
async fn handshake_rejects_bad_passwords_and_unknown_servers() {
    let srv = named("nsrv.nap").await;
    srv.add_peer(PeerConfig::new("friend.nap", "127.0.0.1:9", "right"));
    // unknown server
    let mut p = Raw::connect(srv.local_addr()).await;
    p.send(ty::LINK_HELLO, "stranger.nap 0123456789ABCDEF 0")
        .await;
    let (t, _) = p.next().await;
    assert_eq!(t, ty::ERROR);
    assert!(p.closed().await.is_empty());
    // known server, wrong digest
    let mut p = Raw::connect(srv.local_addr()).await;
    p.send(ty::LINK_HELLO, "friend.nap 0123456789ABCDEF 0")
        .await;
    p.wait(ty::LINK_HELLO).await;
    p.wait(ty::LINK_DIGEST).await;
    p.send(ty::LINK_DIGEST, "00000000000000000000000000000000")
        .await;
    let seen = p.closed().await;
    assert!(seen.iter().any(|(t, _)| *t == ty::ERROR), "{seen:?}");
    assert!(srv.links().is_empty());
    // a client cannot use link frames without a handshake
    let mut c = Raw::login(srv.local_addr(), "bob").await;
    c.send(ty::LINK_USER_QUIT, "bob").await;
    c.send(ty::LINK_USER_SHARES, "bob 999999 999999").await;
    c.barrier().await;
    assert_eq!(srv.online(), ["bob"]);
    srv.shutdown().await;
}

#[tokio::test]
async fn address_check_refuses_the_wrong_source() {
    let srv = named("nsrv.nap").await;
    srv.add_peer(PeerConfig::new("far.nap", "192.0.2.1:8888", "pw"));
    let mut p = Raw::connect(srv.local_addr()).await;
    p.send(ty::LINK_HELLO, "far.nap 0123456789ABCDEF 0").await;
    let seen = p.closed().await;
    assert!(seen.iter().any(|(t, _)| *t == ty::ERROR), "{seen:?}");
    srv.shutdown().await;
}

// ---- two real servers ----

#[tokio::test]
async fn linked_servers_share_users_for_whois_pm_and_hotlist() {
    let a = named("alpha.nap").await;
    let b = named("beta.nap").await;
    let mut events = a.events();
    connect(&a, &b).await;
    let mut alice = Raw::login_with(a.local_addr(), "alice", "pw", 6699, 8).await;
    let mut hot = Raw::login(a.local_addr(), "hotty").await;
    hot.send(ty::HOTLIST_ADD, "bob").await;
    hot.wait(ty::HOTLIST_ERROR).await; // not known anywhere yet
    let mut bob = Raw::login_with(b.local_addr(), "bob", "pw", 7001, 5).await;
    until("bob visible on alpha", || {
        a.online().contains(&"bob".to_owned())
    })
    .await;
    until("alice visible on beta", || {
        b.online().contains(&"alice".to_owned())
    })
    .await;

    // whois across
    alice.send(ty::WHOIS, "bob").await;
    let w = alice.wait(ty::WHOIS_REPLY).await;
    assert!(w.starts_with("bob \"User\""), "{w}");
    assert!(w.contains("\"WinMX v3.54 beta 4\""), "{w}");
    // PM both ways
    alice.send(ty::PRIVATE_MSG, "bob hi from alpha").await;
    assert_eq!(bob.wait(ty::PRIVATE_MSG).await, "alice hi from alpha");
    bob.send(ty::PRIVATE_MSG, "alice and back").await;
    assert_eq!(alice.wait(ty::PRIVATE_MSG).await, "bob and back");
    // pings are routed too
    alice.send(ty::PING_USER, "bob").await;
    assert_eq!(bob.wait(ty::PING_USER).await, "alice");
    bob.send(ty::PONG_USER, "alice").await;
    assert_eq!(alice.wait(ty::PONG_USER).await, "bob");
    // hotlist sees a sign-on and sign-off on the other server
    hot.send(ty::HOTLIST_ADD, "bob").await;
    hot.wait(ty::HOTLIST_ACK).await;
    assert!(hot.wait(ty::USER_ONLINE).await.starts_with("bob"));
    // a user who ignores the sender blocks the PM across servers as well
    bob.send(ty::IGNORE_ADD, "alice").await;
    bob.barrier().await;
    alice.send(ty::PRIVATE_MSG, "bob you there").await;
    alice.wait_notice("ignoring you").await;
    // unknown across the network
    alice.send(ty::PRIVATE_MSG, "nobody hello").await;
    alice.wait_notice("not currently online").await;
    drop(bob);
    assert!(hot.wait(ty::USER_OFFLINE).await.starts_with("bob"));
    until("bob gone from alpha", || {
        !a.online().contains(&"bob".to_owned())
    })
    .await;
    // the events saw the link come up
    let mut up = false;
    while let Ok(Ok(e)) = tokio::time::timeout(Duration::from_millis(200), events.recv()).await {
        up |= matches!(e, ServerEvent::LinkUp { ref name } if name == "beta.nap");
    }
    assert!(up);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn search_and_download_work_across_servers() {
    let (a, b) = pair().await;
    let mut bob = Raw::login_with(b.local_addr(), "bob", "pw", 7001, 5).await;
    bob.share(
        "C:\\bobmusic\\wpnp test artist - bobsong napsample.mp3",
        5000,
        128,
        44100,
        200,
    )
    .await;
    bob.barrier().await;
    let mut alice = Raw::login_with(a.local_addr(), "alice", "pw", 6699, 8).await;
    until("shares synced", || {
        // totals are debounced; the search itself needs the record to exist
        a.online().contains(&"bob".to_owned())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    alice.send_raw(&vector("search_200").frame).await;
    let r = alice.wait(ty::SEARCH_RESULT).await;
    let w = words(&r);
    assert!(r.starts_with("\"C:\\bobmusic\\"), "{r}");
    assert_eq!(w[w.len() - 3], "bob", "{r}");
    assert_eq!(w[w.len() - 2], "16777343", "{r}");
    assert_eq!(w[w.len() - 1], "5", "{r}");
    alice.wait(ty::SEARCH_END).await;

    // browse a remote user
    alice.send(ty::BROWSE, "bob").await;
    let e = alice.wait(ty::BROWSE_ENTRY).await;
    assert!(e.starts_with("bob \"C:\\bobmusic\\"), "{e}");
    assert!(alice.wait(ty::BROWSE_END).await.starts_with("bob"));

    // download: 203 → 607 at bob → 608 → 204 with bob's address
    alice.send_raw(&vector("download_203").frame).await;
    let up = bob.wait(ty::UPLOAD_REQUEST).await;
    assert!(up.starts_with("alice \"C:\\bobmusic\\"), "{up}");
    bob.send_raw(&{
        let v = vector("upload_608");
        assert_eq!(v.ty, ty::UPLOAD_ACCEPT);
        v.frame
    })
    .await;
    // (the vector names nwmxuser, who is not here: nothing to deliver) — now the real one
    bob.send(
        ty::UPLOAD_ACCEPT,
        "alice \"C:\\bobmusic\\wpnp test artist - bobsong napsample.mp3\"",
    )
    .await;
    let ack = alice.wait(ty::DOWNLOAD_ACK).await;
    assert!(
        ack.starts_with("bob 16777343 7001 \"C:\\bobmusic\\"),
        "{ack}"
    );
    // direct browse across servers
    alice.send(ty::DIRECT_BROWSE, "bob").await;
    assert!(bob.wait(ty::DIRECT_BROWSE).await.starts_with("alice"));
    bob.send(ty::DIRECT_BROWSE_ACCEPT, "alice 7001").await;
    assert!(
        alice
            .wait(ty::DIRECT_BROWSE_ACCEPT)
            .await
            .starts_with("bob ")
    );
    // a missing file on the remote side
    alice
        .send(ty::DOWNLOAD_REQUEST, "bob \"C:\\nothing.mp3\"")
        .await;
    assert!(alice.wait(ty::DOWNLOAD_ERROR).await.starts_with("bob"));
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn a_channel_spans_both_servers() {
    let (a, b) = pair().await;
    let mut alice = Raw::login(a.local_addr(), "alice").await;
    let mut bob = Raw::login(b.local_addr(), "bob").await;
    until("users synced", || {
        a.online().contains(&"bob".to_owned()) && b.online().contains(&"alice".to_owned())
    })
    .await;
    alice.send(ty::CHANNEL_JOIN, "#both").await;
    alice.wait(ty::CHANNEL_JOIN_OK).await;
    alice.wait_notice("operator").await;
    // bob joins from the other side and sees alice in the member list
    bob.send(ty::CHANNEL_JOIN, "#both").await;
    bob.wait(ty::CHANNEL_JOIN_OK).await;
    let mut members = Vec::new();
    loop {
        let (t, p) = bob.next().await;
        match t {
            ty::CHANNEL_MEMBER => members.push(p),
            ty::CHANNEL_MEMBERS_END => break,
            _ => {}
        }
    }
    assert!(
        members.iter().any(|m| m.starts_with("#both alice ")),
        "{members:?}"
    );
    assert!(
        members.iter().any(|m| m.starts_with("#both bob ")),
        "{members:?}"
    );
    assert!(
        alice
            .wait(ty::CHANNEL_USER_JOINED)
            .await
            .starts_with("#both bob ")
    );
    // text crosses in both directions, to everybody including the sender
    alice
        .send(ty::CHANNEL_PUBLIC, "#both hello from alpha")
        .await;
    assert_eq!(
        bob.wait(ty::CHANNEL_MESSAGE).await,
        "#both alice hello from alpha"
    );
    assert_eq!(
        alice.wait(ty::CHANNEL_MESSAGE).await,
        "#both alice hello from alpha"
    );
    bob.send(ty::CHANNEL_EMOTE, "#both \"waves\"").await;
    assert_eq!(alice.wait(ty::CHANNEL_EMOTE).await, "#both bob \"waves\"");
    // the topic follows
    alice.send(ty::CHANNEL_TOPIC, "#both shared topic").await;
    assert_eq!(bob.wait(ty::CHANNEL_TOPIC).await, "#both shared topic");
    // the channel list on each side counts the members of both
    bob.send(ty::CHANNEL_LIST, "").await;
    assert!(
        bob.wait(ty::CHANNEL_LIST_ENTRY)
            .await
            .starts_with("#both 2 ")
    );
    // operator rights on one server apply to a user on the other
    alice.send(ty::CHANNEL_KICK, "#both bob \"bye\"").await;
    bob.wait_notice("kicked you").await;
    assert!(
        alice
            .wait(ty::CHANNEL_USER_LEFT)
            .await
            .starts_with("#both bob ")
    );
    // the remote op can set modes too
    alice.send(ty::CHANNEL_BAN, "#both bob").await;
    alice.barrier().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    bob.send(ty::CHANNEL_JOIN, "#both").await;
    bob.wait_notice("banned").await;
    // leaving
    alice.send(ty::CHANNEL_PART, "#both").await;
    alice.wait(ty::CHANNEL_PART).await;
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn departures_are_announced_across_the_link() {
    let (a, b) = pair().await;
    let mut alice = Raw::login(a.local_addr(), "alice").await;
    let mut bob = Raw::login(b.local_addr(), "bob").await;
    until("synced", || a.online().contains(&"bob".to_owned())).await;
    alice.send(ty::CHANNEL_JOIN, "#gone").await;
    alice.wait(ty::CHANNEL_JOIN_OK).await;
    bob.send(ty::CHANNEL_JOIN, "#gone").await;
    bob.wait(ty::CHANNEL_JOIN_OK).await;
    alice.wait(ty::CHANNEL_USER_JOINED).await;
    drop(bob);
    let l = alice.wait(ty::CHANNEL_USER_LEFT).await;
    assert!(l.starts_with("#gone bob "), "{l}");
    until("bob gone", || !a.online().contains(&"bob".to_owned())).await;
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn admin_actions_reach_users_on_other_servers() {
    let (a, b) = pair().await;
    a.register_account("boss", "pw", "", Level::Admin)
        .expect("ok");
    let mut boss = Raw::login(a.local_addr(), "boss").await;
    let mut bob = Raw::login(b.local_addr(), "bob").await;
    let mut carol = Raw::login(b.local_addr(), "carol").await;
    until("synced", || a.online().len() == 3).await;
    // global message reaches both servers
    boss.send(ty::GLOBAL_MESSAGE, "network wide notice").await;
    assert!(
        bob.wait(ty::GLOBAL_MESSAGE)
            .await
            .contains("network wide notice")
    );
    // level change
    boss.send(ty::SET_LEVEL, "carol Moderator").await;
    carol.wait_notice("Moderator").await;
    boss.send(ty::WHOIS, "carol").await;
    assert!(
        boss.wait(ty::WHOIS_REPLY)
            .await
            .starts_with("carol \"Moderator\"")
    );
    // muzzle
    boss.send(ty::MUZZLE, "bob \"quiet\"").await;
    bob.wait_notice("muzzled by boss").await;
    bob.send(ty::CHANNEL_JOIN, "#m").await;
    bob.wait_notice("muzzled").await;
    boss.send(ty::UNMUZZLE, "bob").await;
    bob.wait_notice("unmuzzled").await;
    // ban: the nick cannot log in on either server
    boss.send(ty::BAN, "evil \"nope\"").await;
    boss.barrier().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let e = Raw::login_fail(b.local_addr(), "evil pw 6699 \"x\" 3").await;
    assert!(e.to_lowercase().contains("ban"), "{e}");
    // kill a remote user
    boss.send(ty::KILL, "bob \"enough\"").await;
    let seen = bob.closed().await;
    assert!(
        seen.iter()
            .any(|(t, p)| *t == ty::NOTICE && p.contains("killed by boss")),
        "{seen:?}"
    );
    until("bob gone everywhere", || {
        !a.online().contains(&"bob".to_owned()) && !b.online().contains(&"bob".to_owned())
    })
    .await;
    // staff on the other side can act on a user on the first side only if their level allows it
    carol.send(ty::KILL, "boss").await;
    carol.wait_notice("permission denied").await;
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn nick_collision_older_connection_wins() {
    let a = named("alpha.nap").await;
    let b = named("beta.nap").await;
    // peers known before the logins: only then are the passwords kept for the link login
    introduce(&a, &b);
    let mut old = Raw::login(a.local_addr(), "dup").await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let mut newer = Raw::login(b.local_addr(), "dup").await;
    let mut witness = Raw::login(b.local_addr(), "witness").await;
    connect(&a, &b).await;
    // the younger "dup" is killed; the older one stays
    let seen = newer.closed().await;
    assert!(
        seen.iter()
            .any(|(t, p)| *t == ty::NOTICE && p.contains("collision")),
        "{seen:?}"
    );
    until("one dup left", || {
        b.online().iter().filter(|n| *n == "dup").count() == 1
    })
    .await;
    assert_eq!(a.online().iter().filter(|n| *n == "dup").count(), 1);
    // the survivor is the one on alpha: witness (on beta) can message it
    witness.send(ty::PRIVATE_MSG, "dup still there?").await;
    assert_eq!(old.wait(ty::PRIVATE_MSG).await, "witness still there?");
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn logging_in_with_a_nick_that_is_online_elsewhere() {
    let (a, b) = pair().await;
    let _alice = Raw::login(a.local_addr(), "alice").await;
    until("synced", || b.online().contains(&"alice".to_owned())).await;
    // a second login of the nick on the other server does not leave two of them
    let mut second = Raw::connect(b.local_addr()).await;
    second
        .send(ty::LOGIN, "alice other 6699 \"WinMX v3.54 beta 4\" 8")
        .await;
    // refused (wrong password for a nick registered elsewhere is not knowable here, so either
    // way) the nick must not exist twice once things settle
    let _ = second.next_opt().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(a.online().iter().filter(|n| *n == "alice").count(), 1);
    assert_eq!(b.online().iter().filter(|n| *n == "alice").count(), 1);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn existing_state_is_exchanged_when_servers_link() {
    let a = named("alpha.nap").await;
    let b = named("beta.nap").await;
    let mut alice = Raw::login(a.local_addr(), "alice").await;
    let mut bob = Raw::login(b.local_addr(), "bob").await;
    alice.send(ty::CHANNEL_JOIN, "#pre").await;
    alice.wait(ty::CHANNEL_JOIN_OK).await;
    bob.send(ty::CHANNEL_JOIN, "#pre").await;
    bob.wait(ty::CHANNEL_JOIN_OK).await;
    bob.share("C:\\pre\\early song.mp3", 5000, 128, 44100, 100)
        .await;
    bob.barrier().await;
    a.register_account("boss", "pw", "", Level::Admin)
        .expect("ok");
    let mut boss = Raw::login(a.local_addr(), "boss").await;
    boss.send(ty::BAN, "banned \"sync me\"").await;
    boss.barrier().await;
    connect(&a, &b).await;
    until("users", || {
        a.online().contains(&"bob".to_owned()) && b.online().contains(&"alice".to_owned())
    })
    .await;
    // the channel is shared: a message from alice reaches bob
    tokio::time::sleep(Duration::from_millis(200)).await;
    alice
        .send(ty::CHANNEL_PUBLIC, "#pre together at last")
        .await;
    assert_eq!(
        bob.wait(ty::CHANNEL_MESSAGE).await,
        "#pre alice together at last"
    );
    // so are the ban list and the shares
    let e = Raw::login_fail(b.local_addr(), "banned pw 6699 \"x\" 3").await;
    assert!(e.to_lowercase().contains("ban"), "{e}");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    alice.send(ty::SEARCH, "FILENAME CONTAINS \"early\"").await;
    assert!(
        alice
            .wait(ty::SEARCH_RESULT)
            .await
            .contains("early song.mp3")
    );
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn dropping_a_link_removes_the_far_side_everywhere() {
    let (a, b) = pair().await;
    let mut alice = Raw::login(a.local_addr(), "alice").await;
    let mut bob = Raw::login(b.local_addr(), "bob").await;
    until("synced", || a.online().contains(&"bob".to_owned())).await;
    alice.send(ty::CHANNEL_JOIN, "#split").await;
    alice.wait(ty::CHANNEL_JOIN_OK).await;
    bob.send(ty::CHANNEL_JOIN, "#split").await;
    bob.wait(ty::CHANNEL_JOIN_OK).await;
    alice.wait(ty::CHANNEL_USER_JOINED).await;
    let mut events = a.events();
    // beta goes away
    b.shutdown().await;
    until("beta gone", || a.links().is_empty()).await;
    assert_eq!(a.online(), ["alice"]);
    // alice is told bob left the channel
    let l = alice.wait(ty::CHANNEL_USER_LEFT).await;
    assert!(l.starts_with("#split bob "), "{l}");
    // and sees no remote members when she asks
    alice.send(ty::CHANNEL_USERS, "#split").await;
    let m = alice.wait(ty::CHANNEL_USER_ENTRY).await;
    assert!(m.starts_with("#split alice "), "{m}");
    alice.wait(ty::CHANNEL_USERS).await;
    let mut down = false;
    while let Ok(Ok(e)) = tokio::time::timeout(Duration::from_millis(300), events.recv()).await {
        down |= matches!(e, ServerEvent::LinkDown { ref name } if name == "beta.nap");
    }
    assert!(down);
    // a PM to the vanished user fails cleanly
    alice.send(ty::PRIVATE_MSG, "bob you there").await;
    alice.wait_notice("not currently online").await;
    a.shutdown().await;
    let _ = bob.closed().await;
}

#[tokio::test]
async fn admin_can_unlink_and_relink() {
    let (a, b) = pair().await;
    a.register_account("boss", "pw", "", Level::Admin)
        .expect("ok");
    let mut boss = Raw::login(a.local_addr(), "boss").await;
    let _bob = Raw::login(b.local_addr(), "bob").await;
    until("synced", || a.online().contains(&"bob".to_owned())).await;
    boss.send(ty::LIST_LINKS, "").await;
    let l = boss.wait(ty::LIST_LINKS).await;
    assert!(l.contains("beta.nap"), "{l}");
    boss.send(ty::UNLINK_SERVER, "beta.nap \"maintenance\"")
        .await;
    until("unlinked", || a.links().is_empty() && b.links().is_empty()).await;
    assert!(!a.online().contains(&"bob".to_owned()));
    // relink by admin command
    boss.send(ty::LINK_SERVER, "beta.nap").await;
    until("relinked", || a.links() == ["beta.nap"]).await;
    until("bob back", || a.online().contains(&"bob".to_owned())).await;
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn a_chain_of_three_servers_routes_through_the_middle() {
    let a = named("alpha.nap").await;
    let b = named("beta.nap").await;
    let c = named("gamma.nap").await;
    connect(&a, &b).await;
    connect(&b, &c).await;
    until("alpha learns gamma", || {
        a.known_servers().contains(&"gamma.nap".to_owned())
    })
    .await;
    until("gamma learns alpha", || {
        c.known_servers().contains(&"alpha.nap".to_owned())
    })
    .await;
    let mut alice = Raw::login(a.local_addr(), "alice").await;
    let mut carol = Raw::login(c.local_addr(), "carol").await;
    until("synced", || {
        a.online().contains(&"carol".to_owned()) && c.online().contains(&"alice".to_owned())
    })
    .await;
    alice.send(ty::PRIVATE_MSG, "carol over two hops").await;
    assert_eq!(carol.wait(ty::PRIVATE_MSG).await, "alice over two hops");
    alice.send(ty::WHOIS, "carol").await;
    assert!(alice.wait(ty::WHOIS_REPLY).await.starts_with("carol"));
    alice.send(ty::CHANNEL_JOIN, "#three").await;
    alice.wait(ty::CHANNEL_JOIN_OK).await;
    carol.send(ty::CHANNEL_JOIN, "#three").await;
    carol.wait(ty::CHANNEL_JOIN_OK).await;
    carol
        .send(ty::CHANNEL_PUBLIC, "#three hello from gamma")
        .await;
    assert_eq!(
        alice.wait(ty::CHANNEL_MESSAGE).await,
        "#three carol hello from gamma"
    );
    // the middle server dies: both ends lose the other side
    b.shutdown().await;
    until("alpha lost gamma", || {
        !a.known_servers().contains(&"gamma.nap".to_owned())
            && !a.online().contains(&"carol".to_owned())
    })
    .await;
    until("gamma lost alpha", || {
        !c.online().contains(&"alice".to_owned())
    })
    .await;
    assert!(
        alice
            .wait(ty::CHANNEL_USER_LEFT)
            .await
            .starts_with("#three carol ")
    );
    a.shutdown().await;
    c.shutdown().await;
}

#[tokio::test]
async fn a_loop_in_the_topology_is_refused() {
    let a = named("alpha.nap").await;
    let b = named("beta.nap").await;
    let c = named("gamma.nap").await;
    connect(&a, &b).await;
    connect(&b, &c).await;
    until("alpha learns gamma", || {
        a.known_servers().contains(&"gamma.nap".to_owned())
    })
    .await;
    // gamma → alpha would close a triangle
    introduce(&c, &a);
    c.link_to("alpha.nap").expect("configured");
    tokio::time::sleep(Duration::from_millis(500)).await;
    // still a tree: nobody lost anything and both servers stay reachable
    let mut alice = Raw::login(a.local_addr(), "alice").await;
    let mut carol = Raw::login(c.local_addr(), "carol").await;
    until("synced", || a.online().contains(&"carol".to_owned())).await;
    alice.send(ty::PRIVATE_MSG, "carol still one copy").await;
    assert_eq!(carol.wait(ty::PRIVATE_MSG).await, "alice still one copy");
    carol.assert_none(ty::PRIVATE_MSG).await;
    a.shutdown().await;
    b.shutdown().await;
    c.shutdown().await;
}

// ---- the captured link streams (07 §12, vectors `link_stream_*`) ----

fn stream_vector(name: &str) -> (Vec<u8>, usize, Vec<(u16, String)>) {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/opennap.json"
    ))
    .expect("vectors");
    let all: serde_json::Value = serde_json::from_str(&text).expect("json");
    let v = all
        .as_array()
        .expect("array")
        .iter()
        .find(|v| v["name"] == name)
        .unwrap_or_else(|| panic!("no vector {name}"));
    let bytes = hex::decode(v["stream_hex"].as_str().expect("hex")).expect("valid hex");
    let plain = usize::try_from(v["plain_prefix_len"].as_u64().expect("prefix")).expect("fits");
    let frames = v["inflated_frames"]
        .as_array()
        .expect("frames")
        .iter()
        .map(|f| {
            (
                u16::try_from(f["type"].as_u64().expect("type")).expect("u16"),
                f["payload_ascii"].as_str().expect("payload").to_owned(),
            )
        })
        .collect();
    (bytes, plain, frames)
}

/// Inflate a captured stream and parse it with the library's own decoder.
fn inflate_vector(name: &str) -> Vec<(u16, String)> {
    let (bytes, plain, expected) = stream_vector(name);
    let mut z = Decompress::new(true);
    let mut out = vec![0u8; 64 * 1024];
    z.decompress(&bytes[plain..], &mut out, FlushDecompress::None)
        .expect("inflate");
    let made = usize::try_from(z.total_out()).expect("fits");
    let mut buf = BytesMut::from(&out[..made]);
    let mut got = Vec::new();
    while let Some(f) = NapCodec::default().decode(&mut buf).expect("frame") {
        // every captured frame must be understood by the link decoder
        LinkMsg::decode(f.ty, &f.payload).unwrap_or_else(|e| panic!("{name}: {} {e}", f.ty));
        got.push((f.ty, String::from_utf8_lossy(&f.payload).into_owned()));
    }
    assert!(buf.is_empty(), "{name}: trailing bytes");
    assert_eq!(got, expected, "{name}");
    got
}

#[test]
fn captured_streams_inflate_to_the_listed_frames() {
    inflate_vector("link_stream_initiator_to_peer");
    inflate_vector("link_stream_acceptor_to_peer");
}

#[test]
fn captured_digests_are_reproduced() {
    for (name, w) in [
        ("link_digest_initiator", "pwB"),
        ("link_digest_acceptor", "pwA"),
    ] {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/opennap.json"
        ))
        .expect("vectors");
        let all: serde_json::Value = serde_json::from_str(&text).expect("json");
        let v = all
            .as_array()
            .expect("array")
            .iter()
            .find(|v| v["name"] == name)
            .expect("vector");
        assert_eq!(v["prover_password"], w);
        assert_eq!(
            link_digest(
                v["verifier_nonce"].as_str().expect("n").as_bytes(),
                v["prover_nonce"].as_str().expect("n").as_bytes(),
                w.as_bytes()
            ),
            v["digest"].as_str().expect("d")
        );
    }
}

#[tokio::test]
async fn the_captured_initiator_stream_is_accepted_and_applied() {
    let frames = inflate_vector("link_stream_initiator_to_peer");
    let srv = unchecked_clock("nap-s2").await;
    let mut local = Raw::login(srv.local_addr(), "viewer").await;
    let mut p = raw_peer_named(&srv, "nap-s1", "pwB", "pwA").await;
    for (t, body) in &frames {
        p.send(*t, body).await;
    }
    // the peer's 10262 is acknowledged
    p.wait(ty::LINK_SYNC_ACK).await;
    until("captured users arrived", || {
        srv.online().iter().any(|n| n == "root") && srv.online().iter().any(|n| n == "alice")
    })
    .await;
    // root is Elite (606), alice was muzzled (622) and made Moderator (606)
    local.send(ty::WHOIS, "alice").await;
    let w = local.wait(ty::WHOIS_REPLY).await;
    assert!(w.starts_with("alice \"Moderator\""), "{w}");
    assert!(w.contains("Muzzled"), "{w}");
    assert!(w.contains("\"alicec 2.0\""), "{w}");
    local.send(ty::WHOIS, "root").await;
    assert!(
        local
            .wait(ty::WHOIS_REPLY)
            .await
            .starts_with("root \"Elite\"")
    );
    // both joined #coll (400 :nick, with 10204 for the operator flag)
    local.send(ty::CHANNEL_JOIN, "#coll").await;
    local.wait(ty::CHANNEL_JOIN_OK).await;
    let mut members = Vec::new();
    loop {
        let (t, m) = local.next().await;
        match t {
            ty::CHANNEL_MEMBER => members.push(m),
            ty::CHANNEL_MEMBERS_END => break,
            _ => {}
        }
    }
    assert!(
        members.iter().any(|m| m.starts_with("#coll alice ")),
        "{members:?}"
    );
    assert!(
        members.iter().any(|m| m.starts_with("#coll root ")),
        "{members:?}"
    );
    // a public message from a remote user is delivered to local members
    p.send(ty::CHANNEL_PUBLIC, ":root #coll hello from the capture")
        .await;
    assert_eq!(
        local.wait(ty::CHANNEL_MESSAGE).await,
        "#coll root hello from the capture"
    );
    drop(p);
    until("netsplit", || {
        srv.links().is_empty() && srv.online() == ["viewer"]
    })
    .await;
    srv.shutdown().await;
}

#[tokio::test]
async fn the_captured_acceptor_stream_collision_and_quit() {
    let frames = inflate_vector("link_stream_acceptor_to_peer");
    let srv = unchecked_clock("nap-s1").await;
    let mut p = raw_peer_named(&srv, "nap-s2", "pwA", "pwB").await;
    for (t, body) in &frames {
        p.send(*t, body).await;
    }
    p.wait(ty::LINK_SYNC_ACK).await;
    // the capture ends with bob logging in (quoted speed) and quitting again; alice stays
    until("alice stays, bob gone", || {
        srv.online() == ["alice"] && srv.links() == ["nap-s2"]
    })
    .await;
    srv.shutdown().await;
}

#[tokio::test]
async fn frames_to_a_peer_arrive_inflatable_and_in_sync_order() {
    let srv = named("nap-s1").await;
    let _alice = Raw::login(srv.local_addr(), "alice").await;
    let mut p = raw_peer(&srv).await;
    let mut order = Vec::new();
    loop {
        let (t, _) = p.next().await;
        if t == ty::LINK_SYNC_END {
            break;
        }
        order.push(t);
    }
    assert_eq!(order.first(), Some(&ty::LINK_TIME), "{order:?}");
    let login = order.iter().position(|t| *t == ty::LOGIN).expect("login");
    assert!(login > 0);
    srv.shutdown().await;
}

#[tokio::test]
async fn captured_relays_are_understood() {
    let srv = named("nap-s2").await;
    let mut alice = Raw::login_with(srv.local_addr(), "alice", "pw", 7001, 7).await;
    alice
        .share(
            "C:\\music\\alice - linksong.mp3",
            4_000_000,
            128,
            44100,
            200,
        )
        .await;
    alice.barrier().await;
    alice.send(ty::CHANNEL_JOIN, "#linktest").await;
    alice.wait(ty::CHANNEL_JOIN_OK).await;
    let mut p = raw_peer_named(&srv, "nap-s1", "pwB", "pwA").await;
    let login = vector("link_login_remote_quoted_speed");
    p.send(login.ty, &login.payload).await;
    until("carol visible", || {
        srv.online().iter().any(|n| n == "carol")
    })
    .await;
    p.send(ty::CHANNEL_JOIN, ":carol #linktest").await;
    assert!(
        alice
            .wait(ty::CHANNEL_USER_JOINED)
            .await
            .starts_with("#linktest carol ")
    );

    let pm = vector("link_pm_205");
    p.send(pm.ty, &pm.payload).await;
    assert_eq!(alice.wait(ty::PRIVATE_MSG).await, "carol hi across");
    let public = vector("link_public_402");
    p.send(public.ty, &public.payload).await;
    assert_eq!(
        alice.wait(ty::CHANNEL_MESSAGE).await,
        "#linktest carol hello link"
    );
    let ping = vector("link_ping_751");
    p.send(ping.ty, &ping.payload).await;
    assert_eq!(alice.wait(ty::PING_USER).await, "carol");
    // 607 as relayed by the downloader's server: the uploader is asked
    let dl = vector("link_download_607");
    p.send(dl.ty, &dl.payload).await;
    let up = alice.wait(ty::UPLOAD_REQUEST).await;
    assert_eq!(up, "carol \"C:\\music\\alice - linksong.mp3\"");
    alice.send(ty::UPLOAD_ACCEPT, &up).await;
    // the answer goes back encapsulated (10018) as a complete client frame
    let enc = p.wait_frame(ty::LINK_ENCAP).await.payload;
    assert!(enc.starts_with(b":nap-s2 carol "), "{enc:?}");
    let raw = &enc[":nap-s2 carol ".len()..];
    let inner = LinkMsg::encap_inner(raw).expect("one frame");
    assert_eq!(inner.ty, ty::DOWNLOAD_ACK);
    let body = String::from_utf8_lossy(&inner.payload).into_owned();
    assert!(
        body.starts_with("alice 16777343 7001 \"C:\\music\\alice - linksong.mp3\" "),
        "{body}"
    );
    // and a 10018 coming in is written to the local client unchanged
    let packet = NapFrame::new(ty::NOTICE, Bytes::from_static(b"hello through the tunnel"));
    let m = LinkMsg::encap(NapText::from("nap-s1"), NapText::from("alice"), &packet)
        .expect("encap")
        .encode();
    p.send_frame(m).await;
    assert_eq!(alice.wait(ty::NOTICE).await, "hello through the tunnel");
    // browse (211 with the max) is answered through encapsulation too
    let br = vector("link_browse_211");
    p.send(br.ty, &br.payload).await;
    let enc = p.wait_frame(ty::LINK_ENCAP).await.payload;
    assert!(enc.starts_with(b":nap-s2 carol "), "{enc:?}");
    srv.shutdown().await;
}

#[tokio::test]
async fn a_link_login_with_the_wrong_password_is_killed_and_registration_sent() {
    let srv = named("nap-s2").await;
    srv.register_account("zed", "zpw", "", Level::User)
        .expect("registered");
    srv.register_account("mod1", "pw", "", Level::Moderator)
        .expect("registered");
    let mut p = raw_peer_named(&srv, "nap-s1", "pwB", "pwA").await;
    let login =
        |pw: &str| format!("zed {pw} 7040 \"zedc\" 5 unknown 1797193816 508433094 nap-s1 58512");
    p.send(ty::LOGIN, &login("*")).await;
    let kill = p.wait(ty::KILL).await;
    assert_eq!(kill, ":nap-s2 zed \"Invalid Password\"");
    let reg = p.wait(ty::LINK_REGISTRATION).await;
    assert!(reg.starts_with(":nap-s2 zed "), "{reg}");
    assert!(reg.contains(" User "), "{reg}");
    assert!(!srv.online().iter().any(|n| n == "zed"));
    // the password as typed is accepted, and a moderator sees the source port
    p.send(ty::LOGIN, &login("zpw")).await;
    until("zed arrived", || srv.online().iter().any(|n| n == "zed")).await;
    let mut m = Raw::login_with(srv.local_addr(), "mod1", "pw", 6699, 5).await;
    m.send(ty::WHOIS, "zed").await;
    let w = m.wait(ty::WHOIS_REPLY).await;
    assert!(w.contains(" 198.18.78.30 58512 7040 unknown"), "{w}");
}

#[tokio::test]
async fn a_firewalled_uploader_pushes_a_file_across_servers() {
    let (a, b) = pair().await;
    let path = "C:\\bobmusic\\bob - pushsong.mp3";
    let mut bob = Raw::login_with(b.local_addr(), "bob", "pw", 0, 5).await;
    bob.share(path, 3000, 128, 44100, 200).await;
    bob.barrier().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let dl_port = listener.local_addr().expect("addr").port();
    let mut alice = Raw::login_with(a.local_addr(), "alice", "pw", dl_port, 8).await;
    until("bob visible on A", || a.online().iter().any(|n| n == "bob")).await;

    // 203 → an immediate 204 with port 0
    alice
        .send(ty::DOWNLOAD_REQUEST, &format!("bob \"{path}\""))
        .await;
    let ack = alice.wait(ty::DOWNLOAD_ACK).await;
    let w = words(&ack);
    assert_eq!((w[0], w[2]), ("bob", "0"), "{ack}");
    // nothing reaches bob before the 500
    bob.assert_none(ty::UPLOAD_REQUEST).await;
    alice
        .send(ty::PUSH_REQUEST, &format!("bob \"{path}\""))
        .await;
    let up = bob.wait(ty::UPLOAD_REQUEST).await;
    assert!(up.starts_with(&format!("alice \"{path}\"")), "{up}");
    // 608 → 501 with alice's address and port
    bob.send(ty::UPLOAD_ACCEPT, &format!("alice \"{path}\""))
        .await;
    let push = bob.wait(ty::PUSH).await;
    let w = words(&push);
    assert_eq!(w[0], "alice", "{push}");
    assert_eq!(w[1], "16777343", "{push}");
    assert_eq!(w[2], dl_port.to_string(), "{push}");

    // the push connection: bob connects to alice and sends the bytes
    let data: Vec<u8> = (0..3000u32).map(|i| (i * 7 % 251) as u8).collect();
    let sent = data.clone();
    let name = path.to_owned();
    let uploader = tokio::spawn(async move {
        let mut s = TcpStream::connect(("127.0.0.1", dl_port))
            .await
            .expect("connect");
        let mut one = [0u8; 1];
        s.read_exact(&mut one).await.expect("1");
        assert_eq!(one[0], b'1');
        s.write_all(format!("SENDbob \"{name}\" {}", sent.len()).as_bytes())
            .await
            .expect("send");
        let mut off = [0u8; 1];
        s.read_exact(&mut off).await.expect("offset");
        assert_eq!(off[0], b'0');
        s.write_all(&sent).await.expect("bytes");
    });
    let (mut s, _) = listener.accept().await.expect("accept");
    s.write_all(b"1").await.expect("1");
    let mut head = Vec::new();
    while !head.ends_with(b" 3000") {
        let mut b1 = [0u8; 1];
        s.read_exact(&mut b1).await.expect("head");
        head.push(b1[0]);
    }
    assert!(head.starts_with(b"SENDbob \"C:"), "{head:?}");
    s.write_all(b"0").await.expect("offset");
    let mut got = vec![0u8; 3000];
    s.read_exact(&mut got).await.expect("body");
    assert_eq!(got, data);
    uploader.await.expect("uploader");
    a.shutdown().await;
    b.shutdown().await;
}

/// The three-server captures, replayed from the point of view of the middle server.
#[tokio::test]
async fn the_captured_three_server_frames_are_applied() {
    let srv = named("nap-s2").await;
    let mut erin = Raw::login_with(srv.local_addr(), "erin", "pw", 0, 5).await;
    erin.share("C:\\music\\erin - erinsong.mp3", 3_000_000, 128, 44100, 200)
        .await;
    let mut dave = Raw::login_with(srv.local_addr(), "dave", "pw", 7040, 5).await;
    dave.share("C:\\music\\dave - davesong.mp3", 3_000_000, 128, 44100, 200)
        .await;
    erin.barrier().await;
    dave.barrier().await;
    let mut p = raw_peer_named(&srv, "nap-s1", "pwB", "pwA").await;
    let send = |name: &'static str| {
        let v = vector(name);
        (v.ty, v.payload)
    };
    let (t, body) = send("link3_login_typed_password");
    assert_eq!(t, ty::LOGIN);
    p.send(
        t,
        &body
            .replace("zed zpw 7040 \"zedc\"", "carol pw 7000 \"carolc\"")
            .replace("nap-s2", "nap-s1"),
    )
    .await;
    until("carol arrived", || {
        srv.online().iter().any(|n| n == "carol")
    })
    .await;

    // 10019: a far server behind the peer becomes known
    let (t, body) = send("link3_10019_s1_view");
    p.send(t, &body.replace("nap-s2 56233", "nap-s1 56233"))
        .await;
    until("far server known", || {
        srv.known_servers().iter().any(|n| n == "nap-s3")
    })
    .await;

    // the channel burst: members, limit, mode, channel ban, then a network ban
    p.send(ty::CHANNEL_JOIN, ":carol #sync").await;
    for name in [
        "link3_826_burst",
        "link3_10209_burst",
        "link3_422_burst",
        "link3_612_burst",
    ] {
        let (t, body) = send(name);
        p.send(t, &body).await;
    }
    // double spaces in a 10204 are tolerated
    let (t, body) = send("link3_10204_double_space");
    p.send(t, &body).await;
    let mut bad = Raw::login(srv.local_addr(), "badguy").await;
    bad.send(ty::CHANNEL_JOIN, "#sync").await;
    let e = bad.wait_notice("").await;
    assert!(!e.is_empty());
    let e = Raw::login_fail(srv.local_addr(), "baduser pw 6699 \"c\" 5").await;
    assert!(e.to_lowercase().contains("banned"), "{e}");

    // a download request for a firewalled uploader: encapsulated 204 with port 0
    let (t, body) = send("link3_203_firewalled_relay");
    p.send(t, &body).await;
    let enc = p.wait_frame(ty::LINK_ENCAP).await.payload;
    let inner = LinkMsg::encap_inner(&enc[":nap-s2 carol ".len()..]).expect("one frame");
    assert_eq!(inner.ty, ty::DOWNLOAD_ACK);
    let text = String::from_utf8_lossy(&inner.payload).into_owned();
    assert!(
        text.starts_with("erin ") && text.contains(" 0 \"C:\\music\\erin"),
        "{text}"
    );
    // the push request (a 607 for a firewalled uploader) reaches erin
    let (t, body) = send("link3_607_from_500");
    p.send(t, &body).await;
    assert!(
        erin.wait(ty::UPLOAD_REQUEST)
            .await
            .starts_with("carol \"C:\\music\\erin")
    );
    // a download request for a reachable uploader, with the speed
    let (t, body) = send("link3_607_forwarded_with_speed");
    p.send(t, &body).await;
    assert!(
        dave.wait(ty::UPLOAD_REQUEST)
            .await
            .starts_with("carol \"C:\\music\\dave")
    );
    // direct browse and its answer, built on the browser's own server
    let (t, body) = send("link3_640");
    p.send(t, &body).await;
    assert!(erin.wait(ty::DIRECT_BROWSE).await.starts_with("carol"));
    erin.send(ty::DIRECT_BROWSE_ACCEPT, "carol").await;
    let (t, body) = send("link3_641_relay");
    assert_eq!(p.wait(t).await, body, "relayed 641");
    // data-port error notice
    let (t, body) = send("link3_626");
    p.send(t, &body).await;
    assert!(dave.wait(ty::CANT_CONNECT).await.starts_with("carol"));
    // browse with the requester's limit
    let (t, body) = send("link3_211_relay");
    p.send(t, &body).await;
    let enc = p.wait_frame(ty::LINK_ENCAP).await.payload;
    let inner = LinkMsg::encap_inner(&enc[":nap-s2 carol ".len()..]).expect("one frame");
    assert_eq!(inner.ty, ty::BROWSE_ENTRY);
    // a remote typed search is answered with the id echoed
    let (t, body) = send("link3_10015_typed");
    p.send(t, &body).await;
    assert!(p.wait(ty::LINK_SEARCH_END).await.starts_with("NSSDVGUN"));

    // a bad nick gets the unquoted type-10 text
    let v = vector("bad_nick_10");
    let mut c = Raw::connect(srv.local_addr()).await;
    c.send(ty::LOGIN, "-dash pw 6699 \"c\" 5").await;
    let (t, text) = c.next().await;
    assert_eq!((t, text), (ty::NICK_INVALID, v.payload));
    srv.shutdown().await;
}

#[tokio::test]
async fn a_server_quit_takes_the_servers_behind_it_along() {
    let srv = named("nap-s2").await;
    let mut p = raw_peer_named(&srv, "nap-s1", "pwB", "pwA").await;
    p.send(ty::LINK_INFO, "nap-s1 5000 nap-s3 5001 2").await;
    p.send(ty::LINK_INFO, "nap-s3 5001 nap-s4 5002 3").await;
    until("both known", || {
        let k = srv.known_servers();
        k.iter().any(|n| n == "nap-s3") && k.iter().any(|n| n == "nap-s4")
    })
    .await;
    p.send(ty::LINK_SERVER_QUIT, "nap-s3").await;
    until("both gone", || {
        let k = srv.known_servers();
        !k.iter().any(|n| n == "nap-s3") && !k.iter().any(|n| n == "nap-s4")
    })
    .await;
    assert!(srv.known_servers().iter().any(|n| n == "nap-s1"));
    srv.shutdown().await;
}

#[tokio::test]
async fn typed_shares_are_found_across_servers() {
    let (a, b) = pair().await;
    let mut sh = Raw::login_with(a.local_addr(), "sh", "pw", 7001, 5).await;
    sh.share("C:\\d\\zebra_quartz.bin", 200_000, 24, 16000, 600)
        .await;
    sh.barrier().await;
    let mut seeker = Raw::login_with(b.local_addr(), "seeker", "pw", 0, 5).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    seeker
        .send(ty::SEARCH, "FILENAME CONTAINS \"zebra\" TYPE any")
        .await;
    let r = seeker.wait(ty::SEARCH_RESULT).await;
    assert!(r.contains("zebra_quartz"), "{r}");
}

#[tokio::test]
async fn a_refusal_for_a_remote_user_travels_inside_a_10018() {
    let srv = named("nap-s2").await;
    let path = "C:\\music\\erin - erinsong.mp3";
    let mut erin = Raw::login_with(srv.local_addr(), "erin", "pw", 0, 5).await;
    erin.share(path, 3_000_000, 128, 44100, 200).await;
    erin.barrier().await;
    let mut p = raw_peer_named(&srv, "nap-s1", "pwB", "pwA").await;
    let v = vector("link3_login_typed_password");
    p.send(
        v.ty,
        &v.payload
            .replace("zed zpw 7040 \"zedc\"", "carol pw 0 \"carolc\"")
            .replace("nap-s2", "nap-s1"),
    )
    .await;
    until("carol arrived", || {
        srv.online().iter().any(|n| n == "carol")
    })
    .await;
    // carol (firewalled, on the peer) asks erin (firewalled, here) for the file
    p.send(ty::PUSH_REQUEST, &format!(":carol erin \"{path}\""))
        .await;
    let f = p.wait_frame(ty::LINK_ENCAP).await;
    let text = String::from_utf8_lossy(&f.payload).into_owned();
    assert!(text.starts_with(":nap-s2 carol "), "{text}");
    assert!(text.contains("Both you and erin are firewalled"), "{text}");
}

#[tokio::test]
async fn a_download_between_two_firewalled_users_is_answered_with_port_zero() {
    let srv = named("nap-s2").await;
    let path = "C:\\music\\erin - erinsong.mp3";
    let mut erin = Raw::login_with(srv.local_addr(), "erin", "pw", 0, 5).await;
    erin.share(path, 3_000_000, 128, 44100, 200).await;
    erin.barrier().await;
    let mut p = raw_peer_named(&srv, "nap-s1", "pwB", "pwA").await;
    let v = vector("link3_login_typed_password");
    p.send(
        v.ty,
        &v.payload
            .replace("zed zpw 7040 \"zedc\"", "carol pw 0 \"carolc\"")
            .replace("nap-s2", "nap-s1"),
    )
    .await;
    until("carol arrived", || {
        srv.online().iter().any(|n| n == "carol")
    })
    .await;
    p.send(ty::DOWNLOAD_REQUEST, &format!(":carol erin \"{path}\""))
        .await;
    let f = p.wait_frame(ty::LINK_ENCAP).await;
    let text = String::from_utf8_lossy(&f.payload).into_owned();
    assert!(text.starts_with(":nap-s2 carol "), "{text}");
    assert!(text.contains(&format!(" 0 \"{path}\" ")), "{text}");
    assert!(!text.contains("firewalled"), "{text}");
}

#[tokio::test]
async fn the_channel_burst_skips_default_levels_and_carries_the_time() {
    let srv = named("nap-s2").await;
    srv.register_account("op", "pw", "", Level::Moderator)
        .expect("registered");
    let mut op = Raw::login(srv.local_addr(), "op").await;
    op.send(ty::CHANNEL_JOIN, "#plain").await;
    op.send(ty::CHANNEL_JOIN, "#staff").await;
    op.send(ty::CHANNEL_LEVEL, "#staff Moderator").await;
    op.send(ty::CHANNEL_LIMIT, "#staff 50").await;
    op.barrier().await;
    let mut p = raw_peer_named(&srv, "nap-s1", "pwB", "pwA").await;
    let mut levels = Vec::new();
    let mut limits = Vec::new();
    while let Ok(Some(f)) = tokio::time::timeout(Duration::from_millis(400), p.try_frame()).await {
        let body = String::from_utf8_lossy(&f.payload).into_owned();
        if f.ty == ty::CHANNEL_LEVEL {
            levels.push(body);
        } else if f.ty == ty::CHANNEL_LIMIT {
            limits.push(body);
        }
    }
    assert_eq!(levels.len(), 1, "{levels:?}");
    let w = words(&levels[0]);
    assert_eq!(&w[..3], [":nap-s2", "#staff", "Moderator"], "{levels:?}");
    assert!(w[3].parse::<u64>().is_ok(), "{levels:?}");
    assert_eq!(limits.len(), 1, "{limits:?}");
    assert!(words(&limits[0])[3].parse::<u64>().is_ok(), "{limits:?}");
}

/// Everything the peer sends in the next 300 ms.
async fn drain(p: &mut ZPeer) -> Vec<NapFrame> {
    let mut v = Vec::new();
    while let Ok(Some(f)) = tokio::time::timeout(Duration::from_millis(300), p.try_frame()).await {
        v.push(f);
    }
    v
}

#[tokio::test]
async fn a_level_update_is_forwarded_verbatim_and_never_echoed() {
    let hub = named("nap-m1").await;
    hub.register_account("op", "pw", "", Level::Moderator)
        .expect("registered");
    let mut op = Raw::login(hub.local_addr(), "op").await;
    op.send(ty::CHANNEL_JOIN, "#lv").await;
    op.barrier().await;
    let mut s1 = raw_peer_named(&hub, "nap-s1", "pwB", "pwA").await;
    let mut s3 = raw_peer_named(&hub, "nap-s3", "pwB", "pwA").await;
    let quiet = |f: &NapFrame| f.ty == ty::CHANNEL_LEVEL;
    let _ = drain(&mut s1).await;
    let _ = drain(&mut s3).await;

    s3.send(ty::CHANNEL_LEVEL, ":nap-s3 #lv Moderator 1797198868")
        .await;
    let f = s1.wait_frame(ty::CHANNEL_LEVEL).await;
    assert_eq!(
        String::from_utf8_lossy(&f.payload),
        ":nap-s3 #lv Moderator 1797198868"
    );
    assert!(
        !drain(&mut s3).await.iter().any(quiet),
        "echoed to its origin"
    );

    // the older answer of the other side is applied and passed on with its own stamp, once
    s1.send(ty::CHANNEL_LEVEL, ":nap-s1 #lv User 1797198867")
        .await;
    let f = s3.wait_frame(ty::CHANNEL_LEVEL).await;
    assert_eq!(
        String::from_utf8_lossy(&f.payload),
        ":nap-s1 #lv User 1797198867"
    );
    assert!(
        !drain(&mut s1).await.iter().any(quiet),
        "echoed to its origin"
    );
    assert!(!drain(&mut s3).await.iter().any(quiet), "forwarded twice");
}

#[tokio::test]
async fn the_older_level_stamp_wins_and_the_burst_keeps_it() {
    let hub = named("nap-m1").await;
    let mut s1 = raw_peer_named(&hub, "nap-s1", "pwB", "pwA").await;
    let mut s3 = raw_peer_named(&hub, "nap-s3", "pwB", "pwA").await;
    let mut op = Raw::login(hub.local_addr(), "op").await;
    op.send(ty::CHANNEL_JOIN, "#lv").await;
    op.barrier().await;
    let quiet = |f: &NapFrame| f.ty == ty::CHANNEL_LEVEL;
    let _ = drain(&mut s1).await;
    let _ = drain(&mut s3).await;

    s3.send(ty::CHANNEL_LEVEL, ":nap-s3 #lv Moderator 1797198868")
        .await;
    let _ = s1.wait_frame(ty::CHANNEL_LEVEL).await;
    // a newer stamp loses: not applied, not passed on, not answered
    s1.send(ty::CHANNEL_LEVEL, ":nap-s1 #lv User 1797198875")
        .await;
    assert!(!drain(&mut s1).await.iter().any(quiet), "answered back");
    assert!(!drain(&mut s3).await.iter().any(quiet), "passed on");
    // the same setting again is not passed on either
    s1.send(ty::CHANNEL_LEVEL, ":nap-s1 #lv Moderator 1797198868")
        .await;
    assert!(!drain(&mut s3).await.iter().any(quiet), "repeat passed on");

    // a new peer's burst carries the stamp the level was set with, not the time of the burst
    let mut s4 = raw_peer_named(&hub, "nap-s4", "pwB", "pwA").await;
    let levels: Vec<String> = drain(&mut s4)
        .await
        .iter()
        .filter(|f| quiet(f))
        .map(|f| String::from_utf8_lossy(&f.payload).into_owned())
        .collect();
    assert_eq!(levels, [":nap-m1 #lv Moderator 1797198868"], "{levels:?}");
}

// ---- clock check, account records, whois notices ----

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

/// A scripted peer `raw.nap` with the synchronisation done on both sides.
async fn synced_peer(srv: &Server) -> ZPeer {
    let mut p = raw_peer(srv).await;
    p.send(ty::LINK_SYNC_END, "").await;
    p.wait(ty::LINK_SYNC_ACK).await;
    until("linked", || srv.links() == ["raw.nap"]).await;
    p
}

#[tokio::test]
async fn a_peer_clock_off_by_a_minute_warns_and_off_by_an_hour_drops_the_link() {
    let srv = named("nsrv.nap").await;
    let mut boss = Raw::login(srv.local_addr(), "boss").await;
    srv.set_level("boss", Level::Moderator).expect("level");
    boss.send(ty::USER_MODE, "+SERVER").await;
    boss.barrier().await;
    let mut p = synced_peer(&srv).await;

    // within the tolerance: nothing
    p.send(ty::LINK_TIME, &format!(":raw.nap {}", unix_now() + 5))
        .await;
    // past `warn_time_delta` (30 s) but not past `max_time_delta` (90 s): a notice, the link stays
    p.send(ty::LINK_TIME, &format!(":raw.nap {}", unix_now() - 60))
        .await;
    boss.wait_notice("the clock of raw.nap is").await;
    assert_eq!(srv.links(), ["raw.nap"]);

    // past `max_time_delta`: refused
    p.send(ty::LINK_TIME, &format!(":raw.nap {}", unix_now() + 3600))
        .await;
    until("link dropped", || srv.links().is_empty()).await;
    srv.shutdown().await;
}

#[tokio::test]
async fn account_records_from_a_peer_follow_the_older_record_and_only_native_hashes() {
    let srv = named("nsrv.nap").await;
    srv.register_account("olduser", "pw", "o@example.org", Level::User)
        .expect("account");
    let mut p = synced_peer(&srv).await;
    let hash = hash_password(b"other");
    let level_of = |nick: &str| {
        srv.accounts()
            .into_iter()
            .find(|a| a.nick == nick)
            .map(|a| (a.level, a.email))
    };

    // a record of a nick we do not know is adopted
    p.send(
        ty::LINK_REGISTRATION,
        &format!(":raw.nap newbie {hash} n@example.org Moderator 100 0"),
    )
    .await;
    until("adopted", || level_of("newbie").is_some()).await;
    assert_eq!(
        level_of("newbie"),
        Some((Level::Moderator, "n@example.org".into()))
    );

    // a hash in a foreign format is not taken over
    p.send(
        ty::LINK_REGISTRATION,
        ":raw.nap ghost sha256$abc g@example.org User 1 0",
    )
    .await;

    // our record is older than the peer's: it stays and is announced back
    p.send(
        ty::LINK_REGISTRATION,
        &format!(
            ":raw.nap olduser {hash} o2@example.org Admin {} 0",
            unix_now() + 1000
        ),
    )
    .await;
    let back = p.wait(ty::LINK_REGISTRATION).await;
    assert!(back.starts_with(":nsrv.nap olduser "), "{back}");
    assert_eq!(
        level_of("olduser"),
        Some((Level::User, "o@example.org".into()))
    );
    assert!(level_of("ghost").is_none());
    srv.shutdown().await;
}

#[tokio::test]
async fn staff_records_from_a_peer_are_ignored_when_adoption_is_off() {
    let srv = start_with(|c| {
        c.name = "nsrv.nap".into();
        c.link_adopt_staff = false;
    })
    .await;
    srv.register_account("boss", "pw", "b@example.org", Level::Admin)
        .expect("account");
    srv.register_account("plain", "pw", "p@example.org", Level::User)
        .expect("account");
    let mut p = synced_peer(&srv).await;
    let hash = hash_password(b"evil");
    // older records than ours: the takeover of a staff account, a promotion, a new staff account
    for rec in [
        format!(":raw.nap boss {hash} x@example.org User 1 0"),
        format!(":raw.nap plain {hash} x@example.org Admin 1 0"),
        format!(":raw.nap fresh {hash} x@example.org Moderator 100 0"),
        // an ordinary account is adopted as usual; the frames are handled in order
        format!(":raw.nap newbie {hash} n@example.org User 100 0"),
    ] {
        p.send(ty::LINK_REGISTRATION, &rec).await;
    }
    until("ordinary record adopted", || {
        srv.accounts().iter().any(|a| a.nick == "newbie")
    })
    .await;
    let accounts = srv.accounts();
    let find = |n: &str| accounts.iter().find(|a| a.nick == n);
    let boss = find("boss").expect("boss");
    assert_eq!(boss.level, Level::Admin);
    assert_ne!(boss.pass_hash, hash);
    assert_eq!(find("plain").expect("plain").level, Level::User);
    assert!(find("fresh").is_none());
    srv.shutdown().await;
}

#[tokio::test]
async fn a_peer_cannot_fill_the_user_table() {
    let srv = start_with(|c| {
        c.name = "nsrv.nap".into();
        c.max_users = 2;
    })
    .await;
    let _local = Raw::login(srv.local_addr(), "local").await;
    let mut p = synced_peer(&srv).await;
    let login = |n: &str| format!("{n} pw 7040 \"c\" 5 unknown 1797193816 508433094 raw.nap 58512");
    p.send(ty::LOGIN, &login("r1")).await;
    until("first remote user", || {
        srv.online().contains(&"r1".to_owned())
    })
    .await;
    p.send(ty::LOGIN, &login("r2")).await;
    let kill = p.wait(ty::KILL).await;
    assert!(
        kill.contains("r2") && kill.contains("server is full"),
        "{kill}"
    );
    assert!(!srv.online().contains(&"r2".to_owned()));
    srv.shutdown().await;
}

#[tokio::test]
async fn a_whois_notice_reaches_a_moderator_who_asked_for_them_and_travels_toward_remote_ones() {
    let srv = named("nsrv.nap").await;
    let mut boss = Raw::login(srv.local_addr(), "boss").await;
    let mut nosy = Raw::login(srv.local_addr(), "nosy").await;
    srv.set_level("boss", Level::Moderator).expect("level");
    boss.send(ty::USER_MODE, "+WHOIS").await;
    boss.barrier().await;
    let mut p = synced_peer(&srv).await;

    // 10024 :<sender> <nick> for a local moderator with the mode
    p.send(ty::LINK_WHOIS_NOTICE, ":remote boss").await;
    boss.wait_notice("remote has requested your info").await;

    // a remote moderator that is looked up is told through its link
    let rem = LinkMsg::UserLogin(UserLogin {
        login: Login {
            nick: NapText::from("rmod"),
            password: NapText::from("*").into(),
            port: 7000,
            client: NapText::from("peerclient 1.0"),
            speed: LinkSpeed::from_u32(5).expect("speed"),
            extra: NapText::from(""),
        },
        email: NapText::from("unknown"),
        connect_time: 1_700_000_000,
        ip: Ipv4Addr::new(10, 1, 2, 3),
        server: NapText::from("raw.nap"),
        server_port: 8888,
    })
    .encode();
    p.send(rem.ty, &String::from_utf8_lossy(&rem.payload)).await;
    p.send(ty::SET_LEVEL, ":raw.nap rmod Moderator").await;
    until("remote moderator", || {
        srv.online().contains(&"rmod".to_owned())
    })
    .await;
    nosy.send(ty::WHOIS, "rmod").await;
    assert_eq!(p.wait(ty::LINK_WHOIS_NOTICE).await, ":nosy rmod");
    srv.shutdown().await;
}

/// A scripted peer with the synchronisation done on both sides.
async fn synced_named(srv: &Server, name: &str) -> ZPeer {
    let mut p = raw_peer_named(srv, name, "in-pass", "out-pass").await;
    p.send(ty::LINK_SYNC_END, "").await;
    p.wait(ty::LINK_SYNC_ACK).await;
    until("linked", || srv.links().iter().any(|l| l == name)).await;
    p
}

fn account_of(srv: &Server, nick: &str) -> opennap::server::NapAccount {
    srv.accounts()
        .into_iter()
        .find(|a| a.nick == nick)
        .expect("the account exists")
}

#[tokio::test]
async fn a_password_or_email_change_of_a_local_user_is_flooded_to_every_peer() {
    let srv = named("nsrv.nap").await;
    srv.register_account("al", "pw1", "", Level::User)
        .expect("account");
    let mut p1 = synced_named(&srv, "raw1.nap").await;
    let mut p2 = synced_named(&srv, "raw2.nap").await;
    let mut al = Raw::login_with(srv.local_addr(), "al", "pw1", 6699, 5).await;

    al.send(ty::CHANGE_PASSWORD, "second-pw").await;
    al.send(ty::CHANGE_EMAIL, "al@example.org").await;
    for p in [&mut p1, &mut p2] {
        assert_eq!(p.wait(ty::CHANGE_PASSWORD).await, ":al second-pw");
        assert_eq!(p.wait(ty::CHANGE_EMAIL).await, ":al al@example.org");
    }
    assert_eq!(account_of(&srv, "al").email, "al@example.org");
    drop(al);
    until("al left", || !srv.online().iter().any(|n| n == "al")).await;
    // the new password is the one that works
    Raw::login_fail(srv.local_addr(), "al pw1 6699 \"c\" 5").await;
    let _al = Raw::login_with(srv.local_addr(), "al", "second-pw", 6699, 5).await;
    srv.shutdown().await;
}

#[tokio::test]
async fn a_password_or_email_change_from_a_peer_updates_the_held_account_and_goes_on() {
    let srv = named("nsrv.nap").await;
    srv.register_account("far", "farpw", "", Level::User)
        .expect("account");
    let mut p1 = synced_named(&srv, "raw1.nap").await;
    let mut p2 = synced_named(&srv, "raw2.nap").await;
    p1.send(
        ty::LOGIN,
        "far farpw 7040 \"farc\" 5 unknown 1797193816 508433094 raw1.nap 58512",
    )
    .await;
    until("far arrived", || srv.online().iter().any(|n| n == "far")).await;
    let before = account_of(&srv, "far").pass_hash;

    p1.send(ty::CHANGE_PASSWORD, ":far changed-pw").await;
    p1.send(ty::CHANGE_EMAIL, ":far far@example.org").await;
    until("applied", || {
        let a = account_of(&srv, "far");
        a.pass_hash != before && a.email == "far@example.org"
    })
    .await;
    assert!(opennap::server::verify_password(
        b"changed-pw",
        &account_of(&srv, "far").pass_hash
    ));
    // passed on to the other peer, not echoed to the one it came from
    assert_eq!(p2.wait(ty::CHANGE_PASSWORD).await, ":far changed-pw");
    assert_eq!(p2.wait(ty::CHANGE_EMAIL).await, ":far far@example.org");
    let echoed = drain(&mut p1).await;
    assert!(
        echoed
            .iter()
            .all(|f| f.ty != ty::CHANGE_PASSWORD && f.ty != ty::CHANGE_EMAIL)
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn an_adopted_account_record_is_flooded_on_and_an_identical_one_is_not() {
    let srv = named("nsrv.nap").await;
    srv.register_account("olduser", "pw", "o@example.org", Level::User)
        .expect("account");
    let created = account_of(&srv, "olduser").created;
    let mut p1 = synced_named(&srv, "raw1.nap").await;
    let mut p2 = synced_named(&srv, "raw2.nap").await;
    let hash = hash_password(b"other");

    // a tie goes to the received record
    p1.send(
        ty::LINK_REGISTRATION,
        &format!(":raw1.nap olduser {hash} t@example.org Moderator {created} 0"),
    )
    .await;
    until("tie adopted", || {
        account_of(&srv, "olduser").level == Level::Moderator
    })
    .await;
    let flooded = p2.wait(ty::LINK_REGISTRATION).await;
    assert!(flooded.starts_with(":raw1.nap olduser "), "{flooded}");

    // a strictly older record is adopted too
    p1.send(
        ty::LINK_REGISTRATION,
        &format!(
            ":raw1.nap olduser {hash} u@example.org Admin {} 0",
            created - 10
        ),
    )
    .await;
    until("older adopted", || {
        account_of(&srv, "olduser").level == Level::Admin
    })
    .await;
    p2.wait(ty::LINK_REGISTRATION).await;

    // the same record again changes nothing and is not passed on (no loop in a mesh)
    p1.send(
        ty::LINK_REGISTRATION,
        &format!(
            ":raw1.nap olduser {hash} u@example.org Admin {} 0",
            created - 10
        ),
    )
    .await;
    assert!(
        drain(&mut p2)
            .await
            .iter()
            .all(|f| f.ty != ty::LINK_REGISTRATION)
    );
    srv.shutdown().await;
}
