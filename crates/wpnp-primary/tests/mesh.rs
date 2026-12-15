//! Loopback scenarios: two primaries (127.0.0.1 and 127.0.0.2) linked over P-link and UDP, with
//! secondary clients of `wpnp-net` on both. Real sockets and real time with shortened timers.

#![allow(clippy::assert_is_empty)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use wpnp_cipher::{udp_decode_in_place, udp_encode, udp_token_generate};
use wpnp_net::Error as NetError;
use wpnp_net::secondary::{
    SearchOptions, Secondary, SecondaryConfig, SecondaryEvent, SecondaryEvents, ShareEntry, UserRef,
};
use wpnp_primary::{
    ChannelAnnouncer, NodeConfig, NodeEvent, NodeHandle, PrimaryNode, SeedKind, SlotLimits, Timers,
};
use wpnp_proto::Payload;
use wpnp_proto::cache::Blocklist;
use wpnp_proto::chat::id::LIST_REQUEST;
use wpnp_proto::chat::{Announce, ListEntry};
use wpnp_proto::frame::Frame;
use wpnp_proto::session::{FromPrimary, ToPrimary};
use wpnp_proto::transfer::relay::{Body, FailureBody, Packet};
use wpnp_proto::transfer::signal::{REQUEST_TIMED_OUT, RequestFile, UploadQueued};
use wpnp_proto::types::{FileHash, FileInfo, MediaInfo, PeerId, RawString};
use wpnp_proto::udp::tx::{Family, PmRequest, PmStatusReply, Step};
use wpnp_proto::udp::{LegacyProbe, LinkConfirm, LinkProbe, TxPacket, UdpMessage};

const A_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const B_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const LONG: Duration = Duration::from_secs(10);

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn timers() -> Timers {
    let mut t = Timers::default();
    t.tick = ms(20);
    t.link_keepalive = ms(100);
    t.link_idle = ms(1500);
    t.link_retry = ms(100);
    t.retry_node = ms(300);
    t.tx_resend = ms(300);
    t.tx_record = Duration::from_secs(5);
    t.whois = Duration::from_secs(2);
    t.browse_first = Duration::from_secs(2);
    t.browse_total = Duration::from_secs(5);
    t.alt_nodes = ms(300);
    t.channel_query = ms(100);
    t
}

fn limits() -> SlotLimits {
    SlotLimits::new(10, 10, 5, 5, 5)
}

/// The record of a node whose address is known (they bind loopback addresses).
async fn rec(n: &NodeHandle) -> wpnp_proto::cache::NodeRecord {
    n.wait_status(|s| s.own_ip.is_some(), LONG)
        .await
        .expect("own address");
    n.record().expect("record")
}

async fn start_with(
    ip: Ipv4Addr,
    name: &str,
    peers: &[wpnp_proto::cache::NodeRecord],
    limits: SlotLimits,
    channel: Option<Arc<dyn ChannelAnnouncer>>,
) -> NodeHandle {
    start_tuned(ip, name, peers, limits, channel, |_| {}, None).await
}

async fn start_tuned(
    ip: Ipv4Addr,
    name: &str,
    peers: &[wpnp_proto::cache::NodeRecord],
    limits: SlotLimits,
    channel: Option<Arc<dyn ChannelAnnouncer>>,
    tune: impl FnOnce(&mut NodeConfig),
    blocklist: Option<Blocklist>,
) -> NodeHandle {
    let mut cfg = NodeConfig::new(RawString::new(name).unwrap());
    cfg.tcp_bind = SocketAddrV4::new(ip, 0);
    cfg.udp_bind = SocketAddrV4::new(ip, 0);
    cfg.allow_private_own_ip = true;
    cfg.limits = Some(limits);
    cfg.timers = timers();
    cfg.peers = peers.to_vec();
    tune(&mut cfg);
    let mut b = PrimaryNode::builder(cfg);
    if let Some(c) = channel {
        b = b.channel_announcer(c);
    }
    if let Some(list) = blocklist {
        b = b.static_blocklist(list);
    }
    b.bind().await.unwrap().spawn()
}

/// Node B alone, node A that knows B, waiting until they are linked.
async fn mesh() -> (NodeHandle, NodeHandle) {
    mesh_with(None).await
}

async fn mesh_with(channel_on_b: Option<Arc<dyn ChannelAnnouncer>>) -> (NodeHandle, NodeHandle) {
    let b = start_with(B_IP, "nodeb", &[], limits(), channel_on_b).await;
    let a = start_with(A_IP, "nodea", &[rec(&b).await], limits(), None).await;
    for (n, other) in [(&a, B_IP), (&b, A_IP)] {
        let s = n
            .wait_status(|s| s.links == [other], LONG)
            .await
            .unwrap_or_else(|e| panic!("no link to {other}: {e}: {:?}", n.status()));
        assert_eq!(s.links, [other]);
    }
    (a, b)
}

fn entry(path: &str, size: u32) -> ShareEntry {
    ShareEntry {
        path: RawString::new(path).unwrap(),
        info: FileInfo {
            hash: FileHash {
                digest: [size as u8; 16],
                size,
            },
            size,
            media: MediaInfo::NONE,
        },
    }
}

async fn login(
    node: &NodeHandle,
    name: &str,
    share: Vec<ShareEntry>,
) -> (Secondary, SecondaryEvents) {
    let mut cfg = SecondaryConfig::new(RawString::new(name).unwrap());
    cfg.share = share;
    cfg.port = 7000;
    cfg.index_interval = ms(10);
    Secondary::connect_addr(node.tcp_addr(), cfg.clone())
        .await
        .unwrap()
}

/// The user as a client on the other node addresses it.
fn user_on(node: &NodeHandle, s: &Secondary) -> UserRef {
    UserRef::new(PeerId::new(node.udp_addr()), s.info().user_name.clone())
}

async fn next_event<T>(
    events: &mut SecondaryEvents,
    mut f: impl FnMut(SecondaryEvent) -> Option<T>,
) -> T {
    timeout(LONG, async {
        while let Some(e) = events.recv().await {
            if let Some(t) = f(e) {
                return t;
            }
        }
        panic!("session ended");
    })
    .await
    .expect("timed out waiting for an event")
}

#[tokio::test]
async fn links_stay_up_by_keepalive() {
    let (a, b) = mesh().await;
    // More than twice the idle limit of silence on the mesh: only the node's own keepalives can
    // keep the links alive.
    tokio::time::sleep(ms(3500)).await;
    assert_eq!(a.status().links, [B_IP]);
    assert_eq!(b.status().links, [A_IP]);
    assert_eq!(a.status().own_ip, Some(A_IP));
    assert_eq!(b.status().own_ip, Some(B_IP));
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn private_address_is_not_adopted_by_default() {
    let mut cfg = NodeConfig::new(RawString::new("lonely").unwrap());
    cfg.tcp_bind = SocketAddrV4::new(A_IP, 0);
    cfg.udp_bind = SocketAddrV4::new(A_IP, 0);
    cfg.timers = timers();
    let n = PrimaryNode::builder(cfg).bind().await.unwrap().spawn();
    tokio::time::sleep(ms(200)).await;
    assert_eq!(n.status().own_ip, None);
    n.shutdown().await;
}

#[tokio::test]
async fn search_crosses_the_mesh() {
    let (a, b) = mesh().await;
    let (_sb, _eb) = login(
        &b,
        "bobby123",
        vec![
            entry("Music\\Blue Song.mp3", 1000),
            entry("Music\\Other.mp3", 2000),
        ],
    )
    .await;
    let (sa, _ea) = login(&a, "alice123", vec![entry("Docs\\notes.txt", 10)]).await;
    tokio::time::sleep(ms(300)).await;

    let opts = SearchOptions::new().timeout(Duration::from_secs(5));
    let mut stream = sa.search("blue song", opts).unwrap();
    let r = timeout(LONG, stream.next())
        .await
        .expect("no result in time")
        .expect("search ended without a result");
    assert_eq!(r.file.path.as_bytes(), b"Music\\Blue Song.mp3");
    assert_eq!(r.file.size, 1000);
    assert_eq!(r.primary_ip, B_IP);
    assert_eq!(r.primary_udp_port, b.udp_addr().port());
    assert!(r.user.0.as_bytes().starts_with(b"bobby123"));

    // A hash search finds the same file.
    let mut by_hash = sa.search_hash([232; 16], opts).unwrap();
    let r = timeout(LONG, by_hash.next()).await.unwrap().unwrap();
    assert_eq!(r.file.path.as_bytes(), b"Music\\Blue Song.mp3");
    assert_eq!(a.metrics().searches_flooded, 2);
    assert!(b.metrics().results_sent >= 2);
    assert!(a.metrics().results_delivered >= 2);

    // A local result comes back without the mesh.
    let mut local = sa.search("notes", opts).unwrap();
    let r = timeout(LONG, local.next()).await.unwrap().unwrap();
    assert_eq!(r.file.path.as_bytes(), b"Docs\\notes.txt");

    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn whois_pm_and_browse_cross_the_mesh() {
    let (a, b) = mesh().await;
    let files = vec![
        entry("x\\one.mp3", 1),
        entry("x\\two.mp3", 2),
        entry("y\\three.mp3", 3),
    ];
    let (sb, mut eb) = login(&b, "bobby123", files).await;
    let (sa, mut ea) = login(&a, "alice123", Vec::new()).await;
    tokio::time::sleep(ms(300)).await;
    let bob = user_on(&b, &sb);
    let alice = user_on(&a, &sa);

    // Whois of a user on the other node.
    let w = sa.whois(&bob).await.unwrap();
    assert_eq!(w.file_count, 3);
    // Whois of an unknown user fails with the offline text.
    let ghost = UserRef::new(
        bob.peer.clone(),
        wpnp_proto::types::UserName(RawString::new("ghost_9999").unwrap()),
    );
    assert!(sa.whois(&ghost).await.is_err());

    // Private message, delivered and acknowledged.
    sa.send_pm(&bob, "hello bob").await.unwrap();
    let pm = next_event(&mut eb, |e| match e {
        SecondaryEvent::PrivateMessage(pm) => Some(pm),
        _ => None,
    })
    .await;
    assert_eq!(pm.text.as_bytes(), b"hello bob");
    assert_eq!(pm.from.user, alice.user);
    // And the other way round, to a user that does not exist.
    assert!(
        sb.send_pm(&UserRef::new(alice.peer.clone(), ghost.user.clone()), "x")
            .await
            .is_err()
    );
    sb.send_pm(&alice, "hi alice").await.unwrap();
    let pm = next_event(&mut ea, |e| match e {
        SecondaryEvent::PrivateMessage(pm) => Some(pm),
        _ => None,
    })
    .await;
    assert_eq!(pm.text.as_bytes(), b"hi alice");

    // Browse.
    let mut listing = sa.browse(&bob).await.unwrap();
    listing.sort_by(|x, y| x.path.as_bytes().cmp(y.path.as_bytes()));
    let paths: Vec<&[u8]> = listing.iter().map(|f| f.path.as_bytes()).collect();
    assert_eq!(paths, [&b"x\\one.mp3"[..], b"x\\two.mp3", b"y\\three.mp3"]);

    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn transfer_notices_are_relayed() {
    let (a, b) = mesh().await;
    let (sb, mut eb) = login(&b, "bobby123", Vec::new()).await;
    let (sa, mut ea) = login(&a, "alice123", Vec::new()).await;
    tokio::time::sleep(ms(200)).await;
    let bob = user_on(&b, &sb);

    let request = RequestFile {
        node: bob.peer.clone(),
        user: bob.user.clone(),
        path: RawString::new("x\\one.mp3").unwrap(),
        queue: false,
    };
    sa.send_frame(ToPrimary::RequestFile(request.clone()).to_frame().unwrap())
        .unwrap();
    let got = next_event(&mut eb, |e| match e {
        SecondaryEvent::Message(m @ FromPrimary::UploadRequest(_)) => Some(m),
        _ => None,
    })
    .await;
    let FromPrimary::UploadRequest(req) = got else {
        panic!("not an upload request: {got:?}");
    };
    assert_eq!(req.path.as_bytes(), b"x\\one.mp3");

    // A request to a node that never answers ends with the secondary's timeout notice
    // (05-transfer §3.7); an unknown user on a node that did answer ends silently.
    let ghost = RequestFile {
        node: PeerId::new(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 9), 9)),
        ..request
    };
    sa.send_frame(ToPrimary::RequestFile(ghost).to_frame().unwrap())
        .unwrap();
    let failure = next_event(&mut ea, |e| match e {
        SecondaryEvent::Message(FromPrimary::TransferFailure(x)) => Some(x),
        _ => None,
    })
    .await;
    assert_eq!(failure.status.as_bytes(), REQUEST_TIMED_OUT.as_bytes());

    a.shutdown().await;
    b.shutdown().await;
}

const BUSY: &[u8] = b"The server is busy. Try again later.";

fn file_request(to: &UserRef, i: usize) -> Frame {
    ToPrimary::RequestFile(RequestFile {
        node: to.peer.clone(),
        user: to.user.clone(),
        path: RawString::new(format!("x\\song{i}.mp3")).unwrap(),
        queue: false,
    })
    .to_frame()
    .unwrap()
}

/// The `UploadRequest`s that arrive within `window`.
async fn upload_requests(events: &mut SecondaryEvents, window: Duration) -> usize {
    let mut n = 0;
    let _ = timeout(window, async {
        while let Some(e) = events.recv().await {
            n += usize::from(matches!(
                e,
                SecondaryEvent::Message(FromPrimary::UploadRequest(_))
            ));
        }
    })
    .await;
    n
}

#[tokio::test]
async fn a_flooding_secondary_is_told_the_node_is_busy_but_the_local_user_is_not_limited() {
    let (a, b) = mesh().await;
    let (sb, mut eb) = login(&b, "bobby123", Vec::new()).await;
    let (sa, mut ea) = login(&a, "alice123", Vec::new()).await;
    let (local, _levents) = a.local_user().await.unwrap();
    tokio::time::sleep(ms(200)).await;
    let bob = user_on(&b, &sb);

    // Seven requests in a burst: five are relayed, the other two are refused at once.
    for i in 0..7 {
        sa.send_frame(file_request(&bob, i)).unwrap();
    }
    for _ in 0..2 {
        let f = next_event(&mut ea, |e| match e {
            SecondaryEvent::Message(FromPrimary::TransferFailure(x)) => Some(x),
            _ => None,
        })
        .await;
        assert_eq!(f.status.as_bytes(), BUSY);
        assert_eq!(f.user, bob.user);
    }
    assert_eq!(upload_requests(&mut eb, ms(700)).await, 5);

    // The node's own user is trusted: all twelve go through.
    for i in 0..12 {
        local.send_frame(file_request(&bob, i)).unwrap();
    }
    assert_eq!(upload_requests(&mut eb, ms(1500)).await, 12);

    a.shutdown().await;
    b.shutdown().await;
}

fn queued(to: &UserRef, i: usize, position: u32) -> Frame {
    ToPrimary::UploadQueued(UploadQueued {
        node: to.peer.clone(),
        user: to.user.clone(),
        path: RawString::new(format!("x\\song{i}.mp3")).unwrap(),
        position,
    })
    .to_frame()
    .unwrap()
}

#[tokio::test]
async fn answers_are_relayed_for_delivered_requests_and_not_counted_by_the_flood_guard() {
    let (a, b) = mesh().await;
    let (sb, mut eb) = login(&b, "bobby123", Vec::new()).await;
    let (local, mut levents) = a.local_user().await.unwrap();
    tokio::time::sleep(ms(200)).await;
    let bob = user_on(&b, &sb);

    // Nine requests reach bob (the local user is not limited); bob answers all nine, more than
    // the flood guard would let through.
    for i in 0..9 {
        local.send_frame(file_request(&bob, i)).unwrap();
    }
    let mut asked = Vec::new();
    while asked.len() < 9 {
        let r = next_event(&mut eb, |e| match e {
            SecondaryEvent::Message(FromPrimary::UploadRequest(r)) => Some(r),
            _ => None,
        })
        .await;
        asked.push(r);
    }
    for (i, r) in asked.iter().enumerate() {
        let q = UploadQueued {
            node: r.node.clone(),
            user: r.user.clone(),
            path: r.path.clone(),
            position: 1 + i as u32,
        };
        sb.send_frame(ToPrimary::UploadQueued(q).to_frame().unwrap())
            .unwrap();
    }
    for _ in 0..9 {
        next_event(&mut levents, |e| match e {
            SecondaryEvent::Message(FromPrimary::QueuePosition(p)) => Some(p),
            _ => None,
        })
        .await;
    }
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn an_answer_nobody_asked_for_is_not_relayed() {
    let (a, b) = mesh().await;
    let (sb, _eb) = login(&b, "bobby123", Vec::new()).await;
    let (sa, mut ea) = login(&a, "alice123", Vec::new()).await;
    tokio::time::sleep(ms(200)).await;
    let alice = user_on(&a, &sa);

    // Never asked, and a hundred of them.
    for i in 0..100 {
        sb.send_frame(queued(&alice, i, 1)).unwrap();
    }
    // One for a delivered request, but addressed to another node.
    let bob = user_on(&b, &sb);
    sa.send_frame(file_request(&bob, 0)).unwrap();
    let stray = ToPrimary::UploadQueued(UploadQueued {
        node: PeerId::new(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 77), 6257)),
        user: alice.user.clone(),
        path: RawString::new("x\\song0.mp3").unwrap(),
        position: 1,
    });
    sb.send_frame(stray.to_frame().unwrap()).unwrap();
    let got = timeout(ms(800), async {
        loop {
            match ea.recv().await {
                Some(SecondaryEvent::Message(FromPrimary::QueuePosition(p))) => return Some(p),
                Some(_) => {}
                None => return None,
            }
        }
    })
    .await;
    assert!(got.is_err(), "an unsolicited answer was relayed: {got:?}");
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn the_flood_limits_are_configurable() {
    let a = start_tuned(
        A_IP,
        "nodea",
        &[],
        limits(),
        None,
        |c| {
            c.flood_records = 2;
            c.flood_window = Duration::from_secs(60);
        },
        None,
    )
    .await;
    let (sa, mut ea) = login(&a, "alice123", Vec::new()).await;
    let ghost = UserRef::new(
        PeerId::new(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 9), 9)),
        sa.info().user_name.clone(),
    );
    for i in 0..3 {
        sa.send_frame(file_request(&ghost, i)).unwrap();
    }
    // The third is refused at once; the other two end with the timeout notice much later.
    let first = next_event(&mut ea, |e| match e {
        SecondaryEvent::Message(FromPrimary::TransferFailure(x)) => Some(x),
        _ => None,
    })
    .await;
    assert_eq!(first.status.as_bytes(), BUSY);
    a.shutdown().await;
}

#[tokio::test]
async fn one_address_cannot_fill_the_table_of_transfer_challenges() {
    let n = start_with(A_IP, "nodea", &[], limits(), None).await;
    let to = n.udp_addr();
    let greedy = UdpSocket::bind(SocketAddrV4::new(B_IP, 0)).await.unwrap();
    let offer = |i: u32| {
        // The first random byte does not reach the token (§9).
        let tok_a = udp_token_generate(0x41, [0, i as u8, (i >> 8) as u8, 0]);
        udp_encode(
            [9, 8, 7, 6],
            &UdpMessage::Transfer(Packet::Offer { tok_a })
                .to_bytes()
                .unwrap(),
        )
        .unwrap()
    };
    for i in 0..100 {
        greedy.send_to(&offer(i), to).await.unwrap();
    }
    let mut challenges = 0;
    let mut buf = vec![0u8; 2048];
    while let Ok(Ok(_)) = timeout(ms(500), greedy.recv_from(&mut buf)).await {
        challenges += 1;
    }
    assert_eq!(challenges, 32, "challenges one address was given");
    // Another address is not affected by what the first one holds.
    let other = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 3), 0))
        .await
        .unwrap();
    other.send_to(&offer(1000), to).await.unwrap();
    assert!(
        timeout(ms(1000), other.recv_from(&mut buf)).await.is_ok(),
        "no challenge for another address"
    );
    n.shutdown().await;
}

#[tokio::test]
async fn finished_exchanges_do_not_count_against_the_challenge_cap_of_an_address() {
    let n = start_with(A_IP, "nodea", &[], limits(), None).await;
    let (s, _events) = login(&n, "alice123", Vec::new()).await;
    let to = n.udp_addr();
    let busy = UdpSocket::bind(SocketAddrV4::new(B_IP, 0)).await.unwrap();
    let who = s.info().user_name.clone();
    // Forty complete exchanges from one address, more than the cap of unfinished ones.
    for i in 0..40_u32 {
        let tok_a = udp_token_generate(0x41, [0, i as u8, 0, 0]);
        let UdpMessage::Transfer(Packet::Challenge { tok_b, .. }) =
            exchange(&busy, to, &UdpMessage::Transfer(Packet::Offer { tok_a })).await
        else {
            panic!("no challenge for exchange {i}");
        };
        let body = Body::Failure(FailureBody {
            src: who.clone(),
            dst: who.clone(),
            path: RawString::new("x\\a.mp3").unwrap(),
            status: RawString::new("File not shared").unwrap(),
        });
        let reply = exchange(
            &busy,
            to,
            &UdpMessage::Transfer(Packet::Message { tok_a, tok_b, body }),
        )
        .await;
        assert!(
            matches!(reply, UdpMessage::Transfer(Packet::Delivered { .. })),
            "{reply:?}"
        );
    }
    n.shutdown().await;
}

struct Room;

impl ChannelAnnouncer for Room {
    fn announce(&self, token: u32) -> Option<Announce> {
        Some(Announce::new(
            token,
            3,
            50,
            7001,
            RawString::new("testroom").unwrap(),
            RawString::new("hello").unwrap(),
        ))
    }

    fn listing(&self) -> Option<ListEntry> {
        None
    }
}

#[tokio::test]
async fn channel_list_asks_the_mesh() {
    let (a, b) = mesh_with(Some(Arc::new(Room))).await;
    let (sa, mut ea) = login(&a, "alice123", Vec::new()).await;
    sa.send_frame(Frame::new(LIST_REQUEST, Bytes::new()))
        .unwrap();
    let entry = next_event(&mut ea, |e| match e {
        SecondaryEvent::Message(FromPrimary::ListEntry(l)) => Some(l),
        _ => None,
    })
    .await;
    assert_eq!((entry.users, entry.max), (3, 50));
    assert!(entry.name.as_bytes().starts_with(b"testroom"));
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn a_full_node_answers_like_a_cache() {
    let b = start_with(B_IP, "nodeb", &[], limits(), None).await;
    let a = start_with(
        A_IP,
        "nodea",
        &[rec(&b).await],
        SlotLimits::new(5, 1, 5, 5, 5),
        None,
    )
    .await;
    let (_first, _events) = login(&a, "alice123", Vec::new()).await;

    let cfg = SecondaryConfig::new(RawString::new("carol123").unwrap());
    let err = Secondary::connect_addr(a.tcp_addr(), cfg.clone())
        .await
        .expect_err("the node has no free slot");
    let NetError::CacheMode(nodes) = err else {
        panic!("expected a node list, got {err}");
    };
    assert!(
        nodes
            .iter()
            .any(|n| n.ip == B_IP && n.tcp_port == b.tcp_addr().port()),
        "{nodes:?}"
    );
    assert_eq!(a.status().secondaries, 1);
    a.shutdown().await;
    b.shutdown().await;
}

async fn exchange(sock: &UdpSocket, to: SocketAddrV4, m: &UdpMessage) -> UdpMessage {
    sock.send_to(
        &udp_encode([9, 8, 7, 6], &m.to_bytes().unwrap()).unwrap(),
        to,
    )
    .await
    .unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = timeout(LONG, sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let payload = udp_decode_in_place(&mut buf[..n]).unwrap().to_vec();
    UdpMessage::decode(&payload).unwrap()
}

/// The link set-up handshakes as a remote node drives them: `A`/`B`/`C` ending in `E` (free slot,
/// with the TCP port) and the legacy `5`/`2`/`3` ending in `4`.
#[tokio::test]
async fn udp_handshakes() {
    let n = start_with(A_IP, "nodea", &[], limits(), None).await;
    let sock = UdpSocket::bind(SocketAddrV4::new(B_IP, 0)).await.unwrap();
    let to = n.udp_addr();
    let token = udp_token_generate(0x55, [1, 2, 3, 4]);

    let probe = LinkProbe {
        token,
        spare_primary: 1,
        spare_secondary: 1,
        tcp_port: 4000,
    };
    let UdpMessage::LinkChallenge(b) = exchange(&sock, to, &UdpMessage::LinkProbe(probe)).await
    else {
        panic!("no challenge");
    };
    assert_eq!(b.echo, token);
    let reply = exchange(
        &sock,
        to,
        &UdpMessage::LinkConfirm(LinkConfirm {
            echo: b.echo_bytes(),
        }),
    )
    .await;
    let UdpMessage::LinkConnect(e) = reply else {
        panic!("expected a connect reply, got {reply:?}");
    };
    assert_eq!(e.tcp_port, n.tcp_addr().port());
    assert_eq!(e.your_ip, B_IP);
    assert_eq!(e.echo, b.echo_bytes());

    let legacy = LegacyProbe {
        token: udp_token_generate(0x66, [5, 6, 7, 8]),
        spare_primary: 1,
        spare_secondary: 1,
        tcp_port: 4000,
        location: 0,
    };
    let UdpMessage::LegacyChallenge(b) =
        exchange(&sock, to, &UdpMessage::LegacyProbe(legacy)).await
    else {
        panic!("no legacy challenge");
    };
    let reply = exchange(
        &sock,
        to,
        &UdpMessage::LegacyConfirm(LinkConfirm {
            echo: b.echo_bytes(),
        }),
    )
    .await;
    let UdpMessage::LegacyNodes(d) = reply else {
        panic!("expected a legacy node list, got {reply:?}");
    };
    assert_eq!(d.your_ip, B_IP);
    n.shutdown().await;
}

/// A datagram with the send address of `sock`, answered or not within `wait`.
async fn probe_silent(sock: &UdpSocket, to: SocketAddrV4, m: &UdpMessage, wait: Duration) -> bool {
    sock.send_to(
        &udp_encode([9, 8, 7, 6], &m.to_bytes().unwrap()).unwrap(),
        to,
    )
    .await
    .unwrap();
    let mut buf = vec![0u8; 2048];
    timeout(wait, sock.recv_from(&mut buf)).await.is_err()
}

/// Review #1, #14: the `'n'` datagram is not answered (it would reflect an announcement to any
/// forged source), and `'z'` addresses are not taken into the node table.
#[tokio::test]
async fn udp_heartbeat_is_not_reflected_and_node_addrs_are_ignored() {
    let n = start_with(A_IP, "nodea", &[], limits(), Some(Arc::new(Room))).await;
    let sock = UdpSocket::bind(SocketAddrV4::new(B_IP, 0)).await.unwrap();
    let to = n.udp_addr();
    assert!(
        probe_silent(&sock, to, &UdpMessage::Heartbeat { token: 77 }, ms(400)).await,
        "an announcement went back to the sender of a heartbeat"
    );
    let addrs = [
        SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 6257),
        SocketAddrV4::new(Ipv4Addr::new(8, 8, 4, 4), 6257),
        SocketAddrV4::new(Ipv4Addr::new(9, 9, 9, 9), 6257),
        SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 6257),
    ];
    assert!(probe_silent(&sock, to, &UdpMessage::NodeAddrs(addrs), ms(200)).await);
    assert_eq!(n.status().known_nodes, 0);
    n.shutdown().await;
}

/// Review #8: one address cannot hold more than `max_sessions_per_ip` sessions.
#[tokio::test]
async fn sessions_per_address_are_capped() {
    let n = start_tuned(
        A_IP,
        "nodea",
        &[],
        limits(),
        None,
        |c| c.max_sessions_per_ip = 2,
        None,
    )
    .await;
    let (_s1, _e1) = login(&n, "alice123", Vec::new()).await;
    let (_s2, _e2) = login(&n, "bobby123", Vec::new()).await;
    let cfg = SecondaryConfig::new(RawString::new("carol123").unwrap());
    assert!(
        Secondary::connect_addr(n.tcp_addr(), cfg.clone())
            .await
            .is_err(),
        "a third session from the same address was admitted"
    );
    assert_eq!(n.status().secondaries, 2);
    n.shutdown().await;
}

/// The community blocklist: sessions and datagrams from listed addresses are refused.
#[tokio::test]
async fn blocklisted_addresses_are_refused() {
    let list = Blocklist::parse(b"test:127.0.0.1-127.0.0.2\n");
    let n = start_tuned(A_IP, "nodea", &[], limits(), None, |_| {}, Some(list)).await;
    let cfg = SecondaryConfig::new(RawString::new("alice123").unwrap());
    assert!(
        Secondary::connect_addr(n.tcp_addr(), cfg.clone())
            .await
            .is_err(),
        "a blocklisted address got a session"
    );
    let sock = UdpSocket::bind(SocketAddrV4::new(B_IP, 0)).await.unwrap();
    let probe = LinkProbe {
        token: udp_token_generate(0x55, [1, 2, 3, 4]),
        spare_primary: 1,
        spare_secondary: 1,
        tcp_port: 4000,
    };
    assert!(probe_silent(&sock, n.udp_addr(), &UdpMessage::LinkProbe(probe), ms(400)).await);
    assert_eq!(n.status().secondaries, 0);
    n.shutdown().await;
}

/// Review #10: searches of other nodes over the node's budget are dropped, not answered.
#[tokio::test]
async fn remote_searches_are_rate_bounded() {
    let b = start_tuned(
        B_IP,
        "nodeb",
        &[],
        limits(),
        None,
        |c| c.remote_searches_per_second = 0,
        None,
    )
    .await;
    let a = start_with(A_IP, "nodea", &[rec(&b).await], limits(), None).await;
    for (n, other) in [(&a, B_IP), (&b, A_IP)] {
        n.wait_status(|s| s.links == [other], LONG)
            .await
            .expect("no link");
    }
    let (_sb, _eb) = login(&b, "bobby123", vec![entry("Music\\Blue Song.mp3", 1000)]).await;
    let (sa, _ea) = login(&a, "alice123", Vec::new()).await;
    tokio::time::sleep(ms(300)).await;
    let opts = SearchOptions::new().timeout(ms(800));
    let mut stream = sa.search("blue song", opts).unwrap();
    assert!(
        timeout(Duration::from_secs(3), stream.next())
            .await
            .is_ok_and(|r| r.is_none()),
        "a search over budget was answered"
    );
    assert_eq!(b.metrics().results_sent, 0);
    assert!(b.metrics().frames_dropped >= 1);
    a.shutdown().await;
    b.shutdown().await;
}

/// Review #11: a local browse is not cut off at the size of the session queue.
#[tokio::test]
async fn local_browse_returns_every_file() {
    const N: usize = 9000;
    let n = start_with(A_IP, "nodea", &[], limits(), None).await;
    let files: Vec<ShareEntry> = (0..N)
        .map(|i| entry(&format!("d\\f{i:05}.mp3"), 1))
        .collect();
    let mut cfg = SecondaryConfig::new(RawString::new("alice123").unwrap());
    cfg.share = files;
    cfg.port = 7000;
    cfg.index_batch = 500;
    cfg.index_interval = ms(5);
    let (s, _events) = Secondary::connect_addr(n.tcp_addr(), cfg.clone())
        .await
        .unwrap();
    let me = user_on(&n, &s);
    // Ask the node, not the network: whois goes through the secondary's flood guard (five
    // messages in ten seconds), and polling it would get the browse below dropped.
    timeout(Duration::from_secs(30), async {
        while n
            .secondaries()
            .await
            .unwrap()
            .iter()
            .map(|i| i.files)
            .max()
            .unwrap_or(0)
            < N
        {
            tokio::time::sleep(ms(50)).await;
        }
    })
    .await
    .expect("the index did not arrive");
    let listing = timeout(Duration::from_secs(30), s.browse(&me))
        .await
        .expect("browse timed out")
        .unwrap();
    assert_eq!(listing.len(), N);
    n.shutdown().await;
}

/// The cache-mode answer of a full node survives a client that sends more than its key block
/// (the original client writes after the greeting): the node drains instead of closing with
/// unread input, which would reset the connection and destroy the list (02 §6.2).
#[tokio::test]
async fn cache_mode_answer_is_closed_without_a_reset() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let b = start_with(B_IP, "nodeb", &[], limits(), None).await;
    let a = start_with(
        A_IP,
        "nodea",
        &[rec(&b).await],
        SlotLimits::new(5, 1, 5, 5, 5),
        None,
    )
    .await;
    let (_first, _events) = login(&a, "alice123", Vec::new()).await;

    let mut sock = tokio::net::TcpStream::connect(SocketAddr::V4(a.tcp_addr()))
        .await
        .unwrap();
    let mut digit = [0u8; 1];
    sock.read_exact(&mut digit).await.unwrap();
    let mut hello = wpnp_net::conn::random_block(0x52).0.to_vec();
    hello.extend_from_slice(&[0u8; 48]);
    sock.write_all(&hello).await.unwrap();
    let mut reply = Vec::new();
    timeout(LONG, sock.read_to_end(&mut reply))
        .await
        .expect("no end of reply")
        .expect("reply read failed");
    assert!(reply.len() > 16, "no node list: {} bytes", reply.len());
    // Late input after the node's FIN must not be answered with a reset.
    sock.write_all(&[0u8; 32]).await.unwrap();
    tokio::time::sleep(ms(200)).await;
    let mut rest = [0u8; 8];
    let n = timeout(LONG, sock.read(&mut rest))
        .await
        .expect("read hung")
        .expect("the connection was reset");
    assert_eq!(n, 0);
    a.shutdown().await;
    b.shutdown().await;
}

/// 04 §11.3: a responder sends one `J D`, carrying the status string, as the original does.
#[tokio::test]
async fn pm_is_answered_with_a_single_status_datagram() {
    let n = start_with(A_IP, "nodea", &[], limits(), None).await;
    let (bob, _events) = login(&n, "bobby123", Vec::new()).await;
    let target = user_on(&n, &bob).user;
    let sock = UdpSocket::bind(SocketAddrV4::new(B_IP, 0)).await.unwrap();
    let to = n.udp_addr();
    let tok1 = udp_token_generate(0x55, [1, 2, 3, 4]);

    let UdpMessage::Tx(b) = exchange(
        &sock,
        to,
        &UdpMessage::Tx(TxPacket::offer(Family::Pm, tok1, Bytes::new())),
    )
    .await
    else {
        panic!("no J B");
    };
    assert_eq!((b.family, b.step), (Family::Pm, Step::B));
    let data = PmRequest {
        from: wpnp_proto::types::UserName(RawString::new("alice123_4321").unwrap()),
        to: target,
        text: RawString::new("hello").unwrap(),
    }
    .to_bytes()
    .unwrap();
    let c = TxPacket::with_tokens(Family::Pm, Step::C, tok1, b.token2.unwrap(), data);
    sock.send_to(
        &udp_encode([9, 8, 7, 6], &UdpMessage::Tx(c).to_bytes().unwrap()).unwrap(),
        to,
    )
    .await
    .unwrap();

    let mut replies = Vec::new();
    let mut buf = vec![0u8; 2048];
    while let Ok(Ok((len, _))) = timeout(ms(1000), sock.recv_from(&mut buf)).await {
        let plain = udp_decode_in_place(&mut buf[..len]).unwrap().to_vec();
        replies.push(UdpMessage::decode(&plain).unwrap());
    }
    assert_eq!(replies.len(), 1, "{replies:?}");
    let UdpMessage::Tx(d) = &replies[0] else {
        panic!("not a J D: {:?}", replies[0]);
    };
    assert_eq!((d.family, d.step), (Family::Pm, Step::D));
    let status = PmStatusReply::decode(&d.data).expect("the D carries the status string");
    assert!(!status.status.is_empty());
    n.shutdown().await;
}

/// 04 §5.2: a completed write is link activity. A peer that never sends after the handshake
/// (the original primary when idle) keeps its link as long as the node keeps writing
/// keepalives; the idle timer must not count received bytes only.
#[tokio::test]
async fn link_to_a_silent_peer_stays_up() {
    use tokio::io::AsyncReadExt;
    use wpnp_cipher::HandshakePair;
    use wpnp_net::conn::{self, ConnectOutcome, HandshakeOptions};

    let n = start_with(A_IP, "nodea", &[], limits(), None).await;
    let mut events = n.subscribe();
    let ConnectOutcome::Session(c) = conn::connect_tcp(
        n.tcp_addr(),
        HandshakePair::Primary,
        HandshakeOptions::default(),
    )
    .await
    .unwrap() else {
        panic!("a cache answer");
    };
    n.wait_status(|s| s.links.len() == 1, LONG)
        .await
        .expect("no link");
    // The peer only reads and discards, never writes.
    let (_, reader, _writer) = c.into_split();
    let mut reader = reader.into_inner();
    let drain = tokio::spawn(async move {
        let mut got = 0usize;
        let mut buf = [0u8; 512];
        while let Ok(k) = reader.read(&mut buf).await {
            if k == 0 {
                break;
            }
            got += k;
        }
        got
    });
    // Three times the node's idle limit (1.5 s in `timers()`).
    tokio::time::sleep(ms(4500)).await;
    assert_eq!(n.status().links.len(), 1, "the link was dropped as idle");
    while let Ok(e) = events.try_recv() {
        assert!(
            !matches!(e, wpnp_primary::NodeEvent::LinkDown { .. }),
            "link went down: {e:?}"
        );
    }
    n.shutdown().await;
    assert!(drain.await.unwrap() > 0, "no keepalive was written");
}

#[tokio::test]
async fn the_handle_lists_secondaries_links_and_nodes_and_can_kick() {
    let (a, b) = mesh().await;
    let (alice, mut events) = login(
        &a,
        "alice123",
        vec![entry("C:\\m\\a.mp3", 10), entry("C:\\m\\b.mp3", 20)],
    )
    .await;
    // the index upload is throttled: wait until both files are in
    let infos = timeout(LONG, async {
        loop {
            let v = a.secondaries().await.unwrap();
            if v.first().is_some_and(|i| i.files == 2) {
                return v;
            }
            tokio::time::sleep(ms(20)).await;
        }
    })
    .await
    .expect("the index arrives");
    assert_eq!(infos.len(), 1);
    let info = &infos[0];
    assert_eq!(info.name, alice.info().user_name);
    assert_eq!(info.addr, SocketAddrV4::new(A_IP, 7000));
    assert_eq!(info.client_id, alice.info().client_id);
    assert!(info.index_bytes > 0);
    assert!(b.secondaries().await.unwrap().is_empty());

    let links = a.links().await.unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].peer, B_IP);
    assert_ne!(
        links[0].outgoing,
        b.links().await.unwrap()[0].outgoing,
        "one side connected"
    );
    let nodes = b.known_nodes(10).await.unwrap();
    assert!(nodes.iter().any(|n| n.ip == A_IP), "{nodes:?}");
    assert!(b.known_nodes(0).await.unwrap().is_empty());

    assert!(a.kick_secondary(info.name.0.as_bytes()).await.unwrap());
    next_event(&mut events, |e| match e {
        SecondaryEvent::Disconnected(_) => Some(()),
        _ => None,
    })
    .await;
    assert!(a.wait_status(|s| s.secondaries == 0, LONG).await.is_ok());
    assert!(a.secondaries().await.unwrap().is_empty());
    assert!(
        !a.kick_secondary(info.name.0.as_bytes()).await.unwrap(),
        "already gone"
    );

    a.shutdown().await;
    assert!(
        a.secondaries().await.is_err(),
        "a stopped node cannot answer"
    );
    b.shutdown().await;
}

#[tokio::test]
async fn limits_can_be_changed_while_the_node_runs() {
    let b = start_with(B_IP, "nodeb", &[], limits(), None).await;
    let a = start_with(A_IP, "nodea", &[rec(&b).await], limits(), None).await;
    assert_eq!(a.tuning().limits, limits());
    let (_first, _e1) = login(&a, "alice123", Vec::new()).await;

    // no slot for a second session once the maximum is 1
    let mut t = a.tuning();
    t.limits = SlotLimits::new(5, 1, 5, 5, 5);
    assert_eq!(a.set_tuning(t).await.unwrap(), t);
    assert_eq!(a.tuning(), t, "the handle reads what is in force");
    let cfg = SecondaryConfig::new(RawString::new("carol123").unwrap());
    let err = Secondary::connect_addr(a.tcp_addr(), cfg.clone())
        .await
        .expect_err("full");
    assert!(matches!(err, NetError::CacheMode(_)), "{err}");
    assert_eq!(a.status().secondaries, 1, "the existing session stays");

    // a bandwidth setting selects a row of the table; the per-address cap works too
    let t = a.tuning().with_bandwidth(8192);
    assert_eq!(t.limits, SlotLimits::new(10, 14, 7, 8, 9));
    let mut t = a.set_tuning(t).await.unwrap();
    t.max_sessions_per_ip = 1;
    a.set_tuning(t).await.unwrap();
    assert!(
        Secondary::connect_addr(a.tcp_addr(), cfg.clone())
            .await
            .is_err(),
        "one session from this address already"
    );
    t.max_sessions_per_ip = 16;
    a.set_tuning(t).await.unwrap();
    let (_second, _e2) = login(&a, "carol123", Vec::new()).await;
    assert_eq!(a.status().secondaries, 2);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn seed_datagrams_are_reported_and_counted() {
    let n = start_with(A_IP, "nodea", &[], limits(), None).await;
    let mut events = n.subscribe();
    let sock = UdpSocket::bind(SocketAddrV4::new(B_IP, 0)).await.unwrap();
    let from = match sock.local_addr().unwrap() {
        SocketAddr::V4(a) => a,
        SocketAddr::V6(_) => unreachable!(),
    };
    let tok = udp_token_generate(5, [1, 2, 3, 4]);
    let seed = [
        (
            UdpMessage::SeedQuery(wpnp_proto::udp::SeedQuery { token: tok }),
            SeedKind::Query,
        ),
        (
            UdpMessage::SeedAnswer(wpnp_proto::udp::SeedAnswer {
                wants_upload: false,
                echo: tok,
                token: tok,
                interval: 2000,
            }),
            SeedKind::Answer,
        ),
        (
            UdpMessage::SeedUpload(wpnp_proto::udp::SeedUpload {
                echo: [7; 12],
                nodes: Vec::new(),
            }),
            SeedKind::Upload,
        ),
    ];
    for (m, _) in &seed {
        assert!(probe_silent(&sock, n.udp_addr(), m, ms(100)).await, "{m:?}");
    }
    let mut got = Vec::new();
    while got.len() < 3 {
        if let NodeEvent::SeedDatagram { from: f, kind } =
            timeout(LONG, events.recv()).await.unwrap().unwrap()
        {
            assert_eq!(f, from);
            got.push(kind);
        }
    }
    assert_eq!(got, seed.map(|(_, k)| k));
    assert_eq!(n.metrics().seed_in, 3);
    n.shutdown().await;
}

// ---- lifetime, admission and the local user ----

/// After `shutdown` the listening ports are free again: the accept and UDP tasks end with the
/// node instead of outliving it.
#[tokio::test]
async fn shutdown_releases_the_ports() {
    let n = start_with(A_IP, "nodea", &[], limits(), None).await;
    let (tcp, udp) = (n.tcp_addr(), n.udp_addr());
    n.shutdown().await;
    n.stopped().await;
    assert!(n.is_stopped());
    let mut ok = false;
    for _ in 0..50 {
        if tokio::net::TcpListener::bind(tcp).await.is_ok() && UdpSocket::bind(udp).await.is_ok() {
            ok = true;
            break;
        }
        tokio::time::sleep(ms(20)).await;
    }
    assert!(ok, "ports {tcp} / {udp} still held after shutdown");
}

/// A node bound to a wildcard address has no public address yet, so it has no record to give
/// away: the bind address is never reported as the own record.
#[tokio::test]
async fn record_is_none_while_the_own_address_is_unknown() {
    let mut cfg = NodeConfig::new(RawString::new("wild").unwrap());
    cfg.tcp_bind = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    cfg.udp_bind = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    cfg.timers = timers();
    let n = PrimaryNode::builder(cfg).bind().await.unwrap().spawn();
    tokio::time::sleep(ms(100)).await;
    assert_eq!(n.record(), None);
    n.shutdown().await;
}

/// Idle connections that never send a key block exhaust only their own per-address allowance:
/// a real login from the same address still succeeds once the idle ones are over the limit,
/// and they are closed after the handshake timeout.
#[tokio::test]
async fn idle_sockets_do_not_block_logins() {
    let n = start_tuned(
        A_IP,
        "nodea",
        &[],
        limits(),
        None,
        |c| {
            c.max_pending_connections_per_ip = 3;
            c.timers.handshake = ms(300);
        },
        None,
    )
    .await;
    let mut idle = Vec::new();
    for _ in 0..6 {
        idle.push(tokio::net::TcpStream::connect(n.tcp_addr()).await.unwrap());
    }
    // The pending ones are bounded, and the excess is closed at once.
    tokio::time::sleep(ms(600)).await;
    let (_s, _e) = login(&n, "alice123", Vec::new()).await;
    assert_eq!(n.status().secondaries, 1);
    drop(idle);
    n.shutdown().await;
}

/// A blocklisted address is closed before it learns anything: no digit, no bytes.
#[tokio::test]
async fn blocklisted_connections_get_nothing() {
    use tokio::io::AsyncReadExt;
    let list = Blocklist::parse(b"test:127.0.0.1-127.0.0.2\n");
    let n = start_tuned(A_IP, "nodea", &[], limits(), None, |_| {}, Some(list)).await;
    let mut s = tokio::net::TcpStream::connect(n.tcp_addr()).await.unwrap();
    let mut buf = [0u8; 16];
    let got = timeout(LONG, s.read(&mut buf))
        .await
        .expect("closed in time");
    assert!(
        matches!(got, Ok(0) | Err(_)),
        "bytes from a blocked address: {got:?}"
    );
    n.shutdown().await;
}

/// The node's own user is a normal session: it shares, searches across the mesh and a second
/// one is refused while the first is attached.
#[tokio::test]
async fn local_user_shares_searches_and_is_unique() {
    use wpnp_primary::Error as NodeError;
    let (a, b) = mesh().await;
    let (_sb, _eb) = login(&b, "bobby123", vec![entry("Music\\Blue Song.mp3", 1000)]).await;
    let (local, _events) = a.local_user().await.unwrap();
    assert!(matches!(
        a.local_user().await,
        Err(NodeError::LocalUserInUse)
    ));
    tokio::time::sleep(ms(300)).await;
    let mut stream = local
        .search(
            "blue song",
            SearchOptions::new().timeout(Duration::from_secs(5)),
        )
        .unwrap();
    let r = timeout(LONG, stream.next())
        .await
        .expect("no result in time")
        .expect("search ended without a result");
    assert_eq!(r.file.path.as_bytes(), b"Music\\Blue Song.mp3");
    a.shutdown().await;
    b.shutdown().await;
}

/// `kick_secondary` takes raw bytes; a name nobody has is simply not found.
#[tokio::test]
async fn kick_secondary_takes_raw_bytes() {
    let n = start_with(A_IP, "nodea", &[], limits(), None).await;
    assert!(!n.kick_secondary(b"\xff\xfe_1").await.unwrap());
    n.shutdown().await;
}

/// A `0x038E` of the wrong length is dropped silently: the session stays up and usable.
#[tokio::test]
async fn malformed_rename_queued_keeps_the_session() {
    let n = start_with(A_IP, "nodea", &[], limits(), None).await;
    let (s, _e) = login(&n, "alice123", Vec::new()).await;
    for payload in [vec![], vec![b'x'], b"alice_1\0\x7f\0\0\x01".to_vec()] {
        s.send_frame(Frame::new(0x038E, payload)).unwrap();
    }
    tokio::time::sleep(ms(200)).await;
    assert!(!s.is_closed());
    assert_eq!(n.status().secondaries, 1);
    // Still served: a search is accepted and no error comes back.
    s.search("anything", SearchOptions::new()).unwrap();
    n.shutdown().await;
}

#[test]
fn seed_divisor_starts_at_36000() {
    assert_eq!(NodeConfig::default().seed_divisor, 36_000);
}

/// A length rule of 03-secondary §9.1 broken after login (here a peer ID of 70 bytes in a whois)
/// closes the connection, while a plainly malformed payload is only dropped (see
/// `malformed_rename_queued_keeps_the_session`).
#[tokio::test]
async fn a_length_violation_after_login_closes_the_session() {
    let n = start_with(A_IP, "nodea", &[], limits(), None).await;
    let (s, _e) = login(&n, "alice123", Vec::new()).await;
    n.wait_status(|st| st.secondaries == 1, LONG).await.unwrap();
    let mut payload = vec![b'p'; 70];
    payload.extend_from_slice(b"\0bob_1234\0");
    s.send_frame(Frame::new(0x1389, payload)).unwrap();
    n.wait_status(|st| st.secondaries == 0, LONG)
        .await
        .expect("the session of the violator is still up");
    n.shutdown().await;
}

/// Every keyword term costs a scan of each path: a query over the term limit returns nothing,
/// one within it is answered.
#[tokio::test]
async fn queries_over_the_term_limit_find_nothing() {
    let n = start_tuned(
        A_IP,
        "nodea",
        &[],
        limits(),
        None,
        |c| c.max_search_terms = 3,
        None,
    )
    .await;
    let (s, _e) = login(&n, "alice123", vec![entry("Docs\\notes.txt", 10)]).await;
    tokio::time::sleep(ms(300)).await;
    let opts = SearchOptions::new().timeout(ms(800));
    let mut many = s.search("notes -aa -bb -cc", opts).unwrap();
    assert!(
        timeout(Duration::from_secs(3), many.next())
            .await
            .is_ok_and(|r| r.is_none()),
        "a query over the term limit was answered"
    );
    let mut few = s.search("notes -aa -bb", opts).unwrap();
    let r = timeout(LONG, few.next()).await.unwrap().unwrap();
    assert_eq!(r.file.path.as_bytes(), b"Docs\\notes.txt");
    n.shutdown().await;
}

/// A secondary that sends more index messages than its budget (a burst of twice the file limit,
/// then a trickle) is disconnected; one inside the budget stays.
#[tokio::test]
async fn a_session_flooding_the_index_is_disconnected() {
    let n = start_tuned(
        A_IP,
        "nodea",
        &[],
        limits(),
        None,
        |c| {
            c.max_files_per_secondary = 5;
            c.index_ops_per_second = 1;
        },
        None,
    )
    .await;
    let (_ok, _e1) = login(
        &n,
        "alice123",
        (0..8).map(|i| entry(&format!("a\\{i}.txt"), i)).collect(),
    )
    .await;
    tokio::time::sleep(ms(500)).await;
    assert_eq!(
        n.status().secondaries,
        1,
        "8 messages are inside the burst of 10"
    );
    let (_flood, _e2) = login(
        &n,
        "bobby123",
        (0..40).map(|i| entry(&format!("b\\{i}.txt"), i)).collect(),
    )
    .await;
    tokio::time::sleep(ms(700)).await;
    assert_eq!(n.status().secondaries, 1);
    let names: Vec<_> = n
        .secondaries()
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.name)
        .collect();
    assert!(names[0].0.as_bytes().starts_with(b"alice123"), "{names:?}");
    n.shutdown().await;
}

/// A node holds listings for other nodes' browses only up to its snapshot budget; a browse that
/// does not fit is answered with an error, and the browser just gets an empty listing.
#[tokio::test]
async fn browse_listings_are_bounded_by_the_snapshot_budget() {
    let b = start_tuned(
        B_IP,
        "nodeb",
        &[],
        limits(),
        None,
        |c| c.max_browse_snapshot_bytes = 0,
        None,
    )
    .await;
    let a = start_with(A_IP, "nodea", &[rec(&b).await], limits(), None).await;
    for (n, other) in [(&a, B_IP), (&b, A_IP)] {
        n.wait_status(|s| s.links == [other], LONG)
            .await
            .expect("no link");
    }
    let (sb, _eb) = login(&b, "bobby123", vec![entry("x\\one.mp3", 1)]).await;
    let (sa, _ea) = login(&a, "alice123", Vec::new()).await;
    tokio::time::sleep(ms(300)).await;
    let listing = sa.browse(&user_on(&b, &sb)).await.unwrap();
    assert!(listing.is_empty(), "{listing:?}");
    a.shutdown().await;
    b.shutdown().await;
}
