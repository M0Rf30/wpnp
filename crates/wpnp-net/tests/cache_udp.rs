//! UDP seed responder of the cache server (02-peer-cache §7.1, 04-primary §7.6).

mod common;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use common::{hex_field, vectors};
use serde_json::Value;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};
use wpnp_cipher::{udp_decode_in_place, udp_encode, udp_token_generate, udp_token_valid};
use wpnp_net::cache::{
    CacheEvent, CacheServer, CacheStatsSnapshot, SeedLimits, SeedResponder, SeedStep,
};
use wpnp_proto::Payload;
use wpnp_proto::cache::NodeRecord;
use wpnp_proto::udp::{LegacyProbe, UdpMessage};

fn node(last: u8) -> NodeRecord {
    common::record(Ipv4Addr::new(10, 0, 0, last), 6257, 6699, 2, 2, 0)
}

fn nodes(n: u8) -> Vec<NodeRecord> {
    (1..=n).map(node).collect()
}

fn case(name: &str) -> Value {
    vectors("primary.json")
        .into_iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("vector {name}"))
}

fn datagram(payload: &[u8]) -> Vec<u8> {
    udp_encode([9, 8, 7, 6], payload).expect("encode")
}

fn probe(seed: u8) -> Vec<u8> {
    let p = LegacyProbe {
        token: udp_token_generate(seed, [seed, 2, 3, 4]),
        spare_primary: 3,
        spare_secondary: 4,
        tcp_port: 6699,
        location: 0,
    };
    datagram(&UdpMessage::LegacyProbe(p).to_bytes().expect("probe"))
}

fn confirm(twelve: &[u8]) -> Vec<u8> {
    let mut p = vec![b'3'];
    p.extend_from_slice(twelve);
    datagram(&p)
}

fn open(mut d: Vec<u8>) -> Vec<u8> {
    udp_decode_in_place(&mut d).expect("decode").to_vec()
}

struct Seed {
    server: SocketAddrV4,
    client: UdpSocket,
}

impl Seed {
    async fn start(nodes: Vec<NodeRecord>) -> Self {
        let cache = CacheServer::new(nodes).udp_ports([0]);
        let mut sockets = cache.bind_udp(Ipv4Addr::LOCALHOST).await.expect("bind");
        assert_eq!(sockets.len(), 1);
        let socket = sockets.remove(0);
        let server = socket.local_addr().map(common::v4).expect("addr");
        tokio::spawn(async move { cache.serve_udp(socket).await });
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
        Self { server, client }
    }

    async fn send(&self, d: &[u8]) {
        self.client.send_to(d, self.server).await.expect("send");
    }

    /// The decoded payload of the next reply, `None` if nothing arrives in time.
    async fn recv(&self) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 2048];
        let (n, from) = timeout(Duration::from_millis(300), self.client.recv_from(&mut buf))
            .await
            .ok()?
            .expect("recv");
        assert_eq!(common::v4(from), self.server);
        buf.truncate(n);
        Some(open(buf))
    }
}

#[tokio::test]
async fn replays_the_original_clients_seed_exchange() {
    let seed = Seed::start(nodes(25)).await;
    let v5 = case("udp-orig-5");
    let v4 = case("udp-orig-4");

    // '5' as captured from the original: '2' echoes token1 and brings a valid token2.
    seed.send(&hex_field(&v5, "datagram")).await;
    let reply = seed.recv().await.expect("'2'");
    let v5_payload = hex_field(&v5, "payload");
    assert_eq!(reply.len(), 13);
    assert_eq!(reply[0], b'2');
    assert_eq!(reply[1..7], v5_payload[1..7]);
    let token2: [u8; 6] = reply[7..13].try_into().expect("token");
    assert!(udp_token_valid(&token2));

    // The captured '3' carries the token2 of the capture's own '2', not ours: no answer.
    seed.send(&hex_field(&case("udp-orig-3"), "datagram")).await;
    assert!(seed.recv().await.is_none(), "stale '3' must get no '4'");

    // The '3' that echoes our '2' is answered with a '4' laid out like the capture.
    seed.send(&confirm(&reply[1..13])).await;
    let four = seed.recv().await.expect("'4'");
    let captured = hex_field(&v4, "payload");
    assert_eq!(four[0], b'4');
    assert_eq!(four[1..13], reply[1..13]);
    assert_eq!(four[13..17], [127, 0, 0, 1], "the sender's IPv4 as seen");
    assert_eq!(four[17..21], captured[17..21], "0x1940, 0x0001");
    assert_eq!((four.len() - 21) % NodeRecord::LEN, 0);
    let UdpMessage::LegacyNodes(list) = UdpMessage::decode(&four).expect("decode") else {
        panic!("not a '4'");
    };
    assert_eq!(list.nodes.len(), CacheServer::LIVE_RECORDS);
    assert!(list.nodes.iter().all(|n| n.ip.octets()[..3] == [10, 0, 0]));
    // The capture itself parses to the same shape.
    assert!(matches!(
        UdpMessage::decode(&captured).expect("captured"),
        UdpMessage::LegacyNodes(l) if l.your_ip == Ipv4Addr::new(198, 18, 77, 11)
    ));

    // One exchange, one '4'.
    seed.send(&confirm(&reply[1..13])).await;
    assert!(seed.recv().await.is_none(), "a replayed '3' gets nothing");
}

#[tokio::test]
async fn a_token_mismatch_gets_no_nodes_and_keeps_the_exchange() {
    let seed = Seed::start(nodes(3)).await;
    seed.send(&probe(0x21)).await;
    let reply = seed.recv().await.expect("'2'");

    for flip in [0usize, 5, 6, 11] {
        let mut twelve: [u8; 12] = reply[1..13].try_into().expect("twelve");
        twelve[flip] ^= 0x40;
        seed.send(&confirm(&twelve)).await;
        assert!(seed.recv().await.is_none(), "byte {flip} changed");
    }

    // The bad attempts did not evict the real exchange.
    seed.send(&confirm(&reply[1..13])).await;
    let four = seed.recv().await.expect("'4'");
    assert_eq!(four[0], b'4');
}

#[tokio::test]
async fn the_exchange_belongs_to_the_source_address() {
    let seed = Seed::start(nodes(3)).await;
    seed.send(&probe(0x31)).await;
    let reply = seed.recv().await.expect("'2'");

    let other = UdpSocket::bind("127.0.0.1:0").await.expect("other");
    other
        .send_to(&confirm(&reply[1..13]), seed.server)
        .await
        .expect("send");
    let mut buf = [0u8; 64];
    assert!(
        timeout(Duration::from_millis(300), other.recv_from(&mut buf))
            .await
            .is_err(),
        "another port must not complete the exchange"
    );
}

#[tokio::test]
async fn junk_gets_no_answer() {
    let seed = Seed::start(nodes(3)).await;
    // '3' without a '5'.
    seed.send(&confirm(&[0; 12])).await;
    // '5' whose payload is not 12 bytes (13 bytes: an 'A'-sized body behind '5').
    let mut long = vec![b'5'];
    long.extend_from_slice(&udp_token_generate(1, [1, 2, 3, 4]));
    long.extend_from_slice(&[0; 6]);
    seed.send(&datagram(&long)).await;
    // '5' with an invalid token1.
    let mut bad = vec![b'5'];
    bad.extend_from_slice(&[1, 2, 3, 4, 5, 6]);
    bad.extend_from_slice(&[0; 5]);
    seed.send(&datagram(&bad)).await;
    // Not a datagram of the cipher at all, and one of the wrong size.
    seed.send(&[0xAA; 16]).await;
    seed.send(&[1, 2, 3]).await;
    // The other seed types are not answered by this responder.
    seed.send(&datagram(b"Q123456789012")).await;
    assert!(seed.recv().await.is_none());
}

#[tokio::test]
async fn udp_follows_the_configured_ports() {
    let off = CacheServer::new(nodes(1)).udp_ports(Vec::new());
    assert!(
        off.bind_udp(Ipv4Addr::LOCALHOST)
            .await
            .expect("bind")
            .is_empty()
    );
    let two = CacheServer::new(nodes(1)).udp_ports([0, 0]);
    let sockets = two.bind_udp(Ipv4Addr::LOCALHOST).await.expect("bind");
    assert_eq!(sockets.len(), 2);
    assert_eq!(
        CacheServer::new(nodes(1)).configured_udp_ports(),
        [7940, 7941]
    );
}

/// Default limits adjusted by `f` (`SeedLimits` is `#[non_exhaustive]`).
fn seed_limits(f: impl FnOnce(&mut SeedLimits)) -> SeedLimits {
    let mut limits = SeedLimits::default();
    f(&mut limits);
    limits
}

fn responder(limits: SeedLimits) -> SeedResponder {
    SeedResponder::new(Arc::new(nodes(5)), 10, limits)
}

fn src(last: u8, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), port)
}

#[tokio::test]
async fn sources_have_a_datagram_budget_per_window() {
    let limits = seed_limits(|l| {
        l.per_source = 3;
        l.window = Duration::from_secs(10);
    });
    let mut r = responder(limits);
    let t0 = Instant::now();
    let answered = |r: &mut SeedResponder, at, from| r.respond(at, from, &mut probe(5)).is_some();
    for _ in 0..3 {
        assert!(answered(&mut r, t0, src(1, 1000)));
    }
    assert!(!answered(&mut r, t0, src(1, 1000)), "over budget");
    assert!(
        !answered(&mut r, t0, src(1, 2000)),
        "the budget is per address, not per port"
    );
    assert!(
        answered(&mut r, t0, src(2, 1000)),
        "other sources unaffected"
    );
    assert!(
        answered(&mut r, t0 + Duration::from_secs(10), src(1, 1000)),
        "a new window"
    );
}

#[tokio::test]
async fn pending_exchanges_are_bounded_and_expire() {
    let limits = seed_limits(|l| {
        l.max_pending = 2;
        l.pending_ttl = Duration::from_secs(30);
        l.per_source = 1000;
    });
    let mut r = responder(limits);
    let t0 = Instant::now();
    let mut twelve = Vec::new();
    for last in 1..=3 {
        let reply = open(r.respond(t0, src(last, 1000), &mut probe(5)).expect("'2'"));
        twelve.push(reply[1..13].to_vec());
    }
    assert_eq!(r.pending(), 2, "the oldest was dropped");
    assert!(
        r.respond(t0, src(1, 1000), &mut confirm(&twelve[0]))
            .is_none(),
        "evicted"
    );
    assert!(
        r.respond(t0, src(3, 1000), &mut confirm(&twelve[2]))
            .is_some(),
        "newest kept"
    );

    // An exchange that waits longer than the ttl is gone.
    let late = t0 + Duration::from_secs(31);
    assert!(
        r.respond(late, src(2, 1000), &mut confirm(&twelve[1]))
            .is_none(),
        "expired"
    );
    assert_eq!(r.pending(), 0);
}

#[tokio::test]
async fn the_server_counts_and_reports_seed_traffic() {
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&events);
    let cache = CacheServer::new(nodes(25))
        .udp_ports([0])
        .observer(move |e| log.lock().expect("log").push(*e));
    let stats = cache.stats();
    assert_eq!(stats.snapshot(), CacheStatsSnapshot::default());
    let mut sockets = cache.bind_udp(Ipv4Addr::LOCALHOST).await.expect("bind");
    let socket = sockets.remove(0);
    let server = socket.local_addr().map(common::v4).expect("addr");
    tokio::spawn(async move { cache.serve_udp(socket).await });
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    let me = client.local_addr().map(common::v4).expect("addr");
    let mut buf = vec![0u8; 2048];

    // a full exchange, then a stale '3' and junk
    client.send_to(&probe(0x41), server).await.expect("send");
    let (n, _) = client.recv_from(&mut buf).await.expect("'2'");
    let two = open(buf[..n].to_vec());
    client
        .send_to(&confirm(&two[1..13]), server)
        .await
        .expect("send");
    let (n, _) = client.recv_from(&mut buf).await.expect("'4'");
    let four = open(buf[..n].to_vec());
    let UdpMessage::LegacyNodes(list) = UdpMessage::decode(&four).expect("decode") else {
        panic!("not a '4'");
    };
    client
        .send_to(&confirm(&two[1..13]), server)
        .await
        .expect("send");
    client.send_to(&[1, 2, 3], server).await.expect("send");
    // the observer is called before the reply goes out, so wait for the last datagram
    let t0 = Instant::now();
    while stats.snapshot().seed_dropped < 2 {
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "{:?}",
            stats.snapshot()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let records = list.nodes.len() as u64;
    assert_eq!(stats.snapshot(), {
        let mut want = CacheStatsSnapshot::default();
        want.seed_probes = 1;
        want.seed_answers = 1;
        want.seed_records = records;
        want.seed_dropped = 2;
        want
    });
    assert_eq!(
        *events.lock().expect("log"),
        [
            CacheEvent::SeedProbe { from: me },
            CacheEvent::SeedNodes {
                from: me,
                records: list.nodes.len()
            },
            CacheEvent::SeedDropped {
                from: me,
                rate_limited: false
            },
            CacheEvent::SeedDropped {
                from: me,
                rate_limited: false
            },
        ]
    );
}

#[tokio::test]
async fn respond_traced_tells_probe_nodes_budget_and_junk_apart() {
    let limits = seed_limits(|l| {
        l.per_source = 3;
    });
    let mut r = responder(limits);
    let t0 = Instant::now();
    let from = src(7, 4000);
    let (reply, step) = r.respond_traced(t0, from, &mut probe(0x51));
    assert_eq!(step, SeedStep::Probe);
    let two = open(reply.expect("'2'"));
    let (reply, step) = r.respond_traced(t0, from, &mut confirm(&two[1..13]));
    assert_eq!(step, SeedStep::Nodes { records: 5 });
    assert!(reply.is_some());
    let (reply, step) = r.respond_traced(t0, from, &mut [1, 2, 3].to_vec());
    assert_eq!((reply, step), (None, SeedStep::Ignored));
    let (reply, step) = r.respond_traced(t0, from, &mut probe(0x52));
    assert_eq!((reply, step), (None, SeedStep::RateLimited));
}

#[tokio::test]
async fn a_full_source_table_does_not_reset_existing_budgets() {
    let limits = seed_limits(|l| {
        l.per_source = 1;
        l.max_sources = 2;
        l.window = Duration::from_secs(10);
    });
    let mut r = responder(limits);
    let t0 = Instant::now();
    let answered = |r: &mut SeedResponder, from| r.respond(t0, from, &mut probe(5)).is_some();
    assert!(answered(&mut r, src(1, 1)));
    assert!(answered(&mut r, src(2, 1)));
    // A flood of new sources must not wipe source 1's used-up budget.
    for last in 10..20 {
        assert!(!answered(&mut r, src(last, 1)));
    }
    assert!(!answered(&mut r, src(1, 1)), "budget still spent");
}
