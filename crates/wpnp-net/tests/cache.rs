//! Peer-cache client and server, node ranking, blocklist.

mod common;

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use common::{hex_field, vectors};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::TcpListener;
use tokio::time::{Instant, sleep};
use wpnp_net::Error;
use wpnp_net::cache::{
    CacheClient, CacheServer, NodePool, encode_node_list, fallback_hosts, query_blocklist,
    query_cache, rank_nodes, read_blocklist, read_node_list, serve_blocklist,
    spawn_blocklist_updater,
};
use wpnp_proto::cache::NodeRecord;

const STEP: Duration = Duration::from_millis(300);

fn node(last: u8, c1: u8, c2: u8, age_s: u16) -> NodeRecord {
    common::record(Ipv4Addr::new(10, 0, 0, last), 6257, 6699, c1, c2, age_s)
}

async fn bind() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().map(common::v4).expect("addr").port();
    (l, port)
}

/// Serve fixed bytes to every connection, then close.
async fn serve_bytes(bytes: Vec<u8>) -> SocketAddrV4 {
    let (l, _) = bind().await;
    let addr = l.local_addr().map(common::v4).expect("addr");
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.expect("accept");
            let bytes = bytes.clone();
            tokio::spawn(async move {
                let _ = s.write_all(&bytes).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn live_capture_session_decodes_to_the_vector_records() {
    for case in vectors("peer-cache.json")
        .into_iter()
        .filter(|c| c.get("raw_session").is_some())
    {
        let raw = hex_field(&case, "raw_session");
        let expected: Vec<NodeRecord> = case["decoded_records"]
            .as_array()
            .expect("records")
            .iter()
            .map(|r| {
                NodeRecord::from_bytes(
                    &hex::decode(r.as_str().expect("hex")).expect("hex")[..]
                        .try_into()
                        .expect("12"),
                )
            })
            .collect();
        let addr = serve_bytes(raw).await;
        let got = query_cache(addr, STEP).await.expect("query");
        assert_eq!(got, expected, "{}", case["name"]);
    }
}

#[tokio::test]
async fn encoder_matches_the_chain_vector() {
    let case = vectors("peer-cache.json")
        .into_iter()
        .find(|c| c.get("encoded").is_some() && c.get("records").is_some())
        .expect("encode vector");
    let iv: [u8; 12] = common::array(&hex_field(&case, "iv"));
    let records: Vec<NodeRecord> = case["records"]
        .as_array()
        .expect("records")
        .iter()
        .map(|r| {
            NodeRecord::from_bytes(&common::array(
                &hex::decode(r.as_str().expect("hex")).expect("hex"),
            ))
        })
        .collect();
    let out = encode_node_list(iv, &records);
    let expected = hex_field(&case, "encoded");
    assert_eq!(&out[..], &expected[..]);
    // And back through the reader (digit and block are consumed by the caller of `read_node_list`).
    let (mut a, mut b) = duplex(4096);
    b.write_all(&out).await.expect("write");
    drop(b);
    assert_eq!(read_node_list(&mut a, STEP).await.expect("list"), records);
}

#[tokio::test]
async fn client_server_round_trip() {
    let source: Vec<NodeRecord> = (1..=25)
        .map(|i| node(i, i % 5, (i * 3) % 5 + 1, i.into()))
        .collect();
    let (l, port) = bind().await;
    tokio::spawn(CacheServer::new(source.clone()).serve(l));

    let client = CacheClient::with_hosts(vec!["127.0.0.1".into()], vec![port]).timeout(STEP);
    let nodes = client.fetch_nodes().await.expect("nodes");
    assert!(nodes.len() >= 10, "{}", nodes.len());
    let ips: HashSet<_> = nodes.iter().map(|n| n.ip).collect();
    assert_eq!(ips.len(), nodes.len(), "one entry per address");
    for n in &nodes {
        let original = source.iter().find(|s| s.ip == n.ip).expect("from the pool");
        assert_eq!(
            (n.udp_port, n.tcp_port),
            (original.udp_port, original.tcp_port)
        );
        assert!(
            n.spare_primary <= NodeRecord::SPARE_MAX && n.spare_secondary <= NodeRecord::SPARE_MAX
        );
    }
    // Best first.
    assert!(
        nodes
            .windows(2)
            .all(|w| (w[0].spare_secondary, w[0].spare_primary)
                >= (w[1].spare_secondary, w[1].spare_primary))
    );
}

#[tokio::test]
async fn the_server_counts_the_sessions_it_serves() {
    let source: Vec<NodeRecord> = (1..=12).map(|i| node(i, 1, 1, 1)).collect();
    let (l, port) = bind().await;
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    let server = CacheServer::new(source).observer(move |e| log.lock().expect("log").push(*e));
    let stats = server.stats();
    tokio::spawn(server.serve(l));

    let client = CacheClient::with_hosts(vec!["127.0.0.1".into()], vec![port]).timeout(STEP);
    client.fetch_nodes().await.expect("nodes");
    client.fetch_nodes().await.expect("nodes");
    let t0 = std::time::Instant::now();
    while stats.snapshot().sessions < 2 {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "{:?}",
            stats.snapshot()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(stats.snapshot().session_errors, 0);
    let seen = seen.lock().expect("log");
    assert_eq!(seen.len(), 2);
    assert!(
        seen.iter()
            .all(|e| matches!(e, wpnp_net::cache::CacheEvent::Session { ok: true, .. }))
    );
}

#[tokio::test]
async fn client_skips_dead_hosts_and_ports() {
    let source: Vec<NodeRecord> = (1..=12).map(|i| node(i, 1, 1, 1)).collect();
    let (l, port) = bind().await;
    tokio::spawn(CacheServer::new(source).serve(l));
    // 127.0.0.2 refuses on this port; then the working host.
    let client = CacheClient::with_hosts(vec!["127.0.0.2".into(), "127.0.0.1".into()], vec![port])
        .timeout(STEP);
    assert!(client.fetch_nodes().await.expect("nodes").len() >= 10);

    // All hosts dead: an error, not an empty list.
    let (dead, dead_port) = bind().await;
    drop(dead);
    let client = CacheClient::with_hosts(vec!["127.0.0.1".into()], vec![dead_port]).timeout(STEP);
    assert!(client.fetch_nodes().await.is_err());
}

#[tokio::test]
async fn a_list_that_stalls_after_records_is_complete() {
    let nodes: Vec<NodeRecord> = (1..=3).map(|i| node(i, 1, 1, 1)).collect();
    let server = CacheServer::new(nodes.clone()).records(3);
    let bytes = server.session_bytes();
    let (l, _) = bind().await;
    let addr = l.local_addr().map(common::v4).expect("addr");
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        s.write_all(&bytes).await.expect("write");
        tokio::time::sleep(Duration::from_secs(5)).await; // never closes in time
    });
    let got = query_cache(addr, Duration::from_millis(200))
        .await
        .expect("query");
    assert_eq!(got.len(), 3);
}

#[tokio::test]
async fn silent_server_is_a_timeout_and_junk_is_not_a_cache() {
    let (l, _) = bind().await;
    let addr = l.local_addr().map(common::v4).expect("addr");
    tokio::spawn(async move {
        let (_s, _) = l.accept().await.expect("accept");
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let err = query_cache(addr, Duration::from_millis(200))
        .await
        .expect_err("timeout");
    assert!(matches!(err, Error::Timeout(_)), "{err:?}");

    let addr = serve_bytes(vec![b'x'; 40]).await;
    assert!(query_cache(addr, STEP).await.is_err());
}

#[test]
fn ranking_sanitizes_dedupes_clamps_and_sorts() {
    let mut bad_port = node(9, 4, 4, 1);
    bad_port.tcp_port = 65535;
    let mut unspecified = node(8, 4, 4, 1);
    unspecified.ip = Ipv4Addr::UNSPECIFIED;
    let ranked = rank_nodes([
        node(1, 1, 1, 50),
        node(2, 3, 2, 50),
        node(3, 200, 2, 10), // clamped to 4/2 -> beats 3/2
        node(2, 0, 0, 5),    // duplicate address with worse counters
        node(4, 2, 2, 30),
        bad_port,
        unspecified,
    ]);
    let order: Vec<u8> = ranked.iter().map(|n| n.ip.octets()[3]).collect();
    assert_eq!(order, [3, 2, 4, 1]);
    assert_eq!(ranked[0].spare_primary, NodeRecord::SPARE_MAX);
    assert_eq!(
        ranked
            .iter()
            .find(|n| n.ip.octets()[3] == 2)
            .expect("2")
            .spare_primary,
        3
    );

    let mut pool = NodePool::default();
    assert!(pool.is_empty());
    pool.extend([node(1, 1, 1, 1), node(1, 2, 2, 9)]);
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.into_ranked()[0].spare_secondary, 2);
}

#[test]
fn fallback_host_names() {
    let hosts = fallback_hosts();
    assert_eq!(hosts.len(), 60);
    assert_eq!(hosts.iter().collect::<HashSet<_>>().len(), 60);
    assert!(hosts.iter().all(|h| h.starts_with("cache")));
    assert_eq!(CacheClient::community().hosts()[0], "caches.winmxworld.net");
    assert_eq!(CacheClient::community().hosts().len(), 61);
}

#[tokio::test]
async fn blocklist_vector_and_round_trip() {
    let case = vectors("peer-cache.json")
        .into_iter()
        .find(|c| c.get("range_count").is_some())
        .expect("blocklist vector");
    let raw = hex_field(&case, "raw_stream");
    let addr = serve_bytes(raw).await;
    let list = query_blocklist(addr, STEP).await.expect("blocklist");
    assert_eq!(
        list.ranges().len(),
        case["range_count"].as_u64().expect("n") as usize
    );
    let first = case["ranges"][0][0]
        .as_str()
        .expect("ip")
        .parse::<Ipv4Addr>()
        .expect("ip");
    assert!(list.is_blocked(first));
    assert!(!list.is_blocked(Ipv4Addr::LOCALHOST));

    // Our server side feeds our client side.
    let (l, port) = bind().await;
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.expect("accept");
            serve_blocklist(&mut s, b"test\t:1.2.3.0-1.2.3.255\n")
                .await
                .expect("serve");
        }
    });
    let client = CacheClient::with_hosts(vec!["127.0.0.1".into()], vec![]).timeout(STEP);
    let list = client.fetch_blocklist_on(port).await.expect("fetch");
    assert!(list.is_blocked(Ipv4Addr::new(1, 2, 3, 4)));
    assert!(!list.is_blocked(Ipv4Addr::new(1, 2, 4, 4)));

    // The updater publishes the first download.
    let (mut rx, task) = spawn_blocklist_updater(client, port);
    tokio::time::timeout(Duration::from_secs(5), rx.changed())
        .await
        .expect("published")
        .expect("open");
    assert!(rx.borrow().is_blocked(Ipv4Addr::new(1, 2, 3, 200)));
    drop(rx);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("stops")
        .expect("join");
}

#[tokio::test]
async fn blocklist_server_that_closes_early_is_an_error() {
    let addr = serve_bytes(vec![0xFF, 0, 0, 0, b'a']).await;
    assert!(query_blocklist(addr, STEP).await.is_err());
    let mut sink = Vec::new();
    serve_blocklist(&mut sink, b"abc").await.expect("serve");
    assert_eq!(sink, [3, 0, 0, 0, b'a', b'b', b'c']);
}

#[tokio::test]
async fn serve_stream_writes_digit_block_iv_records() {
    let server = CacheServer::new((1..=4).map(|i| node(i, 1, 1, 1)).collect::<Vec<_>>()).records(4);
    let (mut a, mut b) = duplex(4096);
    server.serve_stream(&mut a).await.expect("serve");
    let mut all = Vec::new();
    b.read_to_end(&mut all).await.expect("read");
    assert_eq!(all.len(), 1 + 16 + 12 + 4 * 12);
    assert_eq!(all[0], b'8');
    assert_eq!(
        wpnp_cipher::KeyBlock(common::array(&all[1..17])).id(),
        Some(wpnp_cipher::CACHE_ANSWER_ID)
    );
}

#[tokio::test]
async fn a_late_client_block_does_not_reset_the_reply() {
    // The original client sends its 16-byte 0x52 block after the greeting; if it arrives after
    // the server has finished its reply, a server that fully closed answers with a reset.
    let (l, port) = bind().await;
    let server = CacheServer::new((1..=12).map(|i| node(i, 1, 1, 1)).collect::<Vec<_>>());
    tokio::spawn(server.drain_timeout(Duration::from_secs(2)).serve(l));
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    // The whole reply and the server's FIN are long on the wire when the block goes out.
    sleep(Duration::from_millis(300)).await;
    c.write_all(&[0x52; 16]).await.expect("block");
    sleep(Duration::from_millis(200)).await;
    let mut all = Vec::new();
    c.read_to_end(&mut all).await.expect("no reset");
    assert_eq!(all.len(), 1 + 16 + 12 + 10 * 12);
}

/// Write `head`, then one byte every 100 ms for as long as the reader keeps the pipe open.
fn trickle(head: Vec<u8>) -> tokio::io::DuplexStream {
    let (a, mut b) = duplex(4096);
    tokio::spawn(async move {
        if b.write_all(&head).await.is_err() {
            return;
        }
        while b.write_all(&[0]).await.is_ok() {
            sleep(Duration::from_millis(100)).await;
        }
    });
    a
}

#[tokio::test(start_paused = true)]
async fn node_list_read_has_one_overall_deadline() {
    // A peer that keeps the connection alive with a byte every 100 ms never goes idle for the
    // budget, yet the read ends when the budget does and returns what arrived.
    let records = vec![node(1, 1, 1, 10)];
    let mut a = trickle(encode_node_list([7; 12], &records).to_vec());
    let start = Instant::now();
    let list = read_node_list(&mut a, Duration::from_secs(1))
        .await
        .expect("list");
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    assert_eq!(list.len(), 1 + 9 / NodeRecord::LEN);
    assert_eq!(list[0], records[0]);
}

#[tokio::test(start_paused = true)]
async fn node_list_iv_dribble_times_out_overall() {
    // One IV byte every 400 ms would satisfy a per-read timer of 500 ms indefinitely.
    let (mut a, mut b) = duplex(64);
    tokio::spawn(async move {
        while b.write_all(&[1]).await.is_ok() {
            sleep(Duration::from_millis(400)).await;
        }
    });
    let start = Instant::now();
    let err = read_node_list(&mut a, Duration::from_millis(500))
        .await
        .expect_err("timeout");
    assert!(matches!(err, Error::Timeout(_)), "{err:?}");
    assert_eq!(start.elapsed(), Duration::from_millis(500));
}

#[tokio::test(start_paused = true)]
async fn blocklist_read_has_one_overall_deadline() {
    // Announce 1000 bytes, deliver one every 100 ms: each read is quick, the whole is not.
    let mut a = trickle(1000u32.to_le_bytes().to_vec());
    let start = Instant::now();
    let err = read_blocklist(&mut a, Duration::from_secs(1))
        .await
        .expect_err("timeout");
    assert!(matches!(err, Error::Timeout(_)), "{err:?}");
    assert_eq!(start.elapsed(), Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn node_list_that_stalls_after_the_iv_times_out() {
    // The IV arrives, then nothing: no records is a timeout, not an empty list.
    let (mut a, mut b) = duplex(64);
    b.write_all(&[7; 12]).await.expect("iv");
    let err = read_node_list(&mut a, Duration::from_secs(1))
        .await
        .expect_err("timeout");
    assert!(matches!(err, Error::Timeout(_)), "{err:?}");
    drop(b);
}

#[tokio::test]
async fn one_ip_cannot_hold_more_than_its_share_of_slots() {
    let (l, port) = bind().await;
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    // A long drain: silent clients keep their slot, unless they are over the per-IP limit.
    let server = CacheServer::new(vec![node(1, 1, 1, 1)])
        .max_per_ip(2)
        .drain_timeout(Duration::from_secs(30));
    tokio::spawn(server.serve(l));
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let mut digit = [0u8; 1];
        s.read_exact(&mut digit).await.expect("served");
        held.push(s);
    }
    // The third connection from the same IP is closed without a reply.
    let mut third = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), third.read(&mut buf))
        .await
        .expect("refused promptly")
        .unwrap_or(0);
    assert_eq!(n, 0, "no reply for the third connection");
    // Once a held session ends, a new one is served again.
    held.pop();
    let mut again = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let mut digit = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), again.read_exact(&mut digit))
        .await
        .expect("served after a slot freed")
        .expect("digit");
}

#[tokio::test]
async fn a_client_that_sent_its_block_frees_the_slot_at_once() {
    let (l, port) = bind().await;
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let server = CacheServer::new(vec![node(1, 1, 1, 1)])
        .max_connections(1)
        .drain_timeout(Duration::from_secs(60));
    let stats = server.stats();
    tokio::spawn(server.serve(l));
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let mut digit = [0u8; 1];
    s.read_exact(&mut digit).await.expect("served");
    s.write_all(&[0x52; 16]).await.expect("block");
    tokio::time::timeout(Duration::from_secs(5), async {
        while stats.snapshot().sessions == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("session ended after the 16-byte block, not the drain timeout");
}
