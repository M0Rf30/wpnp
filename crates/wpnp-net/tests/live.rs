//! Talks to the live network. Run explicitly, and sparingly:
//! `cargo test -p wpnp-net --test live -- --ignored --nocapture`

use futures_util::StreamExt;
use wpnp_net::cache::CacheClient;
use wpnp_net::secondary::{
    SearchOptions, Secondary, SecondaryConfig, SecondaryDisconnect, SecondaryEvent,
};
use wpnp_proto::types::RawString;

#[tokio::test]
#[ignore = "uses the live network"]
async fn live_cache_login_and_one_search() {
    let nodes = CacheClient::community()
        .fetch_nodes()
        .await
        .expect("community caches");
    println!("caches returned {} usable nodes", nodes.len());
    for n in nodes.iter().take(5) {
        println!(
            "  {}:{} c1={} c2={} age={}s",
            n.ip, n.tcp_port, n.spare_primary, n.spare_secondary, n.age_s
        );
    }
    assert_ne!(nodes.len(), 0);

    let cfg = SecondaryConfig::new(RawString::new("wpnpprobe").expect("name"));
    let (sec, mut events) = Secondary::connect_nodes(nodes, cfg)
        .await
        .expect("login to a primary");
    let info = sec.info();
    println!(
        "logged in to {:?} as {} (client id {})",
        info.primary_addr, info.user_name, info.client_id
    );

    let mut search = sec
        .search("love", SearchOptions::default())
        .expect("search");
    let mut count = 0usize;
    let mut users = std::collections::HashSet::new();
    while let Some(r) = search.next().await {
        count += 1;
        users.insert(r.user.to_string());
        if count <= 5 {
            println!(
                "  result: {} ({} bytes) from {}",
                r.file.path, r.file.size, r.user
            );
        }
    }
    println!(
        "search \"love\": {count} results from {} users",
        users.len()
    );

    // Whatever the primary pushed meanwhile (alternative primaries, ...).
    while let Some(ev) = events.try_recv() {
        match ev {
            SecondaryEvent::AltPrimaries(n) => println!("event: {} alternative primaries", n.len()),
            other => println!("event: {other:?}"),
        }
    }

    sec.shutdown().await;
    assert!(matches!(
        events.recv().await,
        Some(SecondaryEvent::Disconnected(SecondaryDisconnect::Shutdown))
    ));
    assert!(count > 0, "no search results");
}
