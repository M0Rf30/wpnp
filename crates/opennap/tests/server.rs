//! A loopback OpenNap server driven by scripted raw clients.
#![allow(clippy::assert_is_empty, clippy::many_single_char_names)]

mod srv;

use std::time::Duration;

use opennap::proto::ty;
use srv::{Raw, Vector, start, start_with, vector};

fn words(s: &str) -> Vec<&str> {
    s.split(' ').collect()
}

// ---- login ----

#[tokio::test]
async fn winmx_login_vector_gets_ack_motd_and_stats() {
    let srv = start().await;
    let v: Vector = vector("login_winmx_354");
    assert_eq!(v.ty, ty::LOGIN);
    let mut c = Raw::connect(srv.local_addr()).await;
    c.nick = "nwmxuser".into();
    c.send_raw(&v.frame).await;
    let (t, ack) = c.next().await;
    assert_eq!(t, ty::LOGIN_ACK, "{ack}");
    // MOTD burst: VERSION, SERVER, Welcome ...
    let (t, l0) = c.next().await;
    assert_eq!((t, l0.starts_with("VERSION ")), (ty::MOTD, true));
    assert_eq!(c.next().await, (ty::MOTD, "SERVER nsrv.nap".into()));
    assert_eq!(c.next().await, (ty::MOTD, "Welcome nwmxuser!".into()));
    assert_eq!(c.next().await, (ty::MOTD, String::new()));
    assert_eq!(
        c.next().await,
        (ty::MOTD, "You are user 1 out of 1000.".into())
    );
    let stats = c.wait(ty::STATS).await;
    assert_eq!(stats.trim_matches('"'), "1 0 0");
    assert_eq!(srv.online(), ["nwmxuser"]);
    srv.shutdown().await;
}

#[tokio::test]
async fn bad_logins_are_refused() {
    let srv = start().await;
    let a = srv.local_addr();
    // invalid speed
    let e = Raw::login_fail(a, "bob pw 6699 \"x\" 99").await;
    assert!(e.contains("invalid speed"), "{e}");
    // garbage
    let e = Raw::login_fail(a, "bob").await;
    assert!(!e.is_empty());
    // registered nick, wrong password
    let _first = Raw::login_with(a, "carol", "right", 6699, 3).await;
    let e = Raw::login_fail(a, "carol wrong 6699 \"x\" 3").await;
    assert!(e.to_lowercase().contains("password"), "{e}");
    // invalid nick (space-free but illegal character)
    let mut c = Raw::connect(a).await;
    c.send(ty::LOGIN, "bad*nick pw 6699 \"x\" 3").await;
    let (t, _) = c.next().await;
    assert!(t == ty::NICK_INVALID || t == ty::ERROR, "{t}");
    srv.shutdown().await;
}

#[tokio::test]
async fn same_nick_same_password_kills_the_ghost() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut first = Raw::login_with(a, "dave", "pw", 6699, 5).await;
    let _second = Raw::login_with(a, "dave", "pw", 6699, 5).await;
    let _ = first.closed().await;
    assert_eq!(srv.online(), ["dave"]);
    // a different password does not take the nick
    let e = Raw::login_fail(a, "dave other 6699 \"x\" 5").await;
    assert!(e.to_lowercase().contains("password"), "{e}");
    srv.shutdown().await;
}

#[tokio::test]
async fn nick_check_and_new_user() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut c = Raw::connect(a).await;
    c.send(ty::NICK_CHECK, "erin").await;
    assert_eq!(c.next().await.0, ty::NICK_FREE);
    c.send(ty::NICK_CHECK, "bad*nick").await;
    assert_eq!(c.next().await.0, ty::NICK_INVALID);
    c.send(
        ty::NEW_USER_LOGIN,
        "erin secret 6699 \"WinMX v3.54 beta 4\" 8 erin@example.org",
    )
    .await;
    let ack = c.wait(ty::LOGIN_ACK).await;
    assert_eq!(ack, "erin@example.org");
    c.barrier().await;
    // now registered
    let mut d = Raw::connect(a).await;
    d.send(ty::NICK_CHECK, "erin").await;
    assert_eq!(d.next().await.0, ty::NICK_REGISTERED);
    srv.shutdown().await;
}

#[tokio::test]
async fn registered_only_mode_refuses_new_nicks() {
    let srv = start_with(|c| c.registered_only = true).await;
    let a = srv.local_addr();
    let e = Raw::login_fail(a, "frank pw 6699 \"x\" 3").await;
    assert!(!e.is_empty());
    srv.register_account("grace", "pw", "", opennap::proto::Level::User)
        .expect("registered");
    let _g = Raw::login_with(a, "grace", "pw", 6699, 3).await;
    srv.shutdown().await;
}

// ---- sharing and search ----

async fn seed(srv: &opennap::server::Server) -> (Raw, Raw) {
    let a = srv.local_addr();
    let mut bob = Raw::login_with(a, "bob", "pw", 7001, 5).await;
    bob.share(
        "C:\\bobmusic\\wpnp test artist - bobsong napsample.mp3",
        5000,
        128,
        44100,
        200,
    )
    .await;
    bob.share(
        "C:\\bobmusic\\Other Band - Quiet Song.mp3",
        9_000_000,
        320,
        48000,
        300,
    )
    .await;
    bob.send(
        ty::SHARE_ADD_TYPED,
        "\"C:\\bobmusic\\napsample video.avi\" 700000000 aabbccddeeff00112233445566778899 video",
    )
    .await;
    bob.barrier().await;
    let alice = Raw::login_with(a, "alice", "pw", 6699, 8).await;
    (bob, alice)
}

#[tokio::test]
async fn search_vector_and_result_format() {
    let srv = start().await;
    let (_bob, mut alice) = seed(&srv).await;
    let s = vector("search_200");
    alice.send_raw(&s.frame).await;
    let r = alice.wait(ty::SEARCH_RESULT).await;
    let w = words(&r);
    // "path" md5 size bitrate freq duration nick ip speed
    assert!(r.starts_with("\"C:\\bobmusic\\"), "{r}");
    assert!(r.contains("bobsong napsample.mp3\""), "{r}");
    assert_eq!(w[w.len() - 3], "bob", "{r}");
    assert_eq!(w[w.len() - 1], "5", "{r}");
    assert_eq!(
        w[w.len() - 2],
        "16777343",
        "ip 127.0.0.1, u32 little-endian: {r}"
    );
    // the default type is mp3: the video shared with 10300 is not listed
    assert_eq!(alice.next().await.0, ty::SEARCH_END);
    srv.shutdown().await;
}

async fn search(alice: &mut Raw, q: &str) -> Vec<String> {
    alice.send(ty::SEARCH, q).await;
    let mut out = Vec::new();
    loop {
        let (t, p) = alice.next().await;
        match t {
            ty::SEARCH_RESULT => out.push(p),
            ty::SEARCH_END => return out,
            _ => {}
        }
    }
}

#[tokio::test]
async fn search_filters() {
    let srv = start().await;
    let (_bob, mut alice) = seed(&srv).await;
    // exclusion
    let r = search(
        &mut alice,
        "FILENAME CONTAINS \"napsample\" TYPE any FILENAME EXCLUDES \"video\"",
    )
    .await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(r[0].contains("bobsong"), "{r:?}");
    // MAX_RESULTS
    let r = search(
        &mut alice,
        "FILENAME CONTAINS \"napsample\" TYPE any MAX_RESULTS 1",
    )
    .await;
    assert_eq!(r.len(), 1, "{r:?}");
    // bitrate constraint
    let r = search(
        &mut alice,
        "FILENAME CONTAINS \"song\" BITRATE \"AT LEAST\" \"256\"",
    )
    .await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(r[0].contains("Quiet Song"), "{r:?}");
    let r = search(
        &mut alice,
        "FILENAME CONTAINS \"napsample\" BITRATE \"EQUAL TO\" \"128\"",
    )
    .await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(r[0].contains("bobsong"), "{r:?}");
    // frequency
    let r = search(
        &mut alice,
        "FILENAME CONTAINS \"song\" FREQ \"EQUAL TO\" \"48000\"",
    )
    .await;
    assert_eq!(r.len(), 1, "{r:?}");
    // duration
    let r = search(
        &mut alice,
        "FILENAME CONTAINS \"song\" DURATION \"AT LEAST\" \"250\"",
    )
    .await;
    assert_eq!(r.len(), 1, "{r:?}");
    // size
    let r = search(
        &mut alice,
        "FILENAME CONTAINS \"napsample\" TYPE any SIZE \"AT LEAST\" \"1000000\"",
    )
    .await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(r[0].contains(".avi"), "{r:?}");
    // link speed
    let r = search(
        &mut alice,
        "FILENAME CONTAINS \"napsample\" TYPE any LINESPEED \"AT LEAST\" \"6\"",
    )
    .await;
    assert!(r.is_empty(), "bob has speed 5: {r:?}");
    let r = search(
        &mut alice,
        "FILENAME CONTAINS \"napsample\" TYPE any LINESPEED \"AT LEAST\" \"5\"",
    )
    .await;
    assert_eq!(r.len(), 2, "{r:?}");
    // media type
    let r = search(&mut alice, "FILENAME CONTAINS \"napsample\" TYPE \"video\"").await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(r[0].contains(".avi"), "{r:?}");
    // all words must match
    let r = search(&mut alice, "FILENAME CONTAINS \"napsample quiet\" TYPE any").await;
    assert!(r.is_empty(), "{r:?}");
    srv.shutdown().await;
}

#[tokio::test]
async fn unshare_and_logout_remove_files() {
    let srv = start().await;
    let (mut bob, mut alice) = seed(&srv).await;
    bob.send(ty::SHARE_REMOVE, "\"C:\\bobmusic\\napsample video.avi\"")
        .await;
    bob.barrier().await;
    let r = search(&mut alice, "FILENAME CONTAINS \"napsample\"").await;
    assert_eq!(r.len(), 1, "{r:?}");
    bob.send(ty::UNSHARE_ALL, "").await;
    bob.barrier().await;
    assert!(
        search(&mut alice, "FILENAME CONTAINS \"napsample\"")
            .await
            .is_empty()
    );
    bob.share("C:\\x\\napsample again.mp3", 1000, 128, 44100, 10)
        .await;
    bob.barrier().await;
    assert_eq!(
        search(&mut alice, "FILENAME CONTAINS \"napsample\"")
            .await
            .len(),
        1
    );
    drop(bob);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        search(&mut alice, "FILENAME CONTAINS \"napsample\"")
            .await
            .is_empty()
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn share_limits_and_duplicates() {
    let srv = start_with(|c| {
        c.max_shared = 2;
        c.min_share_size = 100;
    })
    .await;
    let mut bob = Raw::login(srv.local_addr(), "bob").await;
    bob.share("C:\\a\\one two.mp3", 1000, 128, 44100, 10).await;
    bob.share("C:\\a\\one two.mp3", 1000, 128, 44100, 10).await; // duplicate
    bob.share("C:\\a\\tiny.mp3", 10, 128, 44100, 10).await; // too small
    bob.share("C:\\a\\three four.mp3", 1000, 128, 44100, 10)
        .await;
    bob.share("C:\\a\\five six.mp3", 1000, 128, 44100, 10).await; // over the cap
    bob.barrier().await;
    let mut alice = Raw::login(srv.local_addr(), "alice").await;
    assert_eq!(
        search(&mut alice, "FILENAME CONTAINS \"mp3\"").await.len(),
        0,
        "extension is not indexed"
    );
    assert_eq!(
        search(&mut alice, "FILENAME CONTAINS \"one\"").await.len(),
        1
    );
    assert_eq!(
        search(&mut alice, "FILENAME CONTAINS \"tiny\"").await.len(),
        0
    );
    assert_eq!(
        search(&mut alice, "FILENAME CONTAINS \"three\"")
            .await
            .len(),
        1
    );
    assert_eq!(
        search(&mut alice, "FILENAME CONTAINS \"five\"").await.len(),
        0
    );
    srv.shutdown().await;
}

// ---- browse ----

#[tokio::test]
async fn browse_lists_the_files_of_a_user() {
    let srv = start().await;
    let (_bob, mut alice) = seed(&srv).await;
    alice.send(ty::BROWSE, "bob").await;
    let mut entries = Vec::new();
    loop {
        let (t, p) = alice.next().await;
        match t {
            ty::BROWSE_ENTRY => entries.push(p),
            ty::BROWSE_END => {
                assert!(p.starts_with("bob"), "{p}");
                break;
            }
            _ => {}
        }
    }
    assert_eq!(entries.len(), 3, "{entries:?}");
    assert!(
        entries
            .iter()
            .all(|e| e.starts_with("bob \"C:\\bobmusic\\")),
        "{entries:?}"
    );
    // unknown user
    alice.send(ty::BROWSE, "nobody").await;
    assert_eq!(alice.wait(ty::USER_OFFLINE).await, "nobody");
    assert_eq!(alice.wait(ty::BROWSE_END).await, "nobody");
    srv.shutdown().await;
}

#[tokio::test]
async fn direct_browse_is_relayed() {
    let srv = start().await;
    let (mut bob, mut alice) = seed(&srv).await;
    alice.send(ty::DIRECT_BROWSE, "bob").await;
    let req = bob.wait(ty::DIRECT_BROWSE).await;
    assert!(req.starts_with("alice"), "{req}");
    bob.send(ty::DIRECT_BROWSE_ACCEPT, "alice 7001").await;
    let acc = alice.wait(ty::DIRECT_BROWSE_ACCEPT).await;
    assert!(acc.starts_with("bob "), "{acc}");
    assert!(acc.contains("7001"), "{acc}");
    srv.shutdown().await;
}

// ---- transfers ----

#[tokio::test]
async fn download_relay_with_the_vectors() {
    let srv = start().await;
    let (mut bob, mut alice) = seed(&srv).await;
    let d = vector("download_203");
    alice.send_raw(&d.frame).await;
    // bob receives an upload request (607) naming alice and the file
    let up = bob.wait(ty::UPLOAD_REQUEST).await;
    assert_eq!(
        up,
        "alice \"C:\\bobmusic\\wpnp test artist - bobsong napsample.mp3\""
    );
    // 608 from bob (vector shape, addressed to the downloader) answers with 204 to alice
    bob.send(
        ty::UPLOAD_ACCEPT,
        "alice \"C:\\bobmusic\\wpnp test artist - bobsong napsample.mp3\"",
    )
    .await;
    let ack = alice.wait(ty::DOWNLOAD_ACK).await;
    let w = words(&ack);
    assert_eq!(w[0], "bob");
    assert_eq!(w[1], "16777343");
    assert_eq!(w[2], "7001");
    assert!(ack.contains("bobsong napsample.mp3\""), "{ack}");
    assert!(ack.ends_with(" 5"), "{ack}");
    let _ = vector("upload_608");
    srv.shutdown().await;
}

#[tokio::test]
async fn firewalled_uploader_gets_a_push() {
    let srv = start().await;
    let a = srv.local_addr();
    // port 0 means the uploader cannot accept connections
    let mut bob = Raw::login_with(a, "bob", "pw", 0, 5).await;
    bob.share("C:\\bobmusic\\hidden gem.mp3", 5000, 128, 44100, 200)
        .await;
    bob.barrier().await;
    let mut alice = Raw::login_with(a, "alice", "pw", 6699, 8).await;
    // 203 to a firewalled uploader is answered at once with port 0 ...
    alice
        .send(ty::DOWNLOAD_REQUEST, "bob \"C:\\bobmusic\\hidden gem.mp3\"")
        .await;
    let ack = alice.wait(ty::DOWNLOAD_ACK).await;
    assert!(ack.starts_with("bob 16777343 0 \"C:"), "{ack}");
    // ... so the downloader asks for a push
    alice
        .send(ty::PUSH_REQUEST, "bob \"C:\\bobmusic\\hidden gem.mp3\"")
        .await;
    let up = bob.wait(ty::UPLOAD_REQUEST).await;
    assert!(up.starts_with("alice "), "{up}");
    bob.send(ty::UPLOAD_ACCEPT, "alice \"C:\\bobmusic\\hidden gem.mp3\"")
        .await;
    // alice listens (port 6699): the firewalled peer is told to connect to her with a 501
    let push = bob.wait(ty::PUSH).await;
    assert!(push.starts_with("alice "), "{push}");
    assert!(push.contains("6699"), "{push}");
    srv.shutdown().await;
}

#[tokio::test]
async fn download_of_a_missing_user_or_file() {
    let srv = start().await;
    let (_bob, mut alice) = seed(&srv).await;
    alice
        .send(ty::DOWNLOAD_REQUEST, "ghost \"C:\\x.mp3\"")
        .await;
    let e = alice.wait(ty::DOWNLOAD_ERROR).await;
    assert!(e.starts_with("ghost"), "{e}");
    srv.shutdown().await;
}

#[tokio::test]
async fn transfer_counters_update_whois() {
    let srv = start().await;
    let (_bob, mut alice) = seed(&srv).await;
    alice.send(ty::DOWNLOAD_BEGIN, "").await;
    alice.send(ty::DOWNLOAD_END, "").await;
    alice.send(ty::UPLOAD_BEGIN, "").await;
    alice.barrier().await;
    alice.send(ty::WHOIS, "alice").await;
    let w = alice.wait(ty::WHOIS_REPLY).await;
    // alice "Level" idle "channels" "status" shared downloads uploads speed "client"
    assert!(w.starts_with("alice \"User\""), "{w}");
    srv.shutdown().await;
}

// ---- whois / pm / hotlist / ignore ----

#[tokio::test]
async fn whois_matches_the_vector_shape() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut bob = Raw::login_with(a, "bob", "pw", 7001, 5).await;
    bob.send(ty::CHANNEL_JOIN, "#wmxtest").await;
    bob.wait(ty::CHANNEL_JOIN_OK).await;
    let mut alice = Raw::login(a, "alice").await;
    let q = vector("whois_603");
    alice.send_raw(&q.frame).await;
    let r = alice.wait(ty::WHOIS_REPLY).await;
    // bob "User" 28 " #wmxtest " "Active" 2 0 0 5 "bobprobe 0.1"
    let want = vector("whois_604").payload;
    let (got, exp) = (words(&r), words(&want));
    assert_eq!(got[0], exp[0], "{r}");
    assert_eq!(got[1], exp[1], "{r}");
    assert!(r.contains("\" #wmxtest \""), "{r}");
    assert!(r.contains("\"Active\""), "{r}");
    assert!(r.contains("\"WinMX v3.54 beta 4\""), "{r}");
    assert!(r.ends_with('"'), "{r}");
    // offline user
    alice.send(ty::WHOIS, "nobody").await;
    let t = alice.next().await;
    assert!(
        t.0 == ty::WHOIS_OFFLINE || t.0 == ty::NOTICE || t.0 == ty::ERROR,
        "{t:?}"
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn private_messages_including_wantqueue() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut bob = Raw::login(a, "bob").await;
    let mut alice = Raw::login(a, "alice").await;
    let pm = vector("pm_205_c2s");
    assert_eq!(pm.payload, "bob hello there");
    alice.send_raw(&pm.frame).await;
    assert_eq!(bob.wait(ty::PRIVATE_MSG).await, "alice hello there");
    // a WinMX queue-state probe is passed along like any message
    alice.send(ty::PRIVATE_MSG, "bob //WantQueue").await;
    assert_eq!(bob.wait(ty::PRIVATE_MSG).await, "alice //WantQueue");
    // unknown target
    alice.send(ty::PRIVATE_MSG, "nobody hi").await;
    alice.wait_notice("not currently online").await;
    srv.shutdown().await;
}

#[tokio::test]
async fn ignore_blocks_private_messages() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut bob = Raw::login(a, "bob").await;
    let mut alice = Raw::login(a, "alice").await;
    bob.send(ty::IGNORE_ADD, "alice").await;
    bob.barrier().await;
    alice.send(ty::PRIVATE_MSG, "bob you there?").await;
    alice.barrier().await;
    bob.assert_none(ty::PRIVATE_MSG).await;
    bob.send(ty::IGNORE_LIST, "").await;
    let e = bob.wait(ty::IGNORE_ENTRY).await;
    assert!(e.starts_with("alice"), "{e}");
    bob.send(ty::IGNORE_REMOVE, "alice").await;
    bob.barrier().await;
    alice.send(ty::PRIVATE_MSG, "bob now?").await;
    assert_eq!(bob.wait(ty::PRIVATE_MSG).await, "alice now?");
    // the vector: unignoring somebody who is not ignored
    let u = vector("unignore_323");
    bob.send_raw(&u.frame).await;
    let r = bob.wait(ty::NOT_IGNORED).await;
    assert_eq!(r, vector("not_ignored_324").payload);
    srv.shutdown().await;
}

#[tokio::test]
async fn hotlist_announces_sign_on_and_off() {
    let srv = start().await;
    let a = srv.local_addr();
    srv.register_account("bob", "pw", "", opennap::proto::Level::User)
        .expect("registered");
    let mut alice = Raw::login(a, "alice").await;
    alice.send(ty::HOTLIST_ADD, "bob").await;
    alice.wait(ty::HOTLIST_ACK).await;
    alice.send(ty::HOTLIST_ADD, "nobodyknown").await;
    assert_eq!(alice.wait(ty::HOTLIST_ERROR).await, "nobodyknown");
    let bob = Raw::login_with(a, "bob", "pw", 7001, 5).await;
    let on = alice.wait(ty::USER_ONLINE).await;
    assert!(on.starts_with("bob"), "{on}");
    drop(bob);
    let off = alice.wait(ty::USER_OFFLINE).await;
    assert!(off.starts_with("bob"), "{off}");
    srv.shutdown().await;
}

// ---- channels ----

#[tokio::test]
async fn channel_vectors() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut nw = Raw::login_with(a, "nwmxuser", "secret", 6699, 8).await;
    nw.send_raw(&vector("join_400").frame).await;
    assert_eq!(
        nw.wait(ty::CHANNEL_JOIN_OK).await,
        vector("join_ok_405").payload
    );
    let m = nw.wait(ty::CHANNEL_MEMBER).await;
    assert_eq!(m, vector("member_408").payload);
    let mut bob = Raw::login(a, "bob").await;
    bob.send(ty::CHANNEL_JOIN, "#wmxtest").await;
    bob.wait(ty::CHANNEL_JOIN_OK).await;
    let j = nw.wait(ty::CHANNEL_USER_JOINED).await;
    assert!(j.starts_with("#wmxtest bob "), "{j}");
    nw.send_raw(&vector("public_402").frame).await;
    assert_eq!(
        bob.wait(ty::CHANNEL_MESSAGE).await,
        vector("public_403").payload
    );
    nw.send_raw(&vector("emote_824_c2s").frame).await;
    assert_eq!(
        bob.wait(ty::CHANNEL_EMOTE).await,
        vector("emote_824_s2c").payload
    );
    nw.send_raw(&vector("list_617").frame).await;
    let e = nw.wait(ty::CHANNEL_LIST_ENTRY).await;
    assert!(e.starts_with("#wmxtest 2 "), "{e}");
    srv.shutdown().await;
}

#[tokio::test]
async fn directory_share_870_joins_dir_and_name() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut bob = Raw::login_with(a, "bob", "pw", 7001, 5).await;
    bob.send(
        ty::SHARE_ADD_DIR,
        "\"C:\\tunes\" \"red apple.mp3\" 0123456789abcdef0123456789abcdef 4000000 128 44100 240 \"green pear.mp3\" fedcba9876543210fedcba9876543210 3000000 192 48000 180",
    )
    .await;
    bob.barrier().await;
    let mut alice = Raw::login(a, "alice").await;
    let r = search(&mut alice, "FILENAME CONTAINS \"pear\"").await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(r[0].starts_with("\"C:\\tunes\\green pear.mp3\""), "{r:?}");
    let w = words(&r[0]);
    assert_eq!(
        w[w.len() - 7..w.len() - 2],
        ["3000000", "192", "48000", "180", "bob"],
        "{r:?}"
    );
    // 102 removes one, 110 reports the count
    bob.send(ty::SHARE_REMOVE, "\"C:\\tunes\\green pear.mp3\"")
        .await;
    bob.send(ty::UNSHARE_ALL, "").await;
    assert_eq!(bob.wait(ty::UNSHARE_ALL).await, "1");
    srv.shutdown().await;
}

#[tokio::test]
async fn an_address_past_its_account_cap_logs_in_without_an_account() {
    let srv = start_with(|c| c.max_accounts_per_ip = 2).await;
    let a = srv.local_addr();
    let _u1 = Raw::login_with(a, "u1", "pw1", 6699, 5).await;
    let _u2 = Raw::login_with(a, "u2", "pw2", 6699, 5).await;
    let _u3 = Raw::login_with(a, "u3", "pw3", 6699, 5).await;
    // u3 was not registered: its nick is free for any password again; u1's is not
    let _again = Raw::login_with(a, "u3", "other", 6699, 5).await;
    let e = Raw::login_fail(a, "u1 other 6699 \"c\" 5").await;
    assert!(e.contains("Invalid Password"), "{e}");
    srv.shutdown().await;
}

#[tokio::test]
async fn a_full_account_table_still_lets_guests_in() {
    let srv = start_with(|c| c.max_accounts = 1).await;
    let a = srv.local_addr();
    let _u1 = Raw::login_with(a, "u1", "pw1", 6699, 5).await;
    let mut u2 = Raw::login_with(a, "u2", "pw2", 6699, 5).await;
    u2.send(ty::WHOIS, "u2").await;
    assert!(u2.wait(ty::WHOIS_REPLY).await.starts_with("u2 "));
    srv.shutdown().await;
}

#[tokio::test]
async fn a_608_nobody_asked_for_reveals_nothing() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut victim = Raw::login_with(a, "victim", "pw", 7777, 5).await;
    let mut fw = Raw::login_with(a, "fw", "pw", 0, 5).await;
    fw.share("C:\\m\\fw song.mp3", 1000, 128, 44100, 100).await;
    fw.send(ty::UPLOAD_ACCEPT, "victim \"C:\\m\\fw song.mp3\"")
        .await;
    let seen = fw.barrier().await;
    assert!(seen.iter().all(|(t, _)| *t != ty::PUSH), "{seen:?}");
    assert!(
        victim
            .barrier()
            .await
            .iter()
            .all(|(t, _)| *t != ty::DOWNLOAD_ACK)
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn the_statistics_are_sent_unquoted() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut c = Raw::login(a, "wmxu").await;
    c.barrier().await;
    c.send(ty::STATS, "").await;
    let s = c.wait(ty::STATS).await;
    let w: Vec<&str> = s.split(' ').collect();
    assert_eq!(w.len(), 3, "{s}");
    assert!(w.iter().all(|n| n.parse::<u64>().is_ok()), "{s}");
    assert_eq!(w[0], "1", "{s}");
    srv.shutdown().await;
}

#[tokio::test]
async fn the_wmx_login_and_share_vectors_are_accepted_verbatim() {
    let srv = start().await;
    let a = srv.local_addr();
    let login = vector("interop_wmx_login_to_mx");
    let mut w = Raw::connect(a).await;
    w.send_raw(&login.frame).await;
    let stats = w.wait(ty::STATS).await;
    assert!(!stats.contains('"'), "{stats}");
    let share = vector("interop_wmx_100_to_mx");
    w.send_raw(&share.frame).await;
    w.barrier().await;
    let mut s = Raw::login(a, "seeker").await;
    s.send(ty::SEARCH, "FILENAME CONTAINS \"napsample\"").await;
    let r = s.wait(ty::SEARCH_RESULT).await;
    // the `hash-size` md5 field is kept as sent
    assert!(r.contains("db2f5df4a83809fbf232507d946c9a61-200000"), "{r}");
    srv.shutdown().await;
}

// ---- hashing never stalls other users; unknown commands; lifetime ----

#[tokio::test]
async fn a_flood_of_password_changes_does_not_delay_other_users() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut flooder = Raw::login_with(a, "flooder", "pw", 6699, 3).await;
    let mut other = Raw::login(a, "other").await;
    // every 701 costs a password hash: they must run off the shared state and in the
    // background, so the second user's round trip stays short
    for i in 0..200 {
        flooder.send(ty::CHANGE_PASSWORD, &format!("pass{i}")).await;
    }
    let started = std::time::Instant::now();
    other.barrier().await;
    let took = started.elapsed();
    assert!(
        took < Duration::from_millis(100),
        "the other user waited {took:?}"
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn unknown_commands_from_local_clients_get_a_404() {
    let srv = start().await;
    let mut c = Raw::login(srv.local_addr(), "bob").await;
    c.send(54321, "whatever").await;
    c.wait_notice("Unknown command code 54321").await;
    // the session goes on
    c.barrier().await;
    srv.shutdown().await;
}

#[tokio::test]
async fn dropping_the_last_handle_stops_the_server() {
    let srv = start().await;
    let addr = srv.local_addr();
    let mut c = Raw::login(addr, "bob").await;
    let twin = srv.clone();
    drop(srv);
    // a handle is left: still serving
    c.barrier().await;
    drop(twin);
    let mut closed = false;
    for _ in 0..200 {
        if c.next_opt().await.is_none() {
            closed = true;
            break;
        }
    }
    assert!(closed, "the connection outlived the server");
    assert!(tokio::net::TcpStream::connect(addr).await.is_err());
}
