//! Moderator/administrator commands, limits, flood control and persistence (07 §8, §11).
#![allow(clippy::assert_is_empty, clippy::many_single_char_names)]

mod srv;

use std::time::Duration;

use opennap::proto::{Level, ty};
use opennap::server::{FileStore, Server, ServerEvent};
use srv::{Raw, cfg, start, start_with};

async fn staff(srv: &Server, nick: &str, level: Level) -> Raw {
    srv.register_account(nick, "pw", "", level)
        .expect("registered");
    Raw::login(srv.local_addr(), nick).await
}

// ---- permissions ----

#[tokio::test]
async fn ordinary_users_cannot_use_staff_commands() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut bob = Raw::login(a, "bob").await;
    let mut eve = Raw::login(a, "eve").await;
    for (t, p) in [
        (ty::KILL, "bob"),
        (ty::BAN, "bob"),
        (ty::MUZZLE, "bob"),
        (ty::SET_LEVEL, "eve Admin"),
        (ty::NUKE, "bob"),
        (ty::GLOBAL_MESSAGE, "hello world"),
        (ty::LIST_LINKS, ""),
        (ty::CONFIG, "max_users 5"),
        (ty::SET_PASSWORD, "bob hacked"),
    ] {
        eve.send(t, p).await;
        let seen = eve.barrier().await;
        assert!(
            seen.iter()
                .any(|(ty, p)| *ty == ty::NOTICE && p.contains("permission denied")),
            "{t} {p}: {seen:?}"
        );
    }
    bob.assert_none(ty::NOTICE).await;
    assert_eq!(srv.online(), ["bob", "eve"]);
    srv.shutdown().await;
}

#[tokio::test]
async fn moderators_cannot_touch_their_equals_or_betters() {
    let srv = start().await;
    let mut m1 = staff(&srv, "m1", Level::Moderator).await;
    let _m2 = staff(&srv, "m2", Level::Moderator).await;
    let _boss = staff(&srv, "boss", Level::Admin).await;
    for target in ["m2", "boss"] {
        m1.send(ty::KILL, target).await;
        m1.wait_notice("permission denied").await;
    }
    assert_eq!(srv.online().len(), 3);
    srv.shutdown().await;
}

// ---- kill / ban / nuke / muzzle ----

#[tokio::test]
async fn kill_disconnects_and_tells_why() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut m = staff(&srv, "mo", Level::Moderator).await;
    let mut bob = Raw::login(a, "bob").await;
    let mut events = srv.events();
    m.send(ty::KILL, "bob \"flooding\"").await;
    let seen = bob.closed().await;
    assert!(
        seen.iter()
            .any(|(t, p)| *t == ty::NOTICE && p.contains("killed by mo") && p.contains("flooding")),
        "{seen:?}"
    );
    assert!(seen.iter().any(|(t, _)| *t == ty::DISCONNECT), "{seen:?}");
    m.send(ty::WHOIS, "bob").await;
    let (t, _) = m.next().await;
    assert_ne!(t, ty::WHOIS_REPLY);
    let mut kill = false;
    while let Ok(Ok(e)) = tokio::time::timeout(Duration::from_millis(500), events.recv()).await {
        kill |= matches!(e, ServerEvent::Kill { ref nick, ref by } if nick == "bob" && by == "mo");
    }
    assert!(kill, "no kill event");
    srv.shutdown().await;
}

#[tokio::test]
async fn ban_by_nick_and_ip_with_list_and_unban() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut m = staff(&srv, "mo", Level::Moderator).await;
    let _bob = Raw::login(a, "bob").await;
    m.send(ty::BAN, "bob \"go away\"").await;
    m.barrier().await;
    // a banned nick cannot log in
    let e = Raw::login_fail(a, "bob pw 6699 \"x\" 3").await;
    assert!(e.to_lowercase().contains("ban"), "{e}");
    m.send(ty::BAN_LIST, "").await;
    let n = m.wait(ty::BAN_NICK_ENTRY).await;
    assert!(n.starts_with("bob"), "{n}");
    m.wait(ty::BAN_LIST).await;
    m.send(ty::UNBAN, "bob").await;
    m.barrier().await;
    let _bob = Raw::login(a, "bob").await;
    // an IP ban refuses at connect time with a reason
    m.send(ty::BAN, "127.0.0.2 \"bad net\"").await;
    m.send(ty::BAN, "127.0.0.1 \"loopback\"").await;
    m.barrier().await;
    let mut c = Raw::connect(a).await;
    let (t, p) = c.next().await;
    assert_eq!(t, ty::ERROR);
    assert!(p.contains("banned"), "{p}");
    srv.shutdown().await;
}

#[tokio::test]
async fn timed_ban_expires() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut m = staff(&srv, "mo", Level::Moderator).await;
    m.send(ty::BAN, "temp \"short\" 1").await;
    m.barrier().await;
    let e = Raw::login_fail(a, "temp pw 6699 \"x\" 3").await;
    assert!(e.to_lowercase().contains("ban"), "{e}");
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let _t = Raw::login(a, "temp").await;
    srv.shutdown().await;
}

#[tokio::test]
async fn nuke_removes_the_account() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut boss = staff(&srv, "boss", Level::Admin).await;
    let mut bob = Raw::login_with(a, "bob", "right", 6699, 3).await;
    boss.send(ty::NUKE, "bob \"spam\"").await;
    bob.closed().await;
    // a nuked nick stays out until it is un-nuked
    let e = Raw::login_fail(a, "bob right 6699 \"x\" 3").await;
    assert!(e.to_lowercase().contains("ban"), "{e}");
    boss.send(ty::UNNUKE, "bob").await;
    boss.barrier().await;
    // its registration was deleted: a different password now registers the nick anew
    let _bob2 = Raw::login_with(a, "bob", "other", 6699, 3).await;
    srv.shutdown().await;
}

#[tokio::test]
async fn muzzle_blocks_speech_until_lifted() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut m = staff(&srv, "mo", Level::Moderator).await;
    let mut bob = Raw::login(a, "bob").await;
    bob.send(ty::CHANNEL_JOIN, "#room").await;
    bob.wait(ty::CHANNEL_JOIN_OK).await;
    m.send(ty::MUZZLE, "bob \"quiet\"").await;
    // Another connection: wait until the server has handled mo's command.
    m.barrier().await;
    bob.expect_notice("muzzled by mo").await;
    bob.send(ty::CHANNEL_PUBLIC, "#room hello").await;
    bob.expect_notice("muzzled").await;
    // a muzzle only silences channels; private messages still work
    bob.send(ty::PRIVATE_MSG, "mo hello").await;
    assert_eq!(m.wait(ty::PRIVATE_MSG).await, "bob hello");
    m.send(ty::WHOIS, "bob").await;
    assert!(m.wait(ty::WHOIS_REPLY).await.contains("Muzzled"));
    m.send(ty::UNMUZZLE, "bob").await;
    m.barrier().await;
    bob.expect_notice("unmuzzled").await;
    bob.send(ty::PRIVATE_MSG, "mo hello again").await;
    assert_eq!(m.wait(ty::PRIVATE_MSG).await, "bob hello again");
    srv.shutdown().await;
}

// ---- levels ----

#[tokio::test]
async fn set_level_changes_whois_and_persists_for_the_account() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut boss = staff(&srv, "boss", Level::Admin).await;
    let mut bob = Raw::login(a, "bob").await;
    boss.send(ty::SET_LEVEL, "bob Moderator").await;
    bob.wait_notice("Moderator").await;
    boss.send(ty::WHOIS, "bob").await;
    let w = boss.wait(ty::WHOIS_REPLY).await;
    assert!(w.starts_with("bob \"Moderator\""), "{w}");
    // bob can now use moderator commands
    let mut eve = Raw::login(a, "eve").await;
    bob.send(ty::MUZZLE, "eve").await;
    eve.wait_notice("muzzled").await;
    // an admin cannot hand out levels above their own
    boss.send(ty::SET_LEVEL, "bob Elite").await;
    boss.wait_notice("permission denied").await;
    // the new level survives a reconnect
    drop(bob);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut bob = Raw::login(a, "bob").await;
    bob.send(ty::WHOIS, "bob").await;
    assert!(
        bob.wait(ty::WHOIS_REPLY)
            .await
            .starts_with("bob \"Moderator\"")
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn announcements_version_and_registration() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut boss = staff(&srv, "boss", Level::Admin).await;
    let mut m = staff(&srv, "mo", Level::Moderator).await;
    let mut bob = Raw::login(a, "bob").await;
    boss.send(ty::GLOBAL_MESSAGE, "maintenance at noon").await;
    let g = bob.wait(ty::GLOBAL_MESSAGE).await;
    assert!(g.contains("maintenance at noon"), "{g}");
    m.send(ty::MOD_MESSAGE, "staff meeting").await;
    let t = boss.wait(ty::MOD_MESSAGE).await;
    assert!(t.starts_with("mo ") && t.contains("staff meeting"), "{t}");
    bob.assert_none(ty::MOD_MESSAGE).await;
    bob.send(ty::SERVER_VERSION, "").await;
    let v = bob.next().await;
    assert!(
        v.1.contains("wpnp-opennap") || v.1.contains("nsrv"),
        "{v:?}"
    );
    // register an account for somebody who is not online
    boss.send(ty::REGISTER, "newguy secret guy@example.org Moderator")
        .await;
    boss.barrier().await;
    let mut ng = Raw::login_with(a, "newguy", "secret", 6699, 3).await;
    ng.send(ty::WHOIS, "newguy").await;
    assert!(
        ng.wait(ty::WHOIS_REPLY)
            .await
            .starts_with("newguy \"Moderator\"")
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn force_port_speed_redirect_and_password() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut boss = staff(&srv, "boss", Level::Admin).await;
    let mut bob = Raw::login_with(a, "bob", "old", 0, 3).await;
    boss.send(ty::FORCE_PORT, "bob 7777 \"fix\"").await;
    assert_eq!(bob.wait(ty::FORCE_PORT).await, "7777");
    boss.send(ty::SET_USER_SPEED, "bob 6").await;
    boss.barrier().await;
    boss.send(ty::SPEED_REQUEST, "bob").await;
    assert_eq!(boss.wait(ty::SPEED_REPLY).await, "bob 6");
    boss.send(ty::SET_PASSWORD, "bob fresh").await;
    boss.barrier().await;
    let e = Raw::login_fail(a, "bob old 6699 \"x\" 3").await;
    assert!(e.to_lowercase().contains("password"), "{e}");
    let _b2 = Raw::login_with(a, "bob", "fresh", 6699, 3).await;
    boss.send(ty::REDIRECT, "bob other.example 8888").await;
    // (bob is the new session; the old one was ghost-killed)
    let _ = bob.closed().await;
    srv.shutdown().await;
}

// ---- limits ----

#[tokio::test]
async fn clone_and_connection_limits() {
    let srv = start_with(|c| {
        c.max_clones = 2;
        c.max_connections = 3;
    })
    .await;
    let a = srv.local_addr();
    let _c1 = Raw::login(a, "one").await;
    let _c2 = Raw::login(a, "two").await;
    let mut c3 = Raw::connect(a).await;
    let (t, p) = c3.next().await;
    assert_eq!(t, ty::ERROR, "{p}");
    assert!(c3.closed().await.is_empty());
    srv.shutdown().await;
}

#[tokio::test]
async fn user_cap_and_registration_policy() {
    let srv = start_with(|c| {
        c.max_users = 2;
        c.registered_only = true;
    })
    .await;
    let a = srv.local_addr();
    // unknown nick without registration is refused when auto-registration is off
    srv.register_account("u1", "pw", "", Level::User)
        .expect("ok");
    srv.register_account("u2", "pw", "", Level::User)
        .expect("ok");
    srv.register_account("u3", "pw", "", Level::User)
        .expect("ok");
    // unknown nicks are refused in registered-only mode
    let e = Raw::login_fail(a, "ghost pw 6699 \"x\" 3").await;
    assert!(!e.is_empty());
    let _u1 = Raw::login(a, "u1").await;
    let _u2 = Raw::login(a, "u2").await;
    let e = Raw::login_fail(a, "u3 pw 6699 \"x\" 3").await;
    assert!(
        e.to_lowercase().contains("full") || e.to_lowercase().contains("users"),
        "{e}"
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn repeated_bad_passwords_lock_the_address_out() {
    let srv = start_with(|c| c.max_bad_logins = 3).await;
    let a = srv.local_addr();
    let _v = Raw::login_with(a, "victim", "right", 6699, 3).await;
    for _ in 0..3 {
        let e = Raw::login_fail(a, "victim wrong 6699 \"x\" 3").await;
        assert!(e.to_lowercase().contains("password"), "{e}");
    }
    // even the right password is refused now
    let e = Raw::login_fail(a, "victim right 6699 \"x\" 3").await;
    assert!(!e.to_lowercase().contains("invalid password"), "{e}");
    srv.shutdown().await;
}

#[tokio::test]
async fn command_flood_stops_reading_until_the_window_ends() {
    let srv = start_with(|c| {
        c.flood_commands = 5;
        c.flood_time = Duration::from_millis(1500);
    })
    .await;
    let a = srv.local_addr();
    let mut flooder = Raw::login(a, "flooder").await;
    let mut calm = Raw::login(a, "calm").await;
    for _ in 0..12 {
        flooder.send(ty::PRIVATE_MSG, "calm spam").await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let count = |v: &[(u16, String)]| v.iter().filter(|(t, _)| *t == ty::PRIVATE_MSG).count();
    let first = calm.barrier().await;
    // the login's own commands count too, so a few fewer than the limit get through
    assert!((3..=5).contains(&count(&first)), "{first:?}");
    // nobody is disconnected: the rest is read once the window is over
    let mut total = count(&first);
    for _ in 0..30 {
        if total >= 12 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        total += count(&calm.barrier().await);
    }
    assert_eq!(total, 12);
    assert!(srv.online().iter().any(|n| n == "flooder"));
    // share commands are exempt from the flood limit
    let mut sharer = Raw::login(a, "sharer").await;
    for i in 0..40 {
        sharer
            .share(&format!("C:\\m\\song{i}.mp3"), 1000 + i, 128, 44100, 100)
            .await;
    }
    sharer.barrier().await;
    srv.shutdown().await;
}

#[tokio::test]
async fn oversized_frames_close_the_connection() {
    let srv = start().await;
    let mut c = Raw::login(srv.local_addr(), "big").await;
    // header says 5000 bytes: far beyond max_payload
    c.send_raw(&[0x88, 0x13, 0xcd, 0x00]).await;
    c.send_raw(&[b'a'; 100]).await;
    c.closed().await;
    srv.shutdown().await;
}

#[tokio::test]
async fn long_private_messages_are_truncated() {
    let srv = start_with(|c| c.max_pm_length = 20).await;
    let a = srv.local_addr();
    let mut bob = Raw::login(a, "bob").await;
    let mut ann = Raw::login(a, "ann").await;
    ann.send(ty::PRIVATE_MSG, &format!("bob {}", "x".repeat(100)))
        .await;
    let m = bob.wait(ty::PRIVATE_MSG).await;
    assert_eq!(m, format!("ann {}", "x".repeat(20)));
    srv.shutdown().await;
}

#[tokio::test]
async fn result_and_search_limits() {
    let srv = start_with(|c| {
        c.max_results = 2;
        c.max_searches = 3;
    })
    .await;
    let a = srv.local_addr();
    let mut bob = Raw::login_with(a, "bob", "pw", 7001, 5).await;
    for i in 0..5 {
        bob.share(&format!("C:\\m\\apple {i}.mp3"), 1000 + i, 128, 44100, 100)
            .await;
    }
    bob.barrier().await;
    let mut ann = Raw::login(a, "ann").await;
    ann.send(ty::SEARCH, "FILENAME CONTAINS \"apple\"").await;
    let mut n = 0;
    loop {
        match ann.next().await.0 {
            ty::SEARCH_RESULT => n += 1,
            ty::SEARCH_END => break,
            _ => {}
        }
    }
    assert_eq!(n, 2);
    // only stop words / empty: told so, then the terminator
    ann.send(ty::SEARCH, "FILENAME CONTAINS \"\"").await;
    let seen = ann.barrier().await;
    assert!(seen.iter().any(|(t, _)| *t == ty::SEARCH_END), "{seen:?}");
    srv.shutdown().await;
}

// ---- keep-alive, persistence, shutdown ----

#[tokio::test]
async fn idle_clients_are_pinged_and_dropped() {
    let srv = start_with(|c| {
        c.ping_interval = Duration::from_millis(200);
        c.ping_timeout = Duration::from_millis(200);
    })
    .await;
    let mut c = Raw::login(srv.local_addr(), "idle").await;
    // the server pings first; a reply keeps us alive
    let p = c.wait(ty::PING_USER).await;
    assert_eq!(p, "nsrv.nap");
    c.send(ty::PONG_USER, "nsrv.nap").await;
    c.wait(ty::PING_USER).await;
    // then we go silent and are dropped
    let seen = c.closed().await;
    assert!(
        seen.iter()
            .any(|(t, _)| *t == ty::NOTICE || *t == ty::DISCONNECT),
        "{seen:?}"
    );
    assert!(srv.online().is_empty());
    srv.shutdown().await;
}

#[tokio::test]
async fn accounts_survive_a_restart_and_are_hashed_on_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("users.db");
    let start_it = |path: &std::path::Path| {
        let store = FileStore::open(path, 0).expect("store");
        Server::start(cfg("nsrv.nap"), store)
    };
    let srv = start_it(&path).await.expect("start");
    let mut c = Raw::login_with(srv.local_addr(), "keeper", "s3cr3t-pass", 6699, 3).await;
    c.send(ty::CHANNEL_JOIN, "#x").await;
    drop(c);
    tokio::time::sleep(Duration::from_millis(100)).await;
    srv.shutdown().await;
    let on_disk = std::fs::read_to_string(&path).expect("store written");
    assert!(on_disk.contains("keeper"), "{on_disk}");
    assert!(
        !on_disk.contains("s3cr3t-pass"),
        "password stored in clear: {on_disk}"
    );
    let srv = start_it(&path).await.expect("restart");
    let e = Raw::login_fail(srv.local_addr(), "keeper wrong 6699 \"x\" 3").await;
    assert!(e.to_lowercase().contains("password"), "{e}");
    let _k = Raw::login_with(srv.local_addr(), "keeper", "s3cr3t-pass", 6699, 3).await;
    srv.shutdown().await;
}

#[tokio::test]
async fn shutdown_says_goodbye_and_closes_everything() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut c = Raw::login(a, "bob").await;
    let mut pending = Raw::connect(a).await; // never logs in
    srv.shutdown().await;
    let seen = c.closed().await;
    assert!(!seen.is_empty());
    let _ = pending.closed().await;
    assert!(tokio::net::TcpStream::connect(a).await.is_err());
    assert_eq!(srv.metrics().logins, 1);
}

#[tokio::test]
async fn winmx_block_demotes_to_leech() {
    let srv = start_with(|c| c.block_winmx = true).await;
    let a = srv.local_addr();
    let mut bob = Raw::login(a, "bob").await;
    let mut ann = Raw::login(a, "ann").await;
    // a WinMX queue probe marks the sender as a leech on such servers
    bob.send(ty::PRIVATE_MSG, "ann //WantQueue").await;
    bob.barrier().await;
    bob.send(ty::DOWNLOAD_REQUEST, "ann \"C:\\x.mp3\"").await;
    bob.expect_notice("leech").await;
    ann.send(ty::WHOIS, "bob").await;
    assert!(ann.wait(ty::WHOIS_REPLY).await.starts_with("bob \"Leech\""));
    srv.shutdown().await;
}

#[tokio::test]
async fn staff_cannot_flag_or_retune_a_higher_level() {
    let srv = start().await;
    srv.register_account("mod1", "pw", "", Level::Moderator)
        .expect("registered");
    srv.register_account("boss", "pw", "", Level::Admin)
        .expect("registered");
    let a = srv.local_addr();
    let mut boss = Raw::login(a, "boss").await;
    let mut m = Raw::login(a, "mod1").await;
    m.send(ty::USER_FLAGS, "boss muzzled").await;
    m.expect_notice("permission denied").await;
    m.send(ty::SET_USER_SPEED, "boss 3").await;
    m.expect_notice("permission denied").await;
    boss.send(ty::PRIVATE_MSG, "mod1 hi").await;
    assert!(m.wait(ty::PRIVATE_MSG).await.starts_with("boss"));
    boss.send(ty::WHOIS, "boss").await;
    let w = boss.wait(ty::WHOIS_REPLY).await;
    assert!(!w.contains("Muzzled"), "{w}");
    srv.shutdown().await;
}

#[tokio::test]
async fn pre_login_chatter_is_cut_off() {
    let srv = start().await;
    let mut c = Raw::connect(srv.local_addr()).await;
    for _ in 0..80 {
        c.send(ty::NICK_CHECK, "someone").await;
    }
    let seen = c.closed().await;
    assert!(seen.len() <= 65, "{}", seen.len());
    srv.shutdown().await;
}
