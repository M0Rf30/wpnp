//! The programmatic admin API of the server: users, bans, accounts, levels, muzzles, runtime
//! channels and configuration reload.
#![allow(clippy::assert_is_empty, clippy::many_single_char_names)]

mod srv;

use opennap::proto::{Level, ty};
use opennap::server::{ChannelDef, ServerEvent};
use srv::{Raw, cfg, start, start_with};

fn def(name: &str, level: Level, topic: &str) -> ChannelDef {
    let mut d = ChannelDef::new(name, topic);
    d.level = level;
    d
}

#[tokio::test]
async fn users_listing_shows_address_shares_and_level() {
    let srv = start().await;
    let a = srv.local_addr();
    srv.register_account("boss", "pw", "boss@example.org", Level::Admin)
        .expect("account");
    let mut boss = Raw::login(a, "boss").await;
    let mut bob = Raw::login_with(a, "Bob", "pw", 6699, 7).await;
    bob.share("C:\\m\\a.mp3", 2048, 128, 44100, 200).await;
    bob.share("C:\\m\\b.mp3", 4096, 128, 44100, 200).await;
    bob.barrier().await;
    boss.barrier().await;

    let users = srv.users();
    assert_eq!(
        users.iter().map(|u| u.nick.as_str()).collect::<Vec<_>>(),
        ["Bob", "boss"]
    );
    let u = srv.user("bOB").expect("case-insensitive");
    assert_eq!(u.ip, std::net::Ipv4Addr::LOCALHOST);
    assert_eq!((u.port, u.speed.as_u8()), (6699, 7));
    assert_eq!((u.shared_files, u.shared_kb), (2, 6));
    assert_eq!(u.level, Level::User);
    assert!(u.local && u.client.contains("WinMX"));
    assert_eq!(srv.user("boss").expect("boss").level, Level::Admin);
    assert!(srv.user("ghost").is_none());
    srv.shutdown().await;
}

#[tokio::test]
async fn kick_disconnects_with_a_reason_and_fires_the_event() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut events = srv.events();
    let mut bob = Raw::login(a, "bob").await;
    srv.kick("bob", "spamming").expect("kicked");
    let seen = bob.closed().await;
    assert!(
        seen.iter()
            .any(|(t, p)| *t == ty::NOTICE && p.contains("killed") && p.contains("spamming")),
        "{seen:?}"
    );
    assert!(srv.user("bob").is_none());
    let mut kill = None;
    while let Ok(e) = events.try_recv() {
        if let ServerEvent::Kill { nick, by } = e {
            kill = Some((nick, by));
        }
    }
    assert_eq!(kill, Some(("bob".into(), "nsrv.nap".into())));
    assert!(
        srv.kick("bob", "")
            .unwrap_err()
            .to_string()
            .contains("not online")
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn ban_and_unban_by_nick_and_address() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut bob = Raw::login(a, "bob").await;
    let _eve = Raw::login(a, "eve").await;

    srv.ban("bob", "go away", 0).expect("ban");
    bob.closed().await;
    let e = Raw::login_fail(a, "bob pw 6699 \"x\" 3").await;
    assert!(e.to_lowercase().contains("ban"), "{e}");
    let bans = srv.bans();
    assert_eq!(bans.len(), 1);
    assert_eq!(
        (
            bans[0].target.as_str(),
            bans[0].reason.as_str(),
            bans[0].timeout
        ),
        ("bob", "go away", 0)
    );
    assert_eq!(bans[0].setter, "nsrv.nap");
    assert!(bans[0].time > 0);

    srv.unban("BOB").expect("unban");
    assert!(srv.bans().is_empty());
    let _bob = Raw::login(a, "bob").await;
    assert!(
        srv.unban("bob")
            .unwrap_err()
            .to_string()
            .contains("not banned")
    );

    // an address ban kicks every matching user and refuses the next connection
    srv.ban("127.0.0.", "loopback", 3600).expect("ban");
    let mut c = Raw::connect(a).await;
    let (t, p) = c.next().await;
    assert_eq!(t, ty::ERROR);
    assert!(p.contains("banned"), "{p}");
    assert!(srv.users().is_empty());
    let b = &srv.bans()[0];
    assert_eq!((b.target.as_str(), b.timeout), ("127.0.0.", 3600));
    assert!(srv.ban("two words", "", 0).is_err());
    srv.unban("127.0.0.").expect("unban");
    srv.shutdown().await;
}

#[tokio::test]
async fn set_level_reaches_online_users_and_stored_accounts() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut bob = Raw::login_with(a, "bob", "right", 6699, 3).await;
    srv.set_level("bob", Level::Moderator).expect("level");
    bob.expect_notice("set your user level to Moderator").await;
    assert_eq!(srv.user("bob").expect("bob").level, Level::Moderator);
    // persisted in the account
    assert_eq!(
        srv.accounts()
            .iter()
            .find(|x| x.nick == "bob")
            .map(|x| x.level),
        Some(Level::Moderator)
    );

    // an offline account changes in the store
    srv.register_account("sleepy", "pw", "", Level::User)
        .expect("account");
    srv.set_level("sleepy", Level::Admin).expect("offline");
    let acc = srv.accounts();
    assert_eq!(
        acc.iter().find(|x| x.nick == "sleepy").map(|x| x.level),
        Some(Level::Admin)
    );
    assert!(srv.set_level("nobody", Level::Admin).is_err());
    srv.shutdown().await;
}

#[tokio::test]
async fn muzzle_silences_channel_talk_until_lifted() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut bob = Raw::login(a, "bob").await;
    bob.send(ty::CHANNEL_JOIN, "#room").await;
    bob.wait(ty::CHANNEL_JOIN_OK).await;
    srv.muzzle("bob", true, "quiet").expect("muzzle");
    bob.expect_notice("muzzled").await;
    assert!(srv.user("bob").expect("bob").muzzled);
    bob.send(ty::CHANNEL_PUBLIC, "#room hello").await;
    bob.expect_notice("muzzled").await;
    srv.muzzle("bob", false, "").expect("unmuzzle");
    bob.expect_notice("unmuzzled").await;
    assert!(!srv.user("bob").expect("bob").muzzled);
    assert!(srv.muzzle("ghost", true, "").is_err());
    srv.shutdown().await;
}

#[tokio::test]
async fn accounts_can_be_listed_and_removed() {
    let srv = start().await;
    srv.register_account("Zed", "pw", "z@example.org", Level::User)
        .expect("zed");
    srv.register_account("amy", "pw", "", Level::Moderator)
        .expect("amy");
    let acc = srv.accounts();
    assert_eq!(
        acc.iter().map(|x| x.nick.as_str()).collect::<Vec<_>>(),
        ["amy", "Zed"]
    );
    assert_eq!(acc[1].email, "z@example.org");
    srv.remove_account("zed").expect("removed");
    assert_eq!(srv.accounts().len(), 1);
    assert!(srv.remove_account("zed").is_err());
    srv.shutdown().await;
}

#[tokio::test]
async fn channels_can_be_created_and_removed_at_run_time() {
    let srv = start().await;
    let a = srv.local_addr();
    srv.create_channel(def("#lounge", Level::User, "welcome"))
        .expect("create");
    assert!(
        srv.create_channel(def("#LOUNGE", Level::User, ""))
            .unwrap_err()
            .to_string()
            .contains("exists")
    );
    assert!(srv.create_channel(def("nohash", Level::User, "")).is_err());
    let ch = srv.channels();
    assert_eq!(ch.len(), 1);
    assert_eq!(
        (ch[0].name.as_str(), ch[0].topic.as_str(), ch[0].members),
        ("#lounge", "welcome", 0)
    );
    assert!(ch[0].predefined);
    assert_eq!(srv.config().channels.len(), 1);

    let mut ann = Raw::login(a, "ann").await;
    ann.send(ty::CHANNEL_JOIN, "#lounge").await;
    ann.wait(ty::CHANNEL_JOIN_OK).await;
    assert_eq!(srv.channels()[0].members, 1);

    srv.remove_channel("#Lounge").expect("remove");
    ann.wait(ty::CHANNEL_PART).await;
    assert!(srv.channels().is_empty());
    assert!(srv.config().channels.is_empty());
    assert!(srv.remove_channel("#lounge").is_err());

    // a channel users made themselves goes the same way
    ann.send(ty::CHANNEL_JOIN, "#made").await;
    ann.wait(ty::CHANNEL_JOIN_OK).await;
    assert!(!srv.channels()[0].predefined);
    srv.remove_channel("#made").expect("remove");
    assert!(srv.channels().is_empty());
    srv.shutdown().await;
}

#[tokio::test]
async fn reload_applies_limits_and_channels_and_reports_restart_only_settings() {
    let srv = start_with(|c| c.channels.push(def("#old", Level::User, "old topic"))).await;
    let a = srv.local_addr();
    let mut ann = Raw::login(a, "ann").await;
    ann.send(ty::CHANNEL_JOIN, "#old").await;
    ann.wait(ty::CHANNEL_JOIN_OK).await;

    let mut new = cfg("renamed.nap");
    new.max_results = 7;
    new.motd = vec!["hello".into()];
    new.channels = vec![
        def("#new", Level::Moderator, "fresh"),
        def("#keep", Level::User, ""),
    ];
    new.bind = "127.0.0.1:1".parse().expect("addr");
    let restart = srv.reload(new);
    assert!(
        restart.restart_required.contains(&"name") && restart.restart_required.contains(&"bind"),
        "{restart:?}"
    );
    assert_eq!(srv.name(), "nsrv.nap", "restart-only settings stay");
    let c = srv.config();
    assert_eq!((c.max_results, c.motd.len()), (7, 1));
    assert_eq!(c.bind, "127.0.0.1:0".parse().expect("addr"));

    ann.wait(ty::CHANNEL_PART).await; // #old was dropped under her
    let names: Vec<_> = srv.channels().into_iter().map(|c| c.name).collect();
    assert_eq!(names, ["#keep", "#new"]);
    let new_ch = &srv.channels()[1];
    assert_eq!(
        (new_ch.level, new_ch.topic.as_str()),
        (Level::Moderator, "fresh")
    );

    srv.set_variable("max_results", "9").expect("variable");
    assert_eq!(srv.config().max_results, 9);
    assert!(srv.set_variable("max_results", "x").is_err());
    assert!(srv.set_variable("nope", "1").is_err());
    srv.shutdown().await;
}
