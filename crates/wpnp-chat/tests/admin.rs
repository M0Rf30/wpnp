//! Runtime administration of a host: accounts, bans and settings, and the events that tell a
//! supervisor to read them again.

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use common::{client_cfg, join, raw, start_host, system, until, user};
use wpnp_chat::{Account, BanInfo, Client, Error, Event, HostEvent, HostEvents};

const ALICE: &str = "alice123_10001";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// The events that are waiting.
fn drain(hev: &mut HostEvents) -> Vec<HostEvent> {
    std::iter::from_fn(|| hev.try_recv()).collect()
}

fn account(name: &str, password: &str, level: u8) -> Account {
    Account {
        name: raw(name),
        password: raw(password),
        level,
    }
}

#[tokio::test]
async fn accounts_change_at_runtime_and_the_change_is_reported() {
    let (host, mut hev, channel) = start_host("Lobby", |_| {}).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    drain(&mut hev);

    // Bad accounts are refused and change nothing.
    assert!(host.set_account(account("", "pw", 100)).is_err());
    assert!(host.set_account(account("root", "", 100)).is_err());
    assert!(host.set_account(account("root", "pw", 4)).is_err());
    assert!(host.set_account(account("root", "pw", 231)).is_err());
    assert_eq!(host.accounts(), []);
    assert_eq!(drain(&mut hev), []);

    host.set_account(account("root", "s3cret", 150)).unwrap();
    assert_eq!(drain(&mut hev), [HostEvent::AccountsChanged]);
    alice.send_text("/login root s3cret").unwrap();
    assert_eq!(until(&mut aev, system).await, "Login OK!");
    assert_eq!(host.users()[0].level, 150);

    // The same name replaces the account.
    host.set_account(account("root", "other", 160)).unwrap();
    assert_eq!(host.accounts(), [account("root", "other", 160)]);
    drain(&mut hev);

    // An in-channel /mklogin reaches the supervisor too.
    assert!(host.set_level(ALICE.as_bytes(), 225));
    alice.send_text("/mklogin guest hunter2 70").unwrap();
    until(&mut aev, system).await;
    assert!(drain(&mut hev).contains(&HostEvent::AccountsChanged));
    assert_eq!(
        host.accounts(),
        [
            account("root", "other", 160),
            account("guest", "hunter2", 70)
        ]
    );

    assert!(host.remove_account(b"root"));
    assert!(!host.remove_account(b"root"), "already gone");
    let changes = drain(&mut hev)
        .into_iter()
        .filter(|e| *e == HostEvent::AccountsChanged)
        .count();
    assert_eq!(changes, 1, "only the removal that happened is reported");
    host.clear_accounts();
    assert_eq!(host.accounts(), []);
    host.clear_accounts();
    assert_eq!(
        drain(&mut hev)
            .into_iter()
            .filter(|e| *e == HostEvent::AccountsChanged)
            .count(),
        1,
        "clearing nothing is not a change"
    );
}

#[tokio::test]
async fn bans_are_listed_reported_and_lifted_at_runtime() {
    let (host, mut hev, channel) = start_host("Lobby", |_| {}).await;
    assert_eq!(host.bans(), []);

    host.ban_ip(LOOPBACK, 5);
    let events = drain(&mut hev);
    assert!(events.contains(&HostEvent::Banned { ip: LOOPBACK }));
    assert!(events.contains(&HostEvent::BansChanged));
    let bans = host.bans();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].ip, LOOPBACK);
    let left = bans[0].remaining.expect("a timed ban");
    assert!(
        left > Duration::from_secs(290) && left <= Duration::from_secs(300),
        "{left:?}"
    );
    let err = Client::connect(channel.to_raw().as_bytes(), &client_cfg(ALICE))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::LoginRejected), "{err}");
    drain(&mut hev);

    // A ban of 0 minutes is permanent and replaces the timed one.
    host.ban_ip(LOOPBACK, 0);
    assert_eq!(
        host.bans(),
        [BanInfo {
            ip: LOOPBACK,
            remaining: None
        }]
    );
    drain(&mut hev);

    assert!(host.unban_ip(LOOPBACK));
    assert_eq!(drain(&mut hev), [HostEvent::BansChanged]);
    assert!(!host.unban_ip(LOOPBACK));
    assert_eq!(drain(&mut hev), [], "nothing changed");
    let (_alice, _aev) = join(&channel, ALICE).await;

    host.ban_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 0);
    host.ban_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 0);
    drain(&mut hev);
    host.clear_bans();
    assert_eq!(drain(&mut hev), [HostEvent::BansChanged]);
    assert_eq!(host.bans(), []);
}

#[tokio::test(start_paused = true)]
async fn expired_bans_leave_the_list() {
    let (host, _hev) =
        wpnp_chat::Host::new(wpnp_chat::HostConfig::local(raw("Lobby"), 6699)).unwrap();
    host.ban_ip(LOOPBACK, 1);
    host.ban_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 10);
    assert_eq!(host.bans().len(), 2);
    tokio::time::advance(Duration::from_secs(61)).await;
    let bans = host.bans();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
    assert!(bans[0].remaining.unwrap() <= Duration::from_secs(540));
}

#[tokio::test]
async fn the_snapshot_follows_settings_and_users() {
    let (host, mut hev, channel) = start_host("Lobby", |c| {
        c.topic = raw("Hello");
        c.motd = vec![raw("Be nice")];
    })
    .await;
    let snap = host.snapshot();
    assert_eq!(snap.channel, channel);
    assert_eq!(snap.base.as_bytes(), b"Lobby");
    assert_eq!(snap.topic.as_bytes(), b"Hello");
    assert_eq!(snap.motd, [raw("Be nice")]);
    assert!(snap.visible && snap.allow_incoming_redirects);
    assert_eq!(snap.max_users, 500);
    assert_eq!((snap.default_level, snap.talk_level), (65, 50));
    assert_eq!(snap.default_ban_minutes, 30);
    assert_eq!(snap.join_redirect, None);
    assert!(snap.users.is_empty() && snap.bans.is_empty());

    let (alice, mut aev) = join(&channel, ALICE).await;
    drain(&mut hev);

    host.set_motd(vec![raw("one"), raw("two")]);
    host.set_visible(false);
    host.set_max_users(40).unwrap();
    host.set_default_level(70).unwrap();
    host.set_talk_level(60).unwrap();
    host.set_default_ban_minutes(0);
    host.set_allow_incoming_redirects(false);
    host.set_join_redirect(Some(channel.to_raw().as_bytes()))
        .unwrap();
    assert_eq!(drain(&mut hev), vec![HostEvent::SettingsChanged; 8]);

    // Refused values change nothing and report nothing.
    assert!(host.set_max_users(0).is_err());
    assert!(host.set_default_level(4).is_err());
    assert!(host.set_talk_level(231).is_err());
    assert!(host.set_join_redirect(Some(b"not a channel")).is_err());
    assert_eq!(drain(&mut hev), []);

    let snap = host.snapshot();
    assert_eq!(snap.motd, [raw("one"), raw("two")]);
    assert!(!snap.visible && !snap.allow_incoming_redirects);
    assert_eq!(snap.max_users, 40);
    assert_eq!((snap.default_level, snap.talk_level), (70, 60));
    assert_eq!(snap.default_ban_minutes, 0);
    assert_eq!(
        snap.join_redirect
            .as_ref()
            .map(wpnp_proto::types::RawString::as_bytes),
        Some(channel.to_raw().as_bytes())
    );
    assert_eq!(snap.users.len(), 1);
    assert_eq!(snap.users[0].entry.name, user(ALICE));
    assert_eq!(snap.users[0].level, 65);
    host.set_join_redirect(None).unwrap();
    assert_eq!(host.snapshot().join_redirect, None);
    drain(&mut hev);

    // Levels and muzzles of connected users, from the program and from commands.
    assert!(host.set_level(ALICE.as_bytes(), 225));
    assert_eq!(
        drain(&mut hev),
        [HostEvent::UserChanged { name: user(ALICE) }]
    );
    assert!(host.set_muzzled(ALICE.as_bytes(), true));
    assert!(!host.set_muzzled(b"nobody", true));
    assert_eq!(
        drain(&mut hev),
        [HostEvent::UserChanged { name: user(ALICE) }]
    );
    assert!(host.snapshot().users[0].muzzled);
    assert!(host.set_muzzled(ALICE.as_bytes(), false));
    drain(&mut hev);

    alice.send_text("/setchannelname Den").unwrap();
    until(&mut aev, |e| {
        matches!(e, Event::Renamed { .. }).then_some(())
    })
    .await;
    assert!(drain(&mut hev).contains(&HostEvent::SettingsChanged));
    assert_eq!(host.snapshot().base.as_bytes(), b"Den");
    alice.send_text("/setmotd hello").unwrap();
    alice.send_text("/setdefbanmin 12").unwrap();
    alice.send_text("/limit 77").unwrap();
    until(&mut aev, |e| {
        system(e)
            .filter(|t| t.starts_with("Set channel user limit"))
            .map(|_| ())
    })
    .await;
    let changes = drain(&mut hev)
        .into_iter()
        .filter(|e| *e == HostEvent::SettingsChanged)
        .count();
    assert_eq!(changes, 3);
    let snap = host.snapshot();
    assert_eq!(snap.motd, [raw("hello")]);
    assert_eq!((snap.default_ban_minutes, snap.max_users), (12, 77));
}
