//! A host and clients over real loopback sockets.

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use common::{client_cfg, join, raw, recv, start_host, system, text, until, user};
use wpnp_chat::{ChatClient, ChatEvent, Error, HostEvent, RejectReason};
use wpnp_proto::chat::ChannelAnnouncer;
use wpnp_proto::chat::InfoUpdate;
use wpnp_proto::types::LineType;

const ALICE: &str = "alice123_10001";
const BOB: &str = "bob456_10002";

#[tokio::test]
async fn join_sequence_user_list_and_topic() {
    let (host, _ev, channel) = start_host("Lobby", |c| {
        c.topic = raw("Welcome to the lobby");
        c.motd = vec![raw("Be nice")];
    })
    .await;
    let (alice, mut aev) = join(&channel, ALICE).await;

    // Topic, MOTD, then the own join, which completes connect().
    assert!(
        matches!(recv(&mut aev).await, ChatEvent::Topic(t) if t.as_bytes() == b"Welcome to the lobby")
    );
    assert!(matches!(recv(&mut aev).await, ChatEvent::Motd(t) if t.as_bytes() == b"Be nice"));
    assert!(
        matches!(recv(&mut aev).await, ChatEvent::UserJoined { entry, .. } if entry.name == user(ALICE))
    );
    assert!(matches!(recv(&mut aev).await, ChatEvent::Joined));
    assert_eq!(alice.topic().unwrap().as_bytes(), b"Welcome to the lobby");

    let (bob, mut bev) = join(&channel, BOB).await;
    assert!(matches!(recv(&mut bev).await, ChatEvent::Topic(_)));
    // The user list: alice already there, then bob's own join.
    let listed = until(&mut bev, |e| match e {
        ChatEvent::UserListed(u) => Some(u.name.clone()),
        _ => None,
    })
    .await;
    assert_eq!(listed, user(ALICE));
    assert!(matches!(recv(&mut bev).await, ChatEvent::Motd(_)));
    assert!(
        matches!(recv(&mut bev).await, ChatEvent::UserJoined { entry, .. } if entry.name == user(BOB))
    );
    assert!(matches!(recv(&mut bev).await, ChatEvent::Joined));

    // Alice is told about bob.
    let joined = until(&mut aev, |e| match e {
        ChatEvent::UserJoined { entry, .. } if entry.name == user(BOB) => Some(entry.clone()),
        _ => None,
    })
    .await;
    assert_eq!(joined.line_type, LineType::Dsl);
    assert_eq!(alice.users().len(), 2);
    assert_eq!(bob.users().len(), 2);
    assert_eq!(host.user_count(), 2);
}

#[tokio::test]
async fn text_action_rename_part() {
    let (_host, _ev, channel) = start_host("Lobby", |_| {}).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    let (bob, mut bev) = join(&channel, BOB).await;
    until(&mut aev, |e| {
        matches!(e, ChatEvent::UserJoined { entry, .. } if entry.name == user(BOB)).then_some(())
    })
    .await;

    // Text goes to everybody, the sender included, under the display name (no digits/ID).
    alice.send_text("hello world").unwrap();
    for ev in [&mut aev, &mut bev] {
        let (who, what) = until(ev, text).await;
        assert_eq!((who.as_str(), what.as_str()), ("alice123", "hello world"));
    }

    // /me becomes an action.
    bob.send_text("/me waves").unwrap();
    for ev in [&mut aev, &mut bev] {
        let (name, what) = until(ev, |e| match e {
            ChatEvent::Action { name, text } => Some((name.to_string(), text.to_string())),
            _ => None,
        })
        .await;
        assert_eq!((name.as_str(), what.as_str()), ("bob456", "waves"));
    }

    // Rename: the host re-validates the name and broadcasts 0x74.
    let new_name = "robert789_10002";
    bob.update_info(InfoUpdate {
        line_type: LineType::Cable,
        ip: Ipv4Addr::new(10, 0, 0, 2),
        port: 6699,
        files: 7,
        name: user(new_name),
    })
    .unwrap();
    let (old, new) = until(&mut aev, |e| match e {
        ChatEvent::UserUpdated { old, new } => Some((old.clone(), new.clone())),
        _ => None,
    })
    .await;
    assert_eq!(old.name, user(BOB));
    assert_eq!(new.name, user(new_name));
    assert_eq!(
        (new.line_type, new.files, new.port),
        (LineType::Cable, 7, 6699)
    );
    assert!(alice.users().iter().any(|u| u.name == user(new_name)));
    assert!(!alice.users().iter().any(|u| u.name == user(BOB)));

    // Part.
    bob.shutdown().await;
    let left = until(&mut aev, |e| match e {
        ChatEvent::UserLeft(k) => Some(k.name.clone()),
        _ => None,
    })
    .await;
    assert_eq!(left, user(new_name));
    assert_eq!(alice.users().len(), 1);
}

#[tokio::test]
async fn topic_change_needs_operator() {
    let (host, _ev, channel) = start_host("Lobby", |_| {}).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    let (bob, mut bev) = join(&channel, BOB).await;
    until(&mut aev, |e| {
        matches!(e, ChatEvent::UserJoined { entry, .. } if entry.name == user(BOB)).then_some(())
    })
    .await;

    // Bob is not an operator.
    bob.send_text("/topic Hijacked").unwrap();
    let reply = until(&mut bev, system).await;
    assert_eq!(reply, "You don't have permission to do that.");

    // Alice is raised above the op level: everybody sees the flag change (0x74).
    assert!(host.set_level(ALICE.as_bytes(), 150));
    let upd = until(&mut bev, |e| match e {
        ChatEvent::UserUpdated { new, .. } if new.name == user(ALICE) => Some(new.clone()),
        _ => None,
    })
    .await;
    assert!(upd.flags.op());

    alice.send_text("/topic Operators rule").unwrap();
    for ev in [&mut aev, &mut bev] {
        let t = until(ev, |e| match e {
            ChatEvent::Topic(t) => Some(t.clone()),
            _ => None,
        })
        .await;
        assert_eq!(t.as_bytes(), b"Operators rule");
    }
    assert_eq!(host.topic().as_bytes(), b"Operators rule");
    // Lines of a sender at level 140 or more carry the flag byte for recipients at level 40 or
    // more (06-chat §5.6); lines of everybody else do not.
    alice.send_text("hi").unwrap();
    let flag = until(&mut bev, |e| match e {
        ChatEvent::Chat { flag, .. } => Some(*flag),
        _ => None,
    })
    .await;
    assert_eq!(flag, Some(true));
    bob.send_text("reply").unwrap();
    let flag = until(&mut aev, |e| match e {
        ChatEvent::Chat { flag, sender, .. } if sender.as_bytes() == b"bob456" => Some(*flag),
        _ => None,
    })
    .await;
    assert_eq!(flag, None);
    assert!(host.set_level(ALICE.as_bytes(), 139));
    alice.send_text("quiet").unwrap();
    let flag = until(&mut bev, |e| match e {
        ChatEvent::Chat { flag, text, .. } if text.as_bytes() == b"quiet" => Some(*flag),
        _ => None,
    })
    .await;
    assert_eq!(flag, None);
}

#[tokio::test]
async fn full_names_for_high_viewers_and_unflagged_below_viewer_level() {
    let (host, _ev, channel) = start_host("Lobby", |c| {
        c.long_name_level = 60;
        c.flag_viewer_level = 70;
        c.flag_sender_level = 60;
    })
    .await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    let (_bob, mut bev) = join(&channel, BOB).await;
    until(&mut aev, |e| {
        matches!(e, ChatEvent::UserJoined { entry, .. } if entry.name == user(BOB)).then_some(())
    })
    .await;
    // Level 65 is above the long-name level and below the flag viewer level.
    alice.send_text("hello").unwrap();
    let (sender, flag) = until(&mut bev, |e| match e {
        ChatEvent::Chat { sender, flag, .. } => Some((sender.to_string(), *flag)),
        _ => None,
    })
    .await;
    assert_eq!((sender.as_str(), flag), (ALICE, None));
    // Another recipient at level 30 gets the display name.
    assert!(host.set_level(BOB.as_bytes(), 55));
    alice.send_text("hello again").unwrap();
    let (sender, flag) = until(&mut bev, |e| match e {
        ChatEvent::Chat { sender, flag, text } if text.as_bytes() == b"hello again" => {
            Some((sender.to_string(), *flag))
        }
        _ => None,
    })
    .await;
    assert_eq!((sender.as_str(), flag), ("alice123", None));
    drop(alice);
}

#[tokio::test]
async fn kick_and_ban() {
    let (host, mut hev, channel) = start_host("Lobby", |_| {}).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    let (_bob, mut bev) = join(&channel, BOB).await;
    until(&mut aev, |e| {
        matches!(e, ChatEvent::UserJoined { entry, .. } if entry.name == user(BOB)).then_some(())
    })
    .await;
    // Level 140 is enough for /kick, 155 for /banip.
    assert!(host.set_level(ALICE.as_bytes(), 140));
    until(&mut aev, |e| {
        matches!(e, ChatEvent::UserUpdated { .. }).then_some(())
    })
    .await;
    alice.send_text("/banip 127.0.0.1").unwrap();
    assert_eq!(
        until(&mut aev, system).await,
        "You don't have permission to do that."
    );
    assert!(host.set_level(ALICE.as_bytes(), 160));

    alice.send_text("/kick bob").unwrap();
    let line = until(&mut aev, system).await;
    assert_eq!(line, "bob456 was kicked by alice123");
    let left = until(&mut aev, |e| match e {
        ChatEvent::UserLeft(k) => Some(k.name.clone()),
        _ => None,
    })
    .await;
    assert_eq!(left, user(BOB));

    // Bob sees the kick line and is disconnected.
    until(&mut bev, system).await;
    assert!(matches!(
        until(&mut bev, |e| match e {
            ChatEvent::Disconnected(d) => Some(format!("{d:?}")),
            _ => None,
        })
        .await
        .as_str(),
        "PeerClosed"
    ));
    assert_eq!(host.user_count(), 1);

    // Kicking an operator, or oneself, is refused.
    alice.send_text("/kick alice").unwrap();
    assert!(
        until(&mut aev, system)
            .await
            .starts_with("Your access level is too low to kick")
    );

    // A ban keeps the address out until it is lifted.
    alice.send_text("/banip 127.0.0.1 5").unwrap();
    until(&mut aev, system).await;
    let err = ChatClient::connect(channel.to_raw().as_bytes(), client_cfg(BOB))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::LoginRejected), "{err}");
    let mut saw = false;
    while let Some(e) = hev.try_recv() {
        saw |= matches!(
            e,
            HostEvent::Rejected {
                reason: RejectReason::Banned,
                ..
            }
        );
    }
    assert!(saw);
    alice.send_text("/unban 127.0.0.1").unwrap();
    until(&mut aev, system).await;
    let (_bob, _bev) = join(&channel, BOB).await;
}

#[tokio::test]
async fn names_and_channels_are_validated() {
    let (host, mut hev, channel) = start_host("Lobby", |_| {}).await;
    let (_alice, _aev) = join(&channel, ALICE).await;

    let reject = |name: &'static str| {
        let channel = channel.clone();
        async move {
            ChatClient::connect(channel.to_raw().as_bytes(), client_cfg(name))
                .await
                .unwrap_err()
        }
    };
    // Live-verified: no three-digit group; too short; wrong id width.
    assert!(matches!(
        reject("wpnpobs_43302").await,
        Error::LoginRejected
    ));
    assert!(matches!(reject("Ab1_12345").await, Error::LoginRejected));
    assert!(matches!(
        reject("Alice001_5000").await,
        Error::LoginRejected
    ));
    // Same nick and digits ignoring case, other ID: collides (rule 2).
    assert!(matches!(
        reject("ALICE123_20000").await,
        Error::LoginRejected
    ));

    // Other base name.
    let mut wrong = channel.clone();
    wrong.base = raw("Elsewhere");
    let err = ChatClient::connect(wrong.to_raw().as_bytes(), client_cfg(BOB))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::LoginRejected));

    // Other digits, or a name of another length, do not collide.
    let (_c, _cev) = join(&channel, "alice1234_10003").await;
    let (_d, _dev) = join(&channel, "ALICE999_20000").await;
    assert_eq!(host.user_count(), 3);

    let mut reasons = Vec::new();
    while let Some(e) = hev.try_recv() {
        if let HostEvent::Rejected { reason, .. } = e {
            reasons.push(reason);
        }
    }
    assert_eq!(
        reasons,
        [
            RejectReason::BadName,
            RejectReason::BadName,
            RejectReason::BadName,
            RejectReason::NameInUse,
            RejectReason::WrongChannel
        ]
    );
}

#[tokio::test]
async fn user_limit_and_voice_level() {
    let (host, _ev, channel) = start_host("Lobby", |c| {
        c.max_users = 2;
        c.default_level = 40;
    })
    .await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    let (_bob, _bev) = join(&channel, BOB).await;
    let err = ChatClient::connect(channel.to_raw().as_bytes(), client_cfg("carol777_10003"))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::LoginRejected | Error::Net(_)), "{err}");
    assert!(!host.wants_connection());

    // Level 40 is below the talk level (50).
    alice.send_text("anybody there?").unwrap();
    assert_eq!(until(&mut aev, system).await, "You don't have a voice.");
    alice.send_text("/me shrugs").unwrap();
    assert_eq!(
        until(&mut aev, system).await,
        "You don't have permission to do that."
    );
}

#[tokio::test]
async fn redirects() {
    let (host_a, _ea, chan_a) = start_host("RoomA", |_| {}).await;
    let (host_b, _eb, chan_b) = start_host("RoomB", |_| {}).await;
    let (alice, mut aev) = join(&chan_a, ALICE).await;
    let (_bob, mut bev) = join(&chan_a, BOB).await;
    until(&mut aev, |e| {
        matches!(e, ChatEvent::UserJoined { entry, .. } if entry.name == user(BOB)).then_some(())
    })
    .await;

    // An administrator redirects everybody else.
    assert!(host_a.set_level(ALICE.as_bytes(), 215));
    until(&mut aev, |e| {
        matches!(e, ChatEvent::UserUpdated { .. }).then_some(())
    })
    .await;
    alice.send_text(format!("/redirect {chan_b}")).unwrap();
    let target = until(&mut bev, |e| match e {
        ChatEvent::Redirect(c) => Some(c.clone()),
        _ => None,
    })
    .await;
    assert_eq!(target, chan_b);
    let why = until(&mut bev, |e| match e {
        ChatEvent::Disconnected(d) => Some(format!("{d:?}")),
        _ => None,
    })
    .await;
    assert!(why.starts_with("Redirected"), "{why}");
    let to = target;
    // Follow it with the redirect notice.
    let (_carol, mut carol_ev) = ChatClient::connect_redirected(&chan_a, &to, client_cfg(BOB))
        .await
        .unwrap();
    assert!(matches!(
        until(&mut carol_ev, |e| matches!(e, ChatEvent::Joined)
            .then_some(()))
        .await,
        ()
    ));
    assert_eq!(host_b.user_count(), 1);

    // A host that refuses incoming redirects closes such clients.
    let (host_c, _ec, chan_c) = start_host("RoomC", |c| c.allow_incoming_redirects = false).await;
    let err = ChatClient::connect_redirected(&chan_a, &chan_c, client_cfg(BOB))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::LoginRejected));
    assert_eq!(host_c.user_count(), 0);
}

#[tokio::test]
async fn joining_client_is_redirected_and_followed() {
    let (host_b, _eb, chan_b) = start_host("RoomB", |_| {}).await;
    let (host_a, _ea, chan_a) =
        start_host("RoomA", |c| c.join_redirect = Some(chan_b.to_raw())).await;
    let (_alice, _aev) = join(&chan_a, ALICE).await;
    assert_eq!(host_a.user_count(), 0);
    assert_eq!(host_b.user_count(), 1);

    let mut cfg = client_cfg(BOB);
    cfg.max_redirects = 0;
    let err = ChatClient::connect(chan_a.to_raw().as_bytes(), cfg)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::TooManyRedirects(0)), "{err}");
}

#[tokio::test]
async fn flood_closes_the_connection() {
    let (host, _ev, channel) = start_host("Lobby", |c| c.flood_max = 5).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    for i in 0..10 {
        let _ = alice.send_chat(format!("spam {i}"));
    }
    let why = until(&mut aev, |e| match e {
        ChatEvent::Disconnected(d) => Some(format!("{d:?}")),
        _ => None,
    })
    .await;
    // The host closes with spam still unread, so the kernel may send a reset instead of EOF.
    assert!(
        why == "PeerClosed" || why.contains("ConnectionReset"),
        "{why}"
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while host.user_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn announcement_follows_the_channel_state() {
    let (host, _ev, channel) = start_host("Lobby", |c| {
        c.topic = raw("a topic");
        c.max_users = 500;
    })
    .await;
    // No user: no announcement.
    assert!(host.announce(7).is_none());
    let (_alice, _aev) = join(&channel, ALICE).await;
    let a = host.announce(0x1122_3344).unwrap();
    assert_eq!((a.token, a.users, a.max), (0x1122_3344, 1, 500));
    assert_eq!(a.port, channel.addr.port());
    assert_eq!(
        (a.base.as_bytes(), a.topic.as_bytes()),
        (&b"Lobby"[..], &b"a topic"[..])
    );
    let listing = host.listing().unwrap();
    assert_eq!(listing.name, channel.to_raw());
    assert_eq!(listing.channel().unwrap(), channel);

    host.set_visible(false);
    assert!(host.announce(1).is_none() && host.listing().is_none());
    host.set_visible(true);
    host.set_base(b"Renamed").unwrap();
    assert_eq!(host.announce(1).unwrap().base.as_bytes(), b"Renamed");
    assert_eq!(
        IpAddr::V4(*host.channel_name().addr.ip()),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
}

#[tokio::test]
async fn channel_rename_reaches_clients() {
    let (host, _ev, channel) = start_host("Lobby", |_| {}).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    host.set_base(b"NewName").unwrap();
    let ch = until(&mut aev, |e| match e {
        ChatEvent::Renamed { channel, .. } => Some(channel.clone()),
        _ => None,
    })
    .await;
    assert_eq!(ch.base.as_bytes(), b"NewName");
    // The client rebuilds the full name from the address of its own connection.
    assert_eq!(ch.addr, channel.addr);
    assert_eq!(alice.channel(), ch);
}

#[tokio::test]
async fn base_names_are_cut_and_cleaned() {
    let long = format!("Room\u{1}Name{}", "x".repeat(60));
    let (host, _ev, channel) = start_host(&long, |c| c.default_level = 220).await;
    // 40 bytes, control byte replaced by a space (06-chat §9.3).
    assert_eq!(channel.base.len(), 40);
    assert!(channel.base.as_bytes().starts_with(b"Room Namexxx"));
    assert!(channel.to_raw().len() <= 53);
    let (alice, mut aev) = join(&channel, ALICE).await;

    alice.send_text("/setchannelname").unwrap();
    assert_eq!(
        until(&mut aev, system).await,
        "New channel name too short, must be 1 or more chars."
    );
    assert_eq!(host.channel_name().base, channel.base);
    alice
        .send_text(format!("/setchannelname {}", "y".repeat(50)))
        .unwrap();
    let renamed = until(&mut aev, |e| match e {
        ChatEvent::Renamed { base, .. } => Some(base.clone()),
        _ => None,
    })
    .await;
    assert_eq!(renamed.as_bytes(), "y".repeat(40).as_bytes());
    assert!(host.set_base(b"").is_err());
}

#[tokio::test]
async fn kickall_by_level() {
    let (host, _ev, channel) = start_host("Lobby", |_| {}).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    let (_bob, mut bev) = join(&channel, BOB).await;
    until(&mut aev, |e| {
        matches!(e, ChatEvent::UserJoined { entry, .. } if entry.name == user(BOB)).then_some(())
    })
    .await;
    assert!(host.set_level(ALICE.as_bytes(), 200));
    until(&mut aev, |e| {
        matches!(e, ChatEvent::UserUpdated { .. }).then_some(())
    })
    .await;
    // The level must be below the issuer's own.
    alice.send_text("/kickall 200").unwrap();
    assert_eq!(
        until(&mut aev, system).await,
        "Your access level is too low for this command to be effective."
    );
    alice.send_text("/kickall 100").unwrap();
    assert_eq!(
        until(&mut aev, system).await,
        "Kicking all users with access level at or below 100."
    );
    until(&mut bev, |e| {
        matches!(e, ChatEvent::Disconnected(_)).then_some(())
    })
    .await;
    assert_eq!(host.user_count(), 1);
}

const CAROL: &str = "carol789_10003";

#[tokio::test]
async fn banip_spares_users_of_equal_or_higher_level() {
    let (host, _ev, channel) = start_host("Lobby", |_| {}).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    let (_bob, mut bev) = join(&channel, BOB).await;
    let (_carol, mut cev) = join(&channel, CAROL).await;
    assert!(host.set_level(ALICE.as_bytes(), 155));
    assert!(host.set_level(BOB.as_bytes(), 200));

    // All three share 127.0.0.1: only the lower-level carol goes.
    alice.send_text("/banip 127.0.0.1").unwrap();
    until(&mut cev, |e| {
        matches!(e, ChatEvent::Disconnected(_)).then_some(())
    })
    .await;
    assert_eq!(host.user_count(), 2);
    alice.send_text("/level").unwrap();
    until(&mut aev, system).await;
    while let Some(e) = bev.try_recv() {
        assert!(!matches!(e, ChatEvent::Disconnected(_)));
    }
}

#[tokio::test]
async fn setuserlevel_stays_below_the_issuer() {
    let (host, _ev, channel) = start_host("Lobby", |_| {}).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    let (_bob, _bev) = join(&channel, BOB).await;
    assert!(host.set_level(ALICE.as_bytes(), 200));

    alice.send_text("/setuserlevel bob 200").unwrap();
    assert_eq!(
        until(&mut aev, system).await,
        "Your access level is too low to grant that level."
    );
    alice.send_text("/setuserlevel bob 230").unwrap();
    until(&mut aev, system).await;
    alice.send_text("/setuserlevel bob 199").unwrap();
    assert_eq!(until(&mut aev, system).await, "Access level set to 199");
}

#[tokio::test]
async fn commands_obey_muzzle_and_flood_control() {
    let (host, _ev, channel) = start_host("Lobby", |c| c.flood_max = 5).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    let (bob, mut bev) = join(&channel, BOB).await;
    assert!(host.set_level(ALICE.as_bytes(), 150));
    // A muzzled user cannot send private lines either.
    alice.send_text("/muzzle bob").unwrap();
    assert!(until(&mut aev, system).await.contains("muzzled"));
    bob.send_text("/msg alice hello").unwrap();
    assert_eq!(until(&mut bev, system).await, "You don't have a voice.");
    // Commands count towards the flood limit.
    for _ in 0..10 {
        let _ = alice.send_text("/level");
    }
    until(&mut aev, |e| {
        matches!(e, ChatEvent::Disconnected(_)).then_some(())
    })
    .await;
}

#[tokio::test]
async fn flood_limit_above_thirty_is_enforced() {
    let (_host, _ev, channel) = start_host("Lobby", |c| {
        c.flood_max = 40;
        c.flood_window = Duration::from_secs(600);
    })
    .await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    for i in 0..50 {
        let _ = alice.send_chat(format!("spam {i}"));
    }
    until(&mut aev, |e| {
        matches!(e, ChatEvent::Disconnected(_)).then_some(())
    })
    .await;
}

#[tokio::test]
async fn failed_logins_are_throttled_and_passwords_stay_out_of_events() {
    use wpnp_chat::ChatAccount;
    let (host, mut hev, channel) = start_host("Lobby", |c| {
        c.login_attempts = 3;
        c.accounts = vec![ChatAccount::new(raw("root"), raw("s3cret"), 150)];
    })
    .await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    for _ in 0..3 {
        alice.send_text("/login root wrong").unwrap();
        assert_eq!(until(&mut aev, system).await, "Invalid login.");
    }
    // The right password is not even looked at any more.
    alice.send_text("/login root s3cret").unwrap();
    assert_eq!(
        until(&mut aev, system).await,
        "Too many failed logins, try again later."
    );
    assert!(host.set_level(ALICE.as_bytes(), 225));
    alice.send_text("/mklogin guest hunter2 70").unwrap();
    until(&mut aev, system).await;

    let mut lines = Vec::new();
    while let Some(e) = hev.try_recv() {
        if let HostEvent::Command { line, .. } = e {
            lines.push(line.to_string());
        }
    }
    assert_eq!(
        lines,
        [
            "/login root ***hidden***",
            "/login root ***hidden***",
            "/login root ***hidden***",
            "/login root ***hidden***",
            "/mklogin guest ***hidden*** 70",
        ]
    );
}
