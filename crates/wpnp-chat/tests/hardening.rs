//! Defaults and limits that keep a public host safe, and the bounded event queues.

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{join, raw, start_host, system, text, until, user};
use tokio::io::duplex;
use tokio::net::TcpListener;
use wpnp_chat::{
    ChatAccount, ChatClient, ChatClientConfig, ChatEvent, Error, Host, HostConfig, HostEvent,
    PasswordCheck, RejectReason,
};

const ALICE: &str = "alice123_10001";
const BOB: &str = "bobby123_10002";

fn remote(last: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), 5000)
}

/// Run `line` as `who` and wait for the reply that contains `reply`.
async fn command(
    who: &ChatClient,
    events: &mut wpnp_chat::ChatEvents,
    line: &str,
    reply: &str,
) -> String {
    who.send_text(line).unwrap();
    until(events, |e| system(e).filter(|t| t.contains(reply))).await
}

#[tokio::test]
async fn a_host_does_not_make_loopback_the_owner_unless_told_to() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cfg = HostConfig::local(raw("Lobby"), port);
    assert!(!cfg.loopback_owner);
    let default_level = cfg.default_level;
    let (host, _hev) = Host::new(cfg).unwrap();
    let h = host.clone();
    tokio::spawn(async move { h.run(listener).await });
    let (_alice, _aev) = join(&host.channel_name(), ALICE).await;
    assert_eq!(host.users()[0].level, default_level);
}

#[tokio::test]
async fn mklogin_cannot_grant_a_level_the_issuer_does_not_hold() {
    let (host, _hev, channel) = start_host("Lobby", |_| {}).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    assert!(host.set_level(ALICE.as_bytes(), 225));

    // At or above the issuer's own level: refused, nothing is created.
    for level in [225, 226, 230] {
        let r = command(
            &alice,
            &mut aev,
            &format!("/mklogin up pw {level}"),
            "too low",
        )
        .await;
        assert!(r.contains("grant"), "{r}");
    }
    assert_eq!(host.accounts(), []);

    // Below it: fine.
    command(&alice, &mut aev, "/mklogin up pw 224", "created").await;
    assert_eq!(host.accounts().len(), 1);

    // An account at or above the issuer's level cannot be replaced or removed either.
    host.set_account(ChatAccount::new(raw("root"), raw("secret"), 230))
        .unwrap();
    command(&alice, &mut aev, "/mklogin root mine 10", "too low").await;
    command(&alice, &mut aev, "/rmlogin root", "too low").await;
    let root = host
        .accounts()
        .into_iter()
        .find(|a| a.name == raw("root"))
        .unwrap();
    assert_eq!((root.password, root.level), (raw("secret"), 230));

    // /clearlogins removes what is below the issuer and keeps the rest.
    command(&alice, &mut aev, "/clearlogins", "").await;
    let names: Vec<_> = host.accounts().into_iter().map(|a| a.name).collect();
    assert_eq!(names, [raw("root")]);
}

#[tokio::test(start_paused = true)]
async fn one_address_cannot_fill_the_channel() {
    let mut cfg = HostConfig::local(raw("Lobby"), 6699);
    cfg.loopback_owner = false;
    cfg.max_per_ip = 2;
    let (host, mut hev) = Host::new(cfg).unwrap();
    let channel = host.channel_name();

    let mut kept = Vec::new();
    for (i, from) in [
        (1, remote(7)),
        (2, remote(7)),
        (3, remote(7)),
        (4, remote(8)),
    ] {
        let (ours, theirs) = duplex(16 * 1024);
        let serving = host.clone();
        tokio::spawn(async move { serving.serve(theirs, from).await });
        let cfg = ChatClientConfig::new(user(&format!("user{i}123_1000{i}")));
        let result = ChatClient::connect_stream(ours, &channel, None, cfg).await;
        match (i, result) {
            (3, Err(e)) => assert!(matches!(e, Error::LoginRejected), "{e}"),
            (3, Ok(_)) => panic!("the third connection from one address was accepted"),
            (_, r) => kept.push(r.unwrap_or_else(|e| panic!("connection {i}: {e}"))),
        }
    }
    assert_eq!(host.user_count(), 3);
    let mut rejected = false;
    while let Some(ev) = hev.try_recv() {
        rejected |= matches!(
            ev,
            HostEvent::Rejected {
                reason: RejectReason::TooManyFromAddress,
                ..
            }
        );
    }
    assert!(rejected, "the refusal is reported");

    // A user who leaves frees a place.
    let (first, _) = kept.remove(0);
    first.shutdown().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (a, b) = duplex(16 * 1024);
    let h = host.clone();
    tokio::spawn(async move { h.serve(b, remote(7)).await });
    let cfg = ChatClientConfig::new(user("again123_10009"));
    ChatClient::connect_stream(a, &channel, None, cfg)
        .await
        .unwrap();
}

#[tokio::test]
async fn loopback_is_not_limited_per_address() {
    let (host, _hev, channel) = start_host("Lobby", |c| c.max_per_ip = 1).await;
    let (_a, _aev) = join(&channel, ALICE).await;
    let (_b, _bev) = join(&channel, BOB).await;
    assert_eq!(host.user_count(), 2);
}

#[test]
fn an_account_never_prints_its_password() {
    let a = ChatAccount::new(raw("root"), raw("hunter2-secret"), 200);
    let shown = format!("{a:?} {a:#?}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(shown.contains("root"));
    // The value itself is unchanged.
    assert_eq!(a.password, raw("hunter2-secret"));
}

#[tokio::test]
async fn the_host_program_can_speak_in_the_channel() {
    let (host, mut hev, channel) = start_host("Lobby", |_| {}).await;
    let (_alice, mut aev) = join(&channel, ALICE).await;

    host.say_raw(b"\x0304plain");
    let t = until(&mut aev, |e| match e {
        ChatEvent::System(t) => Some(t.to_string()),
        _ => None,
    })
    .await;
    assert_eq!(t, "\x0304plain", "no colour prefix is added to a raw line");

    host.say_lines([b"row one".as_slice(), b"row two".as_slice()]);
    assert_eq!(until(&mut aev, system).await, "row one");
    assert_eq!(until(&mut aev, system).await, "row two");

    host.chat_as(b"Announcer", b"hello everybody");
    let (who, what) = until(&mut aev, text).await;
    assert_eq!(
        (who.as_str(), what.as_str()),
        ("Announcer", "hello everybody")
    );
    while let Some(ev) = hev.try_recv() {
        assert!(
            !matches!(ev, HostEvent::Chat { .. }),
            "a line from the program is not a user's chat"
        );
    }
}

#[tokio::test]
async fn a_host_consumer_that_does_not_read_loses_events_and_is_told() {
    let (host, mut hev, _channel) = start_host("Lobby", |c| c.event_capacity = 4).await;
    for i in 0..10 {
        host.set_topic(format!("topic {i}").as_bytes()).unwrap();
    }
    assert_eq!(hev.try_recv(), Some(HostEvent::Lagged { missed: 6 }));
    for i in 0..4 {
        let want = raw(&format!("topic {i}"));
        assert!(
            matches!(hev.try_recv(), Some(HostEvent::TopicChanged { topic, .. }) if topic == want)
        );
    }
    assert_eq!(hev.try_recv(), None);
    // After the report the queue works again and nothing is owed.
    host.set_topic(b"later").unwrap();
    assert!(matches!(
        hev.try_recv(),
        Some(HostEvent::TopicChanged { .. })
    ));
}

async fn duplex_client(host: &Host, cfg: ChatClientConfig) -> (ChatClient, wpnp_chat::ChatEvents) {
    let (a, b) = duplex(64 * 1024);
    let h = host.clone();
    tokio::spawn(async move { h.serve(b, remote(7)).await });
    ChatClient::connect_stream(a, &host.channel_name(), None, cfg)
        .await
        .unwrap()
}

fn quiet_host() -> Host {
    let mut cfg = HostConfig::local(raw("Lobby"), 6699);
    cfg.loopback_owner = false;
    Host::new(cfg).unwrap().0
}

#[tokio::test(start_paused = true)]
async fn a_client_consumer_that_does_not_read_loses_events_and_is_told() {
    let host = quiet_host();
    let mut cfg = ChatClientConfig::new(user(ALICE));
    cfg.event_capacity = 2;
    let (_alice, mut aev) = duplex_client(&host, cfg).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    for i in 0..10 {
        host.say(format!("line {i}").as_bytes());
    }
    tokio::time::sleep(Duration::from_secs(1)).await;

    let mut missed = 0;
    let mut delivered = 0;
    while let Some(ev) = aev.try_recv() {
        match ev {
            ChatEvent::Lagged { missed: n } => missed += n,
            _ => delivered += 1,
        }
    }
    assert!(missed >= 8, "missed {missed}, delivered {delivered}");
    assert!(delivered <= 3, "the queue holds 2: {delivered}");

    host.say(b"after");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(system(&aev.try_recv().unwrap()).as_deref(), Some("after"));
}

#[tokio::test(start_paused = true)]
async fn sending_faster_than_the_connection_drains_is_an_error_not_unbounded_memory() {
    let host = quiet_host();
    let mut cfg = ChatClientConfig::new(user(ALICE));
    cfg.send_capacity = 2;
    let (alice, _aev) = duplex_client(&host, cfg).await;
    // No await in between: the connection task cannot run, so the queue only fills.
    alice.send_chat("one").unwrap();
    alice.send_chat("two").unwrap();
    let err = alice.send_chat("three").unwrap_err();
    assert!(matches!(err, Error::QueueFull), "{err}");
    // Once it drained, sending works again.
    tokio::time::sleep(Duration::from_secs(1)).await;
    alice.send_chat("four").unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_disconnect_is_delivered_even_when_the_event_queue_is_full() {
    let host = quiet_host();
    let mut cfg = ChatClientConfig::new(user(ALICE));
    cfg.event_capacity = 1;
    let (_alice, mut aev) = duplex_client(&host, cfg).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(host.kick(ALICE.as_bytes()));
    tokio::time::sleep(Duration::from_secs(1)).await;

    let last = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match aev.recv().await {
                Some(ev @ ChatEvent::Disconnected(_)) => return Some(ev),
                Some(_) => {}
                None => return None,
            }
        }
    })
    .await
    .expect("no event stream end");
    assert!(last.is_some(), "the stream ended without Disconnected");
}

/// The prompt (`0xD3`) lines a client receives, until `stop` matches one of its events.
async fn prompts_until(
    events: &mut wpnp_chat::ChatEvents,
    stop: impl Fn(&ChatEvent) -> bool,
) -> Vec<String> {
    let mut lines = Vec::new();
    loop {
        let ev = common::recv(events).await;
        if let ChatEvent::Prompt(t) = &ev {
            lines.push(t.to_string());
        }
        if stop(&ev) {
            return lines;
        }
    }
}

#[tokio::test]
async fn watchcmds_echoes_the_commands_of_others_without_login_secrets() {
    let (host, _hev, channel) = start_host("Lobby", |_| {}).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    let (bob, mut bev) = join(&channel, BOB).await;

    // The command needs level 200.
    command(&bob, &mut bev, "/watchcmds", "permission").await;
    assert!(host.set_level(ALICE.as_bytes(), 200));

    command(&alice, &mut aev, "/watchcmds", "Command watch is on").await;
    bob.send_text("/level").unwrap();
    bob.send_text("/login bobby hunter2").unwrap();
    bob.send_text("/mklogin up hunter3 20").unwrap();
    bob.send_text("/nosuchcommand a b").unwrap();
    bob.send_text("hello").unwrap();
    let seen = prompts_until(&mut aev, |e| text(e).is_some_and(|(_, t)| t == "hello")).await;
    let seen: Vec<_> = seen
        .iter()
        .map(|l| l.trim_start_matches(['\u{3}', '\u{8}']))
        .collect();
    assert_eq!(
        seen,
        [
            "/level",
            "/login ***hidden***",
            "/mklogin ***hidden***",
            "/nosuchcommand a b"
        ]
    );

    // The issuer's own commands are not echoed to the issuer; switching it off stops the echo.
    command(&alice, &mut aev, "/watchcmds", "Command watch is off").await;
    bob.send_text("/whois marker1").unwrap();
    command(&bob, &mut bev, "/level", "Your access level").await;
    alice.send_text("/level").unwrap();
    let seen = prompts_until(&mut aev, |e| {
        system(e).is_some_and(|t| t.contains("Your access level"))
    })
    .await;
    assert!(seen.iter().all(|l| !l.contains("marker1")), "{seen:?}");
}

#[tokio::test(start_paused = true)]
async fn info_updates_count_as_flooding_and_unchanged_ones_are_not_announced() {
    let mut cfg = HostConfig::local(raw("Lobby"), 6699);
    cfg.loopback_owner = false;
    cfg.flood_max = 5;
    let (host, _hev) = Host::new(cfg).unwrap();
    let (alice, mut aev) = duplex_client(&host, ChatClientConfig::new(user(ALICE))).await;

    // Same values as at login: nothing changed, nothing is broadcast.
    let (line_type, files) = (host.users()[0].entry.line_type, host.users()[0].entry.files);
    alice.update_files(line_type, files).unwrap();
    alice.send_chat("marker").unwrap();
    loop {
        match aev.recv().await.expect("event stream ended") {
            ChatEvent::UserUpdated { .. } => panic!("an unchanged update was announced"),
            ChatEvent::Chat { .. } => break,
            _ => {}
        }
    }

    // A tight loop of real changes is flood and ends the connection.
    for files in 1..=10 {
        if alice.update_files(line_type, files).is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let why = loop {
        if let ChatEvent::Disconnected(why) = aev.recv().await.expect("event stream ended") {
            break why;
        }
    };
    assert!(
        matches!(why, wpnp_chat::ChatDisconnect::PeerClosed),
        "{why:?}"
    );
    assert_eq!(host.user_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn connections_that_never_log_in_cannot_exhaust_the_host() {
    let mut cfg = HostConfig::local(raw("Lobby"), 6699);
    cfg.loopback_owner = false;
    cfg.max_pending_per_ip = 2;
    let (host, mut hev) = Host::new(cfg).unwrap();

    // Two silent connections from one address use up its allowance.
    let mut silent = Vec::new();
    for _ in 0..2 {
        let (ours, theirs) = duplex(1024);
        let h = host.clone();
        tokio::spawn(async move { h.serve(theirs, remote(7)).await });
        silent.push(ours);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // The third is closed at once instead of waiting for a handshake.
    let (_ours, theirs) = duplex(1024);
    let third = tokio::time::timeout(Duration::from_secs(1), host.serve(theirs, remote(7))).await;
    assert!(matches!(third, Ok(Ok(()))), "{third:?}");
    let mut refused = false;
    while let Some(ev) = hev.try_recv() {
        refused |= matches!(
            ev,
            HostEvent::Rejected {
                reason: RejectReason::TooManyPending,
                ..
            }
        );
    }
    assert!(refused, "the refusal is reported");

    // Other addresses are not affected, and the allowance returns when the silent ones go.
    drop(silent);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (a, b) = duplex(16 * 1024);
    let h = host.clone();
    tokio::spawn(async move { h.serve(b, remote(7)).await });
    ChatClient::connect_stream(
        a,
        &host.channel_name(),
        None,
        ChatClientConfig::new(user(ALICE)),
    )
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn dropping_the_last_handle_ends_the_session() {
    let host = quiet_host();
    let (alice, mut aev) = duplex_client(&host, ChatClientConfig::new(user(ALICE))).await;
    let other = alice.clone();
    drop(alice);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(host.user_count(), 1, "a clone keeps the session");
    assert!(!other.is_closed());

    drop(other);
    let why = loop {
        if let ChatEvent::Disconnected(why) = aev.recv().await.expect("event stream ended") {
            break why;
        }
    };
    assert!(
        matches!(why, wpnp_chat::ChatDisconnect::Shutdown),
        "{why:?}"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(host.user_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn the_host_reports_accepted_before_joined() {
    let mut cfg = HostConfig::local(raw("Lobby"), 6699);
    cfg.loopback_owner = false;
    let (host, mut hev) = Host::new(cfg).unwrap();
    let _alice = duplex_client(&host, ChatClientConfig::new(user(ALICE))).await;
    let mut kinds = Vec::new();
    while let Some(ev) = hev.try_recv() {
        kinds.push(match ev {
            HostEvent::Accepted { .. } => "accepted",
            HostEvent::Joined { .. } => "joined",
            _ => "other",
        });
    }
    assert_eq!(kinds, ["accepted", "joined"]);
}

/// A check for digests that are the password reversed, counting its calls.
fn reversing_check(calls: Arc<AtomicUsize>) -> PasswordCheck {
    PasswordCheck::with_hash(
        move |stored, typed| {
            calls.fetch_add(1, Ordering::SeqCst);
            stored.iter().rev().eq(typed)
        },
        |typed| (typed != b"unhashable").then(|| typed.iter().rev().copied().collect()),
    )
}

#[tokio::test]
async fn mklogin_stores_what_the_hash_hook_makes_and_never_the_clear_password() {
    let calls = Arc::new(AtomicUsize::new(0));
    let check = reversing_check(calls);
    assert_eq!(check.hash(b"abc"), Some(raw("cba")));
    assert_eq!(PasswordCheck::new(|_, _| true).hash(b"abc"), None);
    let (host, _hev, channel) = start_host("Lobby", |c| c.password_check = Some(check)).await;
    let (alice, mut aev) = join(&channel, ALICE).await;
    let (bob, mut bev) = join(&channel, BOB).await;
    assert!(host.set_level(ALICE.as_bytes(), 225));

    command(&alice, &mut aev, "/mklogin guest hunter2 70", "created").await;
    assert_eq!(host.accounts(), [account("guest", "2retnuh", 70)]);
    // The hook declines: nothing is created.
    command(
        &alice,
        &mut aev,
        "/mklogin bad unhashable 70",
        "cannot be used",
    )
    .await;
    assert_eq!(host.accounts().len(), 1);

    command(&bob, &mut bev, "/login guest hunter2", "Login OK!").await;
    assert_eq!(
        host.users()
            .iter()
            .find(|u| u.entry.name.to_string() == BOB)
            .unwrap()
            .level,
        70
    );
}

fn account(name: &str, password: &str, level: u8) -> ChatAccount {
    ChatAccount::new(raw(name), raw(password), level)
}

#[tokio::test]
async fn login_makes_one_check_per_attempt_and_a_stand_in_never_grants() {
    let calls = Arc::new(AtomicUsize::new(0));
    let check = reversing_check(calls.clone());
    let (host, _hev, channel) = start_host("Lobby", |c| {
        c.password_check = Some(check);
        c.login_attempts = 10;
    })
    .await;
    host.set_account(account("root", "terces", 150)).unwrap();
    host.set_account(account("guest", "tseug", 70)).unwrap();
    host.set_account(account("ops", "spo", 100)).unwrap();
    let (alice, mut aev) = join(&channel, ALICE).await;

    // Unknown name with the right password of another account: the stand-in matches, yet no.
    command(&alice, &mut aev, "/login nobody secret", "Invalid login.").await;
    assert_eq!(calls.swap(0, Ordering::SeqCst), 1);
    // Known name, wrong password.
    command(&alice, &mut aev, "/login root nope", "Invalid login.").await;
    assert_eq!(calls.swap(0, Ordering::SeqCst), 1);
    command(&alice, &mut aev, "/login root secret", "Login OK!").await;
    assert_eq!(calls.swap(0, Ordering::SeqCst), 1);
    assert_eq!(host.users()[0].level, 150);
}

#[tokio::test]
async fn a_slow_login_check_does_not_hold_up_the_channel() {
    // The check waits until bob's command has been answered; with the channel locked during
    // the check, that never happens and the check gives up (a failed login).
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = std::sync::Mutex::new(gate);
    let check = PasswordCheck::new(move |stored, typed| {
        let opened = gate
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .is_ok();
        opened && stored == typed
    });
    let (host, _hev, channel) = start_host("Lobby", |c| c.password_check = Some(check)).await;
    host.set_account(account("root", "s3cret", 150)).unwrap();
    let (alice, mut aev) = join(&channel, ALICE).await;
    let (bob, mut bev) = join(&channel, BOB).await;

    alice.send_text("/login root s3cret").unwrap();
    command(&bob, &mut bev, "/level", "Your access level").await;
    release.send(()).unwrap();
    assert_eq!(until(&mut aev, system).await, "Login OK!");
    assert_eq!(host.users()[0].level, 150);
}

#[tokio::test]
async fn parallel_logins_from_one_address_cannot_exceed_the_attempt_limit() {
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let check = PasswordCheck::new(move |_, _| {
        c.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(200));
        false
    });
    let (host, _hev, channel) = start_host("Lobby", |c| {
        c.password_check = Some(check);
        c.login_attempts = 2;
    })
    .await;
    host.set_account(account("root", "s3cret", 150)).unwrap();
    let mut users = Vec::new();
    for name in [ALICE, BOB, "carol123_10003"] {
        users.push(join(&channel, name).await);
    }
    // All share 127.0.0.1 and type at once: two checks run, the third attempt is refused.
    for (who, _) in &users {
        who.send_text("/login root wrong").unwrap();
    }
    let mut replies = Vec::new();
    for (_, events) in &mut users {
        replies.push(until(events, system).await);
    }
    replies.sort();
    assert_eq!(
        replies,
        [
            "Invalid login.",
            "Invalid login.",
            "Too many failed logins, try again later."
        ]
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
