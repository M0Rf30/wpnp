//! The typed client calls beyond search and transfers: account changes, answers to `600`, `215`
//! and the ban lists, the moderator and channel commands, the nick check before a login, and
//! the limits on what a client accepts and sends.

mod common;

use common::{accept_raw, connect, event, lo, t, v4};
use opennap::Error;
use opennap::client::{NapClient, NapClientConfig, NapEvent, NickStatus};
use opennap::proto::{BanEntry, ClientMsg, Level, LinkSpeed, ResumeHit, ServerMsg};
use tokio::net::TcpListener;

fn ban(target: &str) -> BanEntry {
    BanEntry {
        target: t(target),
        setter: t("boss"),
        reason: t("because"),
        time: 1_700_000_000,
        timeout: 0,
    }
}

#[tokio::test]
async fn user_speed_resume_search_and_ban_lists_collect_their_answers() {
    let (client, _events, mut fake, _) = connect(NapClientConfig::new("me").password("x")).await;

    let c = client.clone();
    let task = tokio::spawn(async move { c.user_speed("bob").await });
    assert_eq!(fake.recv().await, ClientMsg::SpeedRequest(t("bob")));
    fake.send(ServerMsg::SpeedReply {
        nick: t("bob"),
        speed: LinkSpeed::T1,
    })
    .await;
    assert_eq!(task.await.expect("join").expect("speed"), LinkSpeed::T1);

    let hit = ResumeHit {
        nick: t("carol"),
        ip: [10, 0, 0, 7].into(),
        port: 6699,
        path: t("C:\\music\\song.mp3"),
        md5: t("db2f5df4a83809fbf232507d946c9a61"),
        size: 200_000,
        speed: LinkSpeed::Cable,
    };
    let c = client.clone();
    let task = tokio::spawn(async move {
        c.resume_search("db2f5df4a83809fbf232507d946c9a61", 200_000)
            .await
    });
    assert_eq!(
        fake.recv().await,
        ClientMsg::ResumeSearch {
            md5: t("db2f5df4a83809fbf232507d946c9a61"),
            size: 200_000,
        }
    );
    fake.send(ServerMsg::ResumeHit(hit.clone())).await;
    fake.send(ServerMsg::ResumeEnd).await;
    assert_eq!(task.await.expect("join").expect("hits"), vec![hit]);

    let c = client.clone();
    let task = tokio::spawn(async move { c.ban_list().await });
    assert_eq!(fake.recv().await, ClientMsg::BanList);
    fake.send(ServerMsg::BanEntry(ban("1.2.3.4"))).await;
    fake.send(ServerMsg::BanListEnd).await;
    assert_eq!(
        task.await.expect("join").expect("bans"),
        vec![ban("1.2.3.4")]
    );

    let c = client.clone();
    let task = tokio::spawn(async move { c.channel_ban_list("#lobby").await });
    assert_eq!(fake.recv().await, ClientMsg::ChannelBanList(t("#lobby")));
    fake.send(ServerMsg::ChannelBanEntry(ban("mallory"))).await;
    fake.send(ServerMsg::ChannelBanListEnd).await;
    assert_eq!(
        task.await.expect("join").expect("bans"),
        vec![ban("mallory")]
    );
}

#[tokio::test]
async fn account_changes_are_sent_and_a_password_with_a_space_is_refused() {
    let (client, _events, mut fake, _) = connect(NapClientConfig::new("me").password("x")).await;
    let err = client.set_password("two words").expect_err("space");
    assert!(
        matches!(err, Error::Invalid(m) if m.contains("space")),
        "{err:?}"
    );
    client.set_password("secret").expect("701");
    assert_eq!(
        fake.recv().await,
        ClientMsg::ChangePassword(t("secret").into())
    );
    client.set_email("me@example.org").expect("702");
    assert_eq!(
        fake.recv().await,
        ClientMsg::ChangeEmail(t("me@example.org"))
    );
    client.set_port(0).expect("703");
    assert_eq!(fake.recv().await, ClientMsg::ChangePort(0));
}

#[tokio::test]
async fn a_login_password_with_a_space_is_refused_before_it_is_sent() {
    let l = TcpListener::bind(lo()).await.expect("bind");
    let addr = v4(l.local_addr().expect("addr"));
    let err = NapClient::connect_addr(addr, NapClientConfig::new("me").password("a b"))
        .await
        .expect_err("space");
    assert!(
        matches!(err, Error::Invalid(m) if m.contains("space")),
        "{err:?}"
    );
}

#[tokio::test]
async fn moderator_and_channel_commands_are_sent_as_typed_messages() {
    let (client, _events, mut fake, _) = connect(NapClientConfig::new("me").password("x")).await;
    client.set_level("bob", Level::Moderator).expect("606");
    assert_eq!(
        fake.recv().await,
        ClientMsg::SetLevel {
            nick: t("bob"),
            level: Level::Moderator,
        }
    );
    client.kill("bob", Some(t("enough"))).expect("610");
    assert_eq!(
        fake.recv().await,
        ClientMsg::Kill {
            nick: t("bob"),
            reason: Some(t("enough")),
        }
    );
    client.muzzle("bob", None).expect("622");
    assert_eq!(
        fake.recv().await,
        ClientMsg::Muzzle {
            nick: t("bob"),
            reason: None,
        }
    );
    client.kick("#lobby", "bob", None).expect("829");
    assert_eq!(
        fake.recv().await,
        ClientMsg::Kick {
            channel: t("#lobby"),
            nick: t("bob"),
            reason: None,
        }
    );
}

#[tokio::test]
async fn the_nick_check_answers_free_registered_and_invalid() {
    for (answer, expected) in [
        (ServerMsg::NickFree, NickStatus::Free),
        (ServerMsg::NickRegistered, NickStatus::Registered),
        (
            ServerMsg::NickInvalid(t("bad nick")),
            NickStatus::Invalid(t("bad nick")),
        ),
    ] {
        let l = TcpListener::bind(lo()).await.expect("bind");
        let addr = v4(l.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut fake, first) = accept_raw(&l).await;
            assert_eq!(first, ClientMsg::NickCheck(t("bob")));
            fake.send(answer).await;
        });
        let got = NapClient::check_nick(addr, "bob").await.expect("answer");
        assert_eq!(got, expected);
        server.await.expect("server");
    }
}

#[tokio::test]
async fn a_frame_longer_than_the_servers_limit_is_still_read() {
    // the server-side codec stops at 2048 bytes; a server may send more (a long MOTD, a big
    // browse line), and the client reads up to the 16-bit length of the framing
    let (_client, mut events, mut fake, _) =
        connect(NapClientConfig::new("me").password("x")).await;
    fake.send_raw(54321, &vec![b'x'; 5000]).await;
    let len = event(&mut events, |e| match e {
        NapEvent::Message(ServerMsg::Unknown(f)) => Some(f.payload.len()),
        _ => None,
    })
    .await;
    assert_eq!(len, 5000);
}

#[tokio::test]
async fn the_default_client_string_is_honest_and_winmx_is_an_explicit_choice() {
    let (_c, _e, _fake, login) = connect(NapClientConfig::new("me").password("x")).await;
    assert!(
        login
            .client
            .starts_with(concat!("opennap-rs ", env!("CARGO_PKG_VERSION")).as_bytes()),
        "{:?}",
        login.client
    );
    let cfg = NapClientConfig::new("me")
        .password("x")
        .client_info(opennap::client::WINMX_CLIENT_INFO);
    let (_c, _e, _fake, login) = connect(cfg).await;
    assert_eq!(login.client, t(opennap::client::WINMX_CLIENT_INFO));
}
