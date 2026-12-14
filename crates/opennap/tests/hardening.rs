//! Limits and privilege checks of the server: who may do what to whom, and what a failing disk or
//! a hammering client costs the others.
#![allow(clippy::many_single_char_names)]

mod srv;

use std::time::Duration;

use opennap::proto::{Level, ty};
use opennap::server::{FileStore, Server, ServerEvent};
use srv::{LIMIT, Raw, cfg, start, start_with};

/// Join `ch` and drain everything the server queued for it.
async fn join(c: &mut Raw, ch: &str) {
    c.send(ty::CHANNEL_JOIN, ch).await;
    c.wait(ty::CHANNEL_JOIN_OK).await;
    c.barrier().await;
}

#[tokio::test]
async fn a_failed_login_counts_against_login_interval() {
    let srv = start_with(|c| c.login_interval = Duration::from_secs(60)).await;
    srv.register_account("al", "pw", "", Level::User)
        .expect("account");
    let a = srv.local_addr();
    let e = Raw::login_fail(a, "al wrong 6699 \"c\" 5").await;
    assert!(e.contains("assword"), "{e}");
    // the first attempt already used the address's turn: guessing is rate limited, and so is the
    // expensive hash that comes with every attempt
    let e = Raw::login_fail(a, "al pw 6699 \"c\" 5").await;
    assert!(e.contains("too fast"), "{e}");
}

#[tokio::test]
async fn a_channel_operator_cannot_touch_staff() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut ann = Raw::login(a, "ann").await;
    join(&mut ann, "#room").await;
    let mut boss = Raw::login(a, "boss").await;
    srv.set_level("boss", Level::Moderator).expect("level");
    join(&mut boss, "#room").await;
    let mut bob = Raw::login(a, "bob").await;
    join(&mut bob, "#room").await;

    ann.send(ty::CHANNEL_MUZZLE, "#room boss").await;
    ann.expect_notice("permission denied").await;
    boss.send(ty::CHANNEL_PUBLIC, "#room still here").await;
    let said = ann.wait(ty::CHANNEL_MESSAGE).await;
    assert!(said.contains("boss"), "{said}");

    // ordinary members are still ann's to manage
    ann.send(ty::CHANNEL_MUZZLE, "#room bob").await;
    bob.wait_notice("muzzled on #room").await;
}

#[tokio::test]
async fn a_muzzled_user_cannot_change_the_topic() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut ann = Raw::login(a, "ann").await;
    join(&mut ann, "#room").await;
    let mut bob = Raw::login(a, "bob").await;
    join(&mut bob, "#room").await;
    let mut boss = Raw::login(a, "boss").await;
    srv.set_level("boss", Level::Moderator).expect("level");

    // muzzled by the channel's operator
    ann.send(ty::CHANNEL_MUZZLE, "#room bob").await;
    bob.wait_notice("muzzled on #room").await;
    bob.send(ty::CHANNEL_TOPIC, "#room hacked").await;
    bob.expect_notice("muzzled").await;

    // muzzled by the server's staff
    ann.send(ty::CHANNEL_UNMUZZLE, "#room bob").await;
    bob.barrier().await;
    boss.send(ty::MUZZLE, "bob").await;
    bob.wait_notice("muzzled").await;
    bob.send(ty::CHANNEL_TOPIC, "#room hacked").await;
    bob.expect_notice("muzzled").await;
    ann.barrier().await;
    ann.assert_none(ty::CHANNEL_TOPIC).await;
}

#[tokio::test]
async fn a_muzzled_moderator_cannot_unmuzzle_themselves() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut ann = Raw::login(a, "ann").await;
    join(&mut ann, "#room").await;
    let mut boss = Raw::login(a, "boss").await;
    srv.set_level("boss", Level::Moderator).expect("level");
    join(&mut boss, "#room").await;
    let mut adm = Raw::login(a, "adm").await;
    srv.set_level("adm", Level::Admin).expect("level");

    adm.send(ty::MUZZLE, "boss").await;
    boss.wait_notice("muzzled").await;
    boss.send(ty::USER_FLAGS, "boss -muzzled").await;
    boss.barrier().await;
    boss.send(ty::CHANNEL_PUBLIC, "#room hi").await;
    boss.expect_notice("muzzled").await;
}

#[tokio::test]
async fn an_admin_cannot_redirect_a_peer_of_equal_rank() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut one = Raw::login(a, "one").await;
    let mut two = Raw::login(a, "two").await;
    srv.set_level("one", Level::Admin).expect("level");
    srv.set_level("two", Level::Admin).expect("level");
    one.send(ty::REDIRECT, "two other.example 8888").await;
    one.expect_notice("permission denied").await;
    two.assert_none(ty::REDIRECT).await;
}

#[tokio::test]
async fn a_failing_store_is_reported_once_and_retried() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).expect("mkdir");
    let path = sub.join("users.db");
    let store = FileStore::open(&path, 0).expect("open");
    let srv: Server = Server::start(cfg("nsrv.nap"), store).await.expect("start");
    let mut events = srv.events();

    std::fs::remove_dir_all(&sub).expect("rmdir");
    srv.register_account("ann", "pw", "", Level::User)
        .expect("account");
    tokio::time::timeout(LIMIT, async {
        loop {
            if let Ok(ServerEvent::StoreFailed { .. }) = events.recv().await {
                return;
            }
        }
    })
    .await
    .expect("the failure is reported");

    // the disk comes back: the account that only lived in memory is written without a new change
    std::fs::create_dir(&sub).expect("mkdir");
    let mut written = false;
    for _ in 0..500 {
        if std::fs::read_to_string(&path).is_ok_and(|s| s.starts_with("ann\t")) {
            written = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(written, "the write was retried");
}
