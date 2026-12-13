//! Channel behaviour of the OpenNap server (07 §7).
#![allow(clippy::assert_is_empty, clippy::many_single_char_names)]

mod srv;

use opennap::proto::{Level, ty};
use opennap::server::ChannelDef;
use srv::{Raw, start, start_with};

/// Join `ch` and read the burst up to the end of the member list; returns the members.
async fn join(c: &mut Raw, ch: &str) -> Vec<String> {
    c.send(ty::CHANNEL_JOIN, ch).await;
    let ok = c.wait(ty::CHANNEL_JOIN_OK).await;
    assert!(ok.eq_ignore_ascii_case(ch), "{ok}");
    let mut members = Vec::new();
    loop {
        let (t, p) = c.next().await;
        match t {
            ty::CHANNEL_MEMBER => members.push(p),
            ty::CHANNEL_MEMBERS_END => return members,
            _ => {}
        }
    }
}

async fn join_refused(c: &mut Raw, ch: &str, why: &str) {
    c.send(ty::CHANNEL_JOIN, ch).await;
    let seen = c.barrier().await;
    assert!(
        seen.iter()
            .any(|(t, p)| *t == ty::NOTICE && p.contains(why)),
        "expected a refusal containing {why:?}, saw {seen:?}"
    );
}

#[tokio::test]
async fn join_burst_members_and_departure() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut ann = Raw::login_with(a, "ann", "pw", 6699, 8).await;
    ann.send(ty::CHANNEL_JOIN, "#Rust").await;
    ann.wait(ty::CHANNEL_JOIN_OK).await;
    // first member becomes operator
    ann.wait_notice("set you as operator").await;
    let mut bob = Raw::login_with(a, "bob", "pw", 6699, 5).await;
    let members = join(&mut bob, "#rust").await;
    assert_eq!(members.len(), 2, "{members:?}");
    assert!(
        members
            .iter()
            .any(|m| m.starts_with("#Rust ann ") && m.ends_with(" 8")),
        "{members:?}"
    );
    // ann is told of the arrival
    let j = ann.wait(ty::CHANNEL_USER_JOINED).await;
    assert!(j.starts_with("#Rust bob "), "{j}");
    // joining twice is refused
    join_refused(&mut bob, "#rust", "already joined").await;
    // public text goes to everybody including the sender
    bob.send(ty::CHANNEL_PUBLIC, "#rust hello all").await;
    assert_eq!(ann.wait(ty::CHANNEL_MESSAGE).await, "#Rust bob hello all");
    assert_eq!(bob.wait(ty::CHANNEL_MESSAGE).await, "#Rust bob hello all");
    // part echoes to the leaver and announces to the rest
    bob.send(ty::CHANNEL_PART, "#rust").await;
    assert_eq!(bob.wait(ty::CHANNEL_PART).await, "#Rust");
    let l = ann.wait(ty::CHANNEL_USER_LEFT).await;
    assert!(l.starts_with("#Rust bob "), "{l}");
    // text to a channel you are not in
    bob.send(ty::CHANNEL_PUBLIC, "#rust hi").await;
    bob.wait_notice("not a member").await;
    // disconnect also announces
    let mut carl = Raw::login(a, "carl").await;
    join(&mut carl, "#rust").await;
    ann.wait(ty::CHANNEL_USER_JOINED).await;
    drop(carl);
    let l = ann.wait(ty::CHANNEL_USER_LEFT).await;
    assert!(l.starts_with("#Rust carl "), "{l}");
    srv.shutdown().await;
}

#[tokio::test]
async fn invalid_names_and_limits_per_user() {
    let srv = start_with(|c| c.max_user_channels = 2).await;
    let mut ann = Raw::login(srv.local_addr(), "ann").await;
    join_refused(&mut ann, "nohash", "invalid channel").await;
    join_refused(&mut ann, "#bad,name", "invalid channel").await;
    join(&mut ann, "#one").await;
    join(&mut ann, "#two").await;
    join_refused(&mut ann, "#three", "may only join 2 channels").await;
    srv.shutdown().await;
}

#[tokio::test]
async fn topic_listing_and_empty_channels_vanish() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut ann = Raw::login(a, "ann").await;
    join(&mut ann, "#talk").await;
    assert_eq!(
        ann.wait(ty::CHANNEL_TOPIC).await,
        "#talk Welcome to the #talk channel."
    );
    ann.send(ty::CHANNEL_TOPIC, "#talk all about rust").await;
    assert_eq!(ann.wait(ty::CHANNEL_TOPIC).await, "#talk all about rust");
    let mut bob = Raw::login(a, "bob").await;
    bob.send(ty::CHANNEL_LIST, "").await;
    assert_eq!(
        bob.wait(ty::CHANNEL_LIST_ENTRY).await,
        "#talk 1 all about rust"
    );
    bob.wait(ty::CHANNEL_LIST).await;
    // extended listing and member listing
    bob.send(ty::CHANNEL_LIST_EXT, "").await;
    let e = bob.wait(ty::CHANNEL_LIST_EXT_ENTRY).await;
    assert!(e.starts_with("#talk 1 1 "), "{e}");
    assert!(e.ends_with("\"all about rust\""), "{e}");
    bob.send(ty::CHANNEL_USERS, "#talk").await;
    let m = bob.wait(ty::CHANNEL_USER_ENTRY).await;
    assert!(m.starts_with("#talk ann "), "{m}");
    bob.wait(ty::CHANNEL_USERS).await;
    // the last member leaves: the channel is gone
    ann.send(ty::CHANNEL_PART, "#talk").await;
    ann.wait(ty::CHANNEL_PART).await;
    bob.send(ty::CHANNEL_LIST, "").await;
    let seen = bob.barrier().await;
    let _ = seen;
    bob.send(ty::CHANNEL_LIST, "").await;
    let (t, _) = bob.next().await;
    assert_eq!(t, ty::CHANNEL_LIST, "no entries expected");
    srv.shutdown().await;
}

#[tokio::test]
async fn operator_powers_kick_ban_invite_limit_level() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut ann = Raw::login(a, "ann").await;
    let mut bob = Raw::login(a, "bob").await;
    let mut cat = Raw::login(a, "cat").await;
    join(&mut ann, "#ops").await;
    join(&mut bob, "#ops").await;
    // bob is not an operator
    bob.send(ty::CHANNEL_KICK, "#ops ann").await;
    bob.wait_notice("permission denied").await;
    bob.send(ty::CHANNEL_LIMIT, "#ops 1").await;
    bob.wait_notice("permission denied").await;
    // kick
    ann.send(ty::CHANNEL_KICK, "#ops bob \"behave\"").await;
    bob.wait_notice("kicked you from #ops: behave").await;
    assert_eq!(bob.wait(ty::CHANNEL_PART).await, "#ops");
    // ban: bob cannot come back; unban lets him
    ann.send(ty::CHANNEL_BAN, "#ops bob \"no thanks\"").await;
    ann.barrier().await;
    join_refused(&mut bob, "#ops", "banned").await;
    ann.send(ty::CHANNEL_BAN_LIST, "#ops").await;
    let e = ann.wait(ty::CHANNEL_BAN_ENTRY).await;
    assert!(e.starts_with("bob ann \"no thanks\""), "{e}");
    ann.wait(ty::CHANNEL_BAN_LIST).await;
    ann.send(ty::CHANNEL_UNBAN, "#ops bob").await;
    ann.barrier().await;
    join(&mut bob, "#ops").await;
    // invite-only
    ann.send(ty::CHANNEL_MODE, "#ops +INVITE").await;
    ann.barrier().await;
    join_refused(&mut cat, "#ops", "invite only").await;
    ann.send(ty::CHANNEL_INVITE, "#ops cat").await;
    cat.wait(ty::CHANNEL_INVITE).await;
    join(&mut cat, "#ops").await;
    // limit
    ann.send(ty::CHANNEL_MODE, "#ops -INVITE").await;
    ann.send(ty::CHANNEL_LIMIT, "#ops 3").await;
    ann.barrier().await;
    let mut dan = Raw::login(a, "dan").await;
    join_refused(&mut dan, "#ops", "channel full").await;
    // minimum level
    ann.send(ty::CHANNEL_LIMIT, "#ops 0").await;
    ann.send(ty::CHANNEL_LEVEL, "#ops Moderator").await;
    ann.wait_notice("permission denied").await; // nobody can raise a channel above their own level
    ann.send(ty::CHANNEL_LEVEL, "#ops").await;
    assert_eq!(ann.wait(ty::CHANNEL_LEVEL).await, "#ops User");
    srv.shutdown().await;
}

#[tokio::test]
async fn moderated_voice_muzzle_topic_lock_and_wallop() {
    let srv = start().await;
    let a = srv.local_addr();
    let mut ann = Raw::login(a, "ann").await;
    let mut bob = Raw::login(a, "bob").await;
    join(&mut ann, "#mod").await;
    join(&mut bob, "#mod").await;
    ann.send(ty::CHANNEL_MODE, "#mod +MODERATED +TOPIC").await;
    ann.barrier().await;
    bob.send(ty::CHANNEL_PUBLIC, "#mod can i talk").await;
    bob.wait_notice("moderated").await;
    ann.send(ty::CHANNEL_VOICE, "#mod bob").await;
    ann.barrier().await;
    bob.send(ty::CHANNEL_PUBLIC, "#mod now i can").await;
    assert_eq!(ann.wait(ty::CHANNEL_MESSAGE).await, "#mod bob now i can");
    // topic is locked to operators
    bob.send(ty::CHANNEL_TOPIC, "#mod my topic").await;
    bob.wait_notice("permission denied").await;
    // op / deop
    ann.send(ty::CHANNEL_OP, "#mod bob").await;
    ann.barrier().await;
    bob.send(ty::CHANNEL_TOPIC, "#mod bob's topic").await;
    assert_eq!(ann.wait(ty::CHANNEL_TOPIC).await, "#mod bob's topic");
    ann.send(ty::CHANNEL_DEOP, "#mod bob").await;
    ann.barrier().await;
    // wallop reaches operators only
    bob.send(ty::CHANNEL_WALLOP, "#mod hello ops").await;
    bob.wait_notice("permission denied").await;
    let mut cat = Raw::login(a, "cat").await;
    join(&mut cat, "#mod").await;
    ann.send(ty::CHANNEL_UNVOICE, "#mod bob").await;
    ann.send(ty::CHANNEL_WALLOP, "#mod ops only").await;
    let w = ann.wait(ty::CHANNEL_WALLOP).await;
    assert!(w.contains("ops only"), "{w}");
    cat.assert_none(ty::CHANNEL_WALLOP).await;
    // channel muzzle
    ann.send(ty::CHANNEL_MODE, "#mod -MODERATED").await;
    ann.send(ty::CHANNEL_MUZZLE, "#mod cat").await;
    ann.barrier().await;
    cat.send(ty::CHANNEL_PUBLIC, "#mod hi").await;
    cat.wait_notice("muzzled").await;
    ann.send(ty::CHANNEL_UNMUZZLE, "#mod cat").await;
    ann.barrier().await;
    cat.send(ty::CHANNEL_PUBLIC, "#mod hi again").await;
    assert_eq!(cat.wait(ty::CHANNEL_MESSAGE).await, "#mod cat hi again");
    srv.shutdown().await;
}

#[tokio::test]
async fn predefined_channels_and_clear() {
    let srv = start_with(|c| {
        c.channels.push(ChannelDef {
            name: "#lounge".into(),
            level: Level::User,
            limit: 0,
            topic: "welcome".into(),
        });
        c.channels.push(ChannelDef {
            name: "#staff".into(),
            level: Level::Moderator,
            limit: 0,
            topic: "staff only".into(),
        });
    })
    .await;
    let a = srv.local_addr();
    let mut ann = Raw::login(a, "ann").await;
    ann.send(ty::CHANNEL_LIST, "").await;
    assert_eq!(ann.wait(ty::CHANNEL_LIST_ENTRY).await, "#lounge 0 welcome");
    join(&mut ann, "#lounge").await;
    let mut bob = Raw::login(a, "bob").await;
    join(&mut bob, "#lounge").await;
    // ann was not the first creator of a *new* channel, so she has no operator rights
    ann.send(ty::CHANNEL_CLEAR, "#lounge").await;
    ann.wait_notice("permission denied").await;
    join_refused(&mut ann, "#staff", "requires level Moderator").await;
    srv.shutdown().await;
}

#[tokio::test]
async fn moderators_override_channel_rules() {
    let srv = start().await;
    let a = srv.local_addr();
    srv.register_account("mod", "pw", "", Level::Moderator)
        .expect("registered");
    let mut ann = Raw::login(a, "ann").await;
    let mut m = Raw::login(a, "mod").await;
    let mut bob = Raw::login(a, "bob").await;
    join(&mut ann, "#x").await;
    join(&mut bob, "#x").await;
    ann.send(ty::CHANNEL_MODE, "#x +INVITE").await;
    ann.barrier().await;
    join(&mut m, "#x").await;
    m.send(ty::CHANNEL_KICK, "#x bob \"mod says\"").await;
    bob.wait_notice("kicked you").await;
    m.send(ty::CHANNEL_CLEAR, "#x").await;
    ann.wait(ty::CHANNEL_USER_LEFT).await;
    srv.shutdown().await;
}
