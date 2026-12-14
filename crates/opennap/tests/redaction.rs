//! Secrets never reach `Debug` output (and so never reach a log).

use opennap::client::NapClientConfig;
use opennap::proto::{ClientMsg, Login, NapText};
use opennap::server::{NapAccount, PeerConfig, ServerConfig, ServerFile};

const SECRET: &str = "hunter2-zebra";

fn assert_clean(what: &str, shown: &str) {
    assert!(!shown.contains(SECRET), "{what} shows a secret: {shown}");
}

#[test]
fn client_config_and_messages_hide_the_password() {
    let cfg = NapClientConfig::new("alice").password(SECRET);
    assert_clean("NapClientConfig", &format!("{cfg:?} {cfg:#?}"));

    let msgs = [
        ClientMsg::ChangePassword(SECRET.into()),
        ClientMsg::SetPassword {
            nick: "bob".into(),
            password: SECRET.into(),
            reason: None,
        },
        ClientMsg::Register {
            nick: "bob".into(),
            password: SECRET.into(),
            email: "b@x".into(),
            level: None,
        },
    ];
    for m in &msgs {
        assert_clean("ClientMsg", &format!("{m:?}"));
    }
    let login = Login {
        nick: NapText::from("alice"),
        password: SECRET.into(),
        port: 0,
        client: NapText::from("c"),
        speed: opennap::proto::LinkSpeed::default(),
        extra: NapText::default(),
    };
    assert_clean("Login", &format!("{login:?}"));
    assert_eq!(&**login.password, SECRET.as_bytes());
}

#[test]
fn server_types_hide_passwords_and_hashes() {
    let peer = PeerConfig::new("hub.example", "127.0.0.1:8889", SECRET);
    assert_clean("PeerConfig", &format!("{peer:?}"));

    let acct = NapAccount::new("carol", SECRET);
    assert_clean("NapAccount", &format!("{acct:?}"));

    let mut cfg = ServerConfig::default();
    cfg.peers.push(peer);
    assert_clean("ServerConfig", &format!("{cfg:?}"));

    let file = ServerFile::from_toml(&format!(
        "admin = [\"root:{SECRET}\"]\nlink = [\"hub 127.0.0.1:8889 {SECRET} {SECRET}\"]\nlink_password = \"{SECRET}\"\n"
    ))
    .expect("a valid file");
    assert_clean("ServerFile", &format!("{file:?} {file:#?}"));
}
