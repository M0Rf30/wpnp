//! Shared test helpers: vector loading and an in-process fake primary.
#![allow(dead_code)]

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use wpnp_crypto::HandshakePair;
use wpnp_net::conn::{self, Connection, HandshakeOptions};
use wpnp_proto::secondary::{ClientId, Login, PrimaryMessage, SecondaryMessage};

pub fn vectors(file: &str) -> Vec<Value> {
    let path = format!(
        "{}/../../docs/spec/vectors/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    match serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}")) {
        Value::Array(cases) => cases,
        other => panic!("{path}: expected an array, got {other}"),
    }
}

pub fn hex_field(case: &Value, key: &str) -> Vec<u8> {
    let s = case[key]
        .as_str()
        .unwrap_or_else(|| panic!("{}: missing {key}", case["name"]));
    hex::decode(s).unwrap_or_else(|e| panic!("{s}: {e}"))
}

pub fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().expect("fixed length")
}

/// The primary side of a secondary session, built from this crate's acceptor and the proto types.
pub struct FakePrimary<S = DuplexStream> {
    pub conn: Connection<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> FakePrimary<S> {
    pub async fn accept(stream: S) -> Self {
        let conn = conn::accept(
            stream,
            &[HandshakePair::Secondary],
            &HandshakeOptions::default(),
        )
        .await
        .expect("accept");
        Self { conn }
    }

    /// Next message of the secondary; panics when the connection ended.
    pub async fn recv(&mut self) -> SecondaryMessage {
        self.try_recv()
            .await
            .expect("secondary closed the connection")
    }

    pub async fn try_recv(&mut self) -> Option<SecondaryMessage> {
        let frame = self.conn.recv().await.expect("recv")?;
        Some(SecondaryMessage::from_frame(&frame).expect("decode"))
    }

    pub async fn send(&mut self, msg: PrimaryMessage) {
        self.conn
            .send(msg.to_frame().expect("encode"))
            .await
            .expect("send");
    }

    /// Expect `0x03E9`, answer with `client_id`.
    pub async fn login(&mut self, client_id: u16) -> Login {
        let SecondaryMessage::Login(login) = self.recv().await else {
            panic!("first message is not a login");
        };
        self.send(PrimaryMessage::ClientId(ClientId { client_id }))
            .await;
        login
    }

    /// Full login including the queue status that follows it (the name announcement is off by
    /// default).
    pub async fn welcome(&mut self, client_id: u16) -> Login {
        let login = self.login(client_id).await;
        assert!(matches!(
            self.recv().await,
            SecondaryMessage::QueueStatus(_)
        ));
        login
    }
}
