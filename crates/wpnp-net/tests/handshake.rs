//! Handshake and stream tests against `vectors/crypto.json` session cases.

mod common;

use std::time::Duration;

use common::{array, hex_field, vectors};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use wpnp_cipher::{HandshakePair, KeyBlock};
use wpnp_net::Error;
use wpnp_net::conn::{
    self, ConnInfo, ConnectOutcome, Connection, HandshakeOptions, Role, accept, accept_block,
    connect,
};
use wpnp_proto::frame::Frame;

fn opts_with(block: Option<KeyBlock>) -> HandshakeOptions {
    HandshakeOptions {
        local_block: block,
        ..HandshakeOptions::default()
    }
}

/// Every `session_stream` vector: both cipher directions, both roles, on raw bytes.
#[tokio::test]
async fn session_stream_vectors_both_roles() {
    let cases: Vec<_> = vectors("crypto.json")
        .into_iter()
        .filter(|c| c["kind"] == "session_stream")
        .collect();
    assert!(cases.len() >= 4);
    for case in &cases {
        let name = case["name"].as_str().expect("name");
        let pair =
            HandshakePair::from_connector_id(case["connector_id"].as_u64().expect("id") as u16)
                .expect("known pair");
        let acceptor_block = KeyBlock(array(&hex_field(case, "acceptor_block")));
        let c2a_plain = hex_field(case, "connector_to_acceptor_plain");
        let c2a_cipher = hex_field(case, "connector_to_acceptor_cipher");
        let a2c_plain = hex_field(case, "acceptor_to_connector_plain");
        let a2c_cipher = hex_field(case, "acceptor_to_connector_cipher");

        for role in [Role::Connector, Role::Acceptor] {
            let (ours, mut wire) = duplex(4096);
            let conn = Connection::new(
                ours,
                ConnInfo {
                    role,
                    pair,
                    acceptor_block,
                },
            );
            let (_, mut reader, mut writer) = conn.into_split();
            let (send_plain, send_cipher, recv_plain, recv_cipher) = match role {
                Role::Connector => (&c2a_plain, &c2a_cipher, &a2c_plain, &a2c_cipher),
                Role::Acceptor => (&a2c_plain, &a2c_cipher, &c2a_plain, &c2a_cipher),
            };

            writer.get_mut().write_all(send_plain).await.expect("write");
            writer.get_mut().flush().await.expect("flush");
            let mut got = vec![0u8; send_cipher.len()];
            wire.read_exact(&mut got).await.expect("read wire");
            assert_eq!(&got, send_cipher, "{name} {role:?} encrypt");

            wire.write_all(recv_cipher).await.expect("write wire");
            let mut got = vec![0u8; recv_plain.len()];
            reader.get_mut().read_exact(&mut got).await.expect("read");
            assert_eq!(&got, recv_plain, "{name} {role:?} decrypt");
        }
    }
}

/// The live capture, through the real handshake code: connector with the captured block.
#[tokio::test]
async fn live_capture_connector_handshake() {
    let case = vectors("crypto.json")
        .into_iter()
        .find(|c| c["name"] == "live_session_conn_52")
        .expect("live case");
    let connector_block = KeyBlock(array(&hex_field(&case, "connector_block")));
    let acceptor_block = hex_field(&case, "acceptor_block");
    let c2a_plain = hex_field(&case, "connector_to_acceptor_plain");
    let c2a_cipher = hex_field(&case, "connector_to_acceptor_cipher");
    let a2c_plain = hex_field(&case, "acceptor_to_connector_plain");
    let a2c_cipher = hex_field(&case, "acceptor_to_connector_cipher");

    let (ours, mut wire) = duplex(4096);
    let peer = tokio::spawn(async move {
        wire.write_all(&[0x31]).await.expect("digit");
        let mut block = [0u8; 16];
        wire.read_exact(&mut block).await.expect("connector block");
        assert_eq!(block, connector_block.0);
        wire.write_all(&acceptor_block)
            .await
            .expect("acceptor block");
        let mut got = vec![0u8; c2a_cipher.len()];
        wire.read_exact(&mut got).await.expect("session bytes");
        assert_eq!(got, c2a_cipher);
        wire.write_all(&a2c_cipher).await.expect("reply");
        wire
    });

    let outcome = connect(
        ours,
        HandshakePair::Secondary,
        &opts_with(Some(connector_block)),
    )
    .await
    .expect("handshake");
    let mut conn = outcome.into_session().expect("session");
    assert_eq!(conn.info().role, Role::Connector);

    // The plain text is three packets back to back; send them as frames.
    let mut buf = bytes::BytesMut::from(&c2a_plain[..]);
    while let Some(frame) = Frame::decode(&mut buf).expect("frame") {
        conn.send(frame).await.expect("send");
    }
    assert!(buf.is_empty());

    let reply = conn.next().await.expect("frame").expect("ok");
    assert_eq!(reply.id, 0x0460);
    let mut expect = bytes::BytesMut::from(&a2c_plain[..]);
    assert_eq!(
        reply,
        Frame::decode(&mut expect).expect("ok").expect("frame")
    );
    drop(peer.await.expect("peer"));
}

/// The acceptor side against the same capture.
#[tokio::test]
async fn live_capture_acceptor_handshake() {
    let case = vectors("crypto.json")
        .into_iter()
        .find(|c| c["name"] == "live_session_conn_52")
        .expect("live case");
    let connector_block = hex_field(&case, "connector_block");
    let acceptor_block = KeyBlock(array(&hex_field(&case, "acceptor_block")));
    let c2a_cipher = hex_field(&case, "connector_to_acceptor_cipher");
    let c2a_plain = hex_field(&case, "connector_to_acceptor_plain");
    let a2c_plain = hex_field(&case, "acceptor_to_connector_plain");
    let a2c_cipher = hex_field(&case, "acceptor_to_connector_cipher");

    let (ours, mut wire) = duplex(4096);
    let peer = tokio::spawn(async move {
        let mut digit = [0u8; 1];
        wire.read_exact(&mut digit).await.expect("digit");
        assert_eq!(digit, *b"1");
        wire.write_all(&connector_block).await.expect("block");
        let mut answer = [0u8; 16];
        wire.read_exact(&mut answer).await.expect("answer");
        assert_eq!(answer, acceptor_block.0);
        wire.write_all(&c2a_cipher).await.expect("session");
        let mut got = vec![0u8; a2c_cipher.len()];
        wire.read_exact(&mut got).await.expect("reply");
        assert_eq!(got, a2c_cipher);
    });

    let mut conn = accept(
        ours,
        &[HandshakePair::Secondary],
        &opts_with(Some(acceptor_block)),
    )
    .await
    .expect("accept");
    assert_eq!(conn.info().pair, HandshakePair::Secondary);
    let mut buf = bytes::BytesMut::from(&c2a_plain[..]);
    let mut expected = Vec::new();
    while let Some(f) = Frame::decode(&mut buf).expect("frame") {
        expected.push(f);
    }
    for want in expected {
        assert_eq!(conn.next().await.expect("frame").expect("ok"), want);
    }
    let mut plain = bytes::BytesMut::from(&a2c_plain[..]);
    conn.send(Frame::decode(&mut plain).expect("ok").expect("frame"))
        .await
        .expect("send");
    peer.await.expect("peer");
}

/// Random blocks, all three pairs, frames in both directions, split halves in two tasks.
#[tokio::test]
async fn round_trip_every_pair() {
    for pair in [
        HandshakePair::Secondary,
        HandshakePair::Alt,
        HandshakePair::Primary,
    ] {
        let (a, b) = duplex(1 << 16);
        let server = tokio::spawn(async move {
            accept(b, &[pair], &HandshakeOptions::default())
                .await
                .expect("accept")
        });
        let client = connect(a, pair, &HandshakeOptions::default())
            .await
            .expect("connect")
            .into_session()
            .expect("session");
        let server = server.await.expect("task");
        assert_eq!(server.info().acceptor_block, client.info().acceptor_block);

        let (_, mut cr, mut cw) = client.into_split();
        let (_, mut sr, mut sw) = server.into_split();
        let writer = tokio::spawn(async move {
            for i in 0..200u16 {
                let payload = vec![i as u8; usize::from(i) * 7 % 3000];
                cw.send(Frame::new(0x1000 + i, payload))
                    .await
                    .expect("send");
            }
            cw.close().await.expect("close");
        });
        let echo = tokio::spawn(async move {
            while let Some(f) = sr.next().await {
                sw.send(f.expect("frame")).await.expect("echo");
            }
            sw.close().await.expect("close");
        });
        let mut n = 0u16;
        while let Some(f) = cr.next().await {
            let f = f.expect("frame");
            assert_eq!(f.id, 0x1000 + n);
            assert_eq!(f.payload.len(), usize::from(n) * 7 % 3000);
            assert!(f.payload.iter().all(|&b| b == n as u8));
            n += 1;
        }
        assert_eq!(n, 200, "{pair:?}");
        writer.await.expect("writer");
        echo.await.expect("echo");
    }
}

#[tokio::test]
async fn acceptor_rejects_unserved_ids_and_garbage() {
    // 0x57 connector against an acceptor that serves only 0x52.
    let (a, mut wire) = duplex(4096);
    let task = tokio::spawn(async move {
        accept(a, &[HandshakePair::Secondary], &HandshakeOptions::default())
            .await
            .err()
    });
    let mut digit = [0u8; 1];
    wire.read_exact(&mut digit).await.expect("digit");
    wire.write_all(&conn::random_block(0x57).0)
        .await
        .expect("block");
    assert!(matches!(
        task.await.expect("task"),
        Some(Error::UnexpectedBlockId(0x57))
    ));

    // Sixteen bytes that are not a well-formed block.
    let bad = (0u8..=255)
        .map(|i| [i; 16])
        .find(|b| KeyBlock(*b).id().is_none())
        .expect("a malformed block");
    let (a, mut wire) = duplex(4096);
    let task = tokio::spawn(async move {
        accept(a, &[HandshakePair::Secondary], &HandshakeOptions::default())
            .await
            .err()
    });
    wire.read_exact(&mut digit).await.expect("digit");
    wire.write_all(&bad).await.expect("block");
    assert!(matches!(
        task.await.expect("task"),
        Some(Error::MalformedBlock)
    ));
}

#[tokio::test]
async fn connector_rejects_bad_greeting_and_wrong_answer() {
    let (a, mut wire) = duplex(4096);
    wire.write_all(b"x").await.expect("digit");
    let err = connect(a, HandshakePair::Secondary, &HandshakeOptions::default())
        .await
        .expect_err("bad greeting");
    assert!(matches!(err, Error::BadGreeting(b'x')));

    // Answered with 0x58 although we asked with 0x52.
    let (a, mut wire) = duplex(4096);
    wire.write_all(b"1").await.expect("digit");
    wire.write_all(&conn::random_block(0x58).0)
        .await
        .expect("block");
    let err = connect(a, HandshakePair::Secondary, &HandshakeOptions::default())
        .await
        .expect_err("wrong id");
    assert!(matches!(err, Error::UnexpectedBlockId(0x58)));
}

#[tokio::test]
async fn cache_mode_answer_is_reported_with_the_stream() {
    let (a, mut wire) = duplex(4096);
    wire.write_all(b"1").await.expect("digit");
    wire.write_all(&conn::random_block(0x54).0)
        .await
        .expect("block");
    wire.write_all(b"trailing").await.expect("rest");
    let outcome = connect(a, HandshakePair::Secondary, &HandshakeOptions::default())
        .await
        .expect("handshake");
    let ConnectOutcome::Cache(mut stream) = outcome else {
        panic!("expected cache mode");
    };
    let mut rest = [0u8; 8];
    stream.read_exact(&mut rest).await.expect("rest");
    assert_eq!(&rest, b"trailing");

    // Only the 0x52 pair may be answered as a cache.
    let (a, mut wire) = duplex(4096);
    wire.write_all(b"1").await.expect("digit");
    wire.write_all(&conn::random_block(0x54).0)
        .await
        .expect("block");
    let err = connect(a, HandshakePair::Primary, &HandshakeOptions::default())
        .await
        .expect_err("not allowed");
    assert!(matches!(err, Error::UnexpectedBlockId(0x54)));
}

#[tokio::test(start_paused = true)]
async fn silent_acceptor_times_out_after_eight_seconds() {
    let (a, _wire) = duplex(4096);
    let start = tokio::time::Instant::now();
    let err = connect(a, HandshakePair::Secondary, &HandshakeOptions::default())
        .await
        .expect_err("timeout");
    assert!(matches!(err, Error::Timeout(_)));
    assert_eq!(start.elapsed(), Duration::from_secs(8));
}

#[tokio::test]
async fn accept_block_continues_after_a_classifier() {
    let (a, mut wire) = duplex(4096);
    let block = conn::random_block(0x50);
    let task = tokio::spawn(async move {
        accept_block(
            a,
            block,
            &[HandshakePair::Primary],
            &HandshakeOptions::default(),
        )
        .await
        .expect("accept")
    });
    let mut answer = [0u8; 16];
    wire.read_exact(&mut answer).await.expect("answer");
    assert!(KeyBlock(answer).announces(0x51));
    assert_eq!(
        task.await.expect("task").info().pair,
        HandshakePair::Primary
    );
}
