//! Port-sharing classifier.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use wpnp_cipher::HandshakePair;
use wpnp_net::Error;
use wpnp_net::conn::{self, HandshakeOptions, accept_block};
use wpnp_net::listener::{ClassifyOptions, Incoming, classify};

async fn classify_bytes(
    bytes: &[u8],
) -> (Incoming<tokio::io::DuplexStream>, tokio::io::DuplexStream) {
    let (a, mut wire) = duplex(4096);
    let mut digit = [0u8; 1];
    let bytes = bytes.to_vec();
    let task = tokio::spawn(async move {
        classify(a, &ClassifyOptions::default())
            .await
            .expect("classify")
    });
    wire.read_exact(&mut digit).await.expect("digit");
    assert_eq!(&digit, b"1", "the greeting digit comes first");
    wire.write_all(&bytes).await.expect("bytes");
    (task.await.expect("task"), wire)
}

#[tokio::test]
async fn get_is_a_download_request() {
    let (incoming, _wire) = classify_bytes(b"GETalice_1234 \"C:\\a.mp3\" 0").await;
    let Incoming::Get {
        consumed,
        mut stream,
    } = incoming
    else {
        panic!("expected GET");
    };
    assert_eq!(&consumed[..], b"GET");
    // The request line was not consumed.
    let mut line = [0u8; 10];
    stream.read_exact(&mut line).await.expect("line");
    assert_eq!(&line, b"alice_1234");
}

#[tokio::test]
async fn send_is_a_push_delivery() {
    let (incoming, _wire) = classify_bytes(b"SENDbob_9 \"x\" 12").await;
    assert!(matches!(&incoming, Incoming::Send { consumed, .. } if &consumed[..] == b"SEND"));
}

#[tokio::test]
async fn key_block_carries_its_id_and_continues_into_the_handshake() {
    for (id, pair) in [
        (0x52, HandshakePair::Secondary),
        (0x50, HandshakePair::Primary),
        (0x57, HandshakePair::Alt),
    ] {
        let block = conn::random_block(id);
        let (incoming, mut wire) = classify_bytes(&block.0).await;
        let Incoming::KeyBlock {
            stream,
            block: got,
            id: got_id,
            consumed,
        } = incoming
        else {
            panic!("expected a key block for {id:#x}");
        };
        assert_eq!((got, got_id), (block, id));
        assert_eq!(&consumed[..], &block.0[..]);
        let conn = accept_block(stream, got, &[pair], &HandshakeOptions::default())
            .await
            .expect("accept");
        assert_eq!(conn.info().pair, pair);
        let mut answer = [0u8; 16];
        wire.read_exact(&mut answer).await.expect("answer");
        assert_eq!(wpnp_cipher::KeyBlock(answer).id(), Some(pair.acceptor_id()));
    }
}

/// A key block that starts like `GET`/`SEND` cannot occur, but a block whose first bytes are
/// close to them must still be read as 16 bytes.
#[tokio::test]
async fn blocks_with_a_similar_prefix_are_still_blocks() {
    let mut raw = conn::random_block(0x52).0;
    raw[..3].copy_from_slice(b"GEX");
    let (incoming, _wire) = classify_bytes(&raw).await;
    assert_eq!(incoming.consumed().len(), 16);
    let mut raw = conn::random_block(0x52).0;
    raw[..4].copy_from_slice(b"SENX");
    let (incoming, _wire) = classify_bytes(&raw).await;
    assert_eq!(incoming.consumed().len(), 16);
}

#[tokio::test]
async fn garbage_is_unrecognized_and_the_bytes_are_kept() {
    let bad = (0u8..=255)
        .map(|i| [i; 16])
        .find(|b| wpnp_cipher::KeyBlock(*b).id().is_none())
        .expect("a malformed block");
    assert_ne!(&bad[..3], b"GET");
    let (incoming, _wire) = classify_bytes(&bad).await;
    let Incoming::Unrecognized { consumed, .. } = incoming else {
        panic!("expected Unrecognized");
    };
    assert_eq!(&consumed[..], &bad);
}

#[tokio::test]
async fn prefixed_replays_the_consumed_bytes() {
    let (incoming, mut wire) = classify_bytes(b"GET rest of the line").await;
    let mut stream = incoming.into_prefixed();
    let mut all = [0u8; 20];
    stream.read_exact(&mut all).await.expect("read");
    assert_eq!(&all, b"GET rest of the line");
    stream.write_all(b"ok").await.expect("write");
    let mut ok = [0u8; 2];
    wire.read_exact(&mut ok).await.expect("ok");
    assert_eq!(&ok, b"ok");
}

#[tokio::test]
async fn early_close_and_silence_are_errors() {
    let (a, mut wire) = duplex(4096);
    let task = tokio::spawn(async move { classify(a, &ClassifyOptions::default()).await.err() });
    let mut digit = [0u8; 1];
    wire.read_exact(&mut digit).await.expect("digit");
    wire.write_all(b"GE").await.expect("partial");
    drop(wire);
    assert!(matches!(task.await.expect("task"), Some(Error::Closed)));
}

#[tokio::test(start_paused = true)]
async fn silent_connector_times_out() {
    let (a, _wire) = duplex(4096);
    let opts = ClassifyOptions {
        timeout: Duration::from_secs(8),
        ..ClassifyOptions::default()
    };
    let err = classify(a, &opts).await.expect_err("timeout");
    assert!(matches!(err, Error::Timeout(_)));
}
