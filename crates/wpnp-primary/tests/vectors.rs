//! The parts of `docs/spec/vectors/primary.json` that need the cipher: the datagram cipher of
//! every UDP vector, tokens and the P-link sessions captured from original clients. (Codec cases
//! are in `wpnp-proto/tests/primary_vectors.rs`.)

use bytes::BytesMut;
use serde_json::Value;
use tokio_util::codec::Decoder;
use wpnp_cipher::{
    HandshakePair, KeyBlock, SessionKeys, udp_decode_in_place, udp_encode, udp_token_valid,
};
use wpnp_proto::Payload;
use wpnp_proto::plink::{PBody, PFrame, PFrameCodec};
use wpnp_proto::udp::UdpMessage;

fn vectors() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/primary.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap_or_else(|| panic!("missing {key}"))).unwrap()
}

#[test]
fn datagrams_with_a_zero_prefix() {
    let mut n = 0;
    for v in vectors() {
        let Some(wire) = v.get("datagram_prefix_00000000").and_then(Value::as_str) else {
            continue;
        };
        let wire = hex::decode(wire).unwrap();
        let payload = hex(&v, "payload");
        assert_eq!(udp_encode([0; 4], &payload).unwrap(), wire, "{}", v["name"]);
        let mut buf = wire.clone();
        assert_eq!(
            udp_decode_in_place(&mut buf).unwrap(),
            payload,
            "{}",
            v["name"]
        );
        n += 1;
    }
    assert_eq!(n, 5);
}

#[test]
fn captured_datagrams() {
    let mut n = 0;
    for v in vectors() {
        if v["kind"] != "udp_capture" {
            continue;
        }
        let wire = hex(&v, "datagram");
        let payload = hex(&v, "payload");
        let mut buf = wire.clone();
        let decoded = udp_decode_in_place(&mut buf).unwrap().to_vec();
        assert_eq!(decoded, payload, "{}", v["name"]);
        // The capture's random prefix is not recoverable; any prefix round-trips.
        let mut again = udp_encode([1, 2, 3, 4], &payload).unwrap();
        assert_eq!(
            udp_decode_in_place(&mut again).unwrap(),
            payload,
            "{}",
            v["name"]
        );
        // Every captured datagram is understood.
        let m = UdpMessage::decode(&payload).unwrap();
        assert!(!matches!(m, UdpMessage::Opaque(_)), "{}", v["name"]);
        n += 1;
    }
    assert_eq!(n, 17);
}

#[test]
fn tokens_of_the_vectors_are_valid() {
    let mut n = 0;
    for name in [
        "udp-link-a",
        "udp-link-b",
        "udp-orig-A",
        "udp-orig-B",
        "udp-orig-C",
        "udp-orig-m-0",
        "udp-orig-m-1",
    ] {
        let v = vectors().into_iter().find(|v| v["name"] == name).unwrap();
        let p = hex(&v, "payload");
        // A, B, M-offer and M-challenge carry tokens right after the letters.
        let start = if p[0] == b'M' { 2 } else { 1 };
        let count = if p[0] == b'B' || (p[0] == b'M' && p[1] == b'B') {
            2
        } else {
            1
        };
        let tokens: Vec<[u8; 6]> = (0..count)
            .map(|i| p[start + 6 * i..start + 6 * i + 6].try_into().unwrap())
            .collect();
        for t in tokens {
            assert!(udp_token_valid(&t), "{name}");
            n += 1;
        }
    }
    assert!(n >= 7);
    assert!(!udp_token_valid(&[0; 6]));
}

/// The complete frames at the start of `plain`; a cut-off last frame is left out.
fn frames(plain: &[u8]) -> Vec<PFrame> {
    let mut buf = BytesMut::from(plain);
    let mut out = Vec::new();
    while let Some(f) = PFrameCodec.decode(&mut buf).unwrap() {
        out.push(f);
    }
    out
}

#[test]
fn captured_p_link_sessions() {
    for v in vectors() {
        if v["kind"] != "plink_session" {
            continue;
        }
        let connector = KeyBlock(hex(&v, "connector_block").try_into().unwrap());
        let acceptor = KeyBlock(hex(&v, "acceptor_block").try_into().unwrap());
        assert_eq!(connector.id(), Some(0x50), "{}", v["name"]);
        assert_eq!(acceptor.id(), Some(0x51), "{}", v["name"]);

        let mut acc =
            SessionKeys::for_acceptor(HandshakePair::Primary, &acceptor).expect("stream cipher");
        let mut conn =
            SessionKeys::for_connector(HandshakePair::Primary, &acceptor).expect("stream cipher");
        for (cipher_key, plain_key, decrypt_with_acceptor) in [
            ("c2a_cipher", "c2a_plain_frames", true),
            ("a2c_cipher", "a2c_plain_frames", false),
        ] {
            let mut data = hex(&v, cipher_key);
            if decrypt_with_acceptor {
                acc.recv.decrypt_in_place(&mut data);
            } else {
                conn.recv.decrypt_in_place(&mut data);
            }
            let expected: Vec<Vec<u8>> = v[plain_key]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| hex::decode(f.as_str().unwrap()).unwrap())
                .collect();
            // The captured ciphertext is a prefix of the stream, cut inside a frame.
            let whole: Vec<u8> = expected.concat();
            assert!(data.starts_with(&whole), "{} {plain_key}", v["name"]);
            let got = frames(&data);
            assert!(got.len() >= expected.len(), "{} {plain_key}", v["name"]);
            for (f, raw) in got.iter().zip(&expected) {
                assert_eq!(&f.to_bytes().unwrap(), raw, "{}", v["name"]);
                // Typed bodies are understood.
                assert!(f.body().is_ok());
            }
            // The captured frames of the session are the on-demand `N` frames of a mesh.
            for f in &got {
                assert!(matches!(f.body().unwrap(), PBody::Heartbeat));
            }
        }
    }
}
