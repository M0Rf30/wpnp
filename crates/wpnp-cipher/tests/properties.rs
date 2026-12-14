//! Round-trip and property tests of the obfuscation primitives (no spec vectors involved).

use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};
use wpnp_cipher::{
    ChainDecoder, ChainEncoder, Error, HandshakePair, KeyBlock, MAX_UDP_SEND_PAYLOAD, SessionKeys,
    StreamCipher, udp_decode_in_place, udp_encode, udp_encode_in_place, udp_token_generate,
    udp_token_valid,
};

const PAIRS: [HandshakePair; 3] = [
    HandshakePair::Secondary,
    HandshakePair::Chat,
    HandshakePair::Primary,
];

/// Every 16-bit ID survives generation and extraction, for a few random fills.
#[test]
fn every_block_id_round_trips() {
    for fill in [
        [0u8; 16],
        [0xff; 16],
        [0x5a; 16],
        core::array::from_fn(|i| i as u8),
    ] {
        for id in 0..=u16::MAX {
            let block = KeyBlock::generate(id, fill);
            assert_eq!(block.id(), Some(id), "id {id:#06x}");
            assert!(block.announces(id));
            assert!(!block.announces(id.wrapping_add(1)));
        }
    }
}

/// Every payload length from 1 to 600 (it crosses the `n as u8` wrap at 256 and 512) round trips.
#[test]
fn udp_round_trips_for_every_length() {
    for len in 1..=600usize {
        let payload: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
        let mut datagram = udp_encode([1, 2, 3, 4], &payload).unwrap();
        assert_eq!(datagram.len(), len + 4);
        assert_eq!(
            udp_decode_in_place(&mut datagram).unwrap(),
            payload,
            "len {len}"
        );
    }
}

/// The largest payload the original client sends still round trips.
#[test]
fn udp_round_trips_at_the_send_limit() {
    let payload: Vec<u8> = (0..MAX_UDP_SEND_PAYLOAD).map(|i| (i * 31) as u8).collect();
    let mut datagram = udp_encode([0xaa; 4], &payload).unwrap();
    assert_eq!(udp_decode_in_place(&mut datagram).unwrap(), payload);
}

#[test]
fn udp_rejects_datagrams_without_a_payload() {
    for n in 0..=4usize {
        let mut buf = vec![0u8; n];
        assert_eq!(
            udp_encode_in_place(&mut buf),
            Err(Error::DatagramTooShort(n))
        );
        assert_eq!(
            udp_decode_in_place(&mut buf),
            Err(Error::DatagramTooShort(n))
        );
    }
    assert_eq!(
        udp_encode([0; 4], &[]),
        Err(Error::DatagramTooShort(4)),
        "empty payload"
    );
}

/// A token is valid for every free byte and a spread of random fills.
#[test]
fn generated_tokens_validate() {
    for f in 0..=u8::MAX {
        for r in 0..=u8::MAX {
            let random = [r, r.wrapping_mul(3), r.rotate_left(3), !r];
            let token = udp_token_generate(f, random);
            assert!(udp_token_valid(&token), "f {f} random {random:?}");
        }
    }
}

proptest! {
    #![proptest_config(Config {
        rng_seed: RngSeed::Fixed(0x57_50_4e_50),
        failure_persistence: None,
        ..Config::default()
    })]

    #[test]
    fn block_round_trips(id: u16, random: [u8; 16]) {
        let block = KeyBlock::generate(id, random);
        prop_assert_eq!(block.id(), Some(id));
    }

    #[test]
    fn mangle_is_an_involution(bytes: [u8; 16]) {
        let b = KeyBlock(bytes);
        prop_assert_eq!(b.mangle().mangle(), b);
        prop_assert_eq!(b.mangle().0[15], bytes[15]);
    }

    #[test]
    fn extraction_never_panics(bytes: [u8; 16]) {
        let _ = KeyBlock(bytes).id();
    }

    /// Both ends of every pair stay in step over arbitrarily chunked data.
    #[test]
    fn stream_round_trips(
        id: u16,
        random: [u8; 16],
        data in proptest::collection::vec(any::<u8>(), 0..2048),
        chunk in 1usize..97,
    ) {
        let block = KeyBlock::generate(id, random);
        for pair in PAIRS {
            let mut conn = SessionKeys::for_connector(pair, &block).unwrap();
            let mut acc = SessionKeys::for_acceptor(pair, &block).unwrap();

            let mut wire = data.clone();
            for part in wire.chunks_mut(chunk) {
                conn.send.encrypt_in_place(part);
            }
            for part in wire.chunks_mut(chunk + 1) {
                acc.recv.decrypt_in_place(part);
            }
            prop_assert_eq!(&wire, &data);
            prop_assert_eq!(conn.send.state(), acc.recv.state());

            let mut back = data.clone();
            acc.send.encrypt_in_place(&mut back);
            conn.recv.decrypt_in_place(&mut back);
            prop_assert_eq!(&back, &data);
        }
    }

    #[test]
    fn stream_decrypt_then_encrypt_is_identity(state: [u8; 4], data in proptest::collection::vec(any::<u8>(), 0..512)) {
        // Any ciphertext decrypts to something that encrypts back to it.
        let mut buf = data.clone();
        StreamCipher::new(state).decrypt_in_place(&mut buf);
        StreamCipher::new(state).encrypt_in_place(&mut buf);
        prop_assert_eq!(buf, data);
    }

    #[test]
    fn chain_round_trips(iv: [u8; 12], records in proptest::collection::vec(any::<[u8; 12]>(), 0..64)) {
        let mut enc = ChainEncoder::new(iv);
        let mut dec = ChainDecoder::new(iv);
        for record in &records {
            let wire = enc.encode_record(record);
            prop_assert_eq!(&dec.decode_record(&wire), record);
        }
    }

    #[test]
    fn udp_round_trips(prefix: [u8; 4], payload in proptest::collection::vec(any::<u8>(), 1..1500)) {
        let mut datagram = udp_encode(prefix, &payload).unwrap();
        prop_assert_eq!(datagram.len(), payload.len() + 4);
        prop_assert_eq!(udp_decode_in_place(&mut datagram).unwrap(), &payload[..]);
    }

    #[test]
    fn udp_decode_never_panics(mut data in proptest::collection::vec(any::<u8>(), 0..2100)) {
        let n = data.len();
        match udp_decode_in_place(&mut data) {
            Ok(payload) => prop_assert_eq!(payload.len(), n - 4),
            Err(e) => prop_assert_eq!(e, Error::DatagramTooShort(n)),
        }
    }

    #[test]
    fn tokens_validate(f: u8, random: [u8; 4]) {
        prop_assert!(udp_token_valid(&udp_token_generate(f, random)));
    }

    #[test]
    fn token_validation_never_panics(token: [u8; 6]) {
        let _ = udp_token_valid(&token);
    }
}
