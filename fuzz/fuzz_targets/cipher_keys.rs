//! Key blocks, the handshake pairs and the session keys derived from them (01-crypto §3, §4),
//! and the UDP token generator against its validator (§9).
#![no_main]

use libfuzzer_sys::fuzz_target;
use wpnp_cipher::{
    HandshakePair, KeyBlock, SessionKeys, StreamCipher, udp_token_generate, udp_token_valid,
};

fuzz_target!(|data: &[u8]| {
    let Some((id, rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let id = u16::from_le_bytes(*id);
    let Some((random, rest)) = rest.split_first_chunk::<16>() else {
        return;
    };

    // A generated block announces exactly its ID and the mangle patch is an involution.
    let block = KeyBlock::generate(id, *random);
    assert_eq!(block.id(), Some(id));
    assert!(block.announces(id));
    assert_eq!(block.mangle().mangle(), block);

    // An arbitrary block never panics, and the mangle patch is an involution on it too.
    let raw = KeyBlock::from(*random);
    let _ = raw.id();
    assert_eq!(raw.mangle().mangle(), raw);

    for pair in [
        HandshakePair::Secondary,
        HandshakePair::Chat,
        HandshakePair::Primary,
        HandshakePair::Cache,
    ] {
        if pair != HandshakePair::Cache {
            assert_eq!(
                HandshakePair::from_connector_id(pair.connector_id()),
                Some(pair)
            );
        }
        assert_eq!(
            HandshakePair::from_acceptor_id(pair.acceptor_id()),
            Some(pair)
        );

        // Both ends derive mirrored keys: what one sends the other decrypts.
        let connector = SessionKeys::for_connector(pair, &block);
        let acceptor = SessionKeys::for_acceptor(pair, &block);
        assert_eq!(connector.is_some(), pair.has_stream_cipher());
        assert_eq!(acceptor.is_some(), pair.has_stream_cipher());
        if let (Some(mut c), Some(mut a)) = (connector, acceptor) {
            let mut buf = rest.to_vec();
            c.send.encrypt_in_place(&mut buf);
            a.recv.decrypt_in_place(&mut buf);
            assert_eq!(buf, rest);
            a.send.encrypt_in_place(&mut buf);
            c.recv.decrypt_in_place(&mut buf);
            assert_eq!(buf, rest);
        }
    }
    let _ = HandshakePair::from_connector_id(id);
    let _ = HandshakePair::from_acceptor_id(id);

    // The stream cipher is a state machine: encrypting in two pieces equals one pass.
    let state: [u8; 4] = random[..4].try_into().unwrap();
    let mut whole = rest.to_vec();
    StreamCipher::new(state).encrypt_in_place(&mut whole);
    let mut split = rest.to_vec();
    let mut cipher = StreamCipher::new(state);
    let (a, b) = split.split_at_mut(rest.len() / 2);
    cipher.encrypt_in_place(a);
    cipher.encrypt_in_place(b);
    assert_eq!(whole, split);

    // Every generated token is valid.
    if let Some((&free, rnd)) = rest.split_first() {
        if let Some(rnd) = rnd.first_chunk::<4>() {
            assert!(udp_token_valid(&udp_token_generate(free, *rnd)));
        }
    }
});
