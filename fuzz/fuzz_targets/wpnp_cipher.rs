//! The obfuscation primitives: the UDP cipher on arbitrary datagrams, the stream cipher and the
//! cache chain cipher as inverse pairs.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wpnp_cipher::{
    ChainDecoder, ChainEncoder, StreamCipher, udp_decode_in_place, udp_encode,
    udp_token_valid,
};

fuzz_target!(|data: &[u8]| {
    // Arbitrary bytes as a datagram: never a panic.
    let mut datagram = data.to_vec();
    let _ = udp_decode_in_place(&mut datagram);

    if let Some((head, payload)) = data.split_first_chunk::<4>() {
        if !payload.is_empty() {
            let mut wire = udp_encode(*head, payload).unwrap();
            assert_eq!(udp_decode_in_place(&mut wire).unwrap(), payload);
        }
    }
    if let Some((token, _)) = data.split_first_chunk::<6>() {
        let _ = udp_token_valid(token);
    }
    if let Some((state, payload)) = data.split_first_chunk::<4>() {
        let mut buf = payload.to_vec();
        StreamCipher::new(*state).encrypt_in_place(&mut buf);
        StreamCipher::new(*state).decrypt_in_place(&mut buf);
        assert_eq!(buf, payload);
    }
    if let Some((iv, records)) = data.split_first_chunk::<12>() {
        let (mut enc, mut dec) = (ChainEncoder::new(*iv), ChainDecoder::new(*iv));
        for rec in records.chunks_exact(12) {
            let rec: [u8; 12] = rec.try_into().unwrap();
            assert_eq!(dec.decode_record(&enc.encode_record(&rec)), rec);
        }
    }
});
