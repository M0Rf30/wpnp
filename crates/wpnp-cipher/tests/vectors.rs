//! Data-driven tests over `docs/spec/vectors/{crypto,peer-cache}.json`.
//! Every `kind` in those files must be handled; an unknown kind fails the test.

use serde_json::Value;
use wpnp_cipher::{
    CACHE_ANSWER_ID, ChainDecoder, ChainEncoder, HandshakePair, KeyBlock, SessionKeys,
    StreamCipher, udp_decode_in_place, udp_encode, udp_token_generate, udp_token_valid,
};

fn load(file: &str) -> Vec<Value> {
    let path = format!("{}/tests/data/{file}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    match serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}")) {
        Value::Array(cases) => cases,
        other => panic!("{path}: expected an array, got {other}"),
    }
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex string {s:?}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|e| panic!("{s:?}: {e}")))
        .collect()
}

fn arr<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("expected {N} bytes, got {}", bytes.len()))
}

struct Case<'a>(&'a Value);

impl Case<'_> {
    fn name(&self) -> &str {
        self.str("name")
    }
    fn str(&self, key: &str) -> &str {
        self.0[key]
            .as_str()
            .unwrap_or_else(|| panic!("{}: missing string {key}", self.0["name"]))
    }
    fn bytes(&self, key: &str) -> Vec<u8> {
        hex(self.str(key))
    }
    fn fixed<const N: usize>(&self, key: &str) -> [u8; N] {
        arr(&self.bytes(key))
    }
    fn u64(&self, key: &str) -> u64 {
        self.0[key]
            .as_u64()
            .unwrap_or_else(|| panic!("{}: missing integer {key}", self.name()))
    }
    fn id(&self, key: &str) -> u16 {
        u16::try_from(self.u64(key)).expect("id fits u16")
    }
    fn bool(&self, key: &str) -> bool {
        self.0[key]
            .as_bool()
            .unwrap_or_else(|| panic!("{}: missing bool {key}", self.name()))
    }
    fn state(&self, key: &str) -> [u8; 4] {
        let v = self.0[key].as_array().expect("state array");
        arr(&v
            .iter()
            .map(|x| u8::try_from(x.as_u64().expect("state byte")).expect("state byte"))
            .collect::<Vec<_>>())
    }
}

fn pair_of(case: &Case) -> HandshakePair {
    let id = case.id("connector_id");
    HandshakePair::from_connector_id(id)
        .unwrap_or_else(|| panic!("{}: unknown connector id {id:#x}", case.name()))
}

/// Runs `data` through `cipher` in chunks of `chunk` bytes (the stream is continuous).
fn encrypt_chunked(cipher: &mut StreamCipher, data: &[u8], chunk: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    for part in out.chunks_mut(chunk) {
        cipher.encrypt_in_place(part);
    }
    out
}

fn decrypt_chunked(cipher: &mut StreamCipher, data: &[u8], chunk: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    for part in out.chunks_mut(chunk) {
        cipher.decrypt_in_place(part);
    }
    out
}

fn block_generation(c: &Case) {
    let id = c.id("ident");
    let block = KeyBlock::generate(id, c.fixed("random_bytes"));
    assert_eq!(block.0.as_slice(), c.bytes("block"), "{}", c.name());
    if c.bool("extracted_ok") {
        assert_eq!(block.id(), Some(id), "{}", c.name());
        assert_eq!(u64::from(id), c.u64("extracted_id"), "{}", c.name());
    } else {
        assert_eq!(block.id(), None, "{}", c.name());
    }
}

fn block_extraction(c: &Case) {
    let block = KeyBlock(c.fixed("block"));
    let expect = c.id("expect_id");
    assert_eq!(block.announces(expect), c.bool("accepted"), "{}", c.name());
    assert_eq!(
        block.announces(expect + 1),
        c.bool("accepted_for_id_plus_1"),
        "{}",
        c.name()
    );
}

fn block_mangle(c: &Case) {
    let input = KeyBlock(c.fixed("input"));
    let output = KeyBlock(c.fixed("output"));
    assert_eq!(input.mangle(), output, "{}", c.name());
    assert_eq!(output.mangle(), input, "{}: involution", c.name());
}

fn key_derivation(c: &Case) {
    let pair = pair_of(c);
    assert_eq!(u64::from(pair.acceptor_id()), c.u64("acceptor_id"));
    let block = KeyBlock(c.fixed("acceptor_block"));
    let recv = c.state("connector_recv_state");
    let send = c.state("connector_send_state");

    let conn = SessionKeys::for_connector(pair, &block).unwrap();
    assert_eq!(conn.recv.state(), recv, "{}: connector recv", c.name());
    assert_eq!(conn.send.state(), send, "{}: connector send", c.name());

    let acc = SessionKeys::for_acceptor(pair, &block).unwrap();
    assert_eq!(acc.recv.state(), send, "{}: acceptor recv", c.name());
    assert_eq!(acc.send.state(), recv, "{}: acceptor send", c.name());
}

fn session_stream(c: &Case) {
    let pair = pair_of(c);
    let block = KeyBlock(c.fixed("acceptor_block"));
    let c2a_plain = c.bytes("connector_to_acceptor_plain");
    let c2a_cipher = c.bytes("connector_to_acceptor_cipher");
    let a2c_plain = c.bytes("acceptor_to_connector_plain");
    let a2c_cipher = c.bytes("acceptor_to_connector_cipher");

    // Whole-buffer and odd-sized chunks must agree: the cipher is one continuous stream.
    for chunk in [usize::MAX, 1, 5] {
        let mut conn = SessionKeys::for_connector(pair, &block).unwrap();
        let mut acc = SessionKeys::for_acceptor(pair, &block).unwrap();
        let n = c.name();
        assert_eq!(
            encrypt_chunked(&mut conn.send, &c2a_plain, chunk),
            c2a_cipher,
            "{n} c→a enc"
        );
        assert_eq!(
            decrypt_chunked(&mut acc.recv, &c2a_cipher, chunk),
            c2a_plain,
            "{n} c→a dec"
        );
        assert_eq!(
            encrypt_chunked(&mut acc.send, &a2c_plain, chunk),
            a2c_cipher,
            "{n} a→c enc"
        );
        assert_eq!(
            decrypt_chunked(&mut conn.recv, &a2c_cipher, chunk),
            a2c_plain,
            "{n} a→c dec"
        );
        assert_eq!(conn.send, acc.recv, "{n}: states stay in step");
        assert_eq!(conn.recv, acc.send, "{n}: states stay in step");
    }
}

fn stream_cipher(c: &Case) {
    let plain = c.bytes("plaintext");
    let cipher = c.bytes("ciphertext");
    let after = c.state("state_after");

    let mut enc = StreamCipher::new(c.state("state"));
    let mut buf = plain.clone();
    enc.encrypt_in_place(&mut buf);
    assert_eq!(buf, cipher, "{} encrypt", c.name());
    assert_eq!(enc.state(), after, "{} state after encrypt", c.name());

    let mut dec = StreamCipher::new(c.state("state"));
    let mut buf = cipher;
    dec.decrypt_in_place(&mut buf);
    assert_eq!(buf, plain, "{} decrypt", c.name());
    assert_eq!(dec.state(), after, "{} state after decrypt", c.name());
}

fn udp_cipher(c: &Case) {
    let payload = c.bytes("payload");
    let datagram = c.bytes("datagram");
    let encoded = udp_encode(c.fixed("prefix"), &payload).expect("non-empty payload");
    assert_eq!(encoded, datagram, "{} encode", c.name());

    let mut buf = datagram;
    let decoded = udp_decode_in_place(&mut buf).expect("long enough");
    assert_eq!(decoded, payload, "{} decode", c.name());
}

fn udp_token(c: &Case) {
    let token: [u8; 6] = c.fixed("token");
    assert_eq!(udp_token_valid(&token), c.bool("valid"), "{}", c.name());
    if c.0["random_bytes"].is_string() {
        let generated = udp_token_generate(
            u8::try_from(c.u64("b1")).expect("b1"),
            c.fixed("random_bytes"),
        );
        assert_eq!(generated, token, "{} generate", c.name());
        assert!(udp_token_valid(&generated), "{}", c.name());
    } else {
        assert!(c.0["random_bytes"].is_null(), "{}", c.name());
    }
}

fn records(c: &Case, key: &str) -> Vec<[u8; 12]> {
    c.0[key]
        .as_array()
        .unwrap_or_else(|| panic!("{}: missing {key}", c.name()))
        .iter()
        .map(|v| arr(&hex(v.as_str().expect("record string"))))
        .collect()
}

fn decode_all(iv: [u8; 12], encoded: &[u8]) -> Vec<[u8; 12]> {
    let (chunks, rest) = encoded.as_chunks::<12>();
    assert!(rest.is_empty(), "trailing partial record");
    let mut dec = ChainDecoder::new(iv);
    chunks.iter().map(|r| dec.decode_record(r)).collect()
}

fn encode_all(iv: [u8; 12], records: &[[u8; 12]]) -> Vec<u8> {
    let mut enc = ChainEncoder::new(iv);
    let mut out = iv.to_vec();
    for r in records {
        out.extend_from_slice(&enc.encode_record(r));
    }
    out
}

fn chain_encode(c: &Case) {
    let iv: [u8; 12] = c.fixed("iv");
    let recs = records(c, "records");
    let encoded = c.bytes("encoded");
    assert_eq!(encode_all(iv, &recs), encoded, "{} encode", c.name());
    assert_eq!(decode_all(iv, &encoded[12..]), recs, "{} decode", c.name());
}

fn live_session(c: &Case) {
    let raw = c.bytes("raw_session");
    // digit (1) ‖ cache block (16) ‖ IV (12) ‖ encoded records
    assert_eq!(raw[..1], c.bytes("greeting_digit")[..], "{}", c.name());
    let block = KeyBlock(arr(&raw[1..17]));
    assert_eq!(block.0.as_slice(), c.bytes("block"), "{}", c.name());
    assert_eq!(block.id(), Some(c.id("block_id")), "{}", c.name());
    assert_eq!(block.id(), Some(CACHE_ANSWER_ID), "{}", c.name());
    let iv: [u8; 12] = arr(&raw[17..29]);
    assert_eq!(iv.as_slice(), c.bytes("iv"), "{}", c.name());

    let expected = records(c, "decoded_records");
    assert_eq!(decode_all(iv, &raw[29..]), expected, "{} decode", c.name());
    assert_eq!(
        encode_all(iv, &expected),
        raw[17..],
        "{} re-encode",
        c.name()
    );
}

/// Returns the number of cases per handled kind, panicking on an unknown kind.
fn run(file: &str, handle: fn(&str, &Case) -> bool) -> usize {
    let cases = load(file);
    assert!(!cases.is_empty(), "{file} is empty");
    for v in &cases {
        let kind = v["kind"].as_str().expect("case has a kind");
        assert!(
            handle(kind, &Case(v)),
            "{file}: unhandled vector kind {kind:?}"
        );
    }
    cases.len()
}

#[test]
fn crypto_vectors() {
    let n = run("crypto.json", |kind, c| {
        match kind {
            "block_generation" => block_generation(c),
            "block_extraction" => block_extraction(c),
            "block_mangle" => block_mangle(c),
            "key_derivation" => key_derivation(c),
            "session_stream" => session_stream(c),
            "stream_cipher" => stream_cipher(c),
            "udp_cipher" => udp_cipher(c),
            "udp_token" => udp_token(c),
            _ => return false,
        }
        true
    });
    assert!(n >= 8);
}

#[test]
fn peer_cache_vectors() {
    let n = run("peer-cache.json", |kind, c| {
        match kind {
            "chain_encode" => chain_encode(c),
            "live_session" => live_session(c),
            // Plain-text blocklist service: no cipher involved, nothing for this crate to do.
            "blocklist" => {}
            _ => return false,
        }
        true
    });
    assert!(n >= 3);
}

#[test]
fn handshake_pairs_round_trip() {
    for pair in [
        HandshakePair::Secondary,
        HandshakePair::Chat,
        HandshakePair::Primary,
    ] {
        assert_eq!(
            HandshakePair::from_connector_id(pair.connector_id()),
            Some(pair)
        );
    }
    assert_eq!(HandshakePair::from_connector_id(CACHE_ANSWER_ID), None);
}

#[test]
fn acceptor_ids_classify_the_answer() {
    for pair in [
        HandshakePair::Secondary,
        HandshakePair::Chat,
        HandshakePair::Primary,
        HandshakePair::Cache,
    ] {
        assert_eq!(
            HandshakePair::from_acceptor_id(pair.acceptor_id()),
            Some(pair)
        );
    }
    assert_eq!(
        HandshakePair::from_acceptor_id(CACHE_ANSWER_ID),
        Some(HandshakePair::Cache)
    );
    assert_eq!(HandshakePair::from_acceptor_id(0x52), None);
    assert_eq!(HandshakePair::Cache.connector_id(), 0x52);
    assert!(!HandshakePair::Cache.has_stream_cipher());
    // A cache answer carries no stream cipher.
    let block = KeyBlock::generate(CACHE_ANSWER_ID, [9; 16]);
    assert!(SessionKeys::for_connector(HandshakePair::Cache, &block).is_none());
    assert!(SessionKeys::for_acceptor(HandshakePair::Cache, &block).is_none());
}
