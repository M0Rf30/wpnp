//! The vectors of `docs/spec/vectors/transfer.json` (05-transfer §6).

use std::io::Cursor;

use wpnp_transfer::hash::{block_step, hash_file, hash_reader, sampled_blocks};

mod common;

fn vectors() -> Vec<serde_json::Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/spec/vectors/transfer.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn h16(v: &serde_json::Value, key: &str) -> [u8; 16] {
    hex::decode(v[key].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn block_step_vectors() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v["kind"] == "block_step") {
        let mut state = h16(v, "state_in");
        let data = hex::decode(v["data"].as_str().unwrap()).unwrap();
        block_step(&mut state, &data);
        assert_eq!(state, h16(v, "state_out"), "{}", v["name"]);
        n += 1;
    }
    assert_eq!(n, 10);
}

fn generate(size: usize) -> Vec<u8> {
    (0..size)
        .map(|i| ((i * 131 + (i >> 8)) & 0xFF) as u8)
        .collect()
}

#[test]
fn file_hash_vectors() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v["kind"] == "file_hash") {
        let size: u64 = v["size"]
            .as_str()
            .map_or_else(|| v["size"].as_u64().unwrap(), |s| s.parse().unwrap());
        let data = generate(size as usize);
        let digest = hash_reader(&mut Cursor::new(&data), size).unwrap();
        assert_eq!(digest, h16(v, "hash16"), "{}", v["name"]);

        // The 20-byte field of the index: digest, then the size as u32 little-endian.
        let mut field = digest.to_vec();
        field.extend_from_slice(&(size as u32).to_le_bytes());
        assert_eq!(
            hex::encode(field),
            v["index_hash20"].as_str().unwrap(),
            "{}",
            v["name"]
        );

        let blocks: Vec<u64> = serde_json::from_value(v["hashed_blocks"].clone()).unwrap();
        assert_eq!(
            sampled_blocks(size).collect::<Vec<_>>(),
            blocks,
            "{}",
            v["name"]
        );
        n += 1;
    }
    assert_eq!(n, 10);
}

#[test]
fn hash_file_reads_the_same_bytes_as_the_reader() {
    let dir = common::TempDir::new("hashfile");
    let data = generate(656_360);
    let p = dir.join("f.bin");
    std::fs::write(&p, &data).unwrap();
    let h = hash_file(&p, data.len() as u64).unwrap();
    assert_eq!(h.size, 656_360);
    assert_eq!(
        h.digest,
        hash_reader(&mut Cursor::new(&data), 656_360).unwrap()
    );
}

#[test]
fn hash_of_a_file_that_shrank_is_an_error_not_a_wrong_hash() {
    let dir = common::TempDir::new("shrunk");
    let p = dir.join("f.bin");
    std::fs::write(&p, generate(1000)).unwrap();
    assert!(hash_file(&p, 5000).is_err());
}
