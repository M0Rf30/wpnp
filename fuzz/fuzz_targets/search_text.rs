//! Search text handling (03-secondary §8): keyword parsing and matching, hash queries, media codes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wpnp_proto::search::{Keywords, MediaCode, lower_case, parse_hash_query};

fuzz_target!(|data: &[u8]| {
    let Some((&code, rest)) = data.split_first() else {
        return;
    };
    let (keywords, path) = rest.split_at(rest.len() / 2);
    let kw = Keywords::parse(keywords);
    let _ = kw.is_searchable();
    let hit = kw.matches(path);
    assert_eq!(hit, kw.matches(&lower_case(path)) || hit);
    let _ = parse_hash_query(rest);
    let media = MediaCode::from_u8(code);
    assert_eq!(media.to_u8(), code);
    let _ = media.matches(path, u16::from(code) * 3);
});
