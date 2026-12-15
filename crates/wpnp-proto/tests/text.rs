//! Text conversion of `RawString` and the Windows-1252 helpers.

use wpnp_proto::Error;
use wpnp_proto::types::{RawString, decode_cp1252, encode_cp1252, encode_cp1252_lossy};

#[test]
fn from_text_encodes_windows_1252_and_marks_what_does_not_fit() {
    let s = RawString::from_text("café – ü € 日本 😀").unwrap();
    // 0xE9 é, 0x96 en dash, 0xFC ü, 0x80 euro; one `?` per unmappable character.
    assert_eq!(s.as_bytes(), b"caf\xE9 \x96 \xFC \x80 ?? ?");
    assert_eq!(s.to_string_lossy(), "café – ü € ?? ?");
    assert_eq!(RawString::from_text("").unwrap(), RawString::EMPTY);
    assert!(matches!(
        RawString::from_text("a\0b"),
        Err(Error::InteriorNul)
    ));
}

#[test]
fn every_byte_the_code_page_defines_round_trips() {
    for b in 0..=255u8 {
        let bytes = [b];
        let text = decode_cp1252(&bytes);
        let unmapped = matches!(b, 0x81 | 0x8D | 0x8F | 0x90 | 0x9D);
        assert_eq!(text == "\u{FFFD}", unmapped, "byte {b:#x}");
        if !unmapped {
            assert_eq!(
                encode_cp1252(&text).as_deref(),
                Some(&[b][..]),
                "byte {b:#x}"
            );
            assert_eq!(encode_cp1252_lossy(&text), [b]);
        }
    }
}

#[test]
fn the_strict_encoder_refuses_what_the_lossy_one_replaces() {
    assert_eq!(encode_cp1252("日本"), None);
    assert_eq!(encode_cp1252_lossy("日本"), b"??");
    assert_eq!(encode_cp1252_lossy("\u{FFFD}"), b"?");
}
