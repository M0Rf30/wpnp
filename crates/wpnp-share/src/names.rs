//! Conversion between local file names and the 8-bit strings of the protocol.
//!
//! The spec does not name a code page (03-secondary §1); the original is a Windows program and
//! sends ANSI text, so shared names are encoded as Windows-1252, as `wpnp_proto::types::RawString`
//! displays them. A name with a character outside that code page cannot be shared faithfully and
//! is skipped.

use std::path::{Path, PathBuf};

/// Windows-1252 code points of bytes 0x80..=0x9F (`None` where the code page has no mapping).
const HIGH: [Option<char>; 32] = [
    Some('\u{20AC}'),
    None,
    Some('\u{201A}'),
    Some('\u{0192}'),
    Some('\u{201E}'),
    Some('\u{2026}'),
    Some('\u{2020}'),
    Some('\u{2021}'),
    Some('\u{02C6}'),
    Some('\u{2030}'),
    Some('\u{0160}'),
    Some('\u{2039}'),
    Some('\u{0152}'),
    None,
    Some('\u{017D}'),
    None,
    None,
    Some('\u{2018}'),
    Some('\u{2019}'),
    Some('\u{201C}'),
    Some('\u{201D}'),
    Some('\u{2022}'),
    Some('\u{2013}'),
    Some('\u{2014}'),
    Some('\u{02DC}'),
    Some('\u{2122}'),
    Some('\u{0161}'),
    Some('\u{203A}'),
    Some('\u{0153}'),
    None,
    Some('\u{017E}'),
    Some('\u{0178}'),
];

/// Encode as Windows-1252; `None` when a character has no byte in that code page.
#[must_use]
pub fn encode_cp1252(s: &str) -> Option<Vec<u8>> {
    s.chars()
        .map(|c| match u32::from(c) {
            v @ (0..=0x7F | 0xA0..=0xFF) => Some(v as u8),
            _ => HIGH
                .iter()
                .position(|&h| h == Some(c))
                .map(|i| 0x80 + i as u8),
        })
        .collect()
}

/// Decode Windows-1252 for display (unmapped bytes become U+FFFD).
#[must_use]
pub fn decode_cp1252(b: &[u8]) -> String {
    b.iter()
        .map(|&c| match c {
            0x80..=0x9F => HIGH[usize::from(c - 0x80)].unwrap_or('\u{FFFD}'),
            _ => char::from(c),
        })
        .collect()
}

/// Lower-case extension of a protocol path (text after the last `.` of the last `\` component).
#[must_use]
pub fn extension(path: &[u8]) -> Vec<u8> {
    let name = path.rsplit(|&b| b == b'\\').next().unwrap_or(path);
    match name.iter().rposition(|&b| b == b'.') {
        Some(dot) => name[dot + 1..].to_ascii_lowercase(),
        None => Vec::new(),
    }
}

/// Longest local file name produced by [`safe_file_name`], in bytes.
const MAX_NAME: usize = 200;

/// A local file name for a remote path, safe to create in any directory.
///
/// The uploader chooses the path, so nothing of it is trusted: only the last `\` or `/` component is
/// kept; control characters and `<>:"|?*` become `_`; leading dots and spaces are removed (no
/// hidden files, no `.` / `..`) as are trailing dots and spaces; device names reserved on Windows
/// (`CON`, `NUL`, `COM1`, …, with or without an extension) get a `_` prefix; the part-file suffix
/// is never left at the end; the result is never empty and at most 200 bytes.
#[must_use]
pub fn safe_file_name(remote: &[u8]) -> String {
    let last = remote
        .rsplit(|&b| b == b'\\' || b == b'/')
        .next()
        .unwrap_or_default();
    let name: String = decode_cp1252(last)
        .chars()
        .map(|c| match c {
            c if c.is_control() || "<>:\"|?*".contains(c) => '_',
            c => c,
        })
        .collect();
    // Cut first, then trim: a cut can land after a dot or a space. Two bytes stay free for the
    // `_` of a reserved name and the `_` after a part suffix.
    let mut cut = name.len().min(MAX_NAME - 2);
    while !name.is_char_boundary(cut) {
        cut -= 1;
    }
    let trimmed = name[..cut].trim_matches(['.', ' ']);
    let mut name = if trimmed.is_empty() {
        "download".to_owned()
    } else {
        trimmed.to_owned()
    };
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.ends_with(|c: char| c.is_ascii_digit() && c != '0'));
    if reserved {
        name.insert(0, '_');
    }
    if name.ends_with(crate::share::PART_SUFFIX) {
        name.push('_');
    }
    name
}

/// Path of the part file of `dest`: `dest` with [`PART_SUFFIX`](crate::share::PART_SUFFIX)
/// appended.
#[must_use]
pub fn part_path(dest: &Path) -> PathBuf {
    let mut s = dest.as_os_str().to_owned();
    s.push(crate::share::PART_SUFFIX);
    PathBuf::from(s)
}
