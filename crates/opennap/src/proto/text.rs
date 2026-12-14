//! 8-bit text: protocol strings are bytes, never required to be UTF-8 (07 §1).

use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;

use bytes::Bytes;

/// Display helper for the nick and text of `403` public and `824` emote lines: removes the bytes
/// `00`–`1F` as the original client does (07 §7.1). Servers pass the text through untouched.
#[must_use]
pub fn strip_controls(text: &[u8]) -> Cow<'_, [u8]> {
    if text.iter().any(|&b| b < 0x20) {
        Cow::Owned(text.iter().copied().filter(|&b| b >= 0x20).collect())
    } else {
        Cow::Borrowed(text)
    }
}

/// Windows-1252 code points of bytes 0x80..=0x9F (`None` where the code page has no mapping).
const CP1252_HIGH: [Option<char>; 32] = [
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
fn encode_cp1252(s: &str) -> Option<Vec<u8>> {
    s.chars()
        .map(|c| match u32::from(c) {
            v @ (0..=0x7F | 0xA0..=0xFF) => Some(v as u8),
            _ => CP1252_HIGH
                .iter()
                .position(|&h| h == Some(c))
                .map(|i| 0x80 + i as u8),
        })
        .collect()
}

/// Decode Windows-1252 for display (unmapped bytes become U+FFFD).
fn decode_cp1252(b: &[u8]) -> String {
    b.iter()
        .map(|&c| match c {
            0x80..=0x9F => CP1252_HIGH[usize::from(c - 0x80)].unwrap_or('\u{FFFD}'),
            _ => char::from(c),
        })
        .collect()
}

/// A protocol string: arbitrary bytes, cheap to clone.
///
/// Converting from `&str` encodes as Windows-1252 when every character fits (the code page
/// WinMX-side tools use) and as UTF-8 otherwise. Displaying decodes UTF-8 when the bytes are valid
/// UTF-8 and Windows-1252 otherwise, so neither direction can fail or panic.
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Text(Bytes);

impl Text {
    /// Wrap bytes.
    #[must_use]
    pub fn new(b: impl Into<Bytes>) -> Self {
        Self(b.into())
    }

    /// Copy a slice.
    #[must_use]
    pub fn copy(b: &[u8]) -> Self {
        Self(Bytes::copy_from_slice(b))
    }

    /// The bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The underlying buffer.
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        self.0
    }

    /// Text for display: never fails.
    #[must_use]
    pub fn to_string_lossy(&self) -> Cow<'_, str> {
        match std::str::from_utf8(&self.0) {
            Ok(s) => Cow::Borrowed(s),
            Err(_) => Cow::Owned(decode_cp1252(&self.0)),
        }
    }

    /// ASCII case-insensitive comparison with a byte string (nicks and channel names).
    #[must_use]
    pub fn eq_nocase(&self, other: &[u8]) -> bool {
        self.0.eq_ignore_ascii_case(other)
    }

    /// ASCII-lowercased copy, the key form of nicks and channel names.
    #[must_use]
    pub fn to_lowercase(&self) -> Text {
        Text(Bytes::from(self.0.to_ascii_lowercase()))
    }
}

impl Deref for Text {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Text {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_string_lossy())
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.to_string_lossy())
    }
}

impl From<&str> for Text {
    fn from(s: &str) -> Self {
        match encode_cp1252(s) {
            Some(b) => Self(Bytes::from(b)),
            None => Self(Bytes::copy_from_slice(s.as_bytes())),
        }
    }
}

impl From<String> for Text {
    fn from(s: String) -> Self {
        Self::from(s.as_str())
    }
}

impl From<&[u8]> for Text {
    fn from(b: &[u8]) -> Self {
        Self::copy(b)
    }
}

impl From<Vec<u8>> for Text {
    fn from(b: Vec<u8>) -> Self {
        Self(Bytes::from(b))
    }
}

impl From<Bytes> for Text {
    fn from(b: Bytes) -> Self {
        Self(b)
    }
}

impl<const N: usize> From<&[u8; N]> for Text {
    fn from(b: &[u8; N]) -> Self {
        Self::copy(b)
    }
}
