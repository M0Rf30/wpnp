//! Room text formatting (06-chat §7): the `03 X` colour escape, the palette and the control-byte
//! rules of the frame types.
//!
//! Colour is interpreted only in `0xD2`, `0x78`, `0x12C` and `0xD3` text; `0xC9`/`0xCB` text has the
//! bytes `00`–`1F` removed ([`strip_controls`]). Everything else (`#cN#`, URLs, smileys, mIRC
//! codes) is shown as typed.

use std::borrow::Cow;

/// A colour from the palette of 06-chat §7.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Color {
    /// Scheme slot `01`–`08`: the RGB comes from the user's colour scheme.
    Slot(u8),
    /// Fixed palette entry (`X` in `30`–`4B`); RGB through [`fixed_rgb`].
    Fixed(u8),
    /// Any other index: drawn mid grey `7F7F7F`.
    Unknown(u8),
}

impl Color {
    /// Body text, slot `01`.
    pub const BODY: Color = Color::Slot(1);

    /// Classify the byte `X` of an escape.
    #[must_use]
    pub fn from_index(x: u8) -> Self {
        if (1..=8).contains(&x) {
            Color::Slot(x)
        } else if fixed_rgb(x).is_some() {
            Color::Fixed(x)
        } else {
            Color::Unknown(x)
        }
    }

    /// RGB of a fixed or unknown colour; `None` for a scheme slot.
    #[must_use]
    pub fn rgb(self) -> Option<u32> {
        match self {
            Color::Slot(_) => None,
            Color::Fixed(x) => fixed_rgb(x),
            Color::Unknown(_) => Some(UNKNOWN_RGB),
        }
    }
}

/// Grey used for undefined palette entries.
pub const UNKNOWN_RGB: u32 = 0x7F_7F_7F;

/// A run of text in one colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span<'a> {
    /// The colour in force.
    pub color: Color,
    /// The bytes, escapes removed.
    pub text: &'a [u8],
}

const FIXED: [u32; 28] = [
    0xFF_FF_FF, 0x00_00_00, 0x00_00_FF, 0x00_80_FF, 0x00_FF_FF, 0x00_FF_80, 0x00_FF_00,
    0x80_FF_00, // 0-7
    0xFF_FF_00, 0xFF_80_00, 0xFF_00_00, 0xFF_00_80, 0xFF_00_FF, 0x80_00_FF, 0xC0_C0_C0,
    0x40_40_40, // 8-?
    0x00_00_80, 0x00_40_80, 0x00_80_80, 0x00_80_40, 0x00_80_00, 0x40_80_00, 0x80_80_00,
    0x80_40_00, // @-G
    0x80_00_00, 0x80_00_40, 0x80_00_80, 0x40_00_80, // H-K
];

/// RGB of the fixed entry `X` (`30`–`4B`), identical in every scheme.
#[must_use]
pub fn fixed_rgb(index: u8) -> Option<u32> {
    index
        .checked_sub(0x30)
        .and_then(|i| FIXED.get(usize::from(i)))
        .copied()
}

/// Default RGB of scheme slot `01`–`08` in the dark or light scheme; `None` for a slot outside the
/// range or a light default the spec marks unverified (slots 3, 6, 7).
#[must_use]
pub fn slot_default_rgb(slot: u8, dark: bool) -> Option<u32> {
    let (d, l) = match slot {
        1 => (0xFF_FF_FF, Some(0x00_00_00)),
        2 => (0xFF_FF_00, Some(0xFF_00_00)),
        3 => (0xFF_00_FF, None),
        4 => (0x80_FF_00, Some(0x00_40_00)),
        5 => (0xFF_80_80, Some(0x80_40_00)),
        6 => (0x80_FF_FF, None),
        7 => (0x00_00_FF, None),
        8 => (0xFF_00_00, Some(0x80_00_40)),
        _ => return None,
    };
    if dark { Some(d) } else { l }
}

/// Split one text field into coloured runs (06-chat §7.1). `start` is the colour in force at the
/// start of the field. A trailing lone `03`, and an `03` followed by `00`, are dropped (the `00`
/// stays text). Empty runs are not produced.
#[must_use]
pub fn parse(text: &[u8], start: Color) -> Vec<Span<'_>> {
    let mut spans = Vec::new();
    let mut color = start;
    let mut from = 0;
    let mut i = 0;
    while i < text.len() {
        if text[i] != 3 {
            i += 1;
            continue;
        }
        if from < i {
            spans.push(Span {
                color,
                text: &text[from..i],
            });
        }
        match text.get(i + 1) {
            None | Some(0) => i += 1,
            Some(&x) => {
                color = Color::from_index(x);
                i += 2;
            }
        }
        from = i;
    }
    if from < text.len() {
        spans.push(Span {
            color,
            text: &text[from..],
        });
    }
    spans
}

/// Remove the bytes `00`–`1F` (what the original client does to `0xC9`/`0xCB` text, and to
/// OpenNap 403/824 text). Borrows when there is nothing to remove.
#[must_use]
pub fn strip_controls(text: &[u8]) -> Cow<'_, [u8]> {
    if text.iter().any(|&b| b < 0x20) {
        Cow::Owned(text.iter().copied().filter(|&b| b >= 0x20).collect())
    } else {
        Cow::Borrowed(text)
    }
}

/// The lines of a `0x78` payload: the text up to the first NUL, split at `\n`.
pub fn motd_lines(payload: &[u8]) -> impl Iterator<Item = &[u8]> {
    let end = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    payload[..end].split(|&b| b == b'\n')
}

/// Whether the text of a host frame type carries colour (`true`: `0xD2`, `0x78`, `0x12C`,
/// `0xD3`) or has control bytes removed (`false`: `0xC9`, `0xCB`); `None` for other frames
/// (06-chat §7.3).
#[must_use]
pub fn frame_carries_colour(id: u16) -> Option<bool> {
    match id {
        0xD2 | 0x78 | 0x12C | 0xD3 => Some(true),
        0xC9 | 0xCB => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edges() {
        assert_eq!(
            parse(b"ab\x03", Color::BODY),
            [Span {
                color: Color::BODY,
                text: b"ab"
            }]
        );
        assert_eq!(parse(b"\x03", Color::BODY), vec![]);
        assert_eq!(parse(b"\x03\x02", Color::BODY), vec![]);
        assert_eq!(
            parse(b"a\x03\x00b", Color::Slot(2)),
            [
                Span {
                    color: Color::Slot(2),
                    text: b"a"
                },
                Span {
                    color: Color::Slot(2),
                    text: b"\0b"
                },
            ]
        );
        let s = parse(b"\x03\x09x\x03\x3ay\x03\x01z", Color::BODY);
        assert_eq!(s[0].color, Color::Unknown(9));
        assert_eq!(s[1].color, Color::Fixed(b':'));
        assert_eq!(
            s[2],
            Span {
                color: Color::Slot(1),
                text: b"z"
            }
        );
        let s = parse(b"a\x03\x04b c", Color::Slot(8));
        assert_eq!(s[0].color, Color::Slot(8));
        assert_eq!(
            s[1],
            Span {
                color: Color::Slot(4),
                text: b"b c"
            }
        );
    }

    #[test]
    fn palette_and_motd() {
        assert_eq!(fixed_rgb(b'K'), Some(0x40_00_80));
        assert_eq!(fixed_rgb(b'L'), None);
        assert_eq!(fixed_rgb(0x2F), None);
        assert_eq!(slot_default_rgb(6, false), None);
        assert_eq!(slot_default_rgb(9, true), None);
        assert_eq!(Color::Unknown(9).rgb(), Some(0x7F_7F_7F));
        assert_eq!(
            motd_lines(b"a\nb\0zz").collect::<Vec<_>>(),
            [&b"a"[..], b"b"]
        );
        assert_eq!(strip_controls(b"a\x03b"), &b"ab"[..]);
        assert!(matches!(strip_controls(b"ab"), Cow::Borrowed(_)));
    }
}
