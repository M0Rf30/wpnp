//! Search model shared by the message families: filters, media codes and keyword rules
//! (03-secondary §8).

use bytes::{BufMut, BytesMut};

use crate::error::Result;
use crate::types::{LineType, Unassigned};
use crate::wire::Reader;

/// Bitrate ladder in kbit/s used by the bitrate media codes (03-secondary §8.3).
pub const BITRATE_LADDER: [u16; 14] = [
    32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
];

/// Which file formats a bitrate media code selects.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BitrateFormat {
    /// `mp3` only (codes 13–54).
    Mp3,
    /// `mp3` or `ogg` (codes 60–101).
    Mp3OrOgg,
    /// `ogg` only (codes 102–143).
    Ogg,
}

/// Bitrate comparison of a bitrate media code.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BitrateCmp {
    /// Bitrate at least the ladder value.
    AtLeast,
    /// Bitrate equal to the ladder value.
    Equal,
    /// Bitrate at most the ladder value.
    AtMost,
}

/// A bitrate-constrained media selection: format, comparison and ladder index
/// (03-secondary §8.3, **UNVERIFIED** in detail).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct BitrateFilter {
    /// Formats selected.
    pub format: BitrateFormat,
    /// Comparison.
    pub cmp: BitrateCmp,
    /// Index into [`BITRATE_LADDER`] (0–13), so out of range values cannot exist.
    index: u8,
}

impl BitrateFilter {
    /// Build from a bitrate in kbit/s; `None` unless it is on the ladder.
    #[must_use]
    pub fn new(format: BitrateFormat, cmp: BitrateCmp, kbps: u16) -> Option<Self> {
        let index = BITRATE_LADDER.iter().position(|&l| l == kbps)? as u8;
        Some(Self { format, cmp, index })
    }

    /// Index into [`BITRATE_LADDER`] (0–13).
    #[must_use]
    pub fn index(&self) -> u8 {
        self.index
    }

    /// The ladder bitrate in kbit/s.
    #[must_use]
    pub fn kbps(&self) -> u16 {
        BITRATE_LADDER[usize::from(self.index)]
    }

    fn base(format: BitrateFormat, cmp: BitrateCmp) -> u8 {
        let f = match format {
            BitrateFormat::Mp3 => 13,
            BitrateFormat::Mp3OrOgg => 60,
            BitrateFormat::Ogg => 102,
        };
        f + 14
            * match cmp {
                BitrateCmp::AtLeast => 0,
                BitrateCmp::Equal => 1,
                BitrateCmp::AtMost => 2,
            }
    }

    fn matches(self, ext: &[u8], bitrate: u16) -> bool {
        let is = |want: &[u8]| ext.eq_ignore_ascii_case(want);
        let format_ok = match self.format {
            BitrateFormat::Mp3 => is(b"mp3"),
            BitrateFormat::Mp3OrOgg => is(b"mp3") || is(b"ogg"),
            BitrateFormat::Ogg => is(b"ogg"),
        };
        let l = self.kbps();
        format_ok
            && match self.cmp {
                BitrateCmp::AtLeast => bitrate >= l,
                BitrateCmp::Equal => bitrate == l,
                BitrateCmp::AtMost => bitrate <= l,
            }
    }
}

/// Media code of a keyword search (03-secondary §8.3). Everything but codes 0, 1 and 3 is
/// **UNVERIFIED** live.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub enum MediaCode {
    /// 0 — any file.
    #[default]
    Any,
    /// 1 — any file whose extension is not `mp3`.
    NotMp3,
    /// 2 — `mp3` only.
    Mp3,
    /// 3 — video: `avi asf mpg mpeg`.
    Video,
    /// 4 — pictures: `jpg jpeg gif png`.
    Picture,
    /// 5 — `htm html`.
    Html,
    /// 6 — `txt rtf`.
    Text,
    /// 12 — audio: `wav au aif aiff mpc mid midi`.
    Audio,
    /// 55 — extension `wsx`.
    Wsx,
    /// 56 — extension `clr`.
    Clr,
    /// 57 — `mp3` or `ogg`, any bitrate.
    Mp3OrOgg,
    /// 58 — archives: `iso exe zip rar r00`–`r99`.
    Archive,
    /// 59 — `ogg`, any bitrate.
    Ogg,
    /// 13–54, 60–143 — format with a bitrate comparison.
    Bitrate(BitrateFilter),
    /// A code the spec leaves undefined (7–11, 144–255); the original primary matches nothing.
    Other(Unassigned),
}

impl MediaCode {
    /// Decode the media-code byte.
    #[must_use]
    pub fn from_u8(v: u8) -> Self {
        let bitrate = |format, first: u8| {
            let off = v - first;
            let cmp = match off / 14 {
                0 => BitrateCmp::AtLeast,
                1 => BitrateCmp::Equal,
                _ => BitrateCmp::AtMost,
            };
            Self::Bitrate(BitrateFilter {
                format,
                cmp,
                index: off % 14,
            })
        };
        match v {
            0 => Self::Any,
            1 => Self::NotMp3,
            2 => Self::Mp3,
            3 => Self::Video,
            4 => Self::Picture,
            5 => Self::Html,
            6 => Self::Text,
            12 => Self::Audio,
            13..=54 => bitrate(BitrateFormat::Mp3, 13),
            55 => Self::Wsx,
            56 => Self::Clr,
            57 => Self::Mp3OrOgg,
            58 => Self::Archive,
            59 => Self::Ogg,
            60..=101 => bitrate(BitrateFormat::Mp3OrOgg, 60),
            102..=143 => bitrate(BitrateFormat::Ogg, 102),
            v => Self::Other(Unassigned::new(v)),
        }
    }

    /// The wire value.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Any => 0,
            Self::NotMp3 => 1,
            Self::Mp3 => 2,
            Self::Video => 3,
            Self::Picture => 4,
            Self::Html => 5,
            Self::Text => 6,
            Self::Audio => 12,
            Self::Wsx => 55,
            Self::Clr => 56,
            Self::Mp3OrOgg => 57,
            Self::Archive => 58,
            Self::Ogg => 59,
            Self::Bitrate(b) => BitrateFilter::base(b.format, b.cmp) + b.index,
            Self::Other(v) => v.get(),
        }
    }

    /// Whether a file passes this selection (primary-side matching, 03-secondary §8.3).
    ///
    /// `path` is the stored path (`\` separated); the extension is the text after the last `.`
    /// of the file name, compared case-insensitively (**UNVERIFIED**). `bitrate_kbps` is the
    /// file's metadata bitrate, [`MediaInfo::NONE`](crate::types::MediaInfo::NONE) when absent.
    #[must_use]
    pub fn matches(&self, path: &[u8], bitrate_kbps: u16) -> bool {
        let ext = extension(path);
        let is = |want: &[u8]| ext.eq_ignore_ascii_case(want);
        let one_of = |set: &[&[u8]]| set.iter().any(|w| is(w));
        match self {
            Self::Any => true,
            Self::NotMp3 => !is(b"mp3"),
            Self::Mp3 => is(b"mp3"),
            Self::Video => one_of(&[b"avi", b"asf", b"mpg", b"mpeg"]),
            Self::Picture => one_of(&[b"jpg", b"jpeg", b"gif", b"png"]),
            Self::Html => one_of(&[b"htm", b"html"]),
            Self::Text => one_of(&[b"txt", b"rtf"]),
            Self::Audio => one_of(&[b"wav", b"au", b"aif", b"aiff", b"mpc", b"mid", b"midi"]),
            Self::Wsx => is(b"wsx"),
            Self::Clr => is(b"clr"),
            Self::Mp3OrOgg => one_of(&[b"mp3", b"ogg"]),
            Self::Archive => {
                one_of(&[b"iso", b"exe", b"zip", b"rar"])
                    || (ext.len() == 3
                        && ext[0].eq_ignore_ascii_case(&b'r')
                        && ext[1..].iter().all(u8::is_ascii_digit))
            }
            Self::Ogg => is(b"ogg"),
            Self::Bitrate(b) => b.matches(ext, bitrate_kbps),
            Self::Other(_) => false,
        }
    }
}

/// The text after the last `.` of the file name (the part after the last `\\`), as stored.
fn extension(path: &[u8]) -> &[u8] {
    let name = path.rsplit(|&b| b == b'\\').next().unwrap_or(path);
    match name.iter().rposition(|&b| b == b'.') {
        Some(dot) => &name[dot + 1..],
        None => &[],
    }
}

/// The two filter bytes shared by `0x1771` and `0x1772` (03-secondary §8.1, §8.2).
///
/// On the wire each is followed or separated by a reserved byte; those are written as 0 and
/// ignored when decoding.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct SearchFilter {
    /// Results from users with a lower line type are dropped; [`LineType::Unknown`] (0) = no
    /// restriction.
    pub min_line_type: LineType,
    /// Media selection.
    pub media: MediaCode,
}

impl SearchFilter {
    /// Bytes 4–7 of the search messages.
    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let min = r.u8("min line type")?;
        let _reserved = r.u8("reserved")?;
        let media = r.u8("media code")?;
        let _reserved = r.u8("reserved")?;
        Ok(Self {
            min_line_type: LineType::from_u8(min),
            media: MediaCode::from_u8(media),
        })
    }

    pub(crate) fn write(self, dst: &mut BytesMut) {
        dst.put_u8(self.min_line_type.to_u8());
        dst.put_u8(0);
        dst.put_u8(self.media.to_u8());
        dst.put_u8(0);
    }
}

/// The built-in stop list (03-secondary §8.4): a query is evaluated only if some un-negated term
/// of at least two bytes is not on it. The list does not remove the words from the match.
pub const STOP_WORDS: &[&str] = &[
    "albu",
    "album",
    "an",
    "as",
    "asf",
    "at",
    "av",
    "avi",
    "bm",
    "bmp",
    "cl",
    "clr",
    "do",
    "doc",
    "documen",
    "document",
    "documents",
    "dr",
    "ex",
    "exe",
    "ft",
    "ftp",
    "gi",
    "gif",
    "he",
    "ht",
    "htm",
    "html",
    "htt",
    "http",
    "in",
    "is",
    "iso",
    "it",
    "its",
    "jp",
    "jpe",
    "jpeg",
    "jpg",
    "liv",
    "live",
    "mo",
    "mov",
    "mp",
    "mp1",
    "mp2",
    "mp3",
    "mp3s",
    "mpe",
    "mpeg",
    "mpg",
    "mr",
    "musi",
    "music",
    "my",
    "of",
    "og",
    "ogg",
    "on",
    "ra",
    "rar",
    "rt",
    "rtf",
    "th",
    "the",
    "ti",
    "tif",
    "tiff",
    "to",
    "tx",
    "txt",
    "winm",
    "winmx",
    "wm",
    "wma",
    "wmv",
    "ws",
    "wsx",
    "xl",
    "xls",
    "zi",
    "zip",
];

/// Byte `i` of `path` as the primary compares it: ASCII `A`–`Z` lower-cased, except a letter
/// directly after a byte ≥ 0x80 (03-secondary §8.4). The rule is applied to the query and to the
/// stored paths alike, so a path never has to be copied or stored in lower case.
fn lc(path: &[u8], i: usize) -> u8 {
    let b = path[i];
    if b.is_ascii_uppercase() && (i == 0 || path[i - 1] < 0x80) {
        b.to_ascii_lowercase()
    } else {
        b
    }
}

/// `path` lower-cased by the rule of §8.4 (a letter directly after a byte ≥ 0x80 is kept).
#[must_use]
pub fn lower_case(path: &[u8]) -> Vec<u8> {
    (0..path.len()).map(|i| lc(path, i)).collect()
}

fn alnum_at(path: &[u8], i: usize) -> bool {
    path.get(i).is_some_and(u8::is_ascii_alphanumeric)
}

/// One term of a keyword query (03-secondary §8.4).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Term {
    /// The lower-cased text (a quoted phrase keeps its spaces).
    pub text: Vec<u8>,
    /// `-term`: the term must not occur.
    pub negate: bool,
    /// `~term`, or a first byte ≥ 0x80: plain substring, no word rule.
    pub substring: bool,
}

impl Term {
    /// Whether the term occurs in `path` (compared with the lower-casing rule applied to `path`).
    #[must_use]
    pub fn occurs_in(&self, path: &[u8]) -> bool {
        let n = self.text.len();
        if n == 0 || path.len() < n {
            return false;
        }
        for i in 0..=path.len() - n {
            if !(0..n).all(|k| lc(path, i + k) == self.text[k]) {
                continue;
            }
            if self.substring {
                return true;
            }
            let j = i + n;
            let starts = i == 0 || !alnum_at(path, i - 1);
            // The term ends the word, or at most one more letter/digit follows it.
            let ends = !alnum_at(path, j) || !alnum_at(path, j + 1);
            if starts && ends {
                return true;
            }
        }
        false
    }
}

/// A parsed keyword query: the single implementation of the primary's matcher (03-secondary
/// §8.4), used by the primary node and by local share searches.
///
/// UNVERIFIED in detail (see the spec): terms are split at spaces; `"` at the start of a term
/// opens a phrase that ends at the next `"`; a term may start with `-` (must not occur) and/or `~`
/// (substring); a lone `-`/`~` is an ordinary term; a first byte ≥ 0x80 means substring; the
/// default match is by word. Terms may match in any order.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Keywords {
    terms: Vec<Term>,
}

impl Keywords {
    /// Parse a keyword string (lower-cased by the §8.4 rule first).
    #[must_use]
    pub fn parse(keywords: &[u8]) -> Self {
        let q = lower_case(keywords);
        let mut terms = Vec::new();
        let mut i = 0;
        while i < q.len() {
            while i < q.len() && q[i] == b' ' {
                i += 1;
            }
            if i >= q.len() {
                break;
            }
            let mut negate = false;
            let mut substring = false;
            if q[i] == b'-' && i + 1 < q.len() && q[i + 1] != b' ' {
                negate = true;
                i += 1;
            }
            if q[i] == b'~' && i + 1 < q.len() && q[i + 1] != b' ' {
                substring = true;
                i += 1;
            }
            let text = if q[i] == b'"' {
                let start = i + 1;
                let end = q[start..]
                    .iter()
                    .position(|&b| b == b'"')
                    .map_or(q.len(), |p| start + p);
                i = (end + 1).min(q.len());
                q[start..end].to_vec()
            } else {
                let start = i;
                while i < q.len() && q[i] != b' ' {
                    i += 1;
                }
                q[start..i].to_vec()
            };
            if text.is_empty() {
                continue;
            }
            if text[0] >= 0x80 {
                substring = true;
            }
            terms.push(Term {
                text,
                negate,
                substring,
            });
        }
        Self { terms }
    }

    /// The terms in the order typed.
    #[must_use]
    pub fn terms(&self) -> &[Term] {
        &self.terms
    }

    /// The stop-list gate: some un-negated term has two or more bytes and is not on the stop
    /// list. A query that fails it returns nothing, silently.
    #[must_use]
    pub fn is_searchable(&self) -> bool {
        self.terms.iter().any(|t| {
            !t.negate
                && t.text.len() >= 2
                && !STOP_WORDS.iter().any(|w| w.as_bytes() == t.text.as_slice())
        })
    }

    /// True when every term is satisfied by `path` (a stored path in its original case).
    #[must_use]
    pub fn matches(&self, path: &[u8]) -> bool {
        self.terms.iter().all(|t| t.occurs_in(path) != t.negate)
    }
}

/// Parse the UI text form `HASH>` + 32 hex digits into a digest (03-secondary §8.4). The wire never
/// carries this text; a client turns it into a hash search.
#[must_use]
pub fn parse_hash_query(text: &[u8]) -> Option<[u8; 16]> {
    let hex = text.strip_prefix(b"HASH>")?;
    if hex.len() != 32 {
        return None;
    }
    let nibble = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; 16];
    for (o, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        *o = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(out)
}
