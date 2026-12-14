//! Value types shared by the messages: speed, level, share lines, search clauses.

use std::fmt;
use std::net::Ipv4Addr;

use md5::{Digest, Md5};

use super::args::{Args, Out};
use super::text::NapText;
use crate::error::Error;

// ---- link speed (07 §1.2) ----

/// Link speed classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[repr(u8)]
pub enum LinkSpeed {
    /// Unknown.
    #[default]
    Unknown = 0,
    /// 14.4 kbps.
    Kbps14 = 1,
    /// 28.8 kbps.
    Kbps28 = 2,
    /// 33.6 kbps.
    Kbps33 = 3,
    /// 56.7 kbps.
    Kbps56 = 4,
    /// 64k ISDN.
    Isdn64 = 5,
    /// 128k ISDN.
    Isdn128 = 6,
    /// Cable.
    Cable = 7,
    /// DSL.
    Dsl = 8,
    /// T1.
    T1 = 9,
    /// T3 or faster.
    T3 = 10,
}

impl LinkSpeed {
    /// All classes in numeric order.
    pub const ALL: [LinkSpeed; 11] = [
        Self::Unknown,
        Self::Kbps14,
        Self::Kbps28,
        Self::Kbps33,
        Self::Kbps56,
        Self::Isdn64,
        Self::Isdn128,
        Self::Cable,
        Self::Dsl,
        Self::T1,
        Self::T3,
    ];

    /// The class for a number, `None` outside `0..=10` (servers reject those at login).
    #[must_use]
    pub fn from_u32(n: u32) -> Option<Self> {
        Self::ALL.get(usize::try_from(n).ok()?).copied()
    }

    /// The wire number.
    #[must_use]
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Lenient conversion for values received from a server: out-of-range numbers become
    /// [`LinkSpeed::Unknown`].
    #[must_use]
    pub fn from_u32_lossy(n: u32) -> Self {
        Self::from_u32(n).unwrap_or_default()
    }
}

impl fmt::Display for LinkSpeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unknown",
            Self::Kbps14 => "14.4 kbps",
            Self::Kbps28 => "28.8 kbps",
            Self::Kbps33 => "33.6 kbps",
            Self::Kbps56 => "56 kbps",
            Self::Isdn64 => "64k ISDN",
            Self::Isdn128 => "128k ISDN",
            Self::Cable => "cable",
            Self::Dsl => "DSL",
            Self::T1 => "T1",
            Self::T3 => "T3+",
        })
    }
}

// ---- levels (07 §1.3) ----

/// User levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    /// Leech: may not share, search, browse or download.
    Leech = 0,
    /// Normal user.
    User = 1,
    /// Moderator.
    Moderator = 2,
    /// Administrator.
    Admin = 3,
    /// Elite.
    Elite = 4,
}

impl Level {
    /// The name used in whois and level messages.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Leech => "Leech",
            Self::User => "User",
            Self::Moderator => "Moderator",
            Self::Admin => "Admin",
            Self::Elite => "Elite",
        }
    }

    /// Parse a level name, case-insensitively.
    #[must_use]
    pub fn from_name(b: &[u8]) -> Option<Self> {
        [
            Self::Leech,
            Self::User,
            Self::Moderator,
            Self::Admin,
            Self::Elite,
        ]
        .into_iter()
        .find(|l| b.eq_ignore_ascii_case(l.name().as_bytes()))
    }

    /// The numeric level (0..=4).
    #[must_use]
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// From the numeric level.
    #[must_use]
    pub fn from_u8(n: u8) -> Option<Self> {
        match n {
            0 => Some(Self::Leech),
            1 => Some(Self::User),
            2 => Some(Self::Moderator),
            3 => Some(Self::Admin),
            4 => Some(Self::Elite),
            _ => None,
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

// ---- addresses (07 §1.1) ----

/// The decimal number a server puts in place of an address: the address's four bytes read as a
/// little-endian `u32` (`198.18.78.12` is `206443206`).
#[must_use]
pub fn ip_to_u32(ip: Ipv4Addr) -> u32 {
    u32::from_le_bytes(ip.octets())
}

/// Inverse of [`ip_to_u32`].
#[must_use]
pub fn u32_to_ip(n: u32) -> Ipv4Addr {
    Ipv4Addr::from(n.to_le_bytes())
}

// ---- media types and comparisons ----

/// Media class of a file or a search (07 §3.1, §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum MediaType {
    /// Audio.
    Audio,
    /// Video.
    Video,
    /// Application.
    Application,
    /// Image.
    Image,
    /// Text.
    Text,
    /// MP3 (files shared with 100/870; the search default).
    #[default]
    Mp3,
    /// Any class (searches only).
    Any,
}

impl MediaType {
    /// Lower-case keyword.
    #[must_use]
    pub fn keyword(self) -> &'static str {
        match self {
            Self::Audio => "audio",
            Self::Video => "video",
            Self::Application => "application",
            Self::Image => "image",
            Self::Text => "text",
            Self::Mp3 => "mp3",
            Self::Any => "any",
        }
    }

    /// Parse a keyword, case-insensitively.
    #[must_use]
    pub fn from_keyword(b: &[u8]) -> Option<Self> {
        [
            Self::Audio,
            Self::Video,
            Self::Application,
            Self::Image,
            Self::Text,
            Self::Mp3,
            Self::Any,
        ]
        .into_iter()
        .find(|m| b.eq_ignore_ascii_case(m.keyword().as_bytes()))
    }
}

/// Comparison of a numeric search constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cmp {
    /// `"EQUAL TO"`.
    EqualTo,
    /// `"AT LEAST"`.
    AtLeast,
    /// `"AT BEST"`.
    AtBest,
}

impl Cmp {
    /// The keyword text (inside the quotes).
    #[must_use]
    pub fn keyword(self) -> &'static str {
        match self {
            Self::EqualTo => "EQUAL TO",
            Self::AtLeast => "AT LEAST",
            Self::AtBest => "AT BEST",
        }
    }

    /// Parse the keyword, case-insensitively.
    #[must_use]
    pub fn from_keyword(b: &[u8]) -> Option<Self> {
        [Self::EqualTo, Self::AtLeast, Self::AtBest]
            .into_iter()
            .find(|c| b.eq_ignore_ascii_case(c.keyword().as_bytes()))
    }

    /// Does `value` satisfy `self limit`?
    #[must_use]
    pub fn holds(self, value: u64, limit: u64) -> bool {
        match self {
            Self::EqualTo => value == limit,
            Self::AtLeast => value >= limit,
            Self::AtBest => value <= limit,
        }
    }
}

// ---- audio table quantisation (07 §3.1) ----

/// Bitrates a server reports for MP3 shares.
pub const BITRATE_TABLE: [u32; 19] = [
    8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 192, 224, 256, 320, 512,
];
/// Sample rates a server reports for MP3 shares.
pub const FREQ_TABLE: [u32; 6] = [16000, 24000, 22050, 32000, 44100, 48000];

/// The smallest table bitrate that is ≥ `v`; values above the table collapse to the first entry.
#[must_use]
pub fn quantize_bitrate(v: u32) -> u32 {
    BITRATE_TABLE
        .iter()
        .copied()
        .find(|&t| t >= v)
        .unwrap_or(BITRATE_TABLE[0])
}

/// The first table frequency (in table order) that is ≥ `v`; values above collapse to the first
/// entry.
#[must_use]
pub fn quantize_freq(v: u32) -> u32 {
    FREQ_TABLE
        .iter()
        .copied()
        .find(|&t| t >= v)
        .unwrap_or(FREQ_TABLE[0])
}

// ---- share lines ----

/// Audio metadata of a share line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AudioInfo {
    /// kbps.
    pub bitrate: u32,
    /// Hz.
    pub freq: u32,
    /// Seconds.
    pub duration: u32,
}

impl AudioInfo {
    /// What WinMX sends for files without audio information (07 §14.2).
    pub const FILLER: Self = Self {
        bitrate: 24,
        freq: 16000,
        duration: 600,
    };
}

impl Default for AudioInfo {
    fn default() -> Self {
        Self::FILLER
    }
}

/// `"<path>" <md5> <size> <bitrate> <freq> <duration>`: message 100, a direct-browse line and the
/// tail of 201 and 212.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NapShareFile {
    /// Backslash-separated path, exactly as shared.
    pub path: NapText,
    /// Hash field (07 §3.3), any text up to ~64 characters.
    pub md5: NapText,
    /// Bytes.
    pub size: u64,
    /// Audio metadata.
    pub audio: AudioInfo,
}

impl NapShareFile {
    /// Read the six fields.
    pub(crate) fn read(ty: u16, a: &mut Args<'_>) -> Result<Self, Error> {
        let bad = |reason| Error::Malformed { ty, reason };
        let path = a.field().ok_or_else(|| bad("missing path"))?;
        let md5 = a.word().ok_or_else(|| bad("missing hash"))?;
        if !md5.iter().copied().all(super::args::is_word_byte) {
            return Err(bad("bad hash"));
        }
        let size = a.number().ok_or_else(|| bad("bad size"))?;
        let bitrate = a.number32().ok_or_else(|| bad("bad bitrate"))?;
        let freq = a.number32().ok_or_else(|| bad("bad frequency"))?;
        let duration = a.number32().ok_or_else(|| bad("bad duration"))?;
        Ok(Self {
            path: NapText::copy(path),
            md5: NapText::copy(md5),
            size,
            audio: AudioInfo {
                bitrate,
                freq,
                duration,
            },
        })
    }

    /// Append the six fields.
    pub(crate) fn write(&self, out: Out) -> Out {
        out.quoted(&self.path)
            .word(&self.md5)
            .num(self.size)
            .num(self.audio.bitrate)
            .num(self.audio.freq)
            .num(self.audio.duration)
    }

    /// One line of a direct-browse list without the line feed (07 §5.2).
    #[must_use]
    pub fn to_list_line(&self) -> bytes::Bytes {
        self.write(Out::new()).finish()
    }

    /// Parse one line of a direct-browse list.
    pub fn parse_list_line(line: &[u8]) -> Result<Self, Error> {
        Self::read(0, &mut Args::new(line))
    }
}

/// One file of an `870` batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirFile {
    /// File name within the directory.
    pub name: NapText,
    /// Hash field.
    pub md5: NapText,
    /// Bytes.
    pub size: u64,
    /// Audio metadata.
    pub audio: AudioInfo,
}

// ---- search clauses (07 §4) ----

/// A numeric constraint.
pub type Constraint = (Cmp, u64);

/// A parsed `200` payload (or the clause part of a `10015`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchRequest {
    /// `FILENAME CONTAINS` texts, one entry per clause (AND-ed).
    pub contains: Vec<NapText>,
    /// `FILENAME EXCLUDES` texts.
    pub excludes: Vec<NapText>,
    /// `MAX_RESULTS`.
    pub max_results: Option<u32>,
    /// `LINESPEED`.
    pub linespeed: Option<Constraint>,
    /// `BITRATE`.
    pub bitrate: Option<Constraint>,
    /// `FREQ`.
    pub freq: Option<Constraint>,
    /// `SIZE`.
    pub size: Option<Constraint>,
    /// `DURATION`.
    pub duration: Option<Constraint>,
    /// `TYPE`; `None` means the default (`mp3`).
    pub media: Option<MediaType>,
    /// `LOCAL_ONLY`.
    pub local_only: bool,
}

impl SearchRequest {
    /// A search for files whose path contains every word (WinMX style: one clause per word).
    #[must_use]
    pub fn words(words: &str) -> Self {
        Self {
            contains: words.split_whitespace().map(NapText::from).collect(),
            ..Self::default()
        }
    }

    /// Parse the clauses. Unknown clauses (`WMA-FILE` included) are an error, as the reference
    /// server answers them `404 invalid search request`.
    pub fn parse(ty: u16, payload: &[u8]) -> Result<Self, Error> {
        let bad = |reason| Error::Malformed { ty, reason };
        let mut a = Args::new(payload);
        let mut s = Self::default();
        while let Some(kw) = a.word() {
            let kw = kw.to_ascii_uppercase();
            match kw.as_slice() {
                b"FILENAME" => {
                    let how = a.word().ok_or_else(|| bad("FILENAME without clause"))?;
                    let text =
                        NapText::copy(a.field().ok_or_else(|| bad("FILENAME without text"))?);
                    if how.eq_ignore_ascii_case(b"CONTAINS") {
                        s.contains.push(text);
                    } else if how.eq_ignore_ascii_case(b"EXCLUDES") {
                        s.excludes.push(text);
                    } else {
                        return Err(bad("unknown FILENAME clause"));
                    }
                }
                b"MAX_RESULTS" => {
                    s.max_results = Some(a.number32().ok_or_else(|| bad("bad MAX_RESULTS"))?);
                }
                b"LINESPEED" | b"BITRATE" | b"FREQ" | b"SIZE" | b"DURATION" => {
                    let cmp = a
                        .field()
                        .and_then(Cmp::from_keyword)
                        .ok_or_else(|| bad("bad comparison"))?;
                    let n = a.number().ok_or_else(|| bad("bad number"))?;
                    let slot = match kw.as_slice() {
                        b"LINESPEED" => &mut s.linespeed,
                        b"BITRATE" => &mut s.bitrate,
                        b"FREQ" => &mut s.freq,
                        b"SIZE" => &mut s.size,
                        _ => &mut s.duration,
                    };
                    *slot = Some((cmp, n));
                }
                b"TYPE" => {
                    s.media = Some(
                        a.field()
                            .and_then(MediaType::from_keyword)
                            .ok_or_else(|| bad("bad TYPE"))?,
                    );
                }
                b"LOCAL_ONLY" | b"LOCAL" => s.local_only = true,
                _ => return Err(bad("unknown search clause")),
            }
        }
        Ok(s)
    }

    /// Append the clauses to a payload under construction (the client form: the BITRATE and FREQ
    /// numbers are quoted).
    pub(crate) fn write(&self, out: Out) -> Out {
        self.write_with(out, true)
    }

    /// Like [`SearchRequest::write`] for a search sent over a server link (10015), where the
    /// numbers of every clause are bare.
    pub(crate) fn write_link(&self, out: Out) -> Out {
        self.write_with(out, false)
    }

    fn write_with(&self, mut out: Out, quote_audio_numbers: bool) -> Out {
        for c in &self.contains {
            out = out.word(b"FILENAME").word(b"CONTAINS").quoted(c);
        }
        for c in &self.excludes {
            out = out.word(b"FILENAME").word(b"EXCLUDES").quoted(c);
        }
        if let Some(n) = self.max_results {
            out = out.word(b"MAX_RESULTS").num(n);
        }
        let num = |out: Out, kw: &[u8], c: Option<Constraint>, quote: bool| match c {
            Some((cmp, n)) => {
                let out = out.word(kw).quoted(cmp.keyword().as_bytes());
                if quote {
                    out.quoted(n.to_string().as_bytes())
                } else {
                    out.num(n)
                }
            }
            None => out,
        };
        out = num(out, b"LINESPEED", self.linespeed, false);
        out = num(out, b"BITRATE", self.bitrate, quote_audio_numbers);
        out = num(out, b"FREQ", self.freq, quote_audio_numbers);
        out = num(out, b"SIZE", self.size, false);
        out = num(out, b"DURATION", self.duration, false);
        if let Some(m) = self.media {
            out = out.word(b"TYPE").word(m.keyword().as_bytes());
        }
        if self.local_only {
            out = out.word(b"LOCAL_ONLY");
        }
        out
    }
}

/// Split a path or query into index words (07 §4, §11.4): ASCII alphanumerics, apostrophes and
/// bytes ≥ 0x80 are word characters, everything else separates; words are lower-cased (ASCII).
#[must_use]
pub fn index_words(text: &[u8]) -> Vec<Vec<u8>> {
    text.split(|&b| !(b.is_ascii_alphanumeric() || b == b'\'' || b >= 0x80))
        .filter(|w| !w.is_empty())
        .map(<[u8]>::to_ascii_lowercase)
        .collect()
}

// ---- link handshake (07 §12.2) ----

/// `UPPERCASE-HEX(MD5(verifier_nonce || prover_nonce || prover_password))`.
#[must_use]
pub fn link_digest(verifier_nonce: &[u8], prover_nonce: &[u8], prover_password: &[u8]) -> String {
    use std::fmt::Write;
    let mut h = Md5::new();
    h.update(verifier_nonce);
    h.update(prover_nonce);
    h.update(prover_password);
    let mut s = String::with_capacity(32);
    for b in h.finalize() {
        let _ = write!(s, "{b:02X}");
    }
    s
}

/// The hash field WinMX writes in a share line (07 §2.5): the 16-byte content hash printed as
/// four `%08x` words, each 4-byte chunk byte-reversed, then `-<size>`.
#[must_use]
pub fn winmx_hash_field(digest: &[u8; 16], size: u64) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(32 + 1 + 20);
    let (words, _) = digest.as_chunks::<4>();
    for c in words {
        let _ = write!(s, "{:08x}", u32::from_le_bytes(*c));
    }
    let _ = write!(s, "-{size}");
    s
}
