//! Field types shared by several message families: raw strings, user names, peer ID strings,
//! line types, queue-status text, file hash and metadata.

use std::borrow::Cow;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::ops::Deref;

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::{Error, Result};
use crate::wire::{Reader, put_cstr};

// ---------------------------------------------------------------------------------------------
// RawString
// ---------------------------------------------------------------------------------------------

/// A wire string: opaque 8-bit text without its NUL terminator (03-secondary §1).
///
/// The code page is unspecified by the spec, so the bytes are kept exactly as received and are
/// compared bytewise. [`Display`](fmt::Display) and [`RawString::to_string_lossy`] are for humans
/// only and render the bytes as Windows-1252 (an assumption, not a protocol fact).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct RawString(Bytes);

impl RawString {
    /// The empty string.
    pub const EMPTY: Self = Self(Bytes::new());

    /// Build from bytes; fails when they contain a NUL (which would end the string on the wire).
    pub fn new(bytes: impl AsRef<[u8]>) -> Result<Self> {
        let b = bytes.as_ref();
        if b.contains(&0) {
            return Err(Error::InteriorNul);
        }
        Ok(Self(Bytes::copy_from_slice(b)))
    }

    /// Build from text, encoded as Windows-1252 (the code page [`Display`](fmt::Display) assumes);
    /// a character the code page does not have becomes `?`. Fails on a NUL character.
    ///
    /// Use [`RawString::new`] for bytes of known meaning; this is for text typed by a person.
    pub fn from_text(text: &str) -> Result<Self> {
        Self::try_from(Bytes::from(encode_cp1252_lossy(text)))
    }

    /// Wrap bytes already known to hold no NUL (a shared slice of a NUL-terminated field).
    pub(crate) fn from_shared(bytes: Bytes) -> Self {
        debug_assert!(!bytes.contains(&0));
        Self(bytes)
    }

    /// Copy bytes already known to hold no NUL.
    pub(crate) fn from_wire(bytes: &[u8]) -> Self {
        Self::from_shared(Bytes::copy_from_slice(bytes))
    }

    /// The raw bytes (no terminator).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes (no terminator).
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True for the empty string.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Render for display, treating bytes as Windows-1252. Not suitable for comparison.
    #[must_use]
    pub fn to_string_lossy(&self) -> String {
        decode_cp1252(&self.0).into_owned()
    }
}

impl AsRef<[u8]> for RawString {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&str> for RawString {
    type Error = Error;
    fn try_from(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<&[u8]> for RawString {
    type Error = Error;
    fn try_from(s: &[u8]) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<String> for RawString {
    type Error = Error;
    fn try_from(s: String) -> Result<Self> {
        Self::try_from(Bytes::from(s))
    }
}

impl TryFrom<Vec<u8>> for RawString {
    type Error = Error;
    fn try_from(v: Vec<u8>) -> Result<Self> {
        Self::try_from(Bytes::from(v))
    }
}

impl TryFrom<Bytes> for RawString {
    type Error = Error;
    /// Wraps `b` without copying.
    fn try_from(b: Bytes) -> Result<Self> {
        if b.contains(&0) {
            return Err(Error::InteriorNul);
        }
        Ok(Self(b))
    }
}

impl From<RawString> for Bytes {
    fn from(s: RawString) -> Self {
        s.0
    }
}

impl fmt::Display for RawString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&decode_cp1252(&self.0))
    }
}

impl fmt::Debug for RawString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*decode_cp1252(&self.0), f)
    }
}

/// Windows-1252 code points for bytes 0x80..=0x9F (`None` where the code page has no mapping).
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

/// Decode Windows-1252 for display (bytes the code page leaves unmapped become U+FFFD).
#[must_use]
pub fn decode_cp1252(b: &[u8]) -> Cow<'_, str> {
    if b.is_ascii() {
        // Cannot fail: ASCII is valid UTF-8.
        return String::from_utf8_lossy(b);
    }
    Cow::Owned(
        b.iter()
            .map(|&c| match c {
                0x80..=0x9F => CP1252_HIGH[usize::from(c - 0x80)].unwrap_or('\u{FFFD}'),
                _ => char::from(c),
            })
            .collect(),
    )
}

/// The Windows-1252 byte of `c`, if the code page has one.
fn cp1252_byte(c: char) -> Option<u8> {
    match u32::from(c) {
        v @ (0..=0x7F | 0xA0..=0xFF) => u8::try_from(v).ok(),
        _ => CP1252_HIGH
            .iter()
            .position(|&h| h == Some(c))
            .and_then(|i| u8::try_from(0x80 + i).ok()),
    }
}

/// Encode as Windows-1252; `None` when a character has no byte in that code page.
#[must_use]
pub fn encode_cp1252(s: &str) -> Option<Vec<u8>> {
    s.chars().map(cp1252_byte).collect()
}

/// Encode as Windows-1252, writing `?` for each character the code page does not have: the
/// result has one byte per character of `s`.
#[must_use]
pub fn encode_cp1252_lossy(s: &str) -> Vec<u8> {
    s.chars().map(|c| cp1252_byte(c).unwrap_or(b'?')).collect()
}

macro_rules! raw_newtype {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Debug)]
        pub struct $name(pub RawString);

        impl Deref for $name {
            type Target = RawString;
            fn deref(&self) -> &RawString {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl From<RawString> for $name {
            fn from(s: RawString) -> Self {
                Self(s)
            }
        }
    };
}

// ---------------------------------------------------------------------------------------------
// UserName
// ---------------------------------------------------------------------------------------------

raw_newtype! {
    /// Full user name `base + 3 digits + "_" + client ID` (03-secondary §4). Opaque bytes.
    UserName
}

impl UserName {
    /// Longest base name a secondary may send in `0x03E9` (03-secondary §4 step 1).
    pub const MAX_BASE_LEN: usize = 61;

    /// The client ID: the decimal number after the last `_` (03-secondary §4), if there is one.
    #[must_use]
    pub fn client_id(&self) -> Option<u16> {
        let b = self.as_bytes();
        let pos = b.iter().rposition(|&c| c == b'_')?;
        let digits = &b[pos + 1..];
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(digits).ok()?.parse().ok()
    }

    /// Primary-side construction of the full name from a base name (03-secondary §4 steps 2–5).
    ///
    /// `rng(lo, hi)` must return a uniformly distributed integer in `lo..=hi`; it is called with
    /// `(1050, 9477)` for a base shorter than 2 bytes and with `(105, 956)` when the suffix of
    /// three digits is missing.
    #[must_use]
    pub fn assign(base: &RawString, client_id: u16, mut rng: impl FnMut(u32, u32) -> u32) -> Self {
        let mut name = base.as_bytes()[..base.len().min(40)].to_vec();
        if name.len() < 2 {
            name.extend_from_slice(rng(1050, 9477).to_string().as_bytes());
        }
        let keep = name.len() >= 5 && name[name.len() - 3..].iter().all(u8::is_ascii_digit);
        if !keep {
            name.truncate(40);
            name.extend_from_slice(rng(105, 956).to_string().as_bytes());
        }
        name.push(b'_');
        name.extend_from_slice(client_id.to_string().as_bytes());
        Self(RawString::from_wire(&name))
    }
}

// ---------------------------------------------------------------------------------------------
// PeerId
// ---------------------------------------------------------------------------------------------

raw_newtype! {
    /// Peer ID string of a primary: `"WinMX "` + IPv4 as hex of the `u32le` + UDP port as hex of
    /// the `u16le`, e.g. `WinMX 4a7519adb170` (03-secondary §5). Kept as received; use
    /// [`PeerId::addr`] to interpret it.
    PeerId
}

impl PeerId {
    /// Build the string for the primary at `addr` (IP and **UDP** port).
    #[must_use]
    pub fn new(addr: SocketAddrV4) -> Self {
        let s = format!(
            "WinMX {:08x}{:04x}",
            u32::from_le_bytes(addr.ip().octets()),
            addr.port()
        );
        Self(RawString::from_wire(s.as_bytes()))
    }

    /// Interpret the text as the primary's IP and UDP port; `None` unless it has exactly the §5
    /// shape (lowercase or uppercase hex digits are both accepted).
    #[must_use]
    pub fn addr(&self) -> Option<SocketAddrV4> {
        let hex = self.as_bytes().strip_prefix(b"WinMX ")?;
        if hex.len() != 12 || !hex.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let s = std::str::from_utf8(hex).ok()?;
        let ip = u32::from_str_radix(&s[..8], 16).ok()?;
        let port = u16::from_str_radix(&s[8..], 16).ok()?;
        Some(SocketAddrV4::new(Ipv4Addr::from(ip.to_le_bytes()), port))
    }
}

// ---------------------------------------------------------------------------------------------
// QueueStatus
// ---------------------------------------------------------------------------------------------

raw_newtype! {
    /// Upload-slot text, e.g. `9001 1 of 1 available` (03-secondary §6.2).
    QueueStatus
}

impl QueueStatus {
    /// Text for `free` free slots out of `total`: `"<9000+free, 4 digits> <free> of <total> available"`.
    /// The lead number is clamped to 4 digits (`free` above 999 still prints in full after it).
    #[must_use]
    pub fn available(free: u16, total: u16) -> Self {
        let lead = 9000 + u32::from(free.min(999));
        let s = format!("{lead:04} {free} of {total} available");
        Self(RawString::from_wire(s.as_bytes()))
    }

    /// The primary's validity rule: at least 12 bytes, ending in `available` or `available)`
    /// (03-secondary §7.4, **UNVERIFIED** live).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let b = self.as_bytes();
        b.len() >= 12 && (b.ends_with(b"available") || b.ends_with(b"available)"))
    }

    /// Parse the `<n> <free> of <total> available` form into `(free, total)`; `None` for other
    /// shapes (the queue-full text is **UNVERIFIED** and not parsed).
    #[must_use]
    pub fn slots(&self) -> Option<(u16, u16)> {
        let s = std::str::from_utf8(self.as_bytes()).ok()?;
        let mut it = s.split(' ');
        let _lead: u32 = it.next()?.parse().ok()?;
        let free = it.next()?.parse().ok()?;
        if it.next()? != "of" {
            return None;
        }
        let total = it.next()?.parse().ok()?;
        if it.next()? != "available" || it.next().is_some() {
            return None;
        }
        Some((free, total))
    }
}

// ---------------------------------------------------------------------------------------------
// LineType
// ---------------------------------------------------------------------------------------------

/// A wire value without an assigned meaning, kept so it re-encodes unchanged. Only the decoders
/// ([`LineType::from_u8`], [`MediaCode::from_u8`](crate::search::MediaCode::from_u8)) make one,
/// so an assigned value is never wrapped in it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Unassigned(u8);

impl Unassigned {
    pub(crate) const fn new(v: u8) -> Self {
        Self(v)
    }

    /// The wire value.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Connection-speed enum (03-secondary §6.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub enum LineType {
    /// 0
    #[default]
    Unknown,
    /// 1 — 14.4K
    Modem14k4,
    /// 2 — 28.8K
    Modem28k8,
    /// 3 — 33.6K
    Modem33k6,
    /// 4 — 56K
    Modem56k,
    /// 5 — 64K ISDN
    Isdn64k,
    /// 6 — 128K ISDN
    Isdn128k,
    /// 7 — Cable
    Cable,
    /// 8 — DSL
    Dsl,
    /// 9 — T1
    T1,
    /// 10 — T3 or faster
    T3,
    /// A value above 10 (shown as Unknown by the original client).
    Other(Unassigned),
}

impl LineType {
    /// Decode a line-type byte.
    #[must_use]
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Unknown,
            1 => Self::Modem14k4,
            2 => Self::Modem28k8,
            3 => Self::Modem33k6,
            4 => Self::Modem56k,
            5 => Self::Isdn64k,
            6 => Self::Isdn128k,
            7 => Self::Cable,
            8 => Self::Dsl,
            9 => Self::T1,
            10 => Self::T3,
            v => Self::Other(Unassigned::new(v)),
        }
    }

    /// Decode a `u16le` line type; values above 255 do not fit [`LineType::Other`] and map to
    /// [`LineType::Unknown`], as the original client shows them.
    #[must_use]
    pub fn from_u16(v: u16) -> Self {
        u8::try_from(v).map_or(Self::Unknown, Self::from_u8)
    }

    /// The wire value.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Modem14k4 => 1,
            Self::Modem28k8 => 2,
            Self::Modem33k6 => 3,
            Self::Modem56k => 4,
            Self::Isdn64k => 5,
            Self::Isdn128k => 6,
            Self::Cable => 7,
            Self::Dsl => 8,
            Self::T1 => 9,
            Self::T3 => 10,
            Self::Other(v) => v.get(),
        }
    }

    /// Label as shown by the original client, `None` for [`LineType::Other`].
    #[must_use]
    pub fn label(self) -> Option<&'static str> {
        Some(match self {
            Self::Unknown => "Unknown",
            Self::Modem14k4 => "14.4K",
            Self::Modem28k8 => "28.8K",
            Self::Modem33k6 => "33.6K",
            Self::Modem56k => "56K",
            Self::Isdn64k => "64K ISDN",
            Self::Isdn128k => "128K ISDN",
            Self::Cable => "Cable",
            Self::Dsl => "DSL",
            Self::T1 => "T1",
            Self::T3 => "T3 or faster",
            Self::Other(_) => return None,
        })
    }
}

impl fmt::Display for LineType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label().unwrap_or("Unknown"))
    }
}

// ---------------------------------------------------------------------------------------------
// File hash, metadata, file records
// ---------------------------------------------------------------------------------------------

/// The 20-byte file hash field: a 16-byte digest followed by the file size as `u32le`
/// (03-secondary §8.5, §12.1; algorithm in 05-transfer).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FileHash {
    /// First 16 bytes: the digest.
    pub digest: [u8; 16],
    /// Last 4 bytes: file size, as embedded in the hash.
    pub size: u32,
}

impl FileHash {
    /// Encoded length.
    pub const LEN: usize = 20;

    /// The 20 wire bytes: digest, then the size as `u32le`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..16].copy_from_slice(&self.digest);
        out[16..].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    /// Build from the 20 wire bytes.
    #[must_use]
    pub fn from_bytes(b: &[u8; Self::LEN]) -> Self {
        let mut digest = [0u8; 16];
        digest.copy_from_slice(&b[..16]);
        Self {
            digest,
            size: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
        }
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            digest: r.array("hash digest")?,
            size: r.u32("hash size")?,
        })
    }

    pub(crate) fn write(&self, dst: &mut BytesMut) {
        dst.put_slice(&self.digest);
        dst.put_u32_le(self.size);
    }
}

/// The 40 lowercase hex digits of the 20 wire bytes.
impl fmt::Display for FileHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.to_bytes() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for FileHash {
    type Err = Error;

    /// Parse the 40 hex digits of [`Display`](fmt::Display) (either case).
    fn from_str(s: &str) -> Result<Self> {
        let bad = |reason| Error::Invalid {
            msg: "FileHash",
            field: "text",
            reason,
        };
        let s = s.as_bytes();
        if s.len() != Self::LEN * 2 {
            return Err(bad("not 40 hex digits"));
        }
        let mut raw = [0u8; Self::LEN];
        let (pairs, _) = s.as_chunks::<2>();
        for (out, [hi, lo]) in raw.iter_mut().zip(pairs) {
            let hi = char::from(*hi).to_digit(16).ok_or_else(|| bad("not hex"))?;
            let lo = char::from(*lo).to_digit(16).ok_or_else(|| bad("not hex"))?;
            *out = u8::try_from(hi * 16 + lo).map_err(|_| bad("not hex"))?;
        }
        Ok(Self::from_bytes(&raw))
    }
}

/// Media metadata of a shared file: bitrate, sample frequency and duration (03-secondary §8.5, §12.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct MediaInfo {
    /// Bitrate in kbit/s.
    pub bitrate: u16,
    /// Frequency in Hz.
    pub frequency: u32,
    /// Duration in seconds.
    pub duration: u32,
}

impl MediaInfo {
    /// Values uploaded for files without media metadata, and assumed by receivers when a result has
    /// none: 24 kbit/s, 16000 Hz, 600 s (03-secondary §8.5).
    pub const NONE: Self = Self {
        bitrate: 24,
        frequency: 16000,
        duration: 600,
    };

    /// Tag byte opening the 11-byte metadata block of `0x177A` / `0x1BBC`.
    pub const BLOCK_TAG: u8 = b'M';
    /// Length of the metadata block (`meta length` field value).
    pub const BLOCK_LEN: u8 = 11;

    /// Read the three fields as they appear in `0x0FA1` (no tag).
    pub(crate) fn read_fields(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            bitrate: r.u16("bitrate")?,
            frequency: r.u32("frequency")?,
            duration: r.u32("duration")?,
        })
    }

    pub(crate) fn write_fields(&self, dst: &mut BytesMut) {
        dst.put_u16_le(self.bitrate);
        dst.put_u32_le(self.frequency);
        dst.put_u32_le(self.duration);
    }
}

/// The 34-byte record tail of `0x0FA1` / `0x0FA3`: hash (20), size, and media fields (03-secondary §12.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FileInfo {
    /// File hash field.
    pub hash: FileHash,
    /// File size in bytes.
    pub size: u32,
    /// Media fields; [`MediaInfo::NONE`] for files without metadata.
    pub media: MediaInfo,
}

impl FileInfo {
    /// Encoded length.
    pub const LEN: usize = 34;

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            hash: FileHash::read(r)?,
            size: r.u32("size")?,
            media: MediaInfo::read_fields(r)?,
        })
    }

    pub(crate) fn write(&self, dst: &mut BytesMut) {
        self.hash.write(dst);
        dst.put_u32_le(self.size);
        self.media.write_fields(dst);
    }
}

/// A file as listed in a search result or a browse entry: path, hash, size and optional metadata
/// (03-secondary §8.5, §11.2).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct SharedFile {
    /// Path with `\` separators.
    pub path: RawString,
    /// File hash field.
    pub hash: FileHash,
    /// File size in bytes.
    pub size: u32,
    /// Metadata block, `None` when `meta length` is not 11.
    pub media: Option<MediaInfo>,
}

impl SharedFile {
    /// Metadata, or the documented defaults ([`MediaInfo::NONE`]) when absent.
    #[must_use]
    pub fn media_or_default(&self) -> MediaInfo {
        self.media.unwrap_or(MediaInfo::NONE)
    }

    /// Read `path, hash, size, meta length, [metadata]`.
    ///
    /// Any `meta length` other than 11 is "no metadata"; that many bytes are skipped (the spec
    /// does not say where later fields start in that case — see `docs/spec/QUESTIONS.md`).
    /// A block whose tag is not `'M'` is likewise skipped and read as "no metadata".
    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let path = r.cstr("path")?;
        let hash = FileHash::read(r)?;
        let size = r.u32("size")?;
        let media = Self::read_meta(r)?;
        Ok(Self {
            path,
            hash,
            size,
            media,
        })
    }

    pub(crate) fn read_meta(r: &mut Reader<'_>) -> Result<Option<MediaInfo>> {
        let meta_len = r.u8("meta length")?;
        let block = r.bytes(usize::from(meta_len), "metadata")?;
        if meta_len != MediaInfo::BLOCK_LEN || block[0] != MediaInfo::BLOCK_TAG {
            return Ok(None);
        }
        let mut br = r.sub("metadata", &block[1..]);
        Ok(Some(MediaInfo::read_fields(&mut br)?))
    }

    pub(crate) fn write(&self, dst: &mut BytesMut) {
        put_cstr(dst, &self.path);
        self.hash.write(dst);
        dst.put_u32_le(self.size);
        match &self.media {
            None => dst.put_u8(0),
            Some(m) => {
                dst.put_u8(MediaInfo::BLOCK_LEN);
                dst.put_u8(MediaInfo::BLOCK_TAG);
                m.write_fields(dst);
            }
        }
    }
}
