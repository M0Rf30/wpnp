//! The direct transfer connection: request and response texts and range records
//! (05-transfer §4).
//!
//! The connection is plain TCP. The accepting side sends the digit `1`; the connecting side then
//! writes the keyword (`GET` or `SEND`) immediately followed by a request line. The keyword is
//! consumed by the port-sharing classifier, so the functions here parse and build only the line
//! that follows it.
//!
//! ```text
//! D→U  GET  <NAME_D> "<PATH>" <offset>      offset mode
//! D→U  GET  <NAME_D> "<PATH>" M             range mode
//! U→D  SEND <NAME_U> "<PATH>" <size>        push delivery
//! ```

use bytes::{BufMut, BytesMut};

use super::limits;
use crate::error::{Error, Result};
use crate::types::{RawString, UserName};

/// Keyword that opens a download request.
pub const GET: &[u8] = b"GET";
/// Keyword that opens a push delivery.
pub const SEND: &[u8] = b"SEND";
/// The answer to every refused request, without terminator (§4.2).
pub const INVALID_REQUEST: &[u8] = b"INVALID REQUEST";
/// The acceptor reads at most this many bytes of the request line in one read (§4.1).
pub const MAX_REQUEST_LINE: usize = 2048;
/// The letter that selects range mode (§4.2) and that D answers a push with (§4.3).
pub const RANGE_MODE: u8 = b'M';
/// Outstanding range records an uploader keeps (§4.2).
pub const MAX_OUTSTANDING_RANGES: usize = 512;

fn invalid(msg: &'static str, field: &'static str, reason: &'static str) -> Error {
    Error::Invalid { msg, field, reason }
}

/// How the data is requested (§4.2).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Mode {
    /// Decimal start offset: the uploader sends raw bytes from there to the end of the file.
    Offset(u64),
    /// The letter `M`: the downloader sends [`RangeRecord`]s and the uploader answers each.
    Ranges,
}

impl Mode {
    fn parse(msg: &'static str, tok: &[u8]) -> Result<Self> {
        if tok == [RANGE_MODE] {
            return Ok(Self::Ranges);
        }
        parse_decimal(msg, tok).map(Self::Offset)
    }

    fn put(self, dst: &mut BytesMut) {
        match self {
            Self::Offset(n) => dst.put_slice(n.to_string().as_bytes()),
            Self::Ranges => dst.put_u8(RANGE_MODE),
        }
    }
}

fn parse_decimal(msg: &'static str, tok: &[u8]) -> Result<u64> {
    if tok.is_empty() || tok.len() > 20 || !tok.iter().all(u8::is_ascii_digit) {
        return Err(invalid(msg, "number", "not a decimal number"));
    }
    let mut v: u64 = 0;
    for &d in tok {
        v = v
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(d - b'0')))
            .ok_or_else(|| invalid(msg, "number", "number out of range"))?;
    }
    Ok(v)
}

/// Strip trailing bytes a sender may have appended: spaces, CR, LF and NULs.
fn trim_end(mut b: &[u8]) -> &[u8] {
    while let [rest @ .., b' ' | b'\r' | b'\n' | 0] = b {
        b = rest;
    }
    b
}

/// Parse `<NAME> "<PATH>" <token>`; returns the three parts. A line that stops early (no space
/// after the name, no closing quote, no token) is [`Error::Truncated`] so that a reader can wait
/// for more bytes; any other defect is [`Error::Invalid`].
fn parse_line<'a>(msg: &'static str, line: &'a [u8]) -> Result<(&'a [u8], &'a [u8], &'a [u8])> {
    let trunc = |field| Error::Truncated { msg, field };
    let sp = line
        .iter()
        .position(|&b| b == b' ')
        .ok_or_else(|| trunc("name"))?;
    let (name, rest) = (&line[..sp], &line[sp + 1..]);
    if name.is_empty() || name.len() > limits::NAME {
        return Err(invalid(msg, "name", "empty or longer than 61 bytes"));
    }
    let rest = rest
        .strip_prefix(b"\"")
        .ok_or_else(|| invalid(msg, "path", "missing opening quote"))?;
    let q = rest
        .iter()
        .position(|&b| b == b'"')
        .ok_or_else(|| trunc("path"))?;
    let (path, rest) = (&rest[..q], &rest[q + 1..]);
    if path.len() > limits::PATH {
        return Err(invalid(msg, "path", "longer than 900 bytes"));
    }
    let tok = rest.strip_prefix(b" ").ok_or_else(|| trunc("separator"))?;
    let tok = trim_end(tok);
    if tok.is_empty() {
        return Err(trunc("token"));
    }
    Ok((name, path, tok))
}

fn put_line(
    dst: &mut BytesMut,
    msg: &'static str,
    name: &UserName,
    path: &RawString,
    token: impl FnOnce(&mut BytesMut),
) -> Result<()> {
    let n = name.as_bytes();
    if n.is_empty() || n.len() > limits::NAME || n.contains(&b' ') {
        return Err(invalid(msg, "name", "empty, too long or contains a space"));
    }
    let p = path.as_bytes();
    if p.len() > limits::PATH || p.contains(&b'"') {
        return Err(invalid(msg, "path", "too long or contains a double quote"));
    }
    dst.put_slice(n);
    dst.put_slice(b" \"");
    dst.put_slice(p);
    dst.put_slice(b"\" ");
    token(dst);
    Ok(())
}

/// The line after `GET` (D→U, §4.2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GetRequest {
    /// D's own user name, as U saw it in the `0x1FB8`; no spaces.
    pub name: UserName,
    /// The path, as in the `0x1FB8`; no double quotes.
    pub path: RawString,
    /// Offset mode or range mode.
    pub mode: Mode,
}

impl GetRequest {
    /// Parse the bytes after the `GET` keyword.
    pub fn parse(line: &[u8]) -> Result<Self> {
        let (name, path, tok) = parse_line("GetRequest", line)?;
        Ok(Self {
            name: UserName(RawString::new(name)?),
            path: RawString::new(path)?,
            mode: Mode::parse("GetRequest", tok)?,
        })
    }

    /// Append the line (without the `GET` keyword).
    pub fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        put_line(dst, "GetRequest", &self.name, &self.path, |d| {
            self.mode.put(d);
        })
    }

    /// The full bytes to write after the greeting digit: `GET` plus the line, ready for one
    /// `write` (the acceptor reads the line in the same read as the keyword, §4.1).
    pub fn to_wire(&self) -> Result<BytesMut> {
        let mut b = BytesMut::from(GET);
        self.encode(&mut b)?;
        Ok(b)
    }
}

/// The line after `SEND` (U→D, §4.3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SendRequest {
    /// U's own user name; no spaces.
    pub name: UserName,
    /// The path exactly as in the `0x1FD6`.
    pub path: RawString,
    /// The size in bytes U has on disk, ASCII decimal.
    pub size: u64,
}

impl SendRequest {
    /// Parse the bytes after the `SEND` keyword.
    pub fn parse(line: &[u8]) -> Result<Self> {
        let (name, path, tok) = parse_line("SendRequest", line)?;
        Ok(Self {
            name: UserName(RawString::new(name)?),
            path: RawString::new(path)?,
            size: parse_decimal("SendRequest", tok)?,
        })
    }

    /// Append the line (without the `SEND` keyword).
    pub fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        put_line(dst, "SendRequest", &self.name, &self.path, |d| {
            d.put_slice(self.size.to_string().as_bytes());
        })
    }

    /// `SEND` plus the line, ready for one `write`.
    pub fn to_wire(&self) -> Result<BytesMut> {
        let mut b = BytesMut::from(SEND);
        self.encode(&mut b)?;
        Ok(b)
    }
}

/// D's answer to a `SEND` line (§4.3 step 5): the resume offset in ASCII decimal, or the letter
/// `M` for range mode. Same token syntax as the end of a [`GetRequest`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PushReply(pub Mode);

impl PushReply {
    /// Parse the answer; trailing NULs, CR, LF and spaces are ignored.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let tok = trim_end(bytes);
        if tok.is_empty() {
            return Err(Error::Truncated {
                msg: "PushReply",
                field: "token",
            });
        }
        Mode::parse("PushReply", tok).map(Self)
    }

    /// The bytes to send.
    #[must_use]
    pub fn to_wire(self) -> BytesMut {
        let mut b = BytesMut::new();
        self.0.put(&mut b);
        b
    }
}

/// The size U announces in answer to a `GET`: ASCII decimal, no terminator (§4.2).
#[must_use]
pub fn size_text(size: u64) -> String {
    size.to_string()
}

/// How many bytes D reads as U's size text when it expects a file of `expected` bytes: exactly the
/// number of digits of `expected` (§4.2). Never 0.
#[must_use]
pub fn size_text_len(expected: u64) -> usize {
    // ilog10 of a non-zero value is the digit count minus one.
    expected.checked_ilog10().map_or(1, |d| d as usize + 1)
}

/// Check the size text `received` against the size D `expected` (§4.2): it must be the decimal of
/// that size, byte for byte, with nothing before or after it. A mismatch means D drops the
/// connection.
pub fn verify_size_text(received: &[u8], expected: u64) -> Result<()> {
    if received == size_text(expected).as_bytes() {
        Ok(())
    } else {
        Err(invalid(
            "SizeText",
            "size",
            "differs from the expected size",
        ))
    }
}

/// One 8-byte range record (§4.2): `start` (first byte) and `end` (one past the last byte), both
/// `u32le`. The downloader sends them as requests; the uploader sends one as the header of every
/// answer.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RangeRecord {
    /// First byte.
    pub start: u32,
    /// One past the last byte.
    pub end: u32,
}

/// What an uploader does with a request record (§4.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum RangeAction {
    /// `(0xFFFFFFFE, 0xFFFFFFFE)`: ignored.
    Ignore,
    /// `(0, 0)`: clear all outstanding requests.
    Clear,
    /// Anything else: queue the range.
    Request,
}

impl RangeRecord {
    /// Encoded length.
    pub const LEN: usize = 8;
    /// The record the uploader ignores.
    pub const IGNORED: Self = Self {
        start: 0xFFFF_FFFE,
        end: 0xFFFF_FFFE,
    };
    /// The record that clears the uploader's outstanding requests.
    pub const CLEAR: Self = Self { start: 0, end: 0 };

    /// Decode 8 bytes.
    #[must_use]
    pub fn from_bytes(b: [u8; 8]) -> Self {
        Self {
            start: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            end: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }

    /// Encode to 8 bytes.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&self.start.to_le_bytes());
        b[4..].copy_from_slice(&self.end.to_le_bytes());
        b
    }

    /// Number of bytes the record spans; 0 when `end <= start` (which a downloader rejects in a
    /// response header).
    #[must_use]
    pub fn len(self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    /// True when the record spans no bytes.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// How an uploader treats this request record.
    #[must_use]
    pub fn action(self) -> RangeAction {
        if self == Self::IGNORED {
            RangeAction::Ignore
        } else if self == Self::CLEAR {
            RangeAction::Clear
        } else {
            RangeAction::Request
        }
    }
}
