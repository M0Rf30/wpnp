//! Cursor reader and writer helpers shared by all message modules.

use std::net::Ipv4Addr;

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::{Error, Result};
use crate::types::RawString;

/// Forward-only reader over a payload. Every method names the field it reads for error context.
///
/// Built over a [`Bytes`] it hands out strings and opaque tails as slices of that buffer (no
/// copy); built over a plain slice it copies them.
pub(crate) struct Reader<'a> {
    msg: &'static str,
    /// The buffer `buf` is a part of, when it is shared.
    base: Option<&'a Bytes>,
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Reader over a shared buffer; strings and tails are sliced out of it.
    pub(crate) fn new(msg: &'static str, payload: &'a Bytes) -> Self {
        Self {
            msg,
            base: Some(payload),
            buf: payload,
        }
    }

    /// Reader over a plain slice; strings and tails are copied.
    pub(crate) fn from_slice(msg: &'static str, buf: &'a [u8]) -> Self {
        Self {
            msg,
            base: None,
            buf,
        }
    }

    /// A reader over `part`, which must lie inside the buffer this one reads; it shares the
    /// same source.
    pub(crate) fn sub(&self, msg: &'static str, part: &'a [u8]) -> Self {
        Self {
            msg,
            base: self.base,
            buf: part,
        }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len()
    }

    fn truncated(&self, field: &'static str) -> Error {
        Error::Truncated {
            msg: self.msg,
            field,
        }
    }

    /// `part` (a slice of the bytes read so far) as an owned [`Bytes`].
    fn own(&self, part: &[u8]) -> Bytes {
        match self.base {
            Some(base) if !part.is_empty() => base.slice_ref(part),
            _ => Bytes::copy_from_slice(part),
        }
    }

    pub(crate) fn bytes(&mut self, n: usize, field: &'static str) -> Result<&'a [u8]> {
        if self.buf.len() < n {
            return Err(self.truncated(field));
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self, field: &'static str) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.bytes(N, field)?);
        Ok(out)
    }

    /// `N` bytes as a borrowed array.
    pub(crate) fn array_ref<const N: usize>(&mut self, field: &'static str) -> Result<&'a [u8; N]> {
        let b = self.bytes(N, field)?;
        // `bytes` returned exactly `N` bytes.
        b.try_into().map_err(|_| self.truncated(field))
    }

    pub(crate) fn u8(&mut self, field: &'static str) -> Result<u8> {
        Ok(self.array::<1>(field)?[0])
    }

    pub(crate) fn u16(&mut self, field: &'static str) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array(field)?))
    }

    pub(crate) fn u32(&mut self, field: &'static str) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array(field)?))
    }

    /// IPv4 address in network order (first octet first).
    pub(crate) fn ipv4(&mut self, field: &'static str) -> Result<Ipv4Addr> {
        Ok(Ipv4Addr::from(self.array::<4>(field)?))
    }

    /// NUL-terminated string; the NUL is consumed and not returned.
    pub(crate) fn cstr(&mut self, field: &'static str) -> Result<RawString> {
        let Some(end) = self.buf.iter().position(|&b| b == 0) else {
            return Err(self.truncated(field));
        };
        let (text, tail) = (&self.buf[..end], &self.buf[end + 1..]);
        self.buf = tail;
        Ok(RawString::from_shared(self.own(text)))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// String up to the next NUL (consumed) or the end of the payload (chat tolerance, 06-chat
    /// §2.1). Fails when no bytes are left at all.
    pub(crate) fn cstr_lenient(&mut self, field: &'static str) -> Result<RawString> {
        if self.buf.is_empty() {
            return Err(self.truncated(field));
        }
        Ok(self.cstr_or_empty())
    }

    /// Like [`Reader::cstr_lenient`], but an exhausted payload reads as the empty string.
    pub(crate) fn cstr_or_empty(&mut self) -> RawString {
        let end = self
            .buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.buf.len());
        let text = &self.buf[..end];
        self.buf = &self.buf[(end + 1).min(self.buf.len())..];
        RawString::from_shared(self.own(text))
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.buf)
    }

    /// The remaining bytes as an owned [`Bytes`] (shared with the payload when possible).
    pub(crate) fn rest_shared(&mut self) -> Bytes {
        let part = self.rest();
        self.own(part)
    }

    /// Fail when bytes are left over.
    pub(crate) fn finish(self) -> Result<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingBytes {
                msg: self.msg,
                extra: self.buf.len(),
            })
        }
    }
}

/// Write a NUL-terminated string.
pub(crate) fn put_cstr(dst: &mut BytesMut, s: &RawString) {
    dst.put_slice(s.as_bytes());
    dst.put_u8(0);
}

pub(crate) fn put_ipv4(dst: &mut BytesMut, ip: Ipv4Addr) {
    dst.put_slice(&ip.octets());
}

/// Check a sender-side limit on a string's length (without terminator).
pub(crate) fn check_len(
    msg: &'static str,
    field: &'static str,
    len: usize,
    max: usize,
) -> Result<()> {
    if len > max {
        Err(Error::TooLong {
            msg,
            field,
            len,
            max,
        })
    } else {
        Ok(())
    }
}
