//! Cursor reader and writer helpers shared by all message modules.

use std::net::Ipv4Addr;

use bytes::{BufMut, BytesMut};

use crate::error::{Error, Result};
use crate::types::RawString;

/// Forward-only reader over a payload. Every method names the field it reads for error context.
pub(crate) struct Reader<'a> {
    msg: &'static str,
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(msg: &'static str, buf: &'a [u8]) -> Self {
        Self { msg, buf }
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
        let s = RawString::from_wire(&self.buf[..end]);
        self.buf = &self.buf[end + 1..];
        Ok(s)
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.buf)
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
