//! Tolerant payload cursor for chat messages (06-chat §2.1: trailing bytes are ignored and a
//! missing NUL at the end of the payload is accepted).

use std::net::Ipv4Addr;

use crate::error::{Error, Result};
use crate::types::RawString;

pub(super) struct Cur<'a> {
    msg: &'static str,
    buf: &'a [u8],
}

impl<'a> Cur<'a> {
    pub(super) fn new(msg: &'static str, buf: &'a [u8]) -> Self {
        Self { msg, buf }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn truncated(&self, field: &'static str) -> Error {
        Error::Truncated {
            msg: self.msg,
            field,
        }
    }

    pub(super) fn bytes(&mut self, n: usize, field: &'static str) -> Result<&'a [u8]> {
        if self.buf.len() < n {
            return Err(self.truncated(field));
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    pub(super) fn array<const N: usize>(&mut self, field: &'static str) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.bytes(N, field)?);
        Ok(out)
    }

    pub(super) fn u8(&mut self, field: &'static str) -> Result<u8> {
        Ok(self.array::<1>(field)?[0])
    }

    pub(super) fn u16(&mut self, field: &'static str) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array(field)?))
    }

    pub(super) fn u32(&mut self, field: &'static str) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array(field)?))
    }

    /// IPv4 address in network order.
    pub(super) fn ipv4(&mut self, field: &'static str) -> Result<Ipv4Addr> {
        Ok(Ipv4Addr::from(self.array::<4>(field)?))
    }

    /// String up to the next NUL (consumed) or the end of the payload. Fails when no bytes are
    /// left at all.
    pub(super) fn cstr(&mut self, field: &'static str) -> Result<RawString> {
        if self.buf.is_empty() {
            return Err(self.truncated(field));
        }
        Ok(self.cstr_or_empty())
    }

    /// Like [`Cur::cstr`], but an exhausted payload reads as the empty string.
    pub(super) fn cstr_or_empty(&mut self) -> RawString {
        let end = self
            .buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.buf.len());
        let s = RawString::from_wire(&self.buf[..end]);
        self.buf = &self.buf[(end + 1).min(self.buf.len())..];
        s
    }

    /// Strict variant: the string must be NUL terminated inside the payload.
    pub(super) fn cstr_strict(&mut self, field: &'static str) -> Result<RawString> {
        let Some(end) = self.buf.iter().position(|&b| b == 0) else {
            return Err(self.truncated(field));
        };
        let s = RawString::from_wire(&self.buf[..end]);
        self.buf = &self.buf[end + 1..];
        Ok(s)
    }

    /// Fail on leftover bytes (used by messages whose length the host checks exactly).
    pub(super) fn finish(self) -> Result<()> {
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
