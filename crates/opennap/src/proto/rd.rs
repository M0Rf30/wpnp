//! Typed field reader used by the message decoders.

use std::net::Ipv4Addr;

use super::args::{Args, parse_u64};
use super::text::Text;
use super::types::{Level, LinkSpeed, u32_to_ip};
use crate::error::Error;

pub(crate) struct Rd<'a> {
    pub ty: u16,
    pub a: Args<'a>,
}

impl<'a> Rd<'a> {
    pub fn new(ty: u16, payload: &'a [u8]) -> Self {
        Self {
            ty,
            a: Args::new(payload),
        }
    }

    pub fn err(&self, reason: &'static str) -> Error {
        Error::Malformed {
            ty: self.ty,
            reason,
        }
    }

    /// A bare word (nicks, channel names, hashes).
    pub fn word(&mut self, what: &'static str) -> Result<Text, Error> {
        self.a.word().map(Text::copy).ok_or_else(|| self.err(what))
    }

    pub fn opt_word(&mut self) -> Option<Text> {
        self.a.word().map(Text::copy)
    }

    /// A quoted or bare field (paths, client strings).
    pub fn field(&mut self, what: &'static str) -> Result<Text, Error> {
        self.a.field().map(Text::copy).ok_or_else(|| self.err(what))
    }

    pub fn opt_field(&mut self) -> Option<Text> {
        self.a.field().map(Text::copy)
    }

    pub fn num(&mut self, what: &'static str) -> Result<u64, Error> {
        self.a.number().ok_or_else(|| self.err(what))
    }

    pub fn num32(&mut self, what: &'static str) -> Result<u32, Error> {
        self.a.number32().ok_or_else(|| self.err(what))
    }

    pub fn port(&mut self, what: &'static str) -> Result<u16, Error> {
        u16::try_from(self.num(what)?).map_err(|_| self.err(what))
    }

    pub fn rest(&mut self) -> Text {
        Text::copy(self.a.rest())
    }

    /// Free text that a server may have wrapped in one pair of quotes (`404 "text"`).
    pub fn rest_unquoted(&mut self) -> Text {
        let r = self.a.rest();
        match r {
            [b'"', inner @ .., b'"'] => Text::copy(inner),
            _ => Text::copy(r),
        }
    }

    pub fn field_or_rest(&mut self) -> Text {
        Text::copy(self.a.field_or_rest())
    }

    /// An optional trailing reason: nothing, a quoted field or free text.
    pub fn opt_reason(&mut self) -> Option<Text> {
        if self.a.is_empty() {
            None
        } else {
            Some(self.field_or_rest())
        }
    }

    /// A speed that must be in the enum (login time).
    pub fn speed_strict(&mut self) -> Result<LinkSpeed, Error> {
        let n = self.num32("bad speed")?;
        LinkSpeed::from_u32(n).ok_or(Error::InvalidSpeed(n))
    }

    /// A speed received from a server: out-of-range values are `Unknown`.
    pub fn speed(&mut self) -> Result<LinkSpeed, Error> {
        Ok(LinkSpeed::from_u32_lossy(self.num32("bad speed")?))
    }

    /// A decimal-LE address (07 §1.1).
    pub fn ip(&mut self) -> Result<Ipv4Addr, Error> {
        Ok(u32_to_ip(self.num32("bad address")?))
    }

    pub fn level(&mut self) -> Result<Level, Error> {
        let w = self.a.field().ok_or_else(|| self.err("missing level"))?;
        Level::from_name(w)
            .or_else(|| {
                parse_u64(w)
                    .and_then(|n| u8::try_from(n).ok())
                    .and_then(Level::from_u8)
            })
            .ok_or_else(|| self.err("unknown level"))
    }

    pub fn rest_empty(&self) -> bool {
        self.a.is_empty()
    }
}
