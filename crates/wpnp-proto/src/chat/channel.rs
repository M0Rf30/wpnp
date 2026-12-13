//! Channel names: `base` + `_` + 8 hex digits of the host IPv4 (as `u32le`) + 4 hex digits of the
//! host TCP port (06-chat §1).

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::error::{Error, Result};
use crate::types::RawString;

/// Length of the address suffix `_IIIIIIIIPPPP`.
pub const SUFFIX_LEN: usize = 13;

/// Longest full channel name in a login or list entry (06-chat §1, §10.2).
pub const MAX_FULL_LEN: usize = 61;

/// Shortest full name a host accepts in a login (06-chat §1).
pub const MIN_FULL_LEN: usize = 14;

/// Longest base name in a channel list entry or announcement (06-chat §1).
pub const MAX_BASE_LISTED: usize = 60;

/// Longest base name in a rename message (06-chat §5.8).
pub const MAX_BASE_RENAME: usize = 40;

/// A channel: its base name and the TCP address of its host.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ChannelName {
    /// The user-visible name without suffix.
    pub base: RawString,
    /// Where the host accepts connections.
    pub addr: SocketAddrV4,
}

impl ChannelName {
    /// A channel hosted at `ip:port`.
    #[must_use]
    pub fn new(base: RawString, ip: Ipv4Addr, port: u16) -> Self {
        Self {
            base,
            addr: SocketAddrV4::new(ip, port),
        }
    }

    /// The full name `base_IIIIIIIIPPPP` (uppercase hex, 06-chat §1).
    #[must_use]
    pub fn to_raw(&self) -> RawString {
        let mut v = Vec::with_capacity(self.base.len() + SUFFIX_LEN);
        v.extend_from_slice(self.base.as_bytes());
        v.extend_from_slice(Self::suffix(*self.addr.ip(), self.addr.port()).as_bytes());
        RawString::from_wire(&v)
    }

    /// The `_IIIIIIIIPPPP` suffix for an address.
    #[must_use]
    pub fn suffix(ip: Ipv4Addr, port: u16) -> String {
        format!("_{:08X}{:04X}", u32::from_le_bytes(ip.octets()), port)
    }

    /// Split a full name into base and host address: the last 12 bytes are hex digits (either
    /// case), the byte before them is the separator (not checked; 06-chat §1: the suffix value is
    /// never validated by hosts). Fails when the name is shorter than [`MIN_FULL_LEN`] or the
    /// tail is not hex.
    pub fn parse(full: &[u8]) -> Result<Self> {
        let bad = |reason| Error::Invalid {
            msg: "channel name",
            field: "name",
            reason,
        };
        if full.len() < MIN_FULL_LEN {
            return Err(bad("shorter than 14 bytes"));
        }
        let split = full.len() - SUFFIX_LEN;
        let hex = &full[split + 1..];
        if !hex.iter().all(u8::is_ascii_hexdigit) {
            return Err(bad("address suffix is not hexadecimal"));
        }
        // ASCII hex digits are valid UTF-8; the conversions below cannot fail.
        let s = std::str::from_utf8(hex).map_err(|_| bad("address suffix is not hexadecimal"))?;
        let ip = u32::from_str_radix(&s[..8], 16).map_err(|_| bad("bad IP digits"))?;
        let port = u16::from_str_radix(&s[8..], 16).map_err(|_| bad("bad port digits"))?;
        Ok(Self::new(
            RawString::new(&full[..split])?,
            Ipv4Addr::from(ip.to_le_bytes()),
            port,
        ))
    }

    /// The host's check on a login (06-chat §1): the name is at least 14 bytes and everything
    /// but its last 13 bytes equals the host's own base name. The suffix value is ignored.
    #[must_use]
    pub fn matches_base(full: &[u8], own_base: &[u8]) -> bool {
        full.len() >= MIN_FULL_LEN && &full[..full.len() - SUFFIX_LEN] == own_base
    }
}

impl fmt::Display for ChannelName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.to_raw(), f)
    }
}
