//! Peer-cache data formats (02-peer-cache): node records, the byte layout of a cache session and
//! the community blocklist.
//!
//! The chain cipher that protects the records of a cache session lives in `wpnp-cipher`; this
//! module only handles the plaintext shapes.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4};

use bytes::{BufMut, Bytes, BytesMut};

use crate::Payload;
use crate::error::{Error, Result};
use crate::types::RawString;
use crate::wire::{Reader, put_ipv4};

// ---------------------------------------------------------------------------------------------
// Node record
// ---------------------------------------------------------------------------------------------

/// A 12-byte node record (02-peer-cache §4). Also the element of `0x03A1` (03-secondary §7.8).
///
/// Build one with [`NodeRecord::new`]; the struct is `#[non_exhaustive]` because the spec marks
/// parts of the record layout as unverified.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct NodeRecord {
    /// Node address, network order on the wire.
    pub ip: Ipv4Addr,
    /// UDP port (`u16le`), usually 6257.
    pub udp_port: u16,
    /// TCP port (`u16le`), usually 6699.
    pub tcp_port: u16,
    /// The node's spare primary link slots (02-peer-cache §4, VERIFIED); receivers clamp it to
    /// [`NodeRecord::SPARE_MAX`].
    pub spare_primary: u8,
    /// The node's spare secondary slots (02-peer-cache §4, VERIFIED); clamped like
    /// [`spare_primary`](Self::spare_primary).
    pub spare_secondary: u8,
    /// Seconds since the sender last saw the node (`u16le`).
    pub age_s: u16,
}

impl NodeRecord {
    /// Encoded length.
    pub const LEN: usize = 12;
    /// Receivers clamp both spare counts to this value when storing a record (02-peer-cache §4).
    pub const SPARE_MAX: u8 = 4;

    /// A record for the node at `ip`, with no spare slots and age 0.
    #[must_use]
    pub fn new(ip: Ipv4Addr, udp_port: u16, tcp_port: u16) -> Self {
        Self {
            ip,
            udp_port,
            tcp_port,
            spare_primary: 0,
            spare_secondary: 0,
            age_s: 0,
        }
    }

    /// Where the node listens for UDP.
    #[must_use]
    pub fn udp_addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.ip, self.udp_port)
    }

    /// Where the node accepts TCP connections.
    #[must_use]
    pub fn tcp_addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.ip, self.tcp_port)
    }

    /// Parse one record.
    #[must_use]
    pub fn from_bytes(b: &[u8; Self::LEN]) -> Self {
        Self {
            ip: Ipv4Addr::new(b[0], b[1], b[2], b[3]),
            udp_port: u16::from_le_bytes([b[4], b[5]]),
            tcp_port: u16::from_le_bytes([b[6], b[7]]),
            spare_primary: b[8],
            spare_secondary: b[9],
            age_s: u16::from_le_bytes([b[10], b[11]]),
        }
    }

    /// Serialise to the 12-byte layout.
    #[must_use]
    pub fn to_array(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..4].copy_from_slice(&self.ip.octets());
        out[4..6].copy_from_slice(&self.udp_port.to_le_bytes());
        out[6..8].copy_from_slice(&self.tcp_port.to_le_bytes());
        out[8] = self.spare_primary;
        out[9] = self.spare_secondary;
        out[10..].copy_from_slice(&self.age_s.to_le_bytes());
        out
    }

    /// Copy with both spare counts clamped, as a receiver stores them.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            spare_primary: self.spare_primary.min(Self::SPARE_MAX),
            spare_secondary: self.spare_secondary.min(Self::SPARE_MAX),
            ..self
        }
    }

    /// Recommended sanity filter (02-peer-cache §4.1 step 1, not original-client behaviour):
    /// address not `0.0.0.0`, both ports non-zero, TCP port not 65535.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        !self.ip.is_unspecified()
            && self.udp_port != 0
            && self.tcp_port != 0
            && self.tcp_port != u16::MAX
    }

    /// Split a buffer into records, `len / 12` of them; a trailing partial record is ignored
    /// (02-peer-cache §3).
    #[must_use]
    pub fn decode_list(buf: &[u8]) -> Vec<Self> {
        buf.as_chunks::<{ Self::LEN }>()
            .0
            .iter()
            .map(Self::from_bytes)
            .collect()
    }

    /// Append records back to back.
    pub fn encode_list(records: &[Self], dst: &mut BytesMut) {
        dst.reserve(records.len() * Self::LEN);
        for r in records {
            dst.put_slice(&r.to_array());
        }
    }
}

impl Payload for NodeRecord {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let a: &[u8; Self::LEN] = payload[..].try_into().map_err(|_| Error::BadLength {
            msg: "NodeRecord",
            expected: Self::LEN,
            got: payload.len(),
        })?;
        Ok(Self::from_bytes(a))
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        put_ipv4(dst, self.ip);
        dst.put_u16_le(self.udp_port);
        dst.put_u16_le(self.tcp_port);
        dst.put_u8(self.spare_primary);
        dst.put_u8(self.spare_secondary);
        dst.put_u16_le(self.age_s);
        Ok(())
    }
}

/// Keep [usable](NodeRecord::is_usable) records and drop repeated addresses (first one wins), as
/// recommended in 02-peer-cache §4.1 steps 1–2. Order is preserved.
#[must_use]
pub fn sanitize_nodes(records: impl IntoIterator<Item = NodeRecord>) -> Vec<NodeRecord> {
    let mut seen = HashSet::new();
    records
        .into_iter()
        .filter(|r| r.is_usable() && seen.insert(r.ip))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Cache session layout
// ---------------------------------------------------------------------------------------------

/// The pieces of a cache session byte stream (02-peer-cache §3), borrowed from the raw bytes.
///
/// The records are still chain-encoded; decode them with `wpnp-cipher` and then
/// [`NodeRecord::decode_list`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CacheSession<'a> {
    /// Greeting digit, ASCII `'0'..='9'` (value ignored).
    pub greeting: u8,
    /// Key block with ID `0x54`; not needed to decode the records.
    pub block: &'a [u8; 16],
    /// IV of the chain cipher.
    pub iv: &'a [u8; 12],
    /// Encoded records, `12 × R` bytes (a trailing partial record is left in place).
    pub encoded_records: &'a [u8],
}

impl<'a> CacheSession<'a> {
    /// Length of a live session: `1 + 16 + 12 + 10 × 12`.
    pub const LIVE_LEN: usize = 149;
    /// Records sent by live caches.
    pub const LIVE_RECORDS: usize = 10;
    /// Bytes before the first record: digit, block and IV.
    pub const PREFIX_LEN: usize = 1 + 16 + 12;

    /// Split the raw bytes received from a cache.
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        let mut r = Reader::from_slice("CacheSession", raw);
        let greeting = r.u8("greeting")?;
        let block = r.array_ref::<16>("block")?;
        let iv = r.array_ref::<12>("iv")?;
        let encoded_records = r.rest();
        Ok(Self {
            greeting,
            block,
            iv,
            encoded_records,
        })
    }

    /// The bytes a cache server sends (02-peer-cache §6): the greeting digit, a `0x54` key
    /// block, the IV of the chain cipher and the records, already chain-encoded with
    /// `wpnp-cipher`. `greeting` is an ASCII digit; its value is ignored by clients.
    ///
    /// The result parses back with [`CacheSession::parse`].
    pub fn build(
        greeting: u8,
        block: &[u8; 16],
        iv: &[u8; 12],
        encoded_records: &[u8],
    ) -> Result<Vec<u8>> {
        if !greeting.is_ascii_digit() {
            return Err(Error::Invalid {
                msg: "CacheSession",
                field: "greeting",
                reason: "not an ASCII digit",
            });
        }
        if !encoded_records.len().is_multiple_of(NodeRecord::LEN) {
            return Err(Error::Invalid {
                msg: "CacheSession",
                field: "records",
                reason: "not a whole number of 12-byte records",
            });
        }
        let mut out = Vec::with_capacity(Self::PREFIX_LEN + encoded_records.len());
        out.push(greeting);
        out.extend_from_slice(block);
        out.extend_from_slice(iv);
        out.extend_from_slice(encoded_records);
        Ok(out)
    }

    /// Number of whole records present.
    #[must_use]
    pub fn record_count(&self) -> usize {
        self.encoded_records.len() / NodeRecord::LEN
    }
}

// ---------------------------------------------------------------------------------------------
// Blocklist
// ---------------------------------------------------------------------------------------------

/// One `label:first-last` line of the blocklist (02-peer-cache §8.3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BlockRange {
    /// Label before the colon; may contain spaces and tabs.
    pub label: RawString,
    /// First blocked address (inclusive).
    pub first: Ipv4Addr,
    /// Last blocked address (inclusive).
    pub last: Ipv4Addr,
}

impl BlockRange {
    /// True when `ip` lies in the range, compared as 32-bit integers.
    #[must_use]
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(self.first)..=u32::from(self.last)).contains(&u32::from(ip))
    }

    /// Parse one line without its `\n`. `None` for lines the spec skips: no colon or dash, an
    /// unparseable address, or an address of `0.0.0.0`.
    #[must_use]
    pub fn parse_line(line: &[u8]) -> Option<Self> {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        // Addresses never contain `:`, so the last colon separates the label.
        let colon = line.iter().rposition(|&b| b == b':')?;
        let (label, range) = (&line[..colon], &line[colon + 1..]);
        let dash = range.iter().position(|&b| b == b'-')?;
        let first = parse_quad(&range[..dash])?;
        let last = parse_quad(&range[dash + 1..])?;
        if first.is_unspecified() || last.is_unspecified() {
            return None;
        }
        Some(Self {
            label: RawString::new(label).ok()?,
            first,
            last,
        })
    }
}

fn parse_quad(b: &[u8]) -> Option<Ipv4Addr> {
    std::str::from_utf8(b).ok()?.trim().parse().ok()
}

/// A parsed blocklist with address lookup (02-peer-cache §8.3).
#[derive(Clone, Default, Debug)]
pub struct Blocklist {
    ranges: Vec<BlockRange>,
    /// Sorted, non-overlapping, non-adjacent `(first, last)` pairs for binary search.
    merged: Vec<(u32, u32)>,
}

impl Blocklist {
    /// Parse the text body: lines ended by `\n`, a final line without terminator counts too.
    /// Skipped lines are dropped silently, as the spec prescribes.
    #[must_use]
    pub fn parse(text: &[u8]) -> Self {
        Self::from_ranges(
            text.split(|&b| b == b'\n')
                .filter_map(BlockRange::parse_line)
                .collect(),
        )
    }

    /// Parse a service response: `u32le` byte count followed by that many bytes of text.
    ///
    /// Bytes after the announced count are ignored; fewer bytes than announced is an error.
    pub fn parse_stream(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::from_slice("Blocklist", raw);
        let n = r.u32("length")? as usize;
        Ok(Self::parse(r.bytes(n, "text")?))
    }

    /// Build from ranges (keeps their order for [`Blocklist::ranges`]).
    #[must_use]
    pub fn from_ranges(ranges: Vec<BlockRange>) -> Self {
        let mut v: Vec<(u32, u32)> = ranges
            .iter()
            .map(|r| (u32::from(r.first), u32::from(r.last)))
            .filter(|(a, b)| a <= b)
            .collect();
        v.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(v.len());
        for (a, b) in v {
            match merged.last_mut() {
                Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        Self { ranges, merged }
    }

    /// The ranges in file order.
    #[must_use]
    pub fn ranges(&self) -> &[BlockRange] {
        &self.ranges
    }

    /// Number of ranges.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// True when there are no ranges.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// True when `ip` lies in any range.
    #[must_use]
    pub fn is_blocked(&self, ip: Ipv4Addr) -> bool {
        let x = u32::from(ip);
        let i = self.merged.partition_point(|&(first, _)| first <= x);
        i > 0 && x <= self.merged[i - 1].1
    }

    /// The first range in file order that contains `ip` (for its label).
    #[must_use]
    pub fn find(&self, ip: Ipv4Addr) -> Option<&BlockRange> {
        self.ranges.iter().find(|r| r.contains(ip))
    }
}
