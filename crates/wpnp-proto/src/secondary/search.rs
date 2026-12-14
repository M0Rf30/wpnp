//! Search messages (03-secondary §8).

use std::net::{Ipv4Addr, SocketAddrV4};

use bytes::{BufMut, Bytes, BytesMut};

use super::limits;
use crate::Payload;
use crate::error::{Error, Result};
use crate::search::{Keywords, MediaCode, SearchFilter};
use crate::types::{LineType, QueueStatus, RawString, SharedFile, UserName};
use crate::wire::{Reader, check_len, put_cstr, put_ipv4};

/// `0x1771` keyword search, S→P (03-secondary §8.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KeywordSearch {
    /// Chosen by the secondary, echoed in every result.
    pub search_id: u32,
    /// Minimum line type and media selection.
    pub filter: SearchFilter,
    /// Search words (see [`Keywords`] for how a primary reads them); at most 400 bytes.
    pub keywords: RawString,
    /// Second string; empty for a normal search; at most 400 bytes.
    pub second: RawString,
}

impl KeywordSearch {
    /// A search for `keywords` with no restrictions and an empty second string.
    #[must_use]
    pub fn new(search_id: u32, keywords: RawString) -> Self {
        Self {
            search_id,
            filter: SearchFilter::default(),
            keywords,
            second: RawString::EMPTY,
        }
    }

    /// Drop results from users below `line_type`.
    #[must_use]
    pub fn with_min_line_type(mut self, line_type: LineType) -> Self {
        self.filter.min_line_type = line_type;
        self
    }

    /// Restrict the media type.
    #[must_use]
    pub fn with_media(mut self, media: MediaCode) -> Self {
        self.filter.media = media;
        self
    }

    /// The required terms a primary extracts from [`KeywordSearch::keywords`].
    #[must_use]
    pub fn terms(&self) -> Keywords {
        Keywords::parse(self.keywords.as_bytes())
    }

    fn validate(&self) -> Result<()> {
        check_len(
            "KeywordSearch",
            "keywords",
            self.keywords.len(),
            limits::SEARCH_STRING,
        )?;
        check_len(
            "KeywordSearch",
            "second string",
            self.second.len(),
            limits::SEARCH_STRING,
        )
    }
}

impl Payload for KeywordSearch {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("KeywordSearch", payload);
        let search_id = r.u32("search ID")?;
        let filter = SearchFilter::read(&mut r)?;
        let keywords = r.cstr("keywords")?;
        let second = r.cstr("second string")?;
        let m = Self {
            search_id,
            filter,
            keywords,
            second,
        };
        m.validate()?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        self.validate()?;
        dst.put_u32_le(self.search_id);
        self.filter.write(dst);
        put_cstr(dst, &self.keywords);
        put_cstr(dst, &self.second);
        Ok(())
    }
}

/// `0x1772` hash search, S→P (03-secondary §8.2). Payload length is exactly 24.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HashSearch {
    /// Chosen by the secondary.
    pub search_id: u32,
    /// Minimum line type and media byte.
    pub filter: SearchFilter,
    /// The 16-byte file digest.
    pub digest: [u8; 16],
}

impl Payload for HashSearch {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        if payload.len() != 24 {
            return Err(Error::BadLength {
                msg: "HashSearch",
                expected: 24,
                got: payload.len(),
            });
        }
        let mut r = Reader::new("HashSearch", payload);
        let search_id = r.u32("search ID")?;
        let filter = SearchFilter::read(&mut r)?;
        let digest = r.array("digest")?;
        r.finish()?;
        Ok(Self {
            search_id,
            filter,
            digest,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u32_le(self.search_id);
        self.filter.write(dst);
        dst.put_slice(&self.digest);
        Ok(())
    }
}

/// `0x1775` stop search, S→P (03-secondary §8.6, **UNVERIFIED** reaction).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StopSearch {
    /// ID of the search to stop.
    pub search_id: u32,
}

impl Payload for StopSearch {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("StopSearch", payload);
        let search_id = r.u32("search ID")?;
        Ok(Self { search_id })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u32_le(self.search_id);
        Ok(())
    }
}

/// `0x177A` search result, P→S: one packet per matching file (03-secondary §8.5).
///
/// Bytes after the queue-status string are ignored when decoding.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct SearchResult {
    /// The search ID from the query.
    pub search_id: u32,
    /// IPv4 of the primary the owner is attached to (with [`Self::primary_udp_port`] this is what
    /// whois, PM and browse address; see [`PeerId::new`](crate::types::PeerId::new)).
    pub primary_ip: Ipv4Addr,
    /// UDP port of that primary.
    pub primary_udp_port: u16,
    /// Opaque relay tag, ignored by receivers.
    pub relay_tag: [u8; 5],
    /// The file: path, hash, size and optional metadata.
    pub file: SharedFile,
    /// Owner's line type (low 4 bits of the wire byte).
    pub line_type: LineType,
    /// High 4 bits of the line-type byte; 0 in all captures.
    pub line_flags: u8,
    /// Owner's IPv4, used for pings.
    pub owner_ip: Ipv4Addr,
    /// Owner's full user name.
    pub user: UserName,
    /// Owner's queue-status text.
    pub queue_status: QueueStatus,
}

impl SearchResult {
    /// A result for `file` owned by `user`, whose primary is at `primary` (IP and UDP port) and
    /// whose own address is `owner_ip`. The relay tag is zero, the line type unknown, the flags 0;
    /// set those fields afterwards.
    #[must_use]
    pub fn new(
        search_id: u32,
        primary: SocketAddrV4,
        file: SharedFile,
        owner_ip: Ipv4Addr,
        user: UserName,
        queue_status: QueueStatus,
    ) -> Self {
        Self {
            search_id,
            primary_ip: *primary.ip(),
            primary_udp_port: primary.port(),
            relay_tag: [0; 5],
            file,
            line_type: LineType::Unknown,
            line_flags: 0,
            owner_ip,
            user,
            queue_status,
        }
    }

    /// The owner's primary: its IP and UDP port.
    #[must_use]
    pub fn primary_addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.primary_ip, self.primary_udp_port)
    }
}

impl Payload for SearchResult {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("SearchResult", payload);
        let search_id = r.u32("search ID")?;
        let primary_ip = r.ipv4("primary IP")?;
        let primary_udp_port = r.u16("primary UDP port")?;
        let relay_tag = r.array("relay tag")?;
        let file = SharedFile::read(&mut r)?;
        let lt = r.u8("line type")?;
        let owner_ip = r.ipv4("owner IP")?;
        let user = UserName(r.cstr("user name")?);
        let queue_status = QueueStatus(r.cstr("queue status")?);
        Ok(Self {
            search_id,
            primary_ip,
            primary_udp_port,
            relay_tag,
            file,
            line_type: LineType::from_u8(lt & 0x0F),
            line_flags: lt & 0xF0,
            owner_ip,
            user,
            queue_status,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u32_le(self.search_id);
        put_ipv4(dst, self.primary_ip);
        dst.put_u16_le(self.primary_udp_port);
        dst.put_slice(&self.relay_tag);
        self.file.write(dst);
        dst.put_u8((self.line_type.to_u8() & 0x0F) | (self.line_flags & 0xF0));
        put_ipv4(dst, self.owner_ip);
        put_cstr(dst, &self.user.0);
        put_cstr(dst, &self.queue_status.0);
        Ok(())
    }
}
