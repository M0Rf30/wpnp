//! UDP `'N'` search result (04-primary §10.3).

use std::net::{Ipv4Addr, SocketAddrV4};

use bytes::{BufMut, Bytes, BytesMut};

use super::{expect_letter, expect_min};
use crate::Payload;
use crate::error::Result;
use crate::types::{LineType, QueueStatus, SharedFile, UserName};
use crate::wire::{Reader, put_cstr, put_ipv4};

/// Shortest `'N'` datagram a receiver accepts (§7.0).
pub const MIN_LEN: usize = 36;

/// Length of the relay tag of `0x177A`: `'N'` and the 4-byte search id (§10.3).
pub const RELAY_TAG_LEN: usize = 5;

/// One result datagram, R→origin.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ResultDatagram {
    /// The sequence of the search frame, byte for byte.
    pub search_id: u32,
    /// The file: path, hash (with size A), size B (available) and optional media block.
    pub file: SharedFile,
    /// Owner's line type.
    pub line_type: LineType,
    /// Owner's IPv4 address.
    pub owner_ip: Ipv4Addr,
    /// Owner's full user name.
    pub owner: UserName,
    /// Owner's queue-status string.
    pub queue: QueueStatus,
}

impl Payload for ResultDatagram {
    /// Needs at least [`MIN_LEN`] bytes. A missing queue string reads as empty.
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        expect_min("ResultDatagram", p, MIN_LEN)?;
        let mut r = Reader::new("ResultDatagram", p);
        expect_letter("ResultDatagram", r.u8("type")?, b'N')?;
        let search_id = r.u32("search id")?;
        let file = SharedFile::read(&mut r)?;
        let line_type = LineType::from_u8(r.u8("line type")?);
        let owner_ip = r.ipv4("owner ip")?;
        let owner = UserName(r.cstr("owner")?);
        let queue = if r.remaining() == 0 {
            QueueStatus::default()
        } else {
            QueueStatus(r.cstr("queue")?)
        };
        Ok(Self {
            search_id,
            file,
            line_type,
            owner_ip,
            owner,
            queue,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u8(b'N');
        dst.put_u32_le(self.search_id);
        self.file.write(dst);
        dst.put_u8(self.line_type.to_u8());
        put_ipv4(dst, self.owner_ip);
        put_cstr(dst, &self.owner.0);
        put_cstr(dst, &self.queue.0);
        Ok(())
    }
}

/// The `0x177A` payload for a result datagram (§10.3 receiver step 4): the secondary's own search
/// id, the datagram's source address and port, then the datagram unchanged from its first byte.
#[must_use]
pub fn to_search_result(datagram: &[u8], secondary_search_id: u32, source: SocketAddrV4) -> Bytes {
    let mut out = BytesMut::with_capacity(10 + datagram.len());
    out.put_u32_le(secondary_search_id);
    put_ipv4(&mut out, *source.ip());
    out.put_u16_le(source.port());
    out.put_slice(datagram);
    out.freeze()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{FileHash, MediaInfo, RawString};

    #[test]
    fn round_trip_and_tag() {
        let d = ResultDatagram {
            search_id: 0x5a0a_03e8,
            file: SharedFile {
                path: RawString::new("Music\\a.mp3").unwrap(),
                hash: FileHash {
                    digest: [3; 16],
                    size: 99,
                },
                size: 99,
                media: Some(MediaInfo {
                    bitrate: 128,
                    frequency: 44100,
                    duration: 200,
                }),
            },
            line_type: LineType::Cable,
            owner_ip: Ipv4Addr::new(1, 2, 3, 4),
            owner: UserName(RawString::new("bob_12345").unwrap()),
            queue: QueueStatus::available(1, 2),
        };
        let b = d.to_bytes().unwrap();
        assert_eq!(&b[..RELAY_TAG_LEN], &[b'N', 0xe8, 0x03, 0x0a, 0x5a]);
        assert_eq!(ResultDatagram::decode(&b).unwrap(), d);
        let fwd = to_search_result(&b, 7, SocketAddrV4::new(Ipv4Addr::new(9, 9, 9, 9), 6257));
        assert_eq!(&fwd[..4], &[7, 0, 0, 0]);
        assert_eq!(&fwd[10..], &b[..]);
    }
}
