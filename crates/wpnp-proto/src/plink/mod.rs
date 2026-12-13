//! Primary ↔ primary link frames (P-frames, 04-primary §5–§6).
//!
//! After the 0x50/0x51 handshake the two primaries exchange P-frames: a 17-byte header and a
//! payload whose first byte is a letter. They are **not** `Frame`s of 03-secondary §3.
//!
//! * [`PHeader`] / [`PFrame`] — the framing (§5.1) with the duplicate checksum (§5.5), the hop
//!   limits (§5.5) and the sequence-number helpers (§5.2).
//! * [`PBody`] — the typed payloads (§6.1): heartbeat `N`, `Z`, node list `B`, keyword search
//!   `S`/`T` and hash search `U`/`V`. Other letters stay opaque and are relayed unchanged.

mod body;

use std::net::Ipv4Addr;

use bytes::{Buf, BufMut, Bytes, BytesMut};

pub use body::{HashSearchFrame, KeywordSearchFrame, PBody};

use crate::error::{Error, Result};

/// Length of the P-frame header (§5.1).
pub const HEADER_LEN: usize = 17;

/// Largest payload accepted on receive. The spec fixes only the `u16` length field; real frames
/// are far smaller (search text ≤ 800 bytes), so anything above this is treated as corruption.
pub const MAX_PAYLOAD: usize = 0x1000;

/// Longest relayed `'B'` frame, header included (04-primary §5.5 step 9).
pub const B_RELAY_MAX: usize = 0x102;

/// Number of header bytes that identify a frame regardless of hop and spare counts: origin,
/// ports and sequence (§5.5 step 2, echo suppression).
pub const IDENTITY_LEN: usize = 12;

/// First counter value of the sequence generator (§5.2).
pub const SEQUENCE_START: u32 = 1000;

/// The counter wraps to [`SEQUENCE_START`] when it reaches this value (§5.2).
pub const SEQUENCE_WRAP: u32 = 0x00F4_2400;

/// Header of a P-frame (§5.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PHeader {
    /// IPv4 address of the node that created the frame (network order on the wire).
    pub origin: Ipv4Addr,
    /// The origin's UDP port (`u16le`).
    pub udp_port: u16,
    /// The origin's TCP port (`u16le`).
    pub tcp_port: u16,
    /// Sequence number (`u32le`): 24-bit counter in the low bytes, random byte in the high byte.
    pub sequence: u32,
    /// Hops travelled so far; 0 at the origin.
    pub hop: u8,
    /// Origin's free primary link slots when it created the frame.
    pub spare_primary: u8,
    /// Origin's free secondary slots when it created the frame.
    pub spare_secondary: u8,
}

impl PHeader {
    /// Parse the 15 header bytes before the length field.
    fn from_bytes(b: &[u8]) -> Self {
        Self {
            origin: Ipv4Addr::new(b[0], b[1], b[2], b[3]),
            udp_port: u16::from_le_bytes([b[4], b[5]]),
            tcp_port: u16::from_le_bytes([b[6], b[7]]),
            sequence: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            hop: b[12],
            spare_primary: b[13],
            spare_secondary: b[14],
        }
    }

    /// The 12 identity bytes (origin, ports, sequence) used by echo suppression (§5.5 step 2).
    #[must_use]
    pub fn identity(&self) -> [u8; IDENTITY_LEN] {
        let mut out = [0u8; IDENTITY_LEN];
        out[..4].copy_from_slice(&self.origin.octets());
        out[4..6].copy_from_slice(&self.udp_port.to_le_bytes());
        out[6..8].copy_from_slice(&self.tcp_port.to_le_bytes());
        out[8..].copy_from_slice(&self.sequence.to_le_bytes());
        out
    }

    /// The 24-bit counter part of the sequence number.
    #[must_use]
    pub fn counter(&self) -> u32 {
        sequence_counter(self.sequence)
    }
}

/// Counter part (low 24 bits) of a sequence number.
#[must_use]
pub fn sequence_counter(sequence: u32) -> u32 {
    sequence & 0x00FF_FFFF
}

/// Build a sequence number from a counter and a random byte (§5.2).
#[must_use]
pub fn make_sequence(counter: u32, random: u8) -> u32 {
    (counter & 0x00FF_FFFF) | (u32::from(random) << 24)
}

/// The counter value following `counter`: incremented, wrapping to [`SEQUENCE_START`] at
/// [`SEQUENCE_WRAP`] (§5.2).
#[must_use]
pub fn next_counter(counter: u32) -> u32 {
    let next = counter.wrapping_add(1);
    if (SEQUENCE_START..SEQUENCE_WRAP).contains(&next) {
        next
    } else {
        SEQUENCE_START
    }
}

/// Hop limit of a frame type (§5.5): a received frame is relayed only while its new hop count is
/// below this value. `A`–`F` 12, `G`–`N` 11, `O`–`R` 10, `S`–`Z` 9.
#[must_use]
pub fn hop_limit(letter: u8) -> u8 {
    match letter {
        b'A'..=b'F' => 12,
        b'G'..=b'N' => 11,
        b'O'..=b'R' => 10,
        _ => 9,
    }
}

/// Output queue index of a frame whose hop count is `hop` (§5.5 step 7; lower is sent first).
///
/// Index = `hop + 1`; types `A G H I N O` use `hop / 2 + 1` (at least 3); type `B` uses
/// `hop.div_ceil(2) + 1`. Capped to the 32 queues.
#[must_use]
pub fn queue_index(letter: u8, hop: u8) -> usize {
    let hop = usize::from(hop);
    let idx = match letter {
        b'A' | b'G' | b'H' | b'I' | b'N' | b'O' => (hop / 2 + 1).max(3),
        b'B' => hop.div_ceil(2) + 1,
        _ => hop + 1,
    };
    idx.min(31)
}

/// Checksum over a payload used by duplicate suppression (§5.5 step 3): `c ^= byte << (8·(i mod 4))`
/// for every payload byte `i`. A single `N` gives `0x0000004e`.
#[must_use]
pub fn dup_checksum(payload: &[u8]) -> u32 {
    payload
        .iter()
        .zip((0u32..4).cycle())
        .fold(0u32, |c, (&b, lane)| c ^ (u32::from(b) << (8 * lane)))
}

/// One P-frame: header and payload (§5.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PFrame {
    /// The header.
    pub header: PHeader,
    /// The payload; the first byte is the type letter.
    pub payload: Bytes,
}

impl PFrame {
    /// A frame from its parts.
    #[must_use]
    pub fn new(header: PHeader, payload: impl Into<Bytes>) -> Self {
        Self {
            header,
            payload: payload.into(),
        }
    }

    /// Encoded length.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        HEADER_LEN + self.payload.len()
    }

    /// The type letter, `None` for an empty payload.
    #[must_use]
    pub fn letter(&self) -> Option<u8> {
        self.payload.first().copied()
    }

    /// Duplicate checksum of the payload (§5.5 step 3).
    #[must_use]
    pub fn dup_checksum(&self) -> u32 {
        dup_checksum(&self.payload)
    }

    /// The same frame with the hop count incremented (saturating), sharing the payload. A
    /// relayed `'B'` frame is cut to [`B_RELAY_MAX`] bytes in all (04-primary §5.5 step 9).
    #[must_use]
    pub fn relayed(&self) -> Self {
        let mut f = self.clone();
        f.header.hop = f.header.hop.saturating_add(1);
        if f.letter() == Some(b'B') && f.wire_len() > B_RELAY_MAX {
            f.payload.truncate(B_RELAY_MAX - HEADER_LEN);
        }
        f
    }

    /// Decode the payload into a typed body.
    pub fn body(&self) -> Result<PBody> {
        <PBody as crate::Payload>::decode(&self.payload)
    }

    /// Append the encoded frame. Fails when the payload does not fit the `u16` length field.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        let len = u16::try_from(self.payload.len()).map_err(|_| Error::PayloadTooLong {
            len: self.payload.len(),
        })?;
        dst.reserve(self.wire_len());
        dst.put_slice(&self.header.origin.octets());
        dst.put_u16_le(self.header.udp_port);
        dst.put_u16_le(self.header.tcp_port);
        dst.put_u32_le(self.header.sequence);
        dst.put_u8(self.header.hop);
        dst.put_u8(self.header.spare_primary);
        dst.put_u8(self.header.spare_secondary);
        dst.put_u16_le(len);
        dst.put_slice(&self.payload);
        Ok(())
    }

    /// Encode into a fresh buffer.
    pub fn to_bytes(&self) -> Result<Bytes> {
        let mut b = BytesMut::new();
        self.encode(&mut b)?;
        Ok(b.freeze())
    }

    /// Remove one complete frame from the front of `buf`; `Ok(None)` while it is incomplete.
    /// A header announcing more than [`MAX_PAYLOAD`] bytes is an error (the link is dropped).
    pub fn decode(buf: &mut BytesMut) -> Result<Option<Self>> {
        if buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let len = usize::from(u16::from_le_bytes([buf[15], buf[16]]));
        if len > MAX_PAYLOAD {
            return Err(Error::FrameTooLong { len });
        }
        if buf.len() < HEADER_LEN + len {
            buf.reserve(HEADER_LEN + len - buf.len());
            return Ok(None);
        }
        let header = PHeader::from_bytes(&buf[..15]);
        buf.advance(HEADER_LEN);
        let payload = buf.split_to(len).freeze();
        Ok(Some(Self { header, payload }))
    }
}

/// `tokio-util` codec for [`PFrame`]s over the decrypted link stream.
#[cfg(feature = "codec")]
#[derive(Clone, Copy, Debug, Default)]
pub struct PFrameCodec;

#[cfg(feature = "codec")]
impl tokio_util::codec::Decoder for PFrameCodec {
    type Item = PFrame;
    type Error = Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<PFrame>> {
        PFrame::decode(src)
    }
}

#[cfg(feature = "codec")]
impl tokio_util::codec::Encoder<PFrame> for PFrameCodec {
    type Error = Error;

    fn encode(&mut self, item: PFrame, dst: &mut BytesMut) -> Result<()> {
        item.encode(dst)
    }
}

#[cfg(feature = "codec")]
impl tokio_util::codec::Encoder<&PFrame> for PFrameCodec {
    type Error = Error;

    fn encode(&mut self, item: &PFrame, dst: &mut BytesMut) -> Result<()> {
        item.encode(dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> PHeader {
        PHeader {
            origin: Ipv4Addr::new(5, 6, 7, 8),
            udp_port: 0x1871,
            tcp_port: 0x1a2b,
            sequence: make_sequence(1000, 0x5a),
            hop: 0,
            spare_primary: 2,
            spare_secondary: 5,
        }
    }

    #[test]
    fn heartbeat_round_trip() {
        let f = PFrame::new(header(), &b"N"[..]);
        let mut buf = BytesMut::new();
        f.encode(&mut buf).unwrap();
        assert_eq!(buf.len(), 18);
        let back = PFrame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(back, f);
        assert!(buf.is_empty());
    }

    #[test]
    fn partial_frame_waits() {
        let f = PFrame::new(header(), &b"Nxyz"[..]);
        let bytes = f.to_bytes().unwrap();
        for cut in 0..bytes.len() {
            let mut buf = BytesMut::from(&bytes[..cut]);
            assert_eq!(PFrame::decode(&mut buf).unwrap(), None);
            assert_eq!(buf.len(), cut);
        }
    }

    #[test]
    fn oversize_length_rejected() {
        let mut buf = BytesMut::from(&[0u8; 15][..]);
        buf.put_u16_le(0x2000);
        assert!(matches!(
            PFrame::decode(&mut buf),
            Err(Error::FrameTooLong { .. })
        ));
    }

    #[test]
    fn sequence_counter_wraps() {
        assert_eq!(next_counter(1000), 1001);
        assert_eq!(next_counter(SEQUENCE_WRAP - 1), SEQUENCE_START);
        assert_eq!(next_counter(0), SEQUENCE_START);
        let seq = make_sequence(0x0004_03e8, 0x11);
        assert_eq!(sequence_counter(seq), 0x0004_03e8);
        assert_eq!(seq >> 24, 0x11);
    }

    #[test]
    fn limits_and_indices() {
        assert_eq!(hop_limit(b'A'), 12);
        assert_eq!(hop_limit(b'N'), 11);
        assert_eq!(hop_limit(b'R'), 10);
        assert_eq!(hop_limit(b'S'), 9);
        assert_eq!(queue_index(b'S', 0), 1);
        assert_eq!(queue_index(b'N', 1), 3);
        assert_eq!(queue_index(b'B', 3), 3);
        assert_eq!(queue_index(b'S', 200), 31);
    }

    #[test]
    fn relayed_b_frames_are_cut_to_258_bytes() {
        let big = PFrame::new(header(), vec![b'B'; 400]);
        assert_eq!(big.relayed().wire_len(), B_RELAY_MAX);
        let legit = PFrame::new(header(), vec![b'B'; 241]);
        assert_eq!(legit.relayed().payload.len(), 241);
        let other = PFrame::new(header(), vec![b'S'; 400]);
        assert_eq!(other.relayed().payload.len(), 400);
    }

    #[test]
    fn relayed_increments_hop() {
        let f = PFrame::new(header(), &b"N"[..]);
        assert_eq!(f.relayed().header.hop, 1);
        assert_eq!(f.relayed().header.identity(), f.header.identity());
    }
}
