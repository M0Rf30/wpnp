//! Packet framing over the decrypted byte stream (03-secondary §3).
//!
//! ```text
//! u16le id | u16le length | length bytes of payload
//! ```
//!
//! Decryption happens before this layer; the same framing is used by every encrypted TCP session
//! of the protocol.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::error::{Error, Result};

/// Size of the frame header.
pub const HEADER_LEN: usize = 4;

/// Receivers drop the connection when `length >= LIMIT` (4000).
pub const LIMIT: usize = 0x0FA0;

/// Largest payload a sender may emit (`LIMIT - 1`, 03-secondary §3).
pub const MAX_PAYLOAD: usize = LIMIT - 1;

/// One packet: message ID and payload.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Frame {
    /// Message ID.
    pub id: u16,
    /// Payload, without the 4-byte header.
    pub payload: Bytes,
}

impl Frame {
    /// Build a frame; no length check (see [`Frame::encode`]).
    #[must_use]
    pub fn new(id: u16, payload: impl Into<Bytes>) -> Self {
        Self {
            id,
            payload: payload.into(),
        }
    }

    /// Encoded size: header plus payload.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        HEADER_LEN + self.payload.len()
    }

    /// Append header and payload to `dst`. Fails (writing nothing) when the payload exceeds
    /// [`MAX_PAYLOAD`].
    pub fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        let len = self.payload.len();
        if len > MAX_PAYLOAD {
            return Err(Error::PayloadTooLong {
                len,
                max: MAX_PAYLOAD,
            });
        }
        dst.reserve(HEADER_LEN + len);
        dst.put_u16_le(self.id);
        dst.put_u16_le(len as u16);
        dst.put_slice(&self.payload);
        Ok(())
    }

    /// Remove one complete frame from the front of `buf`.
    ///
    /// Returns `Ok(None)` and leaves `buf` untouched while the frame is incomplete (the caller
    /// appends more decrypted bytes and retries). A header announcing `length >= 4000` is an
    /// error; the connection is to be dropped and `buf` is left as it is. The payload is split
    /// off `buf` without copying.
    pub fn decode(buf: &mut BytesMut) -> Result<Option<Self>> {
        if buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let id = u16::from_le_bytes([buf[0], buf[1]]);
        let len = usize::from(u16::from_le_bytes([buf[2], buf[3]]));
        if len >= LIMIT {
            return Err(Error::FrameTooLong {
                len,
                max: MAX_PAYLOAD,
            });
        }
        if buf.len() < HEADER_LEN + len {
            buf.reserve(HEADER_LEN + len - buf.len());
            return Ok(None);
        }
        buf.advance(HEADER_LEN);
        let payload = buf.split_to(len).freeze();
        Ok(Some(Self { id, payload }))
    }
}

/// `tokio-util` codec for [`Frame`]s over an already-decrypted stream.
#[cfg(feature = "codec")]
#[derive(Clone, Copy, Debug, Default)]
pub struct FrameCodec;

#[cfg(feature = "codec")]
impl tokio_util::codec::Decoder for FrameCodec {
    type Item = Frame;
    type Error = Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Frame>> {
        Frame::decode(src)
    }
}

#[cfg(feature = "codec")]
impl tokio_util::codec::Encoder<Frame> for FrameCodec {
    type Error = Error;

    fn encode(&mut self, item: Frame, dst: &mut BytesMut) -> Result<()> {
        item.encode(dst)
    }
}

#[cfg(feature = "codec")]
impl tokio_util::codec::Encoder<&Frame> for FrameCodec {
    type Error = Error;

    fn encode(&mut self, item: &Frame, dst: &mut BytesMut) -> Result<()> {
        item.encode(dst)
    }
}
