//! Framing (07 §1): `u16le len`, `u16le type`, `len` payload bytes.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio_util::codec::{Decoder, Encoder};

use crate::error::Error;

/// Header size: length and type.
pub const HEADER_LEN: usize = 4;
/// Largest payload a sender may produce (WinMX refuses to build more: 07 §1).
pub const MAX_SEND_PAYLOAD: usize = 2044;
/// Largest payload a receiver accepts by default (the reference server's cap).
pub const DEFAULT_MAX_RECV_PAYLOAD: usize = 2048;

/// One message on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NapFrame {
    /// Message number (decimal in the spec).
    pub ty: u16,
    /// Payload text, without terminator.
    pub payload: Bytes,
}

impl NapFrame {
    /// A frame with a payload.
    #[must_use]
    pub fn new(ty: u16, payload: impl Into<Bytes>) -> Self {
        Self {
            ty,
            payload: payload.into(),
        }
    }

    /// A frame with no payload.
    #[must_use]
    pub fn empty(ty: u16) -> Self {
        Self {
            ty,
            payload: Bytes::new(),
        }
    }

    /// The complete wire bytes. Fails when the payload does not fit the 16-bit length.
    pub fn to_wire(&self) -> Result<Bytes, Error> {
        let mut b = BytesMut::with_capacity(HEADER_LEN + self.payload.len());
        NapCodec::default().encode(self.clone(), &mut b)?;
        Ok(b.freeze())
    }
}

/// `tokio_util` codec for [`NapFrame`]s.
///
/// Receiving: a frame whose length exceeds `max_payload` is an error (servers drop such frames
/// and may close the connection; there is no way to resynchronise, so the caller closes).
/// Sending: only the 16-bit limit is enforced here; the 2044-byte sender rule is the caller's
/// (clients split share batches, servers keep MOTD lines short).
#[derive(Clone, Debug)]
pub struct NapCodec {
    max_payload: usize,
}

impl NapCodec {
    /// A codec accepting payloads up to `max_payload` bytes on receive.
    #[must_use]
    pub fn with_max_payload(max_payload: usize) -> Self {
        Self { max_payload }
    }
}

impl Default for NapCodec {
    fn default() -> Self {
        Self::with_max_payload(DEFAULT_MAX_RECV_PAYLOAD)
    }
}

impl Decoder for NapCodec {
    type Item = NapFrame;
    type Error = Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<NapFrame>, Error> {
        if src.len() < HEADER_LEN {
            return Ok(None);
        }
        let len = usize::from(u16::from_le_bytes([src[0], src[1]]));
        if len > self.max_payload {
            return Err(Error::FrameTooLong(len));
        }
        if src.len() < HEADER_LEN + len {
            src.reserve(HEADER_LEN + len - src.len());
            return Ok(None);
        }
        let ty = u16::from_le_bytes([src[2], src[3]]);
        src.advance(HEADER_LEN);
        let payload = src.split_to(len).freeze();
        Ok(Some(NapFrame { ty, payload }))
    }
}

impl Encoder<NapFrame> for NapCodec {
    type Error = Error;

    fn encode(&mut self, item: NapFrame, dst: &mut BytesMut) -> Result<(), Error> {
        let len = u16::try_from(item.payload.len())
            .map_err(|_| Error::FrameTooLong(item.payload.len()))?;
        dst.reserve(HEADER_LEN + item.payload.len());
        dst.put_u16_le(len);
        dst.put_u16_le(item.ty);
        dst.put_slice(&item.payload);
        Ok(())
    }
}
