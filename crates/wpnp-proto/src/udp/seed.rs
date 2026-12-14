//! Seed / cache exchange `Q` `R` `S` `T` (04-primary §7.5).

use bytes::{BufMut, Bytes, BytesMut};

use super::{Token, expect_exact, expect_letter, expect_min};
use crate::Payload;
use crate::cache::NodeRecord;
use crate::error::{Error, Result};
use crate::wire::Reader;

/// Most record bytes a `T` carries (§7.5).
pub const MAX_UPLOAD_BYTES: usize = 1200;

/// `'Q'` — query a seed or cache, 7 bytes: the letter and a token.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SeedQuery {
    /// Fresh valid token.
    pub token: Token,
}

impl Payload for SeedQuery {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        expect_exact("SeedQuery", p, 7)?;
        let mut r = Reader::new("SeedQuery", p);
        expect_letter("SeedQuery", r.u8("type")?, b'Q')?;
        Ok(Self {
            token: r.array("token")?,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u8(b'Q');
        dst.put_slice(&self.token);
        Ok(())
    }
}

/// `'R'` (reply, the exchange ends) and `'S'` (reply that asks for an upload), 17 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SeedAnswer {
    /// `true` for `'S'`: the node is asked to upload its list with a `'T'`.
    pub wants_upload: bool,
    /// Echo of the `'Q'` token.
    pub echo: Token,
    /// The seed's token₂ (must pass the token validity check).
    pub token: Token,
    /// Divisor of the node's query probability; values below 1801 are ignored by receivers.
    pub interval: u32,
}

impl Payload for SeedAnswer {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        expect_exact("SeedAnswer", p, 17)?;
        let mut r = Reader::new("SeedAnswer", p);
        let wants_upload = match r.u8("type")? {
            b'R' => false,
            b'S' => true,
            other => {
                expect_letter("SeedAnswer", other, b'R')?;
                false
            }
        };
        Ok(Self {
            wants_upload,
            echo: r.array("echo")?,
            token: r.array("token")?,
            interval: r.u32("interval")?,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u8(if self.wants_upload { b'S' } else { b'R' });
        dst.put_slice(&self.echo);
        dst.put_slice(&self.token);
        dst.put_u32_le(self.interval);
        Ok(())
    }
}

/// `'T'` — node-list upload, node→seed: the 12 token bytes of the `'S'` and up to 1200 bytes of
/// records.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SeedUpload {
    /// Echo ‖ token₂ of the `'S'`.
    pub echo: [u8; 12],
    /// The node's own records.
    pub nodes: Vec<NodeRecord>,
}

impl Payload for SeedUpload {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        expect_min("SeedUpload", p, 13)?;
        let mut r = Reader::new("SeedUpload", p);
        expect_letter("SeedUpload", r.u8("type")?, b'T')?;
        Ok(Self {
            echo: r.array("echo")?,
            nodes: NodeRecord::decode_list(r.rest()),
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        let bytes = self.nodes.len() * NodeRecord::LEN;
        if bytes > MAX_UPLOAD_BYTES {
            return Err(Error::TooLong {
                msg: "SeedUpload",
                field: "records",
                len: bytes,
                max: MAX_UPLOAD_BYTES,
            });
        }
        dst.put_u8(b'T');
        dst.put_slice(&self.echo);
        NodeRecord::encode_list(&self.nodes, dst);
        Ok(())
    }
}
