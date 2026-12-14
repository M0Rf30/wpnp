//! The generic 3-step transactions `J` (private message) and `L` (browse) over UDP
//! (04-primary §11.1, §11.3, §11.5). `M` (transfer notices) is [`crate::transfer::relay::Packet`]
//! (05-transfer §3).

use bytes::{BufMut, Bytes, BytesMut};

use super::{Token, expect_min};
use crate::Payload;
use crate::error::{Error, Result};
use crate::types::{RawString, SharedFile, UserName};
use crate::wire::{Reader, check_len, put_cstr};

/// Transaction family letter.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Family {
    /// `J` — private message.
    Pm,
    /// `L` — browse.
    Browse,
}

impl Family {
    /// The letter.
    #[must_use]
    pub fn letter(self) -> u8 {
        match self {
            Self::Pm => b'J',
            Self::Browse => b'L',
        }
    }

    /// The family for a letter.
    #[must_use]
    pub fn from_letter(letter: u8) -> Option<Self> {
        match letter {
            b'J' => Some(Self::Pm),
            b'L' => Some(Self::Browse),
            _ => None,
        }
    }
}

/// Step letter.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Step {
    /// `A`: offer (I→R), 8 bytes plus family data.
    A,
    /// `B`: challenge (R→I), token echo and token₂.
    B,
    /// `C`: the message (I→R).
    C,
    /// `D`: delivered / answer (R→I).
    D,
}

impl Step {
    /// The letter.
    #[must_use]
    pub fn letter(self) -> u8 {
        match self {
            Self::A => b'A',
            Self::B => b'B',
            Self::C => b'C',
            Self::D => b'D',
        }
    }

    /// The step for a letter.
    #[must_use]
    pub fn from_letter(letter: u8) -> Option<Self> {
        match letter {
            b'A' => Some(Self::A),
            b'B' => Some(Self::B),
            b'C' => Some(Self::C),
            b'D' => Some(Self::D),
            _ => None,
        }
    }
}

/// One packet of a `J` or `L` transaction (§11.1): two letters, token₁, token₂ (absent in `A`)
/// and family-specific data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TxPacket {
    /// Family.
    pub family: Family,
    /// Step.
    pub step: Step,
    /// token₁ (I's token).
    pub token1: Token,
    /// token₂ (R's token); `None` exactly for [`Step::A`].
    pub token2: Option<Token>,
    /// Everything after the tokens: offset 8 of an `A`, offset 14 of the others.
    pub data: Bytes,
}

impl TxPacket {
    /// `A` packet.
    #[must_use]
    pub fn offer(family: Family, token1: Token, data: impl Into<Bytes>) -> Self {
        Self {
            family,
            step: Step::A,
            token1,
            token2: None,
            data: data.into(),
        }
    }

    /// A `B`, `C` or `D` packet.
    #[must_use]
    pub fn with_tokens(
        family: Family,
        step: Step,
        token1: Token,
        token2: Token,
        data: impl Into<Bytes>,
    ) -> Self {
        Self {
            family,
            step,
            token1,
            token2: Some(token2),
            data: data.into(),
        }
    }
}

impl Payload for TxPacket {
    /// `A` needs 8 bytes, the others 14.
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        expect_min("TxPacket", p, 8)?;
        let mut r = Reader::new("TxPacket", p);
        let l = r.u8("family")?;
        let Some(family) = Family::from_letter(l) else {
            return Err(Error::Invalid {
                msg: "TxPacket",
                field: "family",
                reason: "not J or L",
            });
        };
        let s = r.u8("step")?;
        let Some(step) = Step::from_letter(s) else {
            return Err(Error::Invalid {
                msg: "TxPacket",
                field: "step",
                reason: "not one of A, B, C, D",
            });
        };
        let token1 = r.array("token1")?;
        let token2 = if step == Step::A {
            None
        } else {
            expect_min("TxPacket", p, 14)?;
            Some(r.array("token2")?)
        };
        Ok(Self {
            family,
            step,
            token1,
            token2,
            data: r.rest_shared(),
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        if self.token2.is_some() == (self.step == Step::A) {
            return Err(Error::Invalid {
                msg: "TxPacket",
                field: "token2",
                reason: "present exactly for steps B, C and D",
            });
        }
        dst.put_u8(self.family.letter());
        dst.put_u8(self.step.letter());
        dst.put_slice(&self.token1);
        if let Some(t2) = &self.token2 {
            dst.put_slice(t2);
        }
        dst.put_slice(&self.data);
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// J data
// ---------------------------------------------------------------------------------------------

/// Longest message text (the `0x13F6` limit).
pub const MAX_TEXT: usize = 900;

/// `J C` data: sender's full name, target's full name, text, each NUL-terminated (§11.3; the
/// order is VERIFIED, `udp-orig-j-c`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PmRequest {
    /// Sender's full user name.
    pub from: UserName,
    /// Target's full user name.
    pub to: UserName,
    /// Message text.
    pub text: RawString,
}

impl Payload for PmRequest {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        let mut r = Reader::new("PmRequest", p);
        Ok(Self {
            from: UserName(r.cstr("sender")?),
            to: UserName(r.cstr("target")?),
            text: r.cstr("text")?,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_len("PmRequest", "sender", self.from.len(), 61)?;
        check_len("PmRequest", "target", self.to.len(), 61)?;
        check_len("PmRequest", "text", self.text.len(), MAX_TEXT)?;
        put_cstr(dst, &self.from.0);
        put_cstr(dst, &self.to.0);
        put_cstr(dst, &self.text);
        Ok(())
    }
}

/// `J D` data of the status reply (a `D` of at least 15 bytes): the status string, e.g. `SENT`.
/// The 14-byte `D` has no data and is the transport acknowledgement of the `C`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PmStatusReply {
    /// Status text (at most 63 bytes).
    pub status: RawString,
}

impl Payload for PmStatusReply {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        let mut r = Reader::new("PmStatusReply", p);
        Ok(Self {
            status: r.cstr("status")?,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_len("PmStatusReply", "status", self.status.len(), 63)?;
        put_cstr(dst, &self.status);
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// L data
// ---------------------------------------------------------------------------------------------

/// `L A` data: the user to browse (the whole packet is at least 9 bytes).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BrowseOpen {
    /// Full user name.
    pub user: UserName,
}

impl Payload for BrowseOpen {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        let mut r = Reader::new("BrowseOpen", p);
        let user = UserName(r.cstr("user")?);
        if user.is_empty() {
            return Err(Error::Invalid {
                msg: "BrowseOpen",
                field: "user",
                reason: "empty",
            });
        }
        Ok(Self { user })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_len("BrowseOpen", "user", self.user.len(), 61)?;
        put_cstr(dst, &self.user.0);
        Ok(())
    }
}

/// `L B` data: chunk count, plus an error string when the user is unknown (count 0).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BrowseOpened {
    /// Number of chunks R will serve.
    pub chunks: u16,
    /// Error text, present when R does not know the user.
    pub error: Option<RawString>,
}

impl Payload for BrowseOpened {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        let mut r = Reader::new("BrowseOpened", p);
        let chunks = r.u16("chunk count")?;
        let error = if r.remaining() > 0 {
            Some(r.cstr("error")?)
        } else {
            None
        };
        Ok(Self { chunks, error })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u16_le(self.chunks);
        if let Some(e) = &self.error {
            put_cstr(dst, e);
        }
        Ok(())
    }
}

/// Most indices one `L C` asks for (the original asks for at most 10, §11.5). Advisory: the
/// encoder writes the indices it is given and the decoder accepts any count that fits.
pub const MAX_CHUNK_REQUEST: usize = 10;

/// `L C` data: `n` and `n` chunk indices.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BrowseChunkRequest {
    /// Requested chunk indices.
    pub indices: Vec<u16>,
}

impl Payload for BrowseChunkRequest {
    /// Fails when the count announces more indices than the data holds.
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        let mut r = Reader::new("BrowseChunkRequest", p);
        let n = usize::from(r.u8("count")?);
        if n * 2 > r.remaining() {
            return Err(Error::Truncated {
                msg: "BrowseChunkRequest",
                field: "indices",
            });
        }
        let mut indices = Vec::with_capacity(n);
        for _ in 0..n {
            indices.push(r.u16("index")?);
        }
        Ok(Self { indices })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        let n = u8::try_from(self.indices.len()).map_err(|_| Error::TooLong {
            msg: "BrowseChunkRequest",
            field: "indices",
            len: self.indices.len(),
            max: 255,
        })?;
        dst.put_u8(n);
        for i in &self.indices {
            dst.put_u16_le(*i);
        }
        Ok(())
    }
}

/// `L D` data: a chunk index and the chunk.
///
/// The chunk content is a run of shared-file records (`path`, hash, size, media block: the
/// layout of a `0x1BBC` entry without the owner fields); **UNVERIFIED**, see
/// `docs/spec/QUESTIONS.md`. Use [`pack_chunks`] and [`unpack_chunk`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BrowseChunk {
    /// Chunk index.
    pub index: u16,
    /// Chunk data.
    pub data: Bytes,
}

impl Payload for BrowseChunk {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        let mut r = Reader::new("BrowseChunk", p);
        let index = r.u16("index")?;
        Ok(Self {
            index,
            data: r.rest_shared(),
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u16_le(self.index);
        dst.put_slice(&self.data);
        Ok(())
    }
}

/// Split `files` into chunks of at most `max_len` bytes each (a single record larger than
/// `max_len` gets its own chunk).
#[must_use]
pub fn pack_chunks(files: &[SharedFile], max_len: usize) -> Vec<Bytes> {
    let mut chunks = Vec::new();
    let mut cur = BytesMut::new();
    for f in files {
        let mut rec = BytesMut::new();
        f.write(&mut rec);
        if !cur.is_empty() && cur.len() + rec.len() > max_len {
            chunks.push(cur.split().freeze());
        }
        cur.put_slice(&rec);
    }
    if !cur.is_empty() {
        chunks.push(cur.freeze());
    }
    chunks
}

/// Parse the records of one chunk; fails when a record is cut off.
pub fn unpack_chunk(data: &Bytes) -> Result<Vec<SharedFile>> {
    let mut r = Reader::new("BrowseChunk", data);
    let mut out = Vec::new();
    while r.remaining() > 0 {
        out.push(SharedFile::read(&mut r)?);
    }
    Ok(out)
}
