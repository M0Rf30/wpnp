//! The UDP `M` exchange: how a primary hands a transfer message to another primary
//! (05-transfer §3).
//!
//! A sender offers a message with an `A` packet, the receiver answers with a `B` that carries a
//! token pair, the sender transmits the message in a `C`, the receiver confirms with a `D`.
//! [`Packet`] is the payload of the UDP datagram after the datagram cipher is removed
//! (04-primary §7.0); the body of a `C` is one of five [`Body`] subtypes.
//!
//! The state machines (retransmission, challenge tables) belong to the code that owns a UDP
//! socket; this module only gives the wire forms, the limits and the conversions between the
//! S↔P messages of [`super::signal`] and the bodies.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};

use super::limits;
use super::signal::{
    QueuePosition, RefusalStatus, RequestFile, RequestPush, StartTransfer, TransferFailure,
    UploadQueued, UploadReady, UploadRefused, UploadRequest,
};
use crate::Payload;
use crate::error::{Error, Result};
use crate::types::{LineType, PeerId, RawString, UserName};
use crate::udp::expect_exact;
use crate::wire::{Reader, check_len, put_cstr, put_ipv4};

/// First byte of every `M` payload (`'M'`).
pub const TYPE_M: u8 = b'M';

/// Resend the last packet after this much silence (§3.2 step 4).
pub const RESEND_AFTER: Duration = Duration::from_secs(8);
/// Retransmissions after the first transmission (§3.2 step 4): three transmissions in total.
pub const MAX_RETRANSMITS: u32 = 2;
/// A receiver's challenge entry expires this long after its last use (§3.2).
pub const CHALLENGE_TTL: Duration = Duration::from_secs(28);
/// Outstanding outgoing messages a sender keeps; more are dropped (§3.2).
pub const MAX_OUTSTANDING: usize = 0x400;
/// Challenge entries a receiver keeps; more are ignored (§3.2).
pub const MAX_CHALLENGES: usize = 0x200;

/// A 6-byte token. Both tokens of an exchange must pass the UDP token validity check of
/// 01-crypto §9 (`wpnp_cipher::udp_token_valid`), including tokA (§3.2).
pub type Token = [u8; 6];

/// The subtype byte of a `C` packet (§3).
pub mod subtype {
    /// File request (`0x1F41` → `0x1FB8`).
    pub const FILE_REQUEST: u8 = 1;
    /// Push request (`0x1F4A` → `0x1FD6`).
    pub const PUSH_REQUEST: u8 = 2;
    /// Failure / busy (`0x1F54` → `0x1FA4`).
    pub const FAILURE: u8 = 3;
    /// Ready (`0x1F68` → `0x1FC2`).
    pub const READY: u8 = 4;
    /// Queue position (`0x1F5E` → `0x1FCC`).
    pub const QUEUE_POSITION: u8 = 5;
}

/// One packet of the `M` exchange (§3.1).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Packet {
    /// `A`: "I have a message for you" (8 bytes).
    Offer {
        /// The sender's token.
        tok_a: Token,
    },
    /// `B`: challenge / acknowledgement (14 bytes).
    Challenge {
        /// Echo of the sender's token.
        tok_a: Token,
        /// The receiver's token.
        tok_b: Token,
    },
    /// `C`: the message (at least 17 bytes).
    Message {
        /// The sender's token.
        tok_a: Token,
        /// The receiver's token.
        tok_b: Token,
        /// The carried message.
        body: Body,
    },
    /// `D`: delivered (14 bytes).
    Delivered {
        /// The sender's token.
        tok_a: Token,
        /// The receiver's token.
        tok_b: Token,
    },
}

impl Packet {
    /// The letter after the leading `M`.
    #[must_use]
    pub fn letter(&self) -> u8 {
        match self {
            Self::Offer { .. } => b'A',
            Self::Challenge { .. } => b'B',
            Self::Message { .. } => b'C',
            Self::Delivered { .. } => b'D',
        }
    }
}

impl Payload for Packet {
    /// Parse a datagram payload. Packets whose length does not match the table of §3.1 are
    /// errors; receivers ignore them.
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("MPacket", payload);
        if r.u8("type")? != TYPE_M {
            return Err(Error::Invalid {
                msg: "MPacket",
                field: "type",
                reason: "not an `M` packet",
            });
        }
        let letter = r.u8("letter")?;
        match letter {
            b'A' => {
                expect_exact("MPacket A", payload, 8)?;
                Ok(Self::Offer {
                    tok_a: r.array("tokA")?,
                })
            }
            b'B' | b'D' => {
                expect_exact("MPacket B/D", payload, 14)?;
                let tok_a = r.array("tokA")?;
                let tok_b = r.array("tokB")?;
                Ok(if letter == b'B' {
                    Self::Challenge { tok_a, tok_b }
                } else {
                    Self::Delivered { tok_a, tok_b }
                })
            }
            b'C' => {
                if payload.len() < 17 {
                    return Err(Error::BadLength {
                        msg: "MPacket C",
                        expected: 17,
                        got: payload.len(),
                    });
                }
                let tok_a = r.array("tokA")?;
                let tok_b = r.array("tokB")?;
                let subtype = r.u8("subtype")?;
                let body = Body::decode_bytes(subtype, &r.rest_shared())?;
                Ok(Self::Message { tok_a, tok_b, body })
            }
            _ => Err(Error::Invalid {
                msg: "MPacket",
                field: "letter",
                reason: "not one of A, B, C, D",
            }),
        }
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        match self {
            Self::Offer { tok_a } => {
                dst.put_slice(&[TYPE_M, b'A']);
                dst.put_slice(tok_a);
            }
            Self::Challenge { tok_a, tok_b } | Self::Delivered { tok_a, tok_b } => {
                dst.put_slice(&[TYPE_M, self.letter()]);
                dst.put_slice(tok_a);
                dst.put_slice(tok_b);
            }
            Self::Message { tok_a, tok_b, body } => {
                let mut tmp = BytesMut::new();
                body.encode(&mut tmp)?;
                if tmp.len() < 2 {
                    return Err(Error::Invalid {
                        msg: "MPacket C",
                        field: "body",
                        reason: "a `C` packet is at least 17 bytes long",
                    });
                }
                dst.put_slice(&[TYPE_M, b'C']);
                dst.put_slice(tok_a);
                dst.put_slice(tok_b);
                dst.put_u8(body.subtype());
                dst.put_slice(&tmp);
            }
        }
        Ok(())
    }
}

/// The message carried by a `C` packet (§3.3–§3.6).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Body {
    /// Subtype 1.
    FileRequest(FileRequestBody),
    /// Subtype 2.
    PushRequest(PushRequestBody),
    /// Subtype 3.
    Failure(FailureBody),
    /// Subtype 4.
    Ready(ReadyBody),
    /// Subtype 5.
    QueuePosition(QueuePositionBody),
}

impl Body {
    /// The subtype byte.
    #[must_use]
    pub fn subtype(&self) -> u8 {
        match self {
            Self::FileRequest(_) => subtype::FILE_REQUEST,
            Self::PushRequest(_) => subtype::PUSH_REQUEST,
            Self::Failure(_) => subtype::FAILURE,
            Self::Ready(_) => subtype::READY,
            Self::QueuePosition(_) => subtype::QUEUE_POSITION,
        }
    }

    /// Parse the bytes after the subtype byte, sharing `body`. An unknown subtype is an error.
    pub fn decode_bytes(subtype: u8, body: &Bytes) -> Result<Self> {
        Ok(match subtype {
            subtype::FILE_REQUEST => Self::FileRequest(FileRequestBody::decode_bytes(body)?),
            subtype::PUSH_REQUEST => Self::PushRequest(PushRequestBody::decode_bytes(body)?),
            subtype::FAILURE => Self::Failure(FailureBody::decode_bytes(body)?),
            subtype::READY => Self::Ready(ReadyBody::decode_bytes(body)?),
            subtype::QUEUE_POSITION => Self::QueuePosition(QueuePositionBody::decode_bytes(body)?),
            _ => {
                return Err(Error::Invalid {
                    msg: "MPacket C",
                    field: "subtype",
                    reason: "unknown subtype",
                });
            }
        })
    }

    /// Parse the bytes after the subtype byte from a plain slice (copies it once).
    pub fn decode(subtype: u8, body: &[u8]) -> Result<Self> {
        Self::decode_bytes(subtype, &Bytes::copy_from_slice(body))
    }

    /// Append the body (without the subtype byte).
    pub fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        match self {
            Self::FileRequest(b) => b.encode(dst),
            Self::PushRequest(b) => b.encode(dst),
            Self::Failure(b) => b.encode(dst),
            Self::Ready(b) => b.encode(dst),
            Self::QueuePosition(b) => b.encode(dst),
        }
    }
}

fn check_names(msg: &'static str, src: &UserName, dst: &UserName, path: &RawString) -> Result<()> {
    check_len(msg, "src", src.len(), limits::NAME)?;
    check_len(msg, "dst", dst.len(), limits::NAME)?;
    check_len(msg, "path", path.len(), limits::PATH)
}

/// Subtype 1 body (§3.3): a file request, from `0x1F41`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FileRequestBody {
    /// Copy of the `0x1F41` option, normalised to 0 or 1.
    pub queue: bool,
    /// The requester's line type, low byte only.
    pub line_type: u8,
    /// The requester's (D's) user name.
    pub src: UserName,
    /// U's user name.
    pub dst: UserName,
    /// The path.
    pub path: RawString,
}

impl FileRequestBody {
    /// What PD sends for a `0x1F41` of the secondary named `requester` with line type `line_type`.
    /// The datagram goes to `req.node`.
    #[must_use]
    pub fn from_request(req: &RequestFile, requester: UserName, line_type: LineType) -> Self {
        Self {
            queue: req.queue,
            line_type: line_type.to_u8(),
            src: requester,
            dst: req.user.clone(),
            path: req.path.clone(),
        }
    }

    /// The `0x1FB8` PU sends to the secondary named [`dst`](Self::dst); `source` is the node id
    /// built from the datagram's source address.
    #[must_use]
    pub fn deliver(&self, source: PeerId) -> UploadRequest {
        UploadRequest {
            node: source,
            user: self.src.clone(),
            path: self.path.clone(),
            line_type: LineType::from_u8(self.line_type),
            queue: self.queue,
        }
    }

    fn decode_bytes(body: &Bytes) -> Result<Self> {
        let mut r = Reader::new("MFileRequest", body);
        let queue = r.u8("option")? != 0;
        let line_type = r.u8("line type")?;
        let src = UserName(r.cstr("src")?);
        let dst = UserName(r.cstr("dst")?);
        let path = r.cstr("path")?;
        check_names("MFileRequest", &src, &dst, &path)?;
        Ok(Self {
            queue,
            line_type,
            src,
            dst,
            path,
        })
    }

    fn encode(&self, out: &mut BytesMut) -> Result<()> {
        check_names("MFileRequest", &self.src, &self.dst, &self.path)?;
        out.put_u8(u8::from(self.queue));
        out.put_u8(self.line_type);
        put_cstr(out, &self.src.0);
        put_cstr(out, &self.dst.0);
        put_cstr(out, &self.path);
        Ok(())
    }
}

/// Subtype 2 body (§3.4): a push request, from `0x1F4A`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PushRequestBody {
    /// D's IPv4 address as PD determined it (network order).
    pub ip: Ipv4Addr,
    /// D's transfer port.
    pub port: u16,
    /// D's user name.
    pub src: UserName,
    /// U's user name.
    pub dst: UserName,
    /// The path.
    pub path: RawString,
}

impl PushRequestBody {
    /// What PD sends for a `0x1F4A` of the secondary named `requester`, reachable at `addr`.
    #[must_use]
    pub fn from_request(req: &RequestPush, requester: UserName, addr: SocketAddrV4) -> Self {
        Self {
            ip: *addr.ip(),
            port: addr.port(),
            src: requester,
            dst: req.user.clone(),
            path: req.path.clone(),
        }
    }

    /// The `0x1FD6` PU sends to [`dst`](Self::dst).
    #[must_use]
    pub fn deliver(&self, source: PeerId) -> StartTransfer {
        StartTransfer {
            local: self.dst.clone(),
            node: source,
            user: self.src.clone(),
            path: self.path.clone(),
            ip: self.ip,
            port: self.port,
        }
    }

    fn decode_bytes(body: &Bytes) -> Result<Self> {
        let mut r = Reader::new("MPushRequest", body);
        let ip = r.ipv4("ip")?;
        let port = r.u16("port")?;
        let src = UserName(r.cstr("src")?);
        let dst = UserName(r.cstr("dst")?);
        let path = r.cstr("path")?;
        check_names("MPushRequest", &src, &dst, &path)?;
        Ok(Self {
            ip,
            port,
            src,
            dst,
            path,
        })
    }

    fn encode(&self, out: &mut BytesMut) -> Result<()> {
        check_names("MPushRequest", &self.src, &self.dst, &self.path)?;
        put_ipv4(out, self.ip);
        out.put_u16_le(self.port);
        put_cstr(out, &self.src.0);
        put_cstr(out, &self.dst.0);
        put_cstr(out, &self.path);
        Ok(())
    }
}

/// Subtype 3 body (§3.5): failure or busy, from `0x1F54`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FailureBody {
    /// U's user name.
    pub src: UserName,
    /// D's user name.
    pub dst: UserName,
    /// The path.
    pub path: RawString,
    /// `File not shared` or `Busy (<N> in queue)`.
    pub status: RawString,
}

impl FailureBody {
    /// What PU sends for a `0x1F54` of the secondary named `uploader`; the datagram goes to
    /// `refusal.node`.
    #[must_use]
    pub fn from_refusal(refusal: &UploadRefused, uploader: UserName) -> Self {
        Self {
            src: uploader,
            dst: refusal.user.clone(),
            path: refusal.path.clone(),
            status: RefusalStatus(refusal.status.0).text(),
        }
    }

    /// The `0x1FA4` PD sends to [`dst`](Self::dst).
    #[must_use]
    pub fn deliver(&self, source: PeerId) -> TransferFailure {
        TransferFailure {
            node: source,
            user: self.src.clone(),
            path: self.path.clone(),
            status: self.status.clone(),
        }
    }

    fn decode_bytes(body: &Bytes) -> Result<Self> {
        let mut r = Reader::new("MFailure", body);
        let src = UserName(r.cstr("src")?);
        let dst = UserName(r.cstr("dst")?);
        let path = r.cstr("path")?;
        check_names("MFailure", &src, &dst, &path)?;
        let status = r.cstr("status")?;
        check_len("MFailure", "status", status.len(), limits::STATUS)?;
        Ok(Self {
            src,
            dst,
            path,
            status,
        })
    }

    fn encode(&self, out: &mut BytesMut) -> Result<()> {
        check_names("MFailure", &self.src, &self.dst, &self.path)?;
        check_len("MFailure", "status", self.status.len(), limits::STATUS)?;
        put_cstr(out, &self.src.0);
        put_cstr(out, &self.dst.0);
        put_cstr(out, &self.path);
        put_cstr(out, &self.status);
        Ok(())
    }
}

/// Subtype 4 body (§3.6): ready, from `0x1F68`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ReadyBody {
    /// U's IPv4 address (network order): the primary's own address for its own client, the
    /// secondary's connection address otherwise.
    pub ip: Ipv4Addr,
    /// U's announced transfer port.
    pub port: u16,
    /// U's user name.
    pub src: UserName,
    /// D's user name.
    pub dst: UserName,
    /// The path.
    pub path: RawString,
}

impl ReadyBody {
    /// What PU sends for a `0x1F68` of the secondary named `uploader`, reachable at `addr`;
    /// the datagram goes to `ready.node`.
    #[must_use]
    pub fn from_ready(ready: &UploadReady, uploader: UserName, addr: SocketAddrV4) -> Self {
        Self {
            ip: *addr.ip(),
            port: addr.port(),
            src: uploader,
            dst: ready.user.clone(),
            path: ready.path.clone(),
        }
    }

    /// The `0x1FC2` PD sends to [`dst`](Self::dst).
    #[must_use]
    pub fn deliver(&self, source: PeerId) -> StartTransfer {
        StartTransfer {
            local: self.dst.clone(),
            node: source,
            user: self.src.clone(),
            path: self.path.clone(),
            ip: self.ip,
            port: self.port,
        }
    }

    fn decode_bytes(body: &Bytes) -> Result<Self> {
        let mut r = Reader::new("MReady", body);
        let ip = r.ipv4("ip")?;
        let port = r.u16("port")?;
        let src = UserName(r.cstr("src")?);
        let dst = UserName(r.cstr("dst")?);
        let path = r.cstr("path")?;
        check_names("MReady", &src, &dst, &path)?;
        Ok(Self {
            ip,
            port,
            src,
            dst,
            path,
        })
    }

    fn encode(&self, out: &mut BytesMut) -> Result<()> {
        check_names("MReady", &self.src, &self.dst, &self.path)?;
        put_ipv4(out, self.ip);
        out.put_u16_le(self.port);
        put_cstr(out, &self.src.0);
        put_cstr(out, &self.dst.0);
        put_cstr(out, &self.path);
        Ok(())
    }
}

/// Subtype 5 body (§3.6): queue position, from `0x1F5E`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct QueuePositionBody {
    /// U's user name.
    pub src: UserName,
    /// D's user name.
    pub dst: UserName,
    /// The path.
    pub path: RawString,
    /// 1-based queue position.
    pub position: u32,
}

impl QueuePositionBody {
    /// What PU sends for a `0x1F5E` of the secondary named `uploader`; the datagram goes to
    /// `queued.node`.
    #[must_use]
    pub fn from_queued(queued: &UploadQueued, uploader: UserName) -> Self {
        Self {
            src: uploader,
            dst: queued.user.clone(),
            path: queued.path.clone(),
            position: queued.position,
        }
    }

    /// The `0x1FCC` PD sends to [`dst`](Self::dst).
    #[must_use]
    pub fn deliver(&self, source: PeerId) -> QueuePosition {
        QueuePosition {
            node: source,
            user: self.src.clone(),
            path: self.path.clone(),
            position: self.position,
        }
    }

    fn decode_bytes(body: &Bytes) -> Result<Self> {
        let mut r = Reader::new("MQueuePosition", body);
        let src = UserName(r.cstr("src")?);
        let dst = UserName(r.cstr("dst")?);
        let path = r.cstr("path")?;
        check_names("MQueuePosition", &src, &dst, &path)?;
        let position = r.u32("position")?;
        Ok(Self {
            src,
            dst,
            path,
            position,
        })
    }

    fn encode(&self, out: &mut BytesMut) -> Result<()> {
        check_names("MQueuePosition", &self.src, &self.dst, &self.path)?;
        put_cstr(out, &self.src.0);
        put_cstr(out, &self.dst.0);
        put_cstr(out, &self.path);
        out.put_u32_le(self.position);
        Ok(())
    }
}
