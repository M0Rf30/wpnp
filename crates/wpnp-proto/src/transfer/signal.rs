//! S↔P transfer-signalling messages (05-transfer §2).
//!
//! All strings are NUL-terminated 8-bit strings. Every message starts with the same three
//! strings or a close variant of them: the node id of the *other side's* primary (S→P) or of the
//! primary that sent the datagram (P→S), a user name and a path. Trailing bytes after the last
//! field are ignored: the spec does not fix the length of any of these messages.

use std::net::Ipv4Addr;

use bytes::{BufMut, Bytes, BytesMut};

use super::limits;
use crate::Payload;
use crate::error::Result;
use crate::types::{LineType, PeerId, RawString, UserName};
use crate::wire::{Reader, check_len, put_cstr, put_ipv4};

fn check_node(msg: &'static str, v: &PeerId) -> Result<()> {
    check_len(msg, "node id", v.len(), limits::NODE)
}

fn check_name(msg: &'static str, field: &'static str, v: &UserName) -> Result<()> {
    check_len(msg, field, v.len(), limits::NAME)
}

fn check_path(msg: &'static str, v: &RawString) -> Result<()> {
    check_len(msg, "path", v.len(), limits::PATH)
}

fn read_triple(r: &mut Reader<'_>) -> Result<(PeerId, UserName, RawString)> {
    Ok((
        PeerId(r.cstr("node id")?),
        UserName(r.cstr("user name")?),
        r.cstr("path")?,
    ))
}

fn put_triple(dst: &mut BytesMut, node: &PeerId, user: &UserName, path: &RawString) {
    put_cstr(dst, &node.0);
    put_cstr(dst, &user.0);
    put_cstr(dst, path);
}

fn check_triple(msg: &'static str, node: &PeerId, user: &UserName, path: &RawString) -> Result<()> {
    check_node(msg, node)?;
    check_name(msg, "user name", user)?;
    check_path(msg, path)
}

/// `0x1F41` request a file, D→PD (05-transfer §2.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RequestFile {
    /// Node id of U's primary, from the search result.
    pub node: PeerId,
    /// U's user name, from the search result.
    pub user: UserName,
    /// The path, from the search result.
    pub path: RawString,
    /// `false` = normal request (option 0); `true` = "enter the queue if busy" (option non-zero).
    pub queue: bool,
}

impl Payload for RequestFile {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("RequestFile", payload);
        let (node, user, path) = read_triple(&mut r)?;
        let queue = r.u8("option")? != 0;
        let m = Self {
            node,
            user,
            path,
            queue,
        };
        check_triple("RequestFile", &m.node, &m.user, &m.path)?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_triple("RequestFile", &self.node, &self.user, &self.path)?;
        put_triple(dst, &self.node, &self.user, &self.path);
        dst.put_u8(u8::from(self.queue));
        Ok(())
    }
}

macro_rules! triple_message {
    ($(#[$m:meta])* $name:ident, $label:literal, $node:literal, $user:literal) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq, Debug)]
        pub struct $name {
            #[doc = $node]
            pub node: PeerId,
            #[doc = $user]
            pub user: UserName,
            /// The path, byte for byte as in the request.
            pub path: RawString,
        }

        impl Payload for $name {
            fn decode_bytes(payload: &Bytes) -> Result<Self> {
                let mut r = Reader::new($label, payload);
                let (node, user, path) = read_triple(&mut r)?;
                let m = Self { node, user, path };
                check_triple($label, &m.node, &m.user, &m.path)?;
                Ok(m)
            }

            fn encode(&self, dst: &mut BytesMut) -> Result<()> {
                check_triple($label, &self.node, &self.user, &self.path)?;
                put_triple(dst, &self.node, &self.user, &self.path);
                Ok(())
            }
        }
    };
}

triple_message! {
    /// `0x1F4A` request an incoming push, D→PD (05-transfer §2.2). Sent by D after a `0x1FC2`
    /// with port 0, when D itself has a non-zero transfer port.
    RequestPush, "RequestPush",
    "Node id of U's primary, as given in the `0x1FC2`.",
    "U's user name."
}

triple_message! {
    /// `0x1F68` upload ready, U→PU (05-transfer §2.10, captured): three strings naming D (D's
    /// primary node id, D's user name, the path), nothing after the third NUL.
    UploadReady, "UploadReady",
    "Node id of D's primary, from the `0x1FB8` that asked.",
    "D's user name."
}

triple_message! {
    /// `0x1FAE` upload cancelled, P→U (05-transfer §2.6). Generated locally by a primary when it
    /// could not deliver a "ready" to the downloader; never sent over the network.
    UploadCancelled, "UploadCancelled",
    "D's node id.",
    "D's user name."
}

/// The `status` word of `0x1F54` (05-transfer §2.3): low 16 bits = queue length N, bits 16–23 =
/// code X, bits 24–31 zero.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RefusalStatus(pub u32);

impl RefusalStatus {
    /// "File not shared" (the 3.54 uploader sends 0).
    pub const NOT_SHARED: Self = Self(0);
    /// Code X meaning "Busy".
    pub const CODE_BUSY: u8 = 2;

    /// "Busy (N in queue)": `0x20000 + N`.
    #[must_use]
    pub fn busy(queue_len: u16) -> Self {
        Self((u32::from(Self::CODE_BUSY) << 16) | u32::from(queue_len))
    }

    /// Queue length N (low 16 bits).
    #[must_use]
    pub fn queue_len(self) -> u16 {
        self.0 as u16
    }

    /// Code X (bits 16–23).
    #[must_use]
    pub fn code(self) -> u8 {
        (self.0 >> 16) as u8
    }

    /// True when X = 2; any other code means "File not shared".
    #[must_use]
    pub fn is_busy(self) -> bool {
        self.code() == Self::CODE_BUSY
    }

    /// The text a primary carries in M subtype 3 (§2.3, §2.5): `Busy (<N> in queue)` or
    /// `File not shared`.
    #[must_use]
    pub fn text(self) -> RawString {
        if self.is_busy() {
            busy_text(u32::from(self.queue_len()))
        } else {
            RawString::from_wire(FILE_NOT_SHARED.as_bytes())
        }
    }
}

/// Status text: the file is unknown, not shareable or too big (05-transfer §2.5).
pub const FILE_NOT_SHARED: &str = "File not shared";
/// Status text a primary generates locally when an M exchange of subtype 1 or 2 never got an
/// answer (05-transfer §3.7).
pub const REQUEST_TIMED_OUT: &str = "Request timed out.";

/// `Busy (<n> in queue)`.
#[must_use]
pub fn busy_text(queue_len: u32) -> RawString {
    RawString::from_wire(format!("Busy ({queue_len} in queue)").as_bytes())
}

/// `0x1F54` upload refused / busy, U→PU (05-transfer §2.3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UploadRefused {
    /// Node id of D's primary, from the `0x1FB8` that asked.
    pub node: PeerId,
    /// D's user name.
    pub user: UserName,
    /// The path.
    pub path: RawString,
    /// Busy (with queue length) or not shared.
    pub status: RefusalStatus,
}

impl Payload for UploadRefused {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("UploadRefused", payload);
        let (node, user, path) = read_triple(&mut r)?;
        // Bits 24–31 are zero on the wire (§2.3); the encoder clears them, so the decoder does too.
        let status = RefusalStatus(r.u32("status")? & 0x00FF_FFFF);
        let m = Self {
            node,
            user,
            path,
            status,
        };
        check_triple("UploadRefused", &m.node, &m.user, &m.path)?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_triple("UploadRefused", &self.node, &self.user, &self.path)?;
        put_triple(dst, &self.node, &self.user, &self.path);
        dst.put_u32_le(self.status.0 & 0x00FF_FFFF);
        Ok(())
    }
}

/// `0x1F5E` queue status, U→PU (05-transfer §2.4).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UploadQueued {
    /// Node id of D's primary.
    pub node: PeerId,
    /// D's user name.
    pub user: UserName,
    /// The path.
    pub path: RawString,
    /// 1-based place in U's queue.
    pub position: u32,
}

impl Payload for UploadQueued {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("UploadQueued", payload);
        let (node, user, path) = read_triple(&mut r)?;
        let position = r.u32("position")?;
        let m = Self {
            node,
            user,
            path,
            position,
        };
        check_triple("UploadQueued", &m.node, &m.user, &m.path)?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_triple("UploadQueued", &self.node, &self.user, &self.path)?;
        put_triple(dst, &self.node, &self.user, &self.path);
        dst.put_u32_le(self.position);
        Ok(())
    }
}

/// How D reads the status text of a [`TransferFailure`] (05-transfer §2.5).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum FailureKind {
    /// The text starts with `Busy (`; `queue` is the integer after it, when there is one.
    Busy {
        /// Queue length N.
        queue: Option<u32>,
    },
    /// Any other text is the failure reason shown to the user.
    Failed(RawString),
}

/// `0x1FA4` failure / busy text, P→D (05-transfer §2.5).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TransferFailure {
    /// Node id of U's primary (datagram source).
    pub node: PeerId,
    /// U's user name.
    pub user: UserName,
    /// The path.
    pub path: RawString,
    /// The text, at most 256 bytes.
    pub status: RawString,
}

impl TransferFailure {
    /// Classify the status text: `Busy (` followed by digits is a queue notice, everything else is
    /// a failure reason.
    #[must_use]
    pub fn kind(&self) -> FailureKind {
        if let Some(rest) = self.status.as_bytes().strip_prefix(b"Busy (") {
            let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
            let queue = std::str::from_utf8(&rest[..digits])
                .ok()
                .and_then(|s| s.parse().ok());
            return FailureKind::Busy { queue };
        }
        FailureKind::Failed(self.status.clone())
    }
}

impl Payload for TransferFailure {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("TransferFailure", payload);
        let (node, user, path) = read_triple(&mut r)?;
        let status = r.cstr("status")?;
        let m = Self {
            node,
            user,
            path,
            status,
        };
        check_triple("TransferFailure", &m.node, &m.user, &m.path)?;
        check_len("TransferFailure", "status", m.status.len(), limits::STATUS)?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_triple("TransferFailure", &self.node, &self.user, &self.path)?;
        check_len(
            "TransferFailure",
            "status",
            self.status.len(),
            limits::STATUS,
        )?;
        put_triple(dst, &self.node, &self.user, &self.path);
        put_cstr(dst, &self.status);
        Ok(())
    }
}

/// `0x1FB8` upload request, P→U (05-transfer §2.7).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UploadRequest {
    /// D's primary's node id (datagram source).
    pub node: PeerId,
    /// D's user name.
    pub user: UserName,
    /// The path; it must come back byte-identical in the answer and in the direct connection.
    pub path: RawString,
    /// D's line type (0–10 on the wire as `u16le`).
    pub line_type: LineType,
    /// `true` = queue entry request (option non-zero).
    pub queue: bool,
}

impl Payload for UploadRequest {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("UploadRequest", payload);
        let (node, user, path) = read_triple(&mut r)?;
        let line_type = LineType::from_u16(r.u16("line type")?);
        let queue = r.u8("option")? != 0;
        let m = Self {
            node,
            user,
            path,
            line_type,
            queue,
        };
        check_triple("UploadRequest", &m.node, &m.user, &m.path)?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_triple("UploadRequest", &self.node, &self.user, &self.path)?;
        put_triple(dst, &self.node, &self.user, &self.path);
        dst.put_u16_le(u16::from(self.line_type.to_u8()));
        dst.put_u8(u8::from(self.queue));
        Ok(())
    }
}

/// `0x1FC2` start download (P→D) and `0x1FD6` start upload (P→U): the same shape
/// (05-transfer §2.8).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StartTransfer {
    /// The receiving client's own user name.
    pub local: UserName,
    /// The other side's primary node id.
    pub node: PeerId,
    /// The other side's user name.
    pub user: UserName,
    /// The path.
    pub path: RawString,
    /// The other side's IPv4 address, bytes in dotted-quad order (first octet first, captured
    /// §2.10): connect to it as is.
    pub ip: Ipv4Addr,
    /// TCP transfer port of the other side; 0 = unreachable.
    pub port: u16,
}

impl StartTransfer {
    fn validate(&self) -> Result<()> {
        check_name("StartTransfer", "local name", &self.local)?;
        check_triple("StartTransfer", &self.node, &self.user, &self.path)
    }
}

impl Payload for StartTransfer {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("StartTransfer", payload);
        let local = UserName(r.cstr("local name")?);
        let (node, user, path) = read_triple(&mut r)?;
        let ip = r.ipv4("ip")?;
        let port = r.u16("port")?;
        let m = Self {
            local,
            node,
            user,
            path,
            ip,
            port,
        };
        m.validate()?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        self.validate()?;
        put_cstr(dst, &self.local.0);
        put_triple(dst, &self.node, &self.user, &self.path);
        put_ipv4(dst, self.ip);
        dst.put_u16_le(self.port);
        Ok(())
    }
}

/// `0x1FCC` queue position, P→D (05-transfer §2.9).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct QueuePosition {
    /// Node id of U's primary.
    pub node: PeerId,
    /// U's user name.
    pub user: UserName,
    /// The path.
    pub path: RawString,
    /// 1-based queue position; 0 behaves like "busy".
    pub position: u32,
}

impl Payload for QueuePosition {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("QueuePosition", payload);
        let (node, user, path) = read_triple(&mut r)?;
        let position = r.u32("position")?;
        let m = Self {
            node,
            user,
            path,
            position,
        };
        check_triple("QueuePosition", &m.node, &m.user, &m.path)?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_triple("QueuePosition", &self.node, &self.user, &self.path)?;
        put_triple(dst, &self.node, &self.user, &self.path);
        dst.put_u32_le(self.position);
        Ok(())
    }
}
