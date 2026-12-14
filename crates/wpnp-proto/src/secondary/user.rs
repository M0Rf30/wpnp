//! Whois and private messages (03-secondary §9, §10).

use bytes::{BufMut, Bytes, BytesMut};

use super::check_peer_user;
use crate::Payload;
use crate::error::Result;
use crate::types::{LineType, PeerId, QueueStatus, RawString, UserName};
use crate::wire::{Reader, put_cstr};

/// `0x1389` whois, S→P (03-secondary §9.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Whois {
    /// The target's primary.
    pub peer: PeerId,
    /// The target's full user name.
    pub user: UserName,
}

impl Payload for Whois {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("Whois", payload);
        let peer = PeerId(r.cstr("peer ID")?);
        let user = UserName(r.cstr("user name")?);
        check_peer_user("Whois", &peer, &user)?;
        // Trailing bytes are ignored (03-secondary §3).
        Ok(Self { peer, user })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_peer_user("Whois", &self.peer, &self.user)?;
        put_cstr(dst, &self.peer.0);
        put_cstr(dst, &self.user.0);
        Ok(())
    }
}

/// `0x138A` whois reply, P→S (03-secondary §9.2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SecondaryWhoisReply {
    /// Echo of the query (at most 63 bytes).
    pub peer: PeerId,
    /// Echo of the query (at most 61 bytes).
    pub user: UserName,
    /// Line type (`u16le` on the wire).
    pub line_type: LineType,
    /// Seconds since the user connected to its primary.
    pub online_secs: u32,
    /// Number of files in the user's index.
    pub file_count: u16,
    /// Queue status text (at most 63 bytes).
    pub queue_status: QueueStatus,
}

impl Payload for SecondaryWhoisReply {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("WhoisReply", payload);
        let peer = PeerId(r.cstr("peer ID")?);
        let user = UserName(r.cstr("user name")?);
        let line_type = LineType::from_u16(r.u16("line type")?);
        let online_secs = r.u32("online time")?;
        let file_count = r.u16("file count")?;
        let queue_status = QueueStatus(r.cstr("queue status")?);
        // Trailing bytes are ignored (03-secondary §3).
        Ok(Self {
            peer,
            user,
            line_type,
            online_secs,
            file_count,
            queue_status,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        put_cstr(dst, &self.peer.0);
        put_cstr(dst, &self.user.0);
        dst.put_u16_le(u16::from(self.line_type.to_u8()));
        dst.put_u32_le(self.online_secs);
        dst.put_u16_le(self.file_count);
        put_cstr(dst, &self.queue_status.0);
        Ok(())
    }
}

/// `0x138B` whois failure, P→S (03-secondary §9.3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WhoisFailed {
    /// Echo of the query.
    pub peer: PeerId,
    /// Echo of the query.
    pub user: UserName,
    /// Text such as `User offline or switched hosts.` (at most 256 bytes).
    pub message: RawString,
}

impl Payload for WhoisFailed {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("WhoisFailed", payload);
        let peer = PeerId(r.cstr("peer ID")?);
        let user = UserName(r.cstr("user name")?);
        let message = r.cstr("message")?;
        Ok(Self {
            peer,
            user,
            message,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        put_cstr(dst, &self.peer.0);
        put_cstr(dst, &self.user.0);
        put_cstr(dst, &self.message);
        Ok(())
    }
}

/// `0x13EC` send private message, S→P (03-secondary §10.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SendPm {
    /// Recipient's primary.
    pub peer: PeerId,
    /// Recipient's user name.
    pub user: UserName,
    /// Message text.
    pub text: RawString,
}

impl Payload for SendPm {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("SendPm", payload);
        let peer = PeerId(r.cstr("peer ID")?);
        let user = UserName(r.cstr("user name")?);
        let text = r.cstr("text")?;
        check_peer_user("SendPm", &peer, &user)?;
        Ok(Self { peer, user, text })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_peer_user("SendPm", &self.peer, &self.user)?;
        put_cstr(dst, &self.peer.0);
        put_cstr(dst, &self.user.0);
        put_cstr(dst, &self.text);
        Ok(())
    }
}

/// `0x13F6` private-message delivery, P→S (03-secondary §10.2). Must be answered with [`PmAck`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PmDelivery {
    /// Opaque ID chosen by the primary, echoed in the acknowledgement.
    pub message_id: [u8; 12],
    /// Sender's primary (at most 63 bytes).
    pub peer: PeerId,
    /// Sender's full user name (at most 61 bytes).
    pub user: UserName,
    /// Message text (at most 900 bytes).
    pub text: RawString,
}

impl Payload for PmDelivery {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("PmDelivery", payload);
        let message_id = r.array("message ID")?;
        let peer = PeerId(r.cstr("peer ID")?);
        let user = UserName(r.cstr("user name")?);
        let text = r.cstr("text")?;
        Ok(Self {
            message_id,
            peer,
            user,
            text,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_slice(&self.message_id);
        put_cstr(dst, &self.peer.0);
        put_cstr(dst, &self.user.0);
        put_cstr(dst, &self.text);
        Ok(())
    }
}

impl PmDelivery {
    /// The acknowledgement for this delivery with status `SENT`.
    #[must_use]
    pub fn ack(&self) -> PmAck {
        PmAck {
            peer: self.peer.clone(),
            user: self.user.clone(),
            message_id: self.message_id,
            status: RawString::from_wire(b"SENT"),
        }
    }
}

/// `0x144F` private-message acknowledgement, S→P (03-secondary §10.3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PmAck {
    /// Sender's primary, copied from the delivery.
    pub peer: PeerId,
    /// Sender's user name, copied.
    pub user: UserName,
    /// Message ID, copied.
    pub message_id: [u8; 12],
    /// `SENT`; other texts are **UNVERIFIED**.
    pub status: RawString,
}

impl Payload for PmAck {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("PmAck", payload);
        let peer = PeerId(r.cstr("peer ID")?);
        let user = UserName(r.cstr("user name")?);
        let message_id = r.array("message ID")?;
        let status = r.cstr("status")?;
        check_peer_user("PmAck", &peer, &user)?;
        Ok(Self {
            peer,
            user,
            message_id,
            status,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_peer_user("PmAck", &self.peer, &self.user)?;
        put_cstr(dst, &self.peer.0);
        put_cstr(dst, &self.user.0);
        dst.put_slice(&self.message_id);
        put_cstr(dst, &self.status);
        Ok(())
    }
}

/// `0x13ED` private-message status, P→S (03-secondary §10.4).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PmStatus {
    /// Recipient's primary, as sent.
    pub peer: PeerId,
    /// Recipient's user name.
    pub user: UserName,
    /// `SENT` or a failure text (at most 63 bytes).
    pub status: RawString,
}

impl Payload for PmStatus {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("PmStatus", payload);
        let peer = PeerId(r.cstr("peer ID")?);
        let user = UserName(r.cstr("user name")?);
        let status = r.cstr("status")?;
        Ok(Self { peer, user, status })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        put_cstr(dst, &self.peer.0);
        put_cstr(dst, &self.user.0);
        put_cstr(dst, &self.status);
        Ok(())
    }
}
