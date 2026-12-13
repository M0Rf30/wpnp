//! Login and session messages (03-secondary §7).

use std::net::Ipv4Addr;

use bytes::{BufMut, BytesMut};

use super::limits;
use crate::Payload;
use crate::cache::NodeRecord;
use crate::error::{Error, Result};
use crate::types::{LineType, QueueStatus, RawString, UserName};
use crate::wire::{Reader, check_len, put_cstr, put_ipv4};

/// `0x03E9` login, S→P (03-secondary §7.2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Login {
    /// Base name, at most 61 bytes; the primary builds the full name from it (§4).
    pub name: RawString,
    /// Line type (`u16le` on the wire).
    pub line_type: LineType,
    /// TCP port accepting transfer connections; 0 when firewalled.
    pub port: u16,
}

impl Login {
    fn validate(&self) -> Result<()> {
        check_len("Login", "name", self.name.len(), limits::LOGIN_NAME)
    }
}

impl Payload for Login {
    fn decode(payload: &[u8]) -> Result<Self> {
        let mut r = Reader::new("Login", payload);
        let name = r.cstr("name")?;
        let line_type = LineType::from_u16(r.u16("line type")?);
        let port = r.u16("port")?;
        r.finish()?;
        let m = Self {
            name,
            line_type,
            port,
        };
        m.validate()?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        self.validate()?;
        put_cstr(dst, &self.name);
        dst.put_u16_le(u16::from(self.line_type.to_u8()));
        dst.put_u16_le(self.port);
        Ok(())
    }
}

/// `0x0460` client ID, P→S (03-secondary §7.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ClientId {
    /// ID assigned to the connection; the decimal suffix of the user name.
    pub client_id: u16,
}

impl Payload for ClientId {
    fn decode(payload: &[u8]) -> Result<Self> {
        let mut r = Reader::new("ClientId", payload);
        let client_id = r.u16("client ID")?;
        r.finish()?;
        Ok(Self { client_id })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u16_le(self.client_id);
        Ok(())
    }
}

/// `0x0384` queue status, S→P (03-secondary §7.4). The payload is the text without a NUL.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SetQueueStatus {
    /// Status text; at most 200 bytes. See [`QueueStatus::is_valid`] for the rule primaries apply.
    pub status: QueueStatus,
}

impl SetQueueStatus {
    fn validate(&self) -> Result<()> {
        check_len(
            "SetQueueStatus",
            "status",
            self.status.len(),
            limits::QUEUE_STATUS,
        )
    }
}

impl Payload for SetQueueStatus {
    fn decode(payload: &[u8]) -> Result<Self> {
        let m = Self {
            status: QueueStatus(RawString::new(payload)?),
        };
        m.validate()?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        self.validate()?;
        dst.put_slice(self.status.as_bytes());
        Ok(())
    }
}

/// `0x038D` name announcement, S→P (03-secondary §7.6).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AnnounceName {
    /// The secondary's full user name; payload (with NUL) at most 96 bytes. The primary only
    /// stores it for a later `0x038E` notice; it never shows it.
    pub name: UserName,
}

impl AnnounceName {
    fn validate(&self) -> Result<()> {
        check_len(
            "AnnounceName",
            "name",
            self.name.len() + 1,
            limits::NAME_NOTIFY,
        )
    }
}

impl Payload for AnnounceName {
    fn decode(payload: &[u8]) -> Result<Self> {
        let mut r = Reader::new("AnnounceName", payload);
        let name = UserName(r.cstr("name")?);
        r.finish()?;
        let m = Self { name };
        m.validate()?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        self.validate()?;
        put_cstr(dst, &self.name.0);
        Ok(())
    }
}

/// `0x038E` rename while waiting in a remote queue, S→P (03-secondary §7.6).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RenameQueued {
    /// The previous full name, at most 61 bytes. It MUST contain `_` followed by the decimal
    /// client ID the user had on the other primary; the primary sends no notice without a `_`.
    pub previous_name: RawString,
    /// IPv4 of the secondary's primary.
    pub ip: Ipv4Addr,
    /// UDP port of that primary.
    pub udp_port: u16,
}

impl RenameQueued {
    fn validate(&self) -> Result<()> {
        check_len(
            "RenameQueued",
            "name",
            self.previous_name.len(),
            limits::LOGIN_NAME,
        )?;
        check_len(
            "RenameQueued",
            "payload",
            self.previous_name.len() + 7,
            limits::NAME_NOTIFY,
        )
    }
}

impl Payload for RenameQueued {
    fn decode(payload: &[u8]) -> Result<Self> {
        let mut r = Reader::new("RenameQueued", payload);
        let previous_name = r.cstr("previous name")?;
        let ip = r.ipv4("ip")?;
        let udp_port = r.u16("udp port")?;
        r.finish()?;
        let m = Self {
            previous_name,
            ip,
            udp_port,
        };
        m.validate()?;
        Ok(m)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        self.validate()?;
        put_cstr(dst, &self.previous_name);
        put_ipv4(dst, self.ip);
        dst.put_u16_le(self.udp_port);
        Ok(())
    }
}

/// `0x039D` primary renamed, P→S (03-secondary §7.5, **UNVERIFIED** live).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PrimaryRenamed {
    /// Old name, at most 61 bytes.
    pub old_name: RawString,
    /// New name, at most 61 bytes.
    pub new_name: RawString,
    /// Primary IPv4.
    pub ip: Ipv4Addr,
    /// Primary UDP port.
    pub udp_port: u16,
}

impl Payload for PrimaryRenamed {
    fn decode(payload: &[u8]) -> Result<Self> {
        let mut r = Reader::new("PrimaryRenamed", payload);
        let old_name = r.cstr("old name")?;
        let new_name = r.cstr("new name")?;
        let ip = r.ipv4("ip")?;
        let udp_port = r.u16("udp port")?;
        r.finish()?;
        Ok(Self {
            old_name,
            new_name,
            ip,
            udp_port,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        put_cstr(dst, &self.old_name);
        put_cstr(dst, &self.new_name);
        put_ipv4(dst, self.ip);
        dst.put_u16_le(self.udp_port);
        Ok(())
    }
}

/// `0x03A1` alternative primaries, P→S: an array of 12-byte node records (03-secondary §7.8).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct AltPrimaries {
    /// Records; the count is `length / 12` (a trailing partial record is ignored).
    pub nodes: Vec<NodeRecord>,
}

impl Payload for AltPrimaries {
    fn decode(payload: &[u8]) -> Result<Self> {
        Ok(Self {
            nodes: NodeRecord::decode_list(payload),
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        NodeRecord::encode_list(&self.nodes, dst);
        Ok(())
    }
}

/// `0xFDE8` keepalive, either direction, empty payload (03-secondary §7.7).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Keepalive;

impl Payload for Keepalive {
    fn decode(payload: &[u8]) -> Result<Self> {
        if payload.is_empty() {
            Ok(Self)
        } else {
            Err(Error::BadLength {
                msg: "Keepalive",
                expected: 0,
                got: payload.len(),
            })
        }
    }

    fn encode(&self, _dst: &mut BytesMut) -> Result<()> {
        Ok(())
    }
}
