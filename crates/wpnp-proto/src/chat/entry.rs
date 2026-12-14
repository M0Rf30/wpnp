//! User entries of the host → client messages (06-chat §5.1, §5.5, §5.9).

use std::net::{Ipv4Addr, SocketAddrV4};

use bytes::{BufMut, Bytes, BytesMut};

use crate::Payload;
use crate::error::Result;
use crate::types::{LineType, RawString, UserName};
use crate::wire::{Reader, check_len, put_cstr, put_ipv4};

/// Longest full user name on the wire (06-chat §3.3).
pub const MAX_NAME_LEN: usize = 61;

/// The flag byte of a user entry (06-chat §5.1): two independent booleans.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct UserFlags(pub u8);

impl UserFlags {
    /// Bit 0: the client shows the user as operator (level above the host's op level).
    pub const OP: u8 = 1;
    /// Bit 1: level above the voice level. The client's UI meaning is **UNVERIFIED**.
    pub const VOICE: u8 = 2;

    /// Bit 0 set.
    #[must_use]
    pub fn op(self) -> bool {
        self.0 & Self::OP != 0
    }

    /// Bit 1 set.
    #[must_use]
    pub fn voice(self) -> bool {
        self.0 & Self::VOICE != 0
    }
}

/// Identity of a user in a `0x73` part and as the old key of a `0x74` update (06-chat §5.5).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct UserKey {
    /// Full user name.
    pub name: UserName,
    /// IPv4 address as in the user's login (network order).
    pub ip: Ipv4Addr,
    /// The user's WPN/TCP port.
    pub port: u16,
}

impl UserKey {
    pub(super) fn read(c: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            name: UserName(c.cstr_lenient("name")?),
            ip: c.ipv4("ip")?,
            port: c.u16("port")?,
        })
    }

    pub(super) fn write(&self, dst: &mut BytesMut) -> Result<()> {
        check_len("user key", "name", self.name.len(), MAX_NAME_LEN)?;
        put_cstr(dst, &self.name.0);
        put_ipv4(dst, self.ip);
        dst.put_u16_le(self.port);
        Ok(())
    }
}

impl Payload for UserKey {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        Self::read(&mut Reader::new("UserKey", payload))
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        self.write(dst)
    }
}

/// A user as listed by `0x71`, `0x72`, `0x75`, `0x74` and the legacy `0x6E`–`0x70` (06-chat §5.1).
///
/// The flag byte is absent in the legacy forms: decoding then yields flags 0, and the legacy
/// message variants of [`HostMessage`](super::HostMessage) encode without it.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct UserEntry {
    /// Full user name, at most 61 bytes.
    pub name: UserName,
    /// IPv4 address as the user sent it at login (network order), echoed.
    pub ip: Ipv4Addr,
    /// The user's WPN/TCP port, echoed.
    pub port: u16,
    /// The user's line type, echoed.
    pub line_type: LineType,
    /// Number of shared files, echoed.
    pub files: u32,
    /// Operator/voice flags.
    pub flags: UserFlags,
}

impl UserEntry {
    /// An entry for a user at `addr` (IP and port as the user sent them at login) with no flags.
    #[must_use]
    pub fn new(name: UserName, addr: SocketAddrV4, line_type: LineType, files: u32) -> Self {
        Self {
            name,
            ip: *addr.ip(),
            port: addr.port(),
            line_type,
            files,
            flags: UserFlags(0),
        }
    }

    /// The identity under which other users know this entry.
    #[must_use]
    pub fn key(&self) -> UserKey {
        UserKey {
            name: self.name.clone(),
            ip: self.ip,
            port: self.port,
        }
    }

    pub(super) fn read(c: &mut Reader<'_>) -> Result<Self> {
        let name = UserName(c.cstr_lenient("name")?);
        let ip = c.ipv4("ip")?;
        let port = c.u16("port")?;
        let line_type = LineType::from_u16(c.u16("line type")?);
        let files = c.u32("files")?;
        Ok(Self {
            name,
            ip,
            port,
            line_type,
            files,
            flags: UserFlags(0),
        })
    }

    /// Read the entry with its flag byte; an exhausted payload reads as flags 0 (legacy form).
    pub(super) fn read_flagged(c: &mut Reader<'_>) -> Result<Self> {
        let mut e = Self::read(c)?;
        if !c.is_empty() {
            e.flags = UserFlags(c.u8("flags")?);
        }
        Ok(e)
    }

    /// The legacy form of the entry (`0x6E`, `0x6F`): no flag byte, so any trailing byte is
    /// ignored rather than read as flags.
    pub(super) fn decode_legacy(payload: &Bytes) -> Result<Self> {
        Self::read(&mut Reader::new("UserEntry", payload))
    }

    pub(super) fn write(&self, dst: &mut BytesMut, flags: bool) -> Result<()> {
        check_len("user entry", "name", self.name.len(), MAX_NAME_LEN)?;
        put_cstr(dst, &self.name.0);
        put_ipv4(dst, self.ip);
        dst.put_u16_le(self.port);
        dst.put_u16_le(u16::from(self.line_type.to_u8()));
        dst.put_u32_le(self.files);
        if flags {
            dst.put_u8(self.flags.0);
        }
        Ok(())
    }
}

impl Payload for UserEntry {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        Self::read_flagged(&mut Reader::new("UserEntry", payload))
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        self.write(dst, true)
    }
}

/// `0x75` user joined with its real address (06-chat §5.4): an entry plus the real IP.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct UserEntryReal {
    /// The entry, as in `0x71`.
    pub entry: UserEntry,
    /// The user's real IP (network order), only sent to users above the view-IP level.
    pub real_ip: Ipv4Addr,
}

impl Payload for UserEntryReal {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut c = Reader::new("UserEntryReal", payload);
        let mut entry = UserEntry::read(&mut c)?;
        entry.flags = UserFlags(c.u8("flags")?);
        let real_ip = c.ipv4("real ip")?;
        Ok(Self { entry, real_ip })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        self.entry.write(dst, true)?;
        put_ipv4(dst, self.real_ip);
        Ok(())
    }
}

/// `0x74` / `0x70` user updated (06-chat §5.9): the old key, then the new entry.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct UserUpdate {
    /// Identity before the change.
    pub old: UserKey,
    /// Entry after the change.
    pub new: UserEntry,
}

impl UserUpdate {
    pub(super) fn decode_with(payload: &Bytes, flagged: bool) -> Result<Self> {
        let mut c = Reader::new("UserUpdate", payload);
        let old = UserKey::read(&mut c)?;
        let new = if flagged {
            UserEntry::read_flagged(&mut c)?
        } else {
            UserEntry::read(&mut c)?
        };
        Ok(Self { old, new })
    }

    pub(super) fn encode_with(&self, dst: &mut BytesMut, flagged: bool) -> Result<()> {
        // Both names are checked before the first byte is written.
        check_len("user entry", "name", self.new.name.len(), MAX_NAME_LEN)?;
        self.old.write(dst)?;
        self.new.write(dst, flagged)
    }
}

impl Payload for UserUpdate {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        Self::decode_with(payload, true)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        self.encode_with(dst, true)
    }
}

/// `0x0064` login, C→H (06-chat §3.3).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Login {
    /// Full channel name including the address suffix, at most 61 bytes.
    pub channel: RawString,
    /// The client's line type.
    pub line_type: LineType,
    /// The client's IPv4 as known to its primary (network order); zeros when unknown.
    pub ip: Ipv4Addr,
    /// The client's WPN/TCP port.
    pub port: u16,
    /// Number of files shared.
    pub files: u32,
    /// Full WPN user name (06-chat §3.4).
    pub name: UserName,
}

impl Payload for Login {
    /// The length must be exactly what the two strings imply (06-chat §3.3), both strings are NUL
    /// terminated, and both respect the 61-byte limit; anything else is an error (the host
    /// drops the connection).
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut c = Reader::new("Login", payload);
        let channel = c.cstr("channel name")?;
        check_len("Login", "channel name", channel.len(), MAX_NAME_LEN)?;
        let line_type = LineType::from_u16(c.u16("line type")?);
        let ip = c.ipv4("ip")?;
        let port = c.u16("port")?;
        let files = c.u32("files")?;
        let name = UserName(c.cstr("user name")?);
        check_len("Login", "user name", name.len(), MAX_NAME_LEN)?;
        c.finish()?;
        Ok(Self {
            channel,
            line_type,
            ip,
            port,
            files,
            name,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_len("Login", "channel name", self.channel.len(), MAX_NAME_LEN)?;
        check_len("Login", "user name", self.name.len(), MAX_NAME_LEN)?;
        put_cstr(dst, &self.channel);
        dst.put_u16_le(u16::from(self.line_type.to_u8()));
        put_ipv4(dst, self.ip);
        dst.put_u16_le(self.port);
        dst.put_u32_le(self.files);
        put_cstr(dst, &self.name.0);
        Ok(())
    }
}

/// Largest `0x0065` payload (06-chat §6).
pub const MAX_INFO_UPDATE: usize = 450;

/// `0x0065` info update, C→H (06-chat §6): the login fields in a different order.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct InfoUpdate {
    /// New line type.
    pub line_type: LineType,
    /// IPv4 as known to the client's primary (network order).
    pub ip: Ipv4Addr,
    /// WPN/TCP port.
    pub port: u16,
    /// Number of files shared.
    pub files: u32,
    /// Full WPN user name.
    pub name: UserName,
}

impl Payload for InfoUpdate {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        check_len("InfoUpdate", "payload", payload.len(), MAX_INFO_UPDATE)?;
        let mut c = Reader::new("InfoUpdate", payload);
        let line_type = LineType::from_u16(c.u16("line type")?);
        let ip = c.ipv4("ip")?;
        let port = c.u16("port")?;
        let files = c.u32("files")?;
        let name = UserName(c.cstr_lenient("user name")?);
        Ok(Self {
            line_type,
            ip,
            port,
            files,
            name,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_len("InfoUpdate", "user name", self.name.len(), MAX_NAME_LEN)?;
        dst.put_u16_le(u16::from(self.line_type.to_u8()));
        put_ipv4(dst, self.ip);
        dst.put_u16_le(self.port);
        dst.put_u32_le(self.files);
        put_cstr(dst, &self.name.0);
        Ok(())
    }
}
