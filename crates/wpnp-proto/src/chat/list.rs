//! Channel list messages (06-chat §10) and the UDP `'G'` announce datagram (06-chat §11).

use std::net::{Ipv4Addr, SocketAddrV4};

use bytes::{BufMut, Bytes, BytesMut};

use super::channel::{ChannelName, MAX_BASE_LISTED, MAX_FULL_LEN};
use super::text::MAX_TOPIC;
use crate::Payload;
use crate::error::{Error, Result};
use crate::types::RawString;
use crate::wire::{Reader, check_len, put_cstr};

/// Largest user count / user limit of a channel (06-chat §9.1).
pub const MAX_USERS: u32 = 600;

/// `0x238D` channel list request, S→P (06-chat §10.1): four zero bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct ListRequest;

impl Payload for ListRequest {
    fn decode_bytes(_payload: &Bytes) -> Result<Self> {
        Ok(Self)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u32_le(0);
        Ok(())
    }
}

/// `0x238E` channel list entry, P→S (06-chat §10.2).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ListEntry {
    /// Current number of users.
    pub users: u32,
    /// User limit.
    pub max: u32,
    /// Full channel name including the address suffix (at most 61 bytes).
    pub name: RawString,
    /// Topic (at most 250 bytes are shown).
    pub topic: RawString,
}

impl ListEntry {
    /// Split the full name into base and host address.
    pub fn channel(&self) -> Result<ChannelName> {
        ChannelName::parse(self.name.as_bytes())
    }
}

impl Payload for ListEntry {
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut c = Reader::new("ListEntry", payload);
        let users = c.u32("users")?;
        let max = c.u32("max")?;
        let name = c.cstr_lenient("name")?;
        let topic = c.cstr_or_empty();
        Ok(Self {
            users,
            max,
            name,
            topic,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_len("ListEntry", "name", self.name.len(), MAX_FULL_LEN)?;
        check_len("ListEntry", "topic", self.topic.len(), MAX_TOPIC)?;
        dst.put_u32_le(self.users);
        dst.put_u32_le(self.max);
        put_cstr(dst, &self.name);
        put_cstr(dst, &self.topic);
        Ok(())
    }
}

/// First byte of the announce datagram.
pub const ANNOUNCE_LETTER: u8 = b'G';

/// Shortest datagram a receiver treats as an announcement (06-chat §11 step 2).
pub const ANNOUNCE_MIN_LEN: usize = 13;

/// UDP `'G'` channel announcement (06-chat §11 step 2), the plaintext before the UDP datagram
/// cipher. Sent by a hosting node in answer to a P-frame `'N'`.
///
/// [`Payload::decode`] / [`Payload::encode`] work on the whole plaintext including the letter.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct Announce {
    /// The token of the request, echoed.
    pub token: u32,
    /// Current users (at most 600).
    pub users: u32,
    /// User limit (at most 600).
    pub max: u32,
    /// The hosting node's TCP chat port.
    pub port: u16,
    /// Base name (at most 60 bytes), without suffix.
    pub base: RawString,
    /// Topic (at most 400 bytes).
    pub topic: RawString,
}

impl Announce {
    /// An announcement of the channel `base`, hosted on TCP `port`.
    #[must_use]
    pub fn new(
        token: u32,
        users: u32,
        max: u32,
        port: u16,
        base: RawString,
        topic: RawString,
    ) -> Self {
        Self {
            token,
            users,
            max,
            port,
            base,
            topic,
        }
    }

    /// The full channel name a requester builds: the base, the **datagram's source IP** and the
    /// port field (06-chat §11 step 3).
    #[must_use]
    pub fn channel_name(&self, source_ip: Ipv4Addr) -> ChannelName {
        ChannelName::new(self.base.clone(), SocketAddrV4::new(source_ip, self.port))
    }

    /// The list entry a requester forwards to its secondaries for this announcement.
    #[must_use]
    pub fn list_entry(&self, source_ip: Ipv4Addr) -> ListEntry {
        ListEntry {
            users: self.users,
            max: self.max,
            name: self.channel_name(source_ip).to_raw(),
            topic: self.topic.clone(),
        }
    }

    /// Whether the datagram is long enough and starts with the letter `'G'`.
    #[must_use]
    pub fn looks_like(datagram: &[u8]) -> bool {
        datagram.len() >= ANNOUNCE_MIN_LEN && datagram[0] == ANNOUNCE_LETTER
    }
}

impl Payload for Announce {
    /// Fails unless the letter is `'G'`, the sizes hold (users and max ≤ 600, base ≤ 60, topic
    /// ≤ 400 bytes) and the fixed fields are complete; the strings end at a NUL or at the end of
    /// the datagram.
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut c = Reader::new("Announce", payload);
        if c.u8("letter")? != ANNOUNCE_LETTER {
            return Err(Error::Invalid {
                msg: "Announce",
                field: "letter",
                reason: "not 'G'",
            });
        }
        let token = c.u32("token")?;
        let users = c.u32("users")?;
        let max = c.u32("max")?;
        let port = c.u16("port")?;
        let base = c.cstr_or_empty();
        let topic = c.cstr_or_empty();
        for (field, v) in [("users", users), ("max", max)] {
            if v > MAX_USERS {
                return Err(Error::Invalid {
                    msg: "Announce",
                    field,
                    reason: "above 600",
                });
            }
        }
        check_len("Announce", "base", base.len(), MAX_BASE_LISTED)?;
        check_len("Announce", "topic", topic.len(), MAX_TOPIC)?;
        Ok(Self {
            token,
            users,
            max,
            port,
            base,
            topic,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_len("Announce", "base", self.base.len(), MAX_BASE_LISTED)?;
        check_len("Announce", "topic", self.topic.len(), MAX_TOPIC)?;
        dst.put_u8(ANNOUNCE_LETTER);
        dst.put_u32_le(self.token);
        dst.put_u32_le(self.users);
        dst.put_u32_le(self.max);
        dst.put_u16_le(self.port);
        put_cstr(dst, &self.base);
        put_cstr(dst, &self.topic);
        Ok(())
    }
}

/// What a primary node needs from a channel host (06-chat §11): the UDP `'G'` announcement for
/// an `'N'` query and the entry of its own channel in the channel list. Implemented by the
/// channel host (`wpnp-chat`), taken by the primary node (`wpnp-primary`).
pub trait ChannelAnnouncer: Send + Sync {
    /// The UDP `'G'` announcement answering a P-frame `'N'` with this token, or `None` when the
    /// host must not answer: channel not visible, no user, a zero user limit or an empty base
    /// name.
    fn announce(&self, token: u32) -> Option<Announce>;

    /// The entry for the node's own channel in the channel list it builds for its secondaries
    /// (the requester also lists its own hosted channel, 06-chat §11 step 3); same conditions
    /// as [`announce`](Self::announce).
    fn listing(&self) -> Option<ListEntry>;
}
