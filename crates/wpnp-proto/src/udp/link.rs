//! UDP link set-up packets `A`–`E` (04-primary §7.1).

use std::net::Ipv4Addr;

use bytes::{BufMut, Bytes, BytesMut};

use super::{Token, expect_exact, expect_letter, expect_min};
use crate::Payload;
use crate::cache::NodeRecord;
use crate::error::{Error, Result};
use crate::wire::{Reader, put_ipv4};

/// The two constants of `D` and `E` (§7.1): `0x1940` and `0x0001`, meaning **UNVERIFIED**;
/// written exactly like this, ignored on receive.
pub const CONSTANTS: (u16, u16) = (0x1940, 0x0001);

/// Most records a `D`/`E` sender adds (§7.1: the original stops at 109 bytes). Advisory: the
/// encoders write the records they are given and the decoders accept any count that fits.
pub const MAX_NODES: usize = 10;

/// `'A'` — probe, I→R, 11 bytes (§7.1).
///
/// All packet types of this module use [`Payload::decode`] / [`Payload::encode`] on the whole
/// datagram payload including the letter.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LinkProbe {
    /// token₁, fresh and valid.
    pub token: Token,
    /// I's spare primary count.
    pub spare_primary: u8,
    /// I's spare secondary count.
    pub spare_secondary: u8,
    /// I's listening TCP port.
    pub tcp_port: u16,
}

impl Payload for LinkProbe {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        expect_exact("LinkProbe", p, 11)?;
        let mut r = Reader::new("LinkProbe", p);
        expect_letter("LinkProbe", r.u8("type")?, b'A')?;
        Ok(Self {
            token: r.array("token")?,
            spare_primary: r.u8("spare primary")?,
            spare_secondary: r.u8("spare secondary")?,
            tcp_port: r.u16("tcp port")?,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u8(b'A');
        dst.put_slice(&self.token);
        dst.put_u8(self.spare_primary);
        dst.put_u8(self.spare_secondary);
        dst.put_u16_le(self.tcp_port);
        Ok(())
    }
}

/// `'5'` — legacy probe, I→seed, 12 bytes (§7.6): the `'A'` layout plus a location byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LegacyProbe {
    /// token₁, fresh and valid.
    pub token: Token,
    /// I's spare primary count.
    pub spare_primary: u8,
    /// I's spare secondary count.
    pub spare_secondary: u8,
    /// I's listening TCP port.
    pub tcp_port: u16,
    /// The `WPNP_Location` setting, 0..=5.
    pub location: u8,
}

impl Payload for LegacyProbe {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        expect_exact("LegacyProbe", p, 12)?;
        let mut r = Reader::new("LegacyProbe", p);
        expect_letter("LegacyProbe", r.u8("type")?, b'5')?;
        Ok(Self {
            token: r.array("token")?,
            spare_primary: r.u8("spare primary")?,
            spare_secondary: r.u8("spare secondary")?,
            tcp_port: r.u16("tcp port")?,
            location: r.u8("location")?,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u8(b'5');
        dst.put_slice(&self.token);
        dst.put_u8(self.spare_primary);
        dst.put_u8(self.spare_secondary);
        dst.put_u16_le(self.tcp_port);
        dst.put_u8(self.location);
        Ok(())
    }
}

/// `'B'` — challenge, R→I, 13 bytes (§7.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LinkChallenge {
    /// Echo of I's token₁.
    pub echo: Token,
    /// R's token₂, valid.
    pub token: Token,
}

impl LinkChallenge {
    /// The 12 bytes a `C` echoes.
    #[must_use]
    pub fn echo_bytes(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[..6].copy_from_slice(&self.echo);
        out[6..].copy_from_slice(&self.token);
        out
    }
}

impl LinkChallenge {
    /// Decode with another type letter (the legacy `'2'` has this layout).
    pub(super) fn decode_letter(p: &Bytes, letter: u8) -> Result<Self> {
        expect_exact("LinkChallenge", p, 13)?;
        let mut r = Reader::new("LinkChallenge", p);
        expect_letter("LinkChallenge", r.u8("type")?, letter)?;
        Ok(Self {
            echo: r.array("echo")?,
            token: r.array("token")?,
        })
    }
}

impl Payload for LinkChallenge {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        Self::decode_letter(p, b'B')
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u8(b'B');
        dst.put_slice(&self.echo);
        dst.put_slice(&self.token);
        Ok(())
    }
}

/// `'C'` — confirm, I→R, 13 bytes: the 12 bytes of the `B` unchanged (§7.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LinkConfirm {
    /// token₁ ‖ token₂.
    pub echo: [u8; 12],
}

impl LinkConfirm {
    /// Decode with another type letter (the legacy `'3'` has this layout).
    pub(super) fn decode_letter(p: &Bytes, letter: u8) -> Result<Self> {
        expect_exact("LinkConfirm", p, 13)?;
        let mut r = Reader::new("LinkConfirm", p);
        expect_letter("LinkConfirm", r.u8("type")?, letter)?;
        Ok(Self {
            echo: r.array("echo")?,
        })
    }
}

impl Payload for LinkConfirm {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        Self::decode_letter(p, b'C')
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u8(b'C');
        dst.put_slice(&self.echo);
        Ok(())
    }
}

/// `'D'` — "no slot, here are nodes", R→I, at least 21 bytes (§7.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LinkNoSlot {
    /// The 12 bytes of the `C`.
    pub echo: [u8; 12],
    /// I's IP as R sees it.
    pub your_ip: Ipv4Addr,
    /// R's nodes with spare primary slots.
    pub nodes: Vec<NodeRecord>,
}

impl LinkNoSlot {
    /// Decode with another type letter (the legacy `'4'` has this layout).
    pub(super) fn decode_letter(p: &Bytes, letter: u8) -> Result<Self> {
        expect_min("LinkNoSlot", p, 21)?;
        let mut r = Reader::new("LinkNoSlot", p);
        expect_letter("LinkNoSlot", r.u8("type")?, letter)?;
        let echo = r.array("echo")?;
        let your_ip = r.ipv4("your ip")?;
        let _constants = r.bytes(4, "constants")?;
        Ok(Self {
            echo,
            your_ip,
            nodes: NodeRecord::decode_list(r.rest()),
        })
    }
}

impl Payload for LinkNoSlot {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        Self::decode_letter(p, b'D')
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u8(b'D');
        dst.put_slice(&self.echo);
        put_ipv4(dst, self.your_ip);
        dst.put_u16_le(CONSTANTS.0);
        dst.put_u16_le(CONSTANTS.1);
        NodeRecord::encode_list(&self.nodes, dst);
        Ok(())
    }
}

/// `'E'` — "connect to me", R→I, at least 23 bytes (§7.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LinkConnect {
    /// The 12 bytes of the `C`.
    pub echo: [u8; 12],
    /// R's TCP listening port.
    pub tcp_port: u16,
    /// I's IP as R sees it.
    pub your_ip: Ipv4Addr,
    /// IPv4 addresses of R's current link peers. On decode bounded by the datagram length.
    pub peers: Vec<Ipv4Addr>,
    /// R's nodes.
    pub nodes: Vec<NodeRecord>,
}

impl Payload for LinkConnect {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        expect_min("LinkConnect", p, 23)?;
        let mut r = Reader::new("LinkConnect", p);
        expect_letter("LinkConnect", r.u8("type")?, b'E')?;
        let echo = r.array("echo")?;
        let tcp_port = r.u16("tcp port")?;
        let your_ip = r.ipv4("your ip")?;
        let _constants = r.bytes(4, "constants")?;
        let m = usize::from(r.u8("peer count")?);
        if m * 4 > r.remaining() {
            return Err(Error::Truncated {
                msg: "LinkConnect",
                field: "peers",
            });
        }
        let mut peers = Vec::with_capacity(m);
        for _ in 0..m {
            peers.push(r.ipv4("peer")?);
        }
        Ok(Self {
            echo,
            tcp_port,
            your_ip,
            peers,
            nodes: NodeRecord::decode_list(r.rest()),
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        let m = u8::try_from(self.peers.len()).map_err(|_| crate::Error::TooLong {
            msg: "LinkConnect",
            field: "peers",
            len: self.peers.len(),
            max: 255,
        })?;
        dst.put_u8(b'E');
        dst.put_slice(&self.echo);
        dst.put_u16_le(self.tcp_port);
        put_ipv4(dst, self.your_ip);
        dst.put_u16_le(CONSTANTS.0);
        dst.put_u16_le(CONSTANTS.1);
        dst.put_u8(m);
        for ip in &self.peers {
            put_ipv4(dst, *ip);
        }
        NodeRecord::encode_list(&self.nodes, dst);
        Ok(())
    }
}
