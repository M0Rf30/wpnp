//! UDP datagrams of a primary (04-primary §7.0, §7, §10.3, §10.5, §11).
//!
//! Every type here works on the **cleartext payload** of a datagram, i.e. after the datagram
//! cipher of `wpnp-cipher` is removed (or before it is applied). [`UdpMessage::decode`] dispatches
//! on the type letter; [`UdpMessage`] implements [`Payload`] for the whole payload, letter included.
//!
//! * [`link`] — `A`–`E` link set-up (§7.1).
//! * [`seed`] — `Q`/`R`/`S`/`T` seed exchange (§7.5).
//! * [`link::LegacyProbe`] and the `'2'`/`'3'`/`'4'` steps of the legacy seed handshake (§7.6).
//! * [`result`] — `'N'` search result and its conversion to `0x177A` (§10.3).
//! * [`tx`] — `J` private message and `L` browse transactions (§11.1, §11.3, §11.5).
//! * [`whois`] — `K` whois (§11.2) and `H` rename (§11.6).
//! * `'G'` channel announcement is [`crate::chat::Announce`]; `M` transfer notices are
//!   [`crate::transfer::relay::Packet`].

pub mod link;
pub mod result;
pub mod seed;
pub mod tx;
pub mod whois;

use std::net::{Ipv4Addr, SocketAddrV4};

use bytes::{BufMut, Bytes, BytesMut};

pub use link::{LegacyProbe, LinkChallenge, LinkConfirm, LinkConnect, LinkNoSlot, LinkProbe};
pub use result::ResultDatagram;
pub use seed::{SeedAnswer, SeedQuery, SeedUpload};
pub use tx::TxPacket;
pub use whois::{RenameNotice, UdpWhois};

use crate::Payload;
use crate::chat::Announce;
use crate::error::{Error, Result};
use crate::transfer::relay::Packet as TransferPacket;
use crate::wire::{Reader, put_ipv4};

pub use crate::transfer::relay::Token;

/// Largest datagram a node receives (§7.5 dispatch notes).
pub const MAX_DATAGRAM: usize = 2048;

pub(crate) fn expect_exact(msg: &'static str, p: &[u8], expected: usize) -> Result<()> {
    if p.len() == expected {
        Ok(())
    } else {
        Err(Error::BadLength {
            msg,
            expected,
            got: p.len(),
        })
    }
}

pub(crate) fn expect_min(msg: &'static str, p: &[u8], min: usize) -> Result<()> {
    if p.len() >= min {
        Ok(())
    } else {
        Err(Error::BadLength {
            msg,
            expected: min,
            got: p.len(),
        })
    }
}

pub(crate) fn expect_letter(msg: &'static str, got: u8, want: u8) -> Result<()> {
    if got == want {
        Ok(())
    } else {
        Err(Error::Invalid {
            msg,
            field: "type",
            reason: "wrong type letter",
        })
    }
}

/// A UDP datagram payload by type letter.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum UdpMessage {
    /// `'A'`.
    LinkProbe(LinkProbe),
    /// `'B'`.
    LinkChallenge(LinkChallenge),
    /// `'C'`.
    LinkConfirm(LinkConfirm),
    /// `'D'`.
    LinkNoSlot(LinkNoSlot),
    /// `'E'`.
    LinkConnect(LinkConnect),
    /// `'5'`: legacy probe, I→seed (§7.6).
    LegacyProbe(LegacyProbe),
    /// `'2'`: legacy challenge, the `'B'` layout.
    LegacyChallenge(LinkChallenge),
    /// `'3'`: legacy confirm, the `'C'` layout.
    LegacyConfirm(LinkConfirm),
    /// `'4'`: legacy node list, the `'D'` layout.
    LegacyNodes(LinkNoSlot),
    /// `'Q'`.
    SeedQuery(SeedQuery),
    /// `'R'` or `'S'`.
    SeedAnswer(SeedAnswer),
    /// `'T'`.
    SeedUpload(SeedUpload),
    /// `'N'` search result.
    Result(ResultDatagram),
    /// `'G'` channel announcement.
    Announce(Announce),
    /// `J` / `L` transactions.
    Tx(TxPacket),
    /// `M` transfer notice exchange.
    Transfer(TransferPacket),
    /// `K` whois.
    Whois(UdpWhois),
    /// `H` rename notice.
    Rename(RenameNotice),
    /// `'y'`: the sender's TCP port.
    PortNotice {
        /// TCP port.
        tcp_port: u16,
    },
    /// `'z'`: four node addresses (IPv4 and UDP port).
    NodeAddrs([SocketAddrV4; 4]),
    /// `'n'`: UDP heartbeat carrying a token (the u32 after the letter; layout **UNVERIFIED**,
    /// read like the sequence of a P-frame `'N'`).
    Heartbeat {
        /// The value echoed as the token of a `'G'` answer.
        token: u32,
    },
    /// `'~'`: ping.
    Ping,
    /// Types the spec leaves unspecified (`'^'`, `'s'`–`'v'`) and unknown
    /// letters; the whole payload. [`encode`](Payload::encode) refuses an empty payload and a
    /// type byte that decodes to a typed message, as neither would round-trip.
    Opaque(Bytes),
}

fn encode_relettered(
    dst: &mut BytesMut,
    letter: u8,
    f: impl FnOnce(&mut BytesMut) -> Result<()>,
) -> Result<()> {
    let start = dst.len();
    f(dst)?;
    dst[start] = letter;
    Ok(())
}

impl UdpMessage {
    /// The first payload byte.
    #[must_use]
    pub fn letter(&self) -> u8 {
        match self {
            Self::LinkProbe(_) => b'A',
            Self::LinkChallenge(_) => b'B',
            Self::LinkConfirm(_) => b'C',
            Self::LinkNoSlot(_) => b'D',
            Self::LinkConnect(_) => b'E',
            Self::LegacyProbe(_) => b'5',
            Self::LegacyChallenge(_) => b'2',
            Self::LegacyConfirm(_) => b'3',
            Self::LegacyNodes(_) => b'4',
            Self::SeedQuery(_) => b'Q',
            Self::SeedAnswer(a) => {
                if a.wants_upload {
                    b'S'
                } else {
                    b'R'
                }
            }
            Self::SeedUpload(_) => b'T',
            Self::Result(_) => b'N',
            Self::Announce(_) => b'G',
            Self::Tx(t) => t.family.letter(),
            Self::Transfer(_) => b'M',
            Self::Whois(_) => b'K',
            Self::Rename(_) => b'H',
            Self::PortNotice { .. } => b'y',
            Self::NodeAddrs(_) => b'z',
            Self::Heartbeat { .. } => b'n',
            Self::Ping => b'~',
            Self::Opaque(b) => b.first().copied().unwrap_or(0),
        }
    }
}

/// Whether [`UdpMessage::decode_bytes`] dispatches `letter` to a typed message (never to
/// [`UdpMessage::Opaque`]).
fn is_typed_letter(letter: u8) -> bool {
    matches!(
        letter,
        b'A' | b'B'
            | b'C'
            | b'D'
            | b'E'
            | b'5'
            | b'2'
            | b'3'
            | b'4'
            | b'Q'
            | b'R'
            | b'S'
            | b'T'
            | b'N'
            | b'G'
            | b'J'
            | b'L'
            | b'M'
            | b'K'
            | b'H'
            | b'y'
            | b'z'
            | b'n'
            | b'~'
    )
}

impl Payload for UdpMessage {
    /// Fails for an empty payload, for a known type shorter than its minimum and for malformed
    /// bodies; receivers drop such datagrams (§7.5).
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        let Some(&letter) = p.first() else {
            return Err(Error::Truncated {
                msg: "UdpMessage",
                field: "type",
            });
        };
        Ok(match letter {
            b'A' => Self::LinkProbe(LinkProbe::decode_bytes(p)?),
            b'B' => Self::LinkChallenge(LinkChallenge::decode_bytes(p)?),
            b'C' => Self::LinkConfirm(LinkConfirm::decode_bytes(p)?),
            b'D' => Self::LinkNoSlot(LinkNoSlot::decode_bytes(p)?),
            b'E' => Self::LinkConnect(LinkConnect::decode_bytes(p)?),
            b'5' => Self::LegacyProbe(LegacyProbe::decode_bytes(p)?),
            b'2' => Self::LegacyChallenge(LinkChallenge::decode_letter(p, b'2')?),
            b'3' => Self::LegacyConfirm(LinkConfirm::decode_letter(p, b'3')?),
            b'4' => Self::LegacyNodes(LinkNoSlot::decode_letter(p, b'4')?),
            b'Q' => Self::SeedQuery(SeedQuery::decode_bytes(p)?),
            b'R' | b'S' => Self::SeedAnswer(SeedAnswer::decode_bytes(p)?),
            b'T' => Self::SeedUpload(SeedUpload::decode_bytes(p)?),
            b'N' => Self::Result(ResultDatagram::decode_bytes(p)?),
            b'G' => Self::Announce(Announce::decode_bytes(p)?),
            b'J' | b'L' => Self::Tx(TxPacket::decode_bytes(p)?),
            b'M' => Self::Transfer(TransferPacket::decode_bytes(p)?),
            b'K' => Self::Whois(UdpWhois::decode_bytes(p)?),
            b'H' => Self::Rename(RenameNotice::decode_bytes(p)?),
            b'y' => {
                expect_exact("PortNotice", p, 3)?;
                let body = p.slice(1..);
                let mut r = Reader::new("PortNotice", &body);
                Self::PortNotice {
                    tcp_port: r.u16("tcp port")?,
                }
            }
            b'z' => {
                expect_exact("NodeAddrs", p, 25)?;
                let body = p.slice(1..);
                let mut r = Reader::new("NodeAddrs", &body);
                let mut out = [SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0); 4];
                for slot in &mut out {
                    *slot = SocketAddrV4::new(r.ipv4("ip")?, r.u16("udp port")?);
                }
                Self::NodeAddrs(out)
            }
            b'n' => {
                expect_exact("Heartbeat", p, 5)?;
                let body = p.slice(1..);
                let mut r = Reader::new("Heartbeat", &body);
                Self::Heartbeat {
                    token: r.u32("token")?,
                }
            }
            b'~' => {
                expect_exact("Ping", p, 1)?;
                Self::Ping
            }
            _ => Self::Opaque(p.clone()),
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        match self {
            Self::LinkProbe(m) => m.encode(dst),
            Self::LinkChallenge(m) => m.encode(dst),
            Self::LinkConfirm(m) => m.encode(dst),
            Self::LinkNoSlot(m) => m.encode(dst),
            Self::LinkConnect(m) => m.encode(dst),
            Self::LegacyProbe(m) => m.encode(dst),
            Self::LegacyChallenge(m) => encode_relettered(dst, b'2', |d| m.encode(d)),
            Self::LegacyConfirm(m) => encode_relettered(dst, b'3', |d| m.encode(d)),
            Self::LegacyNodes(m) => encode_relettered(dst, b'4', |d| m.encode(d)),
            Self::SeedQuery(m) => m.encode(dst),
            Self::SeedAnswer(m) => m.encode(dst),
            Self::SeedUpload(m) => m.encode(dst),
            Self::Result(m) => m.encode(dst),
            Self::Announce(m) => m.encode(dst),
            Self::Tx(m) => m.encode(dst),
            Self::Transfer(m) => m.encode(dst),
            Self::Whois(m) => m.encode(dst),
            Self::Rename(m) => m.encode(dst),
            Self::PortNotice { tcp_port } => {
                dst.put_u8(b'y');
                dst.put_u16_le(*tcp_port);
                Ok(())
            }
            Self::NodeAddrs(addrs) => {
                dst.put_u8(b'z');
                for addr in addrs {
                    put_ipv4(dst, *addr.ip());
                    dst.put_u16_le(addr.port());
                }
                Ok(())
            }
            Self::Heartbeat { token } => {
                dst.put_u8(b'n');
                dst.put_u32_le(*token);
                Ok(())
            }
            Self::Ping => {
                dst.put_u8(b'~');
                Ok(())
            }
            Self::Opaque(b) => {
                match b.first() {
                    None => {
                        return Err(Error::Invalid {
                            msg: "UdpMessage",
                            field: "opaque",
                            reason: "an opaque datagram needs at least its type byte",
                        });
                    }
                    Some(&l) if is_typed_letter(l) => {
                        return Err(Error::Invalid {
                            msg: "UdpMessage",
                            field: "opaque",
                            reason: "the type byte belongs to a typed message",
                        });
                    }
                    Some(_) => {}
                }
                dst.put_slice(b);
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(m: &UdpMessage) {
        let b = m.to_bytes().unwrap();
        assert_eq!(b[0], m.letter());
        assert_eq!(&UdpMessage::decode(&b).unwrap(), m);
    }

    #[test]
    fn small_types_round_trip() {
        rt(&UdpMessage::PortNotice { tcp_port: 6699 });
        rt(&UdpMessage::Heartbeat { token: 0xdead_beef });
        rt(&UdpMessage::Ping);
        rt(&UdpMessage::NodeAddrs(
            [SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 6257); 4],
        ));
        rt(&UdpMessage::Opaque(Bytes::from_static(
            b"^\x01\x00\x00\x00\x03abc",
        )));
        rt(&UdpMessage::SeedQuery(SeedQuery { token: [1; 6] }));
        rt(&UdpMessage::SeedAnswer(SeedAnswer {
            wants_upload: true,
            echo: [1; 6],
            token: [2; 6],
            interval: 1801,
        }));
    }

    #[test]
    fn transactions_round_trip() {
        use tx::{Family, Step};
        rt(&UdpMessage::Tx(TxPacket::offer(
            Family::Pm,
            [1; 6],
            Bytes::new(),
        )));
        rt(&UdpMessage::Tx(TxPacket::with_tokens(
            Family::Browse,
            Step::D,
            [1; 6],
            [2; 6],
            Bytes::from_static(b"\x03\x00abc"),
        )));
        rt(&UdpMessage::Transfer(TransferPacket::Offer {
            tok_a: [3; 6],
        }));
    }

    #[test]
    fn short_known_types_fail() {
        assert!(UdpMessage::decode(b"").is_err());
        assert!(UdpMessage::decode(b"A\x01\x02").is_err());
        assert!(UdpMessage::decode(b"~x").is_err());
        assert!(UdpMessage::decode(b"JA\x01").is_err());
        assert!(UdpMessage::decode(b"N\x01\x02\x03\x04").is_err());
        assert!(UdpMessage::decode(b"JB012345\x01").is_err());
    }

    #[test]
    fn tx_token_rule() {
        let bad = TxPacket {
            family: tx::Family::Pm,
            step: tx::Step::A,
            token1: [0; 6],
            token2: Some([0; 6]),
            data: Bytes::new(),
        };
        assert!(bad.to_bytes().is_err());
    }

    #[test]
    fn browse_chunks_round_trip() {
        use crate::types::{FileHash, RawString, SharedFile};
        let files: Vec<SharedFile> = (0..20u8)
            .map(|i| SharedFile {
                path: RawString::new(format!("Music\\song{i}.mp3")).unwrap(),
                hash: FileHash {
                    digest: [i; 16],
                    size: 10,
                },
                size: 10,
                media: None,
            })
            .collect();
        let chunks = tx::pack_chunks(&files, 100);
        assert!(chunks.len() > 1);
        assert!(chunks.iter().all(|c| c.len() <= 100));
        let back: Vec<SharedFile> = chunks
            .iter()
            .flat_map(|c| tx::unpack_chunk(c).unwrap())
            .collect();
        assert_eq!(back, files);
    }
}
