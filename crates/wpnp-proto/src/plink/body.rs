//! Typed P-frame payloads (04-primary §6.1, §6.3, §10.1).

use bytes::{BufMut, Bytes, BytesMut};

use crate::Payload;
use crate::cache::NodeRecord;
use crate::error::{Error, Result};
use crate::search::MediaCode;
use crate::types::{LineType, RawString};
use crate::wire::{Reader, check_len, put_cstr};

/// Longest keyword / second string of a search frame (§10.1 step 3).
pub const MAX_SEARCH_STRING: usize = 400;

/// Most records of a `'B'` frame (§6.3).
pub const MAX_NODE_LIST: usize = 20;

/// Payload length of a hash search frame (§10.1 step 3).
pub const HASH_SEARCH_LEN: usize = 19;

/// Keyword search frame, letter `'S'` (reachable requester) or `'T'` (firewalled), §10.1.
///
/// [`Payload::decode`] / [`Payload::encode`] work on the whole payload including the letter.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct KeywordSearchFrame {
    /// `true` for `'T'`: the requesting secondary's port is closed.
    pub firewalled: bool,
    /// Minimum line type of result owners.
    pub min_line_type: LineType,
    /// Media selection.
    pub media: MediaCode,
    /// Keyword string, at most 400 bytes.
    pub keywords: RawString,
    /// Second string (copied from the request), at most 400 bytes.
    pub second: RawString,
}

impl Payload for KeywordSearchFrame {
    /// Fails for another letter and for strings above 400 bytes. A missing second string reads
    /// as empty. [`Payload::encode`] copies each string only if it is non-empty (§10.1 step 3), so
    /// the usual frame has no second NUL; it refuses an empty `keywords`, because a frame with an
    /// empty first and a non-empty second string cannot be told from one with only a first
    /// string, and a frame with neither is dropped by every primary.
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let mut r = Reader::new("KeywordSearchFrame", payload);
        let firewalled = match r.u8("letter")? {
            b'S' => false,
            b'T' => true,
            _ => {
                return Err(Error::Invalid {
                    msg: "KeywordSearchFrame",
                    field: "letter",
                    reason: "not `S` or `T`",
                });
            }
        };
        let min_line_type = LineType::from_u8(r.u8("min line type")?);
        let media = MediaCode::from_u8(r.u8("media code")?);
        let keywords = r.cstr("keywords")?;
        let second = if r.remaining() == 0 {
            RawString::default()
        } else {
            r.cstr("second string")?
        };
        check_len(
            "KeywordSearchFrame",
            "keywords",
            keywords.len(),
            MAX_SEARCH_STRING,
        )?;
        check_len(
            "KeywordSearchFrame",
            "second string",
            second.len(),
            MAX_SEARCH_STRING,
        )?;
        Ok(Self {
            firewalled,
            min_line_type,
            media,
            keywords,
            second,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_len(
            "KeywordSearchFrame",
            "keywords",
            self.keywords.len(),
            MAX_SEARCH_STRING,
        )?;
        check_len(
            "KeywordSearchFrame",
            "second string",
            self.second.len(),
            MAX_SEARCH_STRING,
        )?;
        if self.keywords.is_empty() {
            return Err(Error::Invalid {
                msg: "KeywordSearchFrame",
                field: "keywords",
                reason: "empty: a frame without strings is dropped (§10.1) and a lone second string would read back as the keywords",
            });
        }
        dst.put_u8(if self.firewalled { b'T' } else { b'S' });
        dst.put_u8(self.min_line_type.to_u8());
        dst.put_u8(self.media.to_u8());
        // Each string is copied only if it is non-empty (§10.1 step 3).
        if !self.keywords.is_empty() {
            put_cstr(dst, &self.keywords);
        }
        if !self.second.is_empty() {
            put_cstr(dst, &self.second);
        }
        Ok(())
    }
}

/// Hash search frame, letter `'U'` (reachable requester) or `'V'` (firewalled), §10.1.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct HashSearchFrame {
    /// `true` for `'V'`.
    pub firewalled: bool,
    /// Minimum line type of result owners.
    pub min_line_type: LineType,
    /// Media code byte of the request.
    pub media: MediaCode,
    /// The 16-byte digest searched for.
    pub digest: [u8; 16],
}

impl Payload for HashSearchFrame {
    /// Requires exactly 19 bytes.
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        if payload.len() != HASH_SEARCH_LEN {
            return Err(Error::BadLength {
                msg: "HashSearchFrame",
                expected: HASH_SEARCH_LEN,
                got: payload.len(),
            });
        }
        let mut r = Reader::new("HashSearchFrame", payload);
        let firewalled = match r.u8("letter")? {
            b'U' => false,
            b'V' => true,
            _ => {
                return Err(Error::Invalid {
                    msg: "HashSearchFrame",
                    field: "letter",
                    reason: "not `U` or `V`",
                });
            }
        };
        let min_line_type = LineType::from_u8(r.u8("min line type")?);
        let media = MediaCode::from_u8(r.u8("media code")?);
        let digest = r.array("digest")?;
        Ok(Self {
            firewalled,
            min_line_type,
            media,
            digest,
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u8(if self.firewalled { b'V' } else { b'U' });
        dst.put_u8(self.min_line_type.to_u8());
        dst.put_u8(self.media.to_u8());
        dst.put_slice(&self.digest);
        Ok(())
    }
}

/// A P-frame payload by type letter (§6.1).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum PBody {
    /// `'N'`: heartbeat and channel query (exactly one byte).
    Heartbeat,
    /// `'Z'`: relay-only keepalive (exactly one byte).
    Keepalive,
    /// `'B'`: node list, at most 20 records (§6.3). A trailing partial record is ignored.
    NodeList(Vec<NodeRecord>),
    /// `'S'` / `'T'`.
    KeywordSearch(KeywordSearchFrame),
    /// `'U'` / `'V'`.
    HashSearch(HashSearchFrame),
    /// Any other letter, or a known letter with an unexpected length: relayed unchanged, no local
    /// action. The letter is the first byte of the payload ([`PBody::letter`]).
    /// [`encode`](Payload::encode) refuses an empty payload and one that would decode to a typed
    /// body, as neither would round-trip.
    Other {
        /// The whole payload including the letter; must not be empty.
        payload: Bytes,
    },
}

impl PBody {
    /// The type letter (0 for an [`PBody::Other`] built with an empty payload, which
    /// [`encode`](Payload::encode) refuses).
    #[must_use]
    pub fn letter(&self) -> u8 {
        match self {
            Self::Heartbeat => b'N',
            Self::Keepalive => b'Z',
            Self::NodeList(_) => b'B',
            Self::KeywordSearch(k) => {
                if k.firewalled {
                    b'T'
                } else {
                    b'S'
                }
            }
            Self::HashSearch(h) => {
                if h.firewalled {
                    b'V'
                } else {
                    b'U'
                }
            }
            Self::Other { payload } => payload.first().copied().unwrap_or(0),
        }
    }
}

impl Payload for PBody {
    /// Fails for an empty payload and for search frames that do not parse; everything else is
    /// accepted (unknown letters become [`PBody::Other`]).
    fn decode_bytes(payload: &Bytes) -> Result<Self> {
        let Some(&letter) = payload.first() else {
            return Err(Error::Truncated {
                msg: "PBody",
                field: "letter",
            });
        };
        let other = || Self::Other {
            payload: payload.clone(),
        };
        Ok(match letter {
            b'N' if payload.len() == 1 => Self::Heartbeat,
            b'Z' if payload.len() == 1 => Self::Keepalive,
            b'B' => {
                let mut records = NodeRecord::decode_list(&payload[1..]);
                records.truncate(MAX_NODE_LIST);
                Self::NodeList(records)
            }
            b'S' | b'T' => Self::KeywordSearch(KeywordSearchFrame::decode_bytes(payload)?),
            b'U' | b'V' => Self::HashSearch(HashSearchFrame::decode_bytes(payload)?),
            _ => other(),
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        match self {
            Self::Heartbeat => dst.put_u8(b'N'),
            Self::Keepalive => dst.put_u8(b'Z'),
            Self::NodeList(records) => {
                check_len("PBody B", "records", records.len(), MAX_NODE_LIST)?;
                dst.put_u8(b'B');
                NodeRecord::encode_list(records, dst);
            }
            Self::KeywordSearch(k) => k.encode(dst)?,
            Self::HashSearch(h) => h.encode(dst)?,
            Self::Other { payload } => {
                match payload.first() {
                    None => {
                        return Err(Error::Invalid {
                            msg: "PBody",
                            field: "payload",
                            reason: "an opaque body needs at least its letter",
                        });
                    }
                    Some(b'B' | b'S' | b'T' | b'U' | b'V') => {
                        return Err(Error::Invalid {
                            msg: "PBody",
                            field: "payload",
                            reason: "the letter belongs to a typed body",
                        });
                    }
                    Some(b'N' | b'Z') if payload.len() == 1 => {
                        return Err(Error::Invalid {
                            msg: "PBody",
                            field: "payload",
                            reason: "the letter belongs to a typed body",
                        });
                    }
                    Some(_) => {}
                }
                dst.put_slice(payload);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn round<P: Payload + PartialEq + std::fmt::Debug>(p: &P) {
        let b = p.to_bytes().unwrap();
        assert_eq!(&P::decode(&b).unwrap(), p);
    }

    #[test]
    fn bodies_round_trip() {
        round(&PBody::Heartbeat);
        round(&PBody::Keepalive);
        let mut rec = NodeRecord::new(Ipv4Addr::new(1, 2, 3, 4), 6257, 6699);
        rec.spare_primary = 1;
        rec.spare_secondary = 2;
        rec.age_s = 9;
        round(&PBody::NodeList(vec![rec]));
        round(&PBody::KeywordSearch(KeywordSearchFrame {
            firewalled: true,
            min_line_type: LineType::Cable,
            media: MediaCode::Mp3,
            keywords: RawString::new("a b").unwrap(),
            second: RawString::default(),
        }));
        round(&PBody::HashSearch(HashSearchFrame {
            firewalled: false,
            min_line_type: LineType::Unknown,
            media: MediaCode::Any,
            digest: [7; 16],
        }));
        round(&PBody::Other {
            payload: Bytes::from_static(b"Qxyz"),
        });
    }

    #[test]
    fn malformed_search_frames_fail() {
        assert!(PBody::decode(b"").is_err());
        assert!(PBody::decode(b"S\x00").is_err());
        assert!(HashSearchFrame::decode(b"U\x00\x00abc").is_err());
        let long = [b"S\0\0".as_slice(), &[b'x'; 401], b"\0\0"].concat();
        assert!(PBody::decode(&long).is_err());
    }

    #[test]
    fn keyword_encode_refuses_what_cannot_round_trip() {
        let mut frame = KeywordSearchFrame {
            firewalled: false,
            min_line_type: LineType::Unknown,
            media: MediaCode::Any,
            keywords: RawString::default(),
            second: RawString::default(),
        };
        let mut dst = BytesMut::new();
        assert!(frame.encode(&mut dst).is_err());
        // A lone second string would be read back as the keywords.
        frame.second = RawString::new("x").unwrap();
        assert!(frame.encode(&mut dst).is_err());
        assert!(dst.is_empty());
        frame.keywords = RawString::new("k").unwrap();
        frame.encode(&mut dst).unwrap();
        assert_eq!(KeywordSearchFrame::decode(&dst).unwrap(), frame);
    }

    #[test]
    fn opaque_body_keeps_its_letter() {
        let p = PBody::decode(b"Qxyz").unwrap();
        assert_eq!(p.letter(), b'Q');
        assert!(
            PBody::Other {
                payload: Bytes::new()
            }
            .to_bytes()
            .is_err()
        );
    }

    #[test]
    fn missing_second_string_is_empty() {
        let PBody::KeywordSearch(k) = PBody::decode(b"S\x00\x00abc\x00").unwrap() else {
            panic!("not a keyword search");
        };
        assert!(k.second.is_empty());
    }

    #[test]
    fn odd_heartbeat_length_is_opaque() {
        assert!(matches!(PBody::decode(b"Nx").unwrap(), PBody::Other { .. }));
        assert_eq!(PBody::decode(b"Nx").unwrap().letter(), b'N');
    }
}
