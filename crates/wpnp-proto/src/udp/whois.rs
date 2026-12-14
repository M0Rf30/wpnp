//! UDP `K` whois (04-primary §11.2) and `H` rename notice (§11.6).

use bytes::{BufMut, Bytes, BytesMut};

use super::{Token, expect_letter, expect_min};
use crate::Payload;
use crate::error::{Error, Result};
use crate::types::{LineType, QueueStatus, RawString, UserName};
use crate::wire::{Reader, check_len, put_cstr};

/// Longest user name accepted in a whois request.
pub const MAX_NAME: usize = 61;

/// A `K` datagram.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum UdpWhois {
    /// `K A`: request, I→R (at least 10 bytes).
    Request {
        /// Fresh valid token.
        token: Token,
        /// Full name of the user asked for.
        user: UserName,
    },
    /// `K B`: reply with the user's data (at least 17 bytes).
    Reply {
        /// Echo of the request token.
        token: Token,
        /// The user's line type.
        line_type: LineType,
        /// Seconds since login.
        online_secs: u32,
        /// Number of files shared.
        files: u16,
        /// The user's queue-status string.
        info: QueueStatus,
    },
    /// `K C`: the user is unknown; `message` is `User offline or switched hosts.`
    NotFound {
        /// Echo of the request token.
        token: Token,
        /// Human-readable reason.
        message: RawString,
    },
}

/// Text R puts in `K C` (§11.2).
pub const OFFLINE_TEXT: &str = "User offline or switched hosts.";

impl Payload for UdpWhois {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        expect_min("Whois", p, 8)?;
        let mut r = Reader::new("Whois", p);
        expect_letter("Whois", r.u8("type")?, b'K')?;
        let step = r.u8("step")?;
        let token = r.array("token")?;
        match step {
            b'A' => {
                expect_min("Whois A", p, 10)?;
                let user = UserName(r.cstr("user")?);
                check_len("Whois A", "user", user.len(), MAX_NAME)?;
                Ok(Self::Request { token, user })
            }
            b'B' => {
                expect_min("Whois B", p, 17)?;
                let line_type = LineType::from_u8(r.u8("line type")?);
                let online_secs = r.u32("online seconds")?;
                let files = r.u16("file count")?;
                let info = QueueStatus(r.cstr("info")?);
                Ok(Self::Reply {
                    token,
                    line_type,
                    online_secs,
                    files,
                    info,
                })
            }
            b'C' => Ok(Self::NotFound {
                token,
                message: r.cstr("message")?,
            }),
            _ => Err(Error::Invalid {
                msg: "Whois",
                field: "step",
                reason: "not one of A, B, C",
            }),
        }
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u8(b'K');
        match self {
            Self::Request { token, user } => {
                check_len("Whois A", "user", user.len(), MAX_NAME)?;
                if user.is_empty() {
                    // A request under 10 bytes is dropped by the responder (04 §11.2).
                    return Err(Error::Invalid {
                        msg: "Whois A",
                        field: "user",
                        reason: "empty (the request would be under 10 bytes and dropped)",
                    });
                }
                dst.put_u8(b'A');
                dst.put_slice(token);
                put_cstr(dst, &user.0);
            }
            Self::Reply {
                token,
                line_type,
                online_secs,
                files,
                info,
            } => {
                if info.0.is_empty() {
                    // The initiator drops a reply shorter than 17 bytes (04 §11.2).
                    return Err(Error::Invalid {
                        msg: "Whois B",
                        field: "info",
                        reason: "empty (the reply would be under 17 bytes and dropped)",
                    });
                }
                dst.put_u8(b'B');
                dst.put_slice(token);
                dst.put_u8(line_type.to_u8());
                dst.put_u32_le(*online_secs);
                dst.put_u16_le(*files);
                put_cstr(dst, &info.0);
            }
            Self::NotFound { token, message } => {
                dst.put_u8(b'C');
                dst.put_slice(token);
                put_cstr(dst, message);
            }
        }
        Ok(())
    }
}

/// `H A` rename notice (§11.6), one packet, no handshake.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RenameNotice {
    /// A token (no validity requirement is specified).
    pub token: Token,
    /// Client id of the previous name.
    pub old_client_id: u16,
    /// Previous full name.
    pub old_name: UserName,
    /// New full name.
    pub new_name: UserName,
}

impl Payload for RenameNotice {
    fn decode_bytes(p: &Bytes) -> Result<Self> {
        expect_min("RenameNotice", p, 10)?;
        let mut r = Reader::new("RenameNotice", p);
        expect_letter("RenameNotice", r.u8("type")?, b'H')?;
        expect_letter("RenameNotice", r.u8("step")?, b'A')?;
        Ok(Self {
            token: r.array("token")?,
            old_client_id: r.u16("old client id")?,
            old_name: UserName(r.cstr("old name")?),
            new_name: UserName(r.cstr("new name")?),
        })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_len("RenameNotice", "old name", self.old_name.len(), MAX_NAME)?;
        check_len("RenameNotice", "new name", self.new_name.len(), MAX_NAME)?;
        dst.put_slice(b"HA");
        dst.put_slice(&self.token);
        dst.put_u16_le(self.old_client_id);
        put_cstr(dst, &self.old_name.0);
        put_cstr(dst, &self.new_name.0);
        Ok(())
    }
}
