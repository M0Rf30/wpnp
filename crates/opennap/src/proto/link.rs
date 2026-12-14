//! Server ↔ server messages (`S↔S`, 07 §12).
//!
//! Everything the spec gives a layout for is typed; the rest travels as [`LinkMsg::Relay`] (a
//! normal message number whose payload starts with `:<origin>`) or [`LinkMsg::Other`].

use std::net::Ipv4Addr;

use bytes::{BufMut, Bytes, BytesMut};

use super::args::Out;
use super::client_msg::Login;
use super::frame::NapFrame;
use super::rd::Rd;
use super::text::{NapSecret, NapText};
use super::ty;
use super::types::{Level, NapShareFile, ip_to_u32};
use crate::error::Error;

/// `2 <nick> <password> <port> "<client>" <speed> <email> <connect-time> <ip> <server>
/// <server-port>`: a user announced to a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserLogin {
    /// The login fields (`extra` is unused).
    pub login: Login,
    /// Email.
    pub email: NapText,
    /// Unix time the user connected.
    pub connect_time: u64,
    /// The user's address.
    pub ip: Ipv4Addr,
    /// Server the user is on.
    pub server: NapText,
    /// That server's port.
    pub server_port: u16,
}

/// A server-to-server message.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkMsg {
    /// 10010 `<name> <nonce> <compression>`.
    Hello {
        /// Server name.
        name: NapText,
        /// 16 hex digits.
        nonce: NapText,
        /// Zlib level offered, 0..=9 (0: no compression). The server's default is 1.
        compression: u8,
    },
    /// 10011 `<digest>`: see [`super::link_digest`].
    Digest(NapText),
    /// 10019 `<name> <port> <peer-name> <peer-port> <hops>`.
    Info {
        /// First server.
        name: NapText,
        /// Its port.
        port: u16,
        /// Second server.
        peer: NapText,
        /// Its port.
        peer_port: u16,
        /// Hops (2 on a direct link).
        hops: u32,
    },
    /// 10023 `:<server> <unix-time>`.
    Time {
        /// Sending server.
        server: NapText,
        /// Its clock.
        unix: u64,
    },
    /// 2 (extended form).
    UserLogin(UserLogin),
    /// 10000 `<nick>`.
    UserQuit(NapText),
    /// 10012 `<nick> <shared> <size-kb>`.
    UserShares {
        /// Nick.
        nick: NapText,
        /// Files shared.
        shared: u64,
        /// Kilobytes shared.
        size_kb: u64,
    },
    /// 10014 `:<server> <nick> <pass> <email> <Level> <created> 0`.
    Registration {
        /// Origin server.
        server: NapText,
        /// Nick.
        nick: NapText,
        /// Password hash.
        password: NapSecret,
        /// Email.
        email: NapText,
        /// Level.
        level: Level,
        /// Creation time.
        created: u64,
    },
    /// 10015 `<sender-server-or-nick> <id> <clauses…>`.
    Search {
        /// Who asked.
        origin: NapText,
        /// Search id: 8 uppercase letters in practice.
        id: NapText,
        /// The query.
        request: super::SearchRequest,
    },
    /// 10016 `<id> <nick> "<path>" <md5> <size> <bitrate> <freq> <duration>`.
    SearchResult {
        /// Search id.
        id: NapText,
        /// Owner.
        nick: NapText,
        /// The file.
        file: NapShareFile,
    },
    /// 10017 `<id>`.
    SearchEnd(NapText),
    /// 10018 `:<server> <target> <raw packet>`.
    Encap {
        /// Sending server.
        server: NapText,
        /// Target.
        target: NapText,
        /// The raw packet text.
        raw: Bytes,
    },
    /// 750 `:<sender> <server>`.
    Ping {
        /// Sender.
        sender: NapText,
        /// Server pinged.
        server: NapText,
    },
    /// 10022 `:<server> <recipient>`.
    Pong {
        /// Answering server.
        server: NapText,
        /// Recipient.
        recipient: NapText,
    },
    /// 10021 `:<server> <loglevel> "<message>"`: a notice for moderators.
    ModNotice {
        /// Sending server.
        server: NapText,
        /// Log level.
        level: u32,
        /// The message.
        message: NapText,
    },
    /// 10024 `:<sender> <nick>`: `nick` was looked up by the moderator `sender`.
    WhoisNotice {
        /// The moderator who asked.
        sender: NapText,
        /// The user looked up.
        nick: NapText,
    },
    /// 10101 `[:<nick>] <server> ["<reason>"]` (10020 is a deprecated alias): a peer unlinks.
    Unlink {
        /// The user who ordered it, if any.
        by: Option<NapText>,
        /// The server that quits.
        server: NapText,
        /// Why.
        reason: Option<NapText>,
    },
    /// 10262.
    SyncEnd,
    /// 10263.
    SyncAck,
    /// Any message whose payload starts with `:<origin>`.
    Relay {
        /// Message number.
        ty: u16,
        /// Origin without the colon.
        origin: NapText,
        /// The rest of the payload.
        rest: Bytes,
    },
    /// Anything else, preserved raw.
    Other(NapFrame),
}

fn split_origin(payload: &[u8]) -> Option<(&[u8], &[u8])> {
    let p = payload.strip_prefix(b":")?;
    let end = p.iter().position(|&b| b == b' ').unwrap_or(p.len());
    let (origin, rest) = p.split_at(end);
    Some((origin, rest.strip_prefix(b" ").unwrap_or(rest)))
}

impl LinkMsg {
    /// A relayed message: `:<origin> <rest>` under message number `ty`.
    #[must_use]
    pub fn relay(ty: u16, origin: &[u8], rest: &[u8]) -> Self {
        Self::Relay {
            ty,
            origin: NapText::copy(origin),
            rest: Bytes::copy_from_slice(rest),
        }
    }

    /// A 10018 that carries `inner` to the local user `target` of the receiving server.
    pub fn encap(
        server: impl Into<NapText>,
        target: impl Into<NapText>,
        inner: &NapFrame,
    ) -> Result<Self, Error> {
        Ok(Self::Encap {
            server: server.into(),
            target: target.into(),
            raw: inner.to_wire()?,
        })
    }

    /// The client frame inside the `raw` field of a 10018 (`u16le length, u16le type, payload`).
    pub fn encap_inner(raw: &[u8]) -> Result<NapFrame, Error> {
        use tokio_util::codec::Decoder;
        let mut buf = BytesMut::from(raw);
        let frame = super::NapCodec::default().decode(&mut buf)?;
        match frame {
            Some(f) if buf.is_empty() => Ok(f),
            _ => Err(Error::Malformed {
                ty: ty::LINK_ENCAP,
                reason: "the encapsulated packet is not exactly one frame",
            }),
        }
    }

    /// Decode a frame received on a server link.
    ///
    /// A message that would change when it is encoded and decoded again (text a field cannot
    /// carry, such as a quote that closes a quoted field early) is refused, so what a server
    /// relays is what it received.
    ///
    /// # Errors
    /// [`Error::Malformed`] when the payload does not parse or does not survive re-encoding.
    pub fn decode(ty: u16, payload: &[u8]) -> Result<Self, Error> {
        let msg = Self::decode_raw(ty, payload)?;
        let frame = msg.encode();
        match Self::decode_raw(frame.ty, &frame.payload) {
            Ok(again) if again == msg => Ok(msg),
            _ => Err(Error::Malformed {
                ty,
                reason: "does not survive re-encoding",
            }),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn decode_raw(ty: u16, payload: &[u8]) -> Result<Self, Error> {
        let mut r = Rd::new(ty, payload);
        let origin = split_origin(payload);
        Ok(match ty {
            ty::LINK_HELLO => Self::Hello {
                name: r.word("missing name")?,
                nonce: r.word("missing nonce")?,
                compression: u8::try_from(r.num("bad compression")?)
                    .map_err(|_| r.err("bad compression"))?,
            },
            ty::LINK_DIGEST => Self::Digest(r.word("missing digest")?),
            ty::LINK_INFO => Self::Info {
                name: r.word("missing name")?,
                port: r.port("bad port")?,
                peer: r.word("missing peer")?,
                peer_port: r.port("bad port")?,
                hops: r.num32("bad hops")?,
            },
            ty::LINK_TIME => {
                let (o, rest) = origin.ok_or_else(|| r.err("missing origin"))?;
                Self::Time {
                    server: NapText::copy(o),
                    unix: super::args::parse_u64(rest).ok_or_else(|| r.err("bad time"))?,
                }
            }
            ty::LOGIN => {
                let nick = r.word("missing nick")?;
                let password = r.word("missing password")?.into();
                let port = r.port("bad port")?;
                let client = r.field("missing client")?;
                let speed = r.speed_strict()?;
                let email = r.field("missing email")?;
                let connect_time = r.num("bad connect time")?;
                let ip = r.ip()?;
                let server = r.word("missing server")?;
                let server_port = r.port("bad port")?;
                Self::UserLogin(UserLogin {
                    login: Login {
                        nick,
                        password,
                        port,
                        client,
                        speed,
                        extra: NapText::default(),
                    },
                    email,
                    connect_time,
                    ip,
                    server,
                    server_port,
                })
            }
            ty::LINK_USER_QUIT => Self::UserQuit(r.word("missing nick")?),
            ty::LINK_USER_SHARES => Self::UserShares {
                nick: r.word("missing nick")?,
                shared: r.num("bad count")?,
                size_kb: r.num("bad size")?,
            },
            ty::LINK_REGISTRATION if origin.is_some() => {
                let (o, rest) = origin.ok_or_else(|| r.err("missing origin"))?;
                let mut r = Rd::new(ty, rest);
                Self::Registration {
                    server: NapText::copy(o),
                    nick: r.word("missing nick")?,
                    password: r.word("missing password")?.into(),
                    email: r.field("missing email")?,
                    level: r.level()?,
                    created: r.num("bad time")?,
                }
            }
            ty::LINK_SEARCH => {
                let origin = r.word("missing origin")?;
                let id = r.word("missing id")?;
                Self::Search {
                    origin,
                    id,
                    request: super::SearchRequest::parse(ty, r.a.remaining())?,
                }
            }
            ty::LINK_SEARCH_RESULT => {
                let id = r.word("missing id")?;
                let nick = r.word("missing nick")?;
                Self::SearchResult {
                    id,
                    nick,
                    file: NapShareFile::read(ty, &mut r.a)?,
                }
            }
            ty::LINK_SEARCH_END => Self::SearchEnd(r.word("missing id")?),
            ty::LINK_MOD_NOTICE => {
                let (o, rest) = origin.ok_or_else(|| r.err("missing origin"))?;
                let mut r = Rd::new(ty, rest);
                Self::ModNotice {
                    server: NapText::copy(o),
                    level: r.num32("bad log level")?,
                    message: r.field_or_rest(),
                }
            }
            ty::LINK_WHOIS_NOTICE => {
                let (o, rest) = origin.ok_or_else(|| r.err("missing origin"))?;
                let mut r = Rd::new(ty, rest);
                Self::WhoisNotice {
                    sender: NapText::copy(o),
                    nick: r.word("missing nick")?,
                }
            }
            ty::UNLINK_SERVER | ty::LINK_SERVER_QUIT => {
                let (by, rest) = match origin {
                    Some((o, rest)) => (Some(NapText::copy(o)), rest),
                    None => (None, payload),
                };
                let mut r = Rd::new(ty, rest);
                let server = r.word("missing server")?;
                let reason = r.opt_reason();
                Self::Unlink { by, server, reason }
            }
            ty::LINK_ENCAP => {
                let (o, rest) = origin.ok_or_else(|| r.err("missing origin"))?;
                let mut r = Rd::new(ty, rest);
                Self::Encap {
                    server: NapText::copy(o),
                    target: r.word("missing target")?,
                    raw: Bytes::copy_from_slice(r.a.rest()),
                }
            }
            ty::PING_SERVER if origin.is_some() => {
                let (o, rest) = origin.ok_or_else(|| r.err("missing origin"))?;
                Self::Ping {
                    sender: NapText::copy(o),
                    server: NapText::copy(rest),
                }
            }
            ty::LINK_PONG => {
                let (o, rest) = origin.ok_or_else(|| r.err("missing origin"))?;
                Self::Pong {
                    server: NapText::copy(o),
                    recipient: NapText::copy(rest),
                }
            }
            ty::LINK_SYNC_END => Self::SyncEnd,
            ty::LINK_SYNC_ACK => Self::SyncAck,
            _ => match origin {
                Some((o, rest)) => Self::relay(ty, o, rest),
                None => Self::Other(NapFrame::new(ty, Bytes::copy_from_slice(payload))),
            },
        })
    }

    /// The frame for this message.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn encode(&self) -> NapFrame {
        let o = Out::new;
        let f = NapFrame::new;
        let colon = |origin: &[u8], rest: Out| -> Bytes {
            let mut b = BytesMut::new();
            b.put_u8(b':');
            b.put_slice(origin);
            let rest = rest.finish();
            if !rest.is_empty() {
                b.put_u8(b' ');
                b.put_slice(&rest);
            }
            b.freeze()
        };
        match self {
            Self::Hello {
                name,
                nonce,
                compression,
            } => f(
                ty::LINK_HELLO,
                o().word(name).word(nonce).num(compression).finish(),
            ),
            Self::Digest(d) => f(ty::LINK_DIGEST, o().word(d).finish()),
            Self::Info {
                name,
                port,
                peer,
                peer_port,
                hops,
            } => f(
                ty::LINK_INFO,
                o().word(name)
                    .num(port)
                    .word(peer)
                    .num(peer_port)
                    .num(hops)
                    .finish(),
            ),
            Self::Time { server, unix } => f(ty::LINK_TIME, colon(server, o().num(unix))),
            Self::UserLogin(u) => f(
                ty::LOGIN,
                o().word(&u.login.nick)
                    .word(&u.login.password)
                    .num(u.login.port)
                    .quoted(&u.login.client)
                    .num(u.login.speed.as_u8())
                    .word(&u.email)
                    .num(u.connect_time)
                    .num(ip_to_u32(u.ip))
                    .word(&u.server)
                    .num(u.server_port)
                    .finish(),
            ),
            Self::UserQuit(n) => f(ty::LINK_USER_QUIT, o().word(n).finish()),
            Self::UserShares {
                nick,
                shared,
                size_kb,
            } => f(
                ty::LINK_USER_SHARES,
                o().word(nick).num(shared).num(size_kb).finish(),
            ),
            Self::Registration {
                server,
                nick,
                password,
                email,
                level,
                created,
            } => f(
                ty::LINK_REGISTRATION,
                colon(
                    server,
                    o().word(nick)
                        .word(password)
                        .word(email)
                        .word(level.name().as_bytes())
                        .num(created)
                        .num(0),
                ),
            ),
            Self::Search {
                origin,
                id,
                request,
            } => f(
                ty::LINK_SEARCH,
                request.write_link(o().word(origin).word(id)).finish(),
            ),
            Self::SearchResult { id, nick, file } => f(
                ty::LINK_SEARCH_RESULT,
                file.write(o().word(id).word(nick)).finish(),
            ),
            Self::SearchEnd(id) => f(ty::LINK_SEARCH_END, o().word(id).finish()),
            Self::ModNotice {
                server,
                level,
                message,
            } => f(
                ty::LINK_MOD_NOTICE,
                colon(server, o().num(level).quoted(message)),
            ),
            Self::WhoisNotice { sender, nick } => {
                f(ty::LINK_WHOIS_NOTICE, colon(sender, o().word(nick)))
            }
            Self::Unlink { by, server, reason } => {
                let rest = o().word(server).opt_quoted(reason.as_deref());
                f(
                    ty::UNLINK_SERVER,
                    match by {
                        Some(b) => colon(b, rest),
                        None => rest.finish(),
                    },
                )
            }
            Self::Encap {
                server,
                target,
                raw,
            } => f(ty::LINK_ENCAP, colon(server, o().word(target).rest(raw))),
            Self::Ping { sender, server } => f(ty::PING_SERVER, colon(sender, o().raw(server))),
            Self::Pong { server, recipient } => f(ty::LINK_PONG, colon(server, o().raw(recipient))),
            Self::SyncEnd => NapFrame::empty(ty::LINK_SYNC_END),
            Self::SyncAck => NapFrame::empty(ty::LINK_SYNC_ACK),
            Self::Relay { ty, origin, rest } => f(*ty, colon(origin, o().raw(rest))),
            Self::Other(fr) => fr.clone(),
        }
    }
}
