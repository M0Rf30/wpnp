//! Server ↔ server messages (`S↔S`, 07 §12).
//!
//! Everything the spec gives a layout for is typed; the rest travels as [`LinkMsg::Relay`] (a
//! normal message number whose payload starts with `:<origin>`) or [`LinkMsg::Other`].

use std::net::Ipv4Addr;

use bytes::{BufMut, Bytes, BytesMut};

use super::args::Out;
use super::client_msg::Login;
use super::frame::Frame;
use super::rd::Rd;
use super::text::Text;
use super::ty;
use super::types::{Level, ShareFile, ip_to_u32};
use crate::error::Error;

/// `2 <nick> <password> <port> "<client>" <speed> <email> <connect-time> <ip> <server>
/// <server-port>`: a user announced to a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserLogin {
    /// The login fields (`extra` is unused).
    pub login: Login,
    /// Email.
    pub email: Text,
    /// Unix time the user connected.
    pub connect_time: u64,
    /// The user's address.
    pub ip: Ipv4Addr,
    /// Server the user is on.
    pub server: Text,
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
        name: Text,
        /// 16 hex digits.
        nonce: Text,
        /// 0..=9; use 0.
        compression: u8,
    },
    /// 10011 `<digest>`: see [`super::link_digest`].
    Digest(Text),
    /// 10019 `<name> <port> <peer-name> <peer-port> <hops>`.
    Info {
        /// First server.
        name: Text,
        /// Its port.
        port: u16,
        /// Second server.
        peer: Text,
        /// Its port.
        peer_port: u16,
        /// Hops (2 on a direct link).
        hops: u32,
    },
    /// 10023 `:<server> <unix-time>`.
    Time {
        /// Sending server.
        server: Text,
        /// Its clock.
        unix: u64,
    },
    /// 2 (extended form).
    UserLogin(UserLogin),
    /// 10000 `<nick>`.
    UserQuit(Text),
    /// 10012 `<nick> <shared> <size-kb>`.
    UserShares {
        /// Nick.
        nick: Text,
        /// Files shared.
        shared: u64,
        /// Kilobytes shared.
        size_kb: u64,
    },
    /// 10014 `:<server> <nick> <pass> <email> <Level> <created> 0`.
    Registration {
        /// Origin server.
        server: Text,
        /// Nick.
        nick: Text,
        /// Password.
        password: Text,
        /// Email.
        email: Text,
        /// Level.
        level: Level,
        /// Creation time.
        created: u64,
    },
    /// 10015 `<sender-server-or-nick> <id> <clauses…>`.
    Search {
        /// Who asked.
        origin: Text,
        /// Search id: 8 uppercase letters in practice.
        id: Text,
        /// The query.
        request: super::SearchRequest,
    },
    /// 10016 `<id> <nick> "<path>" <md5> <size> <bitrate> <freq> <duration>`.
    SearchResult {
        /// Search id.
        id: Text,
        /// Owner.
        nick: Text,
        /// The file.
        file: ShareFile,
    },
    /// 10017 `<id>`.
    SearchEnd(Text),
    /// 10018 `:<server> <target> <raw packet>`.
    Encap {
        /// Sending server.
        server: Text,
        /// Target.
        target: Text,
        /// The raw packet text.
        raw: Bytes,
    },
    /// 750 `:<sender> <server>`.
    Ping {
        /// Sender.
        sender: Text,
        /// Server pinged.
        server: Text,
    },
    /// 10022 `:<server> <recipient>`.
    Pong {
        /// Answering server.
        server: Text,
        /// Recipient.
        recipient: Text,
    },
    /// 10021 `:<server> <loglevel> "<message>"`: a notice for moderators.
    ModNotice {
        /// Sending server.
        server: Text,
        /// Log level.
        level: u32,
        /// The message.
        message: Text,
    },
    /// 10024 `:<sender> <nick>`: `nick` was looked up by the moderator `sender`.
    WhoisNotice {
        /// The moderator who asked.
        sender: Text,
        /// The user looked up.
        nick: Text,
    },
    /// 10101 `[:<nick>] <server> ["<reason>"]` (10020 is a deprecated alias): a peer unlinks.
    Unlink {
        /// The user who ordered it, if any.
        by: Option<Text>,
        /// The server that quits.
        server: Text,
        /// Why.
        reason: Option<Text>,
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
        origin: Text,
        /// The rest of the payload.
        rest: Bytes,
    },
    /// Anything else, preserved raw.
    Other(Frame),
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
            origin: Text::copy(origin),
            rest: Bytes::copy_from_slice(rest),
        }
    }

    /// A 10018 that carries `inner` to the local user `target` of the receiving server.
    pub fn encap(
        server: impl Into<Text>,
        target: impl Into<Text>,
        inner: &Frame,
    ) -> Result<Self, Error> {
        Ok(Self::Encap {
            server: server.into(),
            target: target.into(),
            raw: inner.to_wire()?,
        })
    }

    /// The client frame inside the `raw` field of a 10018 (`u16le length, u16le type, payload`).
    pub fn encap_inner(raw: &[u8]) -> Result<Frame, Error> {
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
    #[allow(clippy::too_many_lines)]
    pub fn decode(ty: u16, payload: &[u8]) -> Result<Self, Error> {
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
                    server: Text::copy(o),
                    unix: super::args::parse_u64(rest).ok_or_else(|| r.err("bad time"))?,
                }
            }
            ty::LOGIN => {
                let nick = r.word("missing nick")?;
                let password = r.word("missing password")?;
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
                        extra: Text::default(),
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
                    server: Text::copy(o),
                    nick: r.word("missing nick")?,
                    password: r.word("missing password")?,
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
                    file: ShareFile::read(ty, &mut r.a)?,
                }
            }
            ty::LINK_SEARCH_END => Self::SearchEnd(r.word("missing id")?),
            ty::LINK_MOD_NOTICE => {
                let (o, rest) = origin.ok_or_else(|| r.err("missing origin"))?;
                let mut r = Rd::new(ty, rest);
                Self::ModNotice {
                    server: Text::copy(o),
                    level: r.num32("bad log level")?,
                    message: r.field_or_rest(),
                }
            }
            ty::LINK_WHOIS_NOTICE => {
                let (o, rest) = origin.ok_or_else(|| r.err("missing origin"))?;
                let mut r = Rd::new(ty, rest);
                Self::WhoisNotice {
                    sender: Text::copy(o),
                    nick: r.word("missing nick")?,
                }
            }
            ty::UNLINK_SERVER | ty::LINK_SERVER_QUIT => {
                let (by, rest) = match origin {
                    Some((o, rest)) => (Some(Text::copy(o)), rest),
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
                    server: Text::copy(o),
                    target: r.word("missing target")?,
                    raw: Bytes::copy_from_slice(r.a.rest()),
                }
            }
            ty::PING_SERVER if origin.is_some() => {
                let (o, rest) = origin.ok_or_else(|| r.err("missing origin"))?;
                Self::Ping {
                    sender: Text::copy(o),
                    server: Text::copy(rest),
                }
            }
            ty::LINK_PONG => {
                let (o, rest) = origin.ok_or_else(|| r.err("missing origin"))?;
                Self::Pong {
                    server: Text::copy(o),
                    recipient: Text::copy(rest),
                }
            }
            ty::LINK_SYNC_END => Self::SyncEnd,
            ty::LINK_SYNC_ACK => Self::SyncAck,
            _ => match origin {
                Some((o, rest)) => Self::relay(ty, o, rest),
                None => Self::Other(Frame::new(ty, Bytes::copy_from_slice(payload))),
            },
        })
    }

    /// The frame for this message.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn encode(&self) -> Frame {
        let o = Out::new;
        let f = Frame::new;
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
            Self::Ping { sender, server } => f(ty::PING_SERVER, colon(sender, o().rest(server))),
            Self::Pong { server, recipient } => {
                f(ty::LINK_PONG, colon(server, o().rest(recipient)))
            }
            Self::SyncEnd => Frame::empty(ty::LINK_SYNC_END),
            Self::SyncAck => Frame::empty(ty::LINK_SYNC_ACK),
            Self::Relay { ty, origin, rest } => f(*ty, colon(origin, o().rest(rest))),
            Self::Other(fr) => fr.clone(),
        }
    }
}
