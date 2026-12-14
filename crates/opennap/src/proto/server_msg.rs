//! Server → client messages (`S→C`, 07).

use std::net::Ipv4Addr;

use bytes::Bytes;

use super::args::{Args, Out};
use super::client_msg::{NickPath, PingMsg, nick_path, nick_path_out, ping};
use super::frame::NapFrame;
use super::rd::Rd;
use super::text::NapText;
use super::ty;
use super::types::{Level, LinkSpeed, NapShareFile, ip_to_u32};
use crate::error::Error;

/// `214 "<users> <files> <gigs>"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Stats {
    /// Users online.
    pub users: u64,
    /// Files shared.
    pub files: u64,
    /// Whole gigabytes shared.
    pub gigs: u64,
}

/// `201 "<path>" <md5> <size> <bitrate> <freq> <duration> <nick> <ip> <speed>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchHit {
    /// The file.
    pub file: NapShareFile,
    /// Owner.
    pub nick: NapText,
    /// Owner's address.
    pub ip: Ipv4Addr,
    /// Owner's speed.
    pub speed: LinkSpeed,
}

/// `<nick> <ip> <port> "<path>" <md5> <speed>`: 204 (where to fetch) and 501 (where to push).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileOffer {
    /// The other party.
    pub nick: NapText,
    /// Its address.
    pub ip: Ipv4Addr,
    /// Its data port; 0 in a 204 means "ask for a push".
    pub port: u16,
    /// File path.
    pub path: NapText,
    /// Hash field (32 zeros when unknown).
    pub md5: NapText,
    /// The other party's speed.
    pub speed: LinkSpeed,
}

/// `216 <nick> <ip> <port> "<path>" <md5> <size> <speed>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResumeHit {
    /// Owner.
    pub nick: NapText,
    /// Address.
    pub ip: Ipv4Addr,
    /// Data port.
    pub port: u16,
    /// Path.
    pub path: NapText,
    /// Hash field.
    pub md5: NapText,
    /// Bytes.
    pub size: u64,
    /// Speed.
    pub speed: LinkSpeed,
}

/// `<channel> <nick> <shared> <speed>`: 406, 407, 408, 825.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelMember {
    /// Channel.
    pub channel: NapText,
    /// Member.
    pub nick: NapText,
    /// Files shared.
    pub shared: u32,
    /// Speed.
    pub speed: LinkSpeed,
}

/// `618 <channel> <count> <topic>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelInfo {
    /// Channel.
    pub channel: NapText,
    /// Members.
    pub users: u32,
    /// Topic (rest of the line).
    pub topic: NapText,
}

/// `828 <channel> <users> <user-created 0/1> <level> <limit> "<topic>"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelInfoExt {
    /// Channel.
    pub channel: NapText,
    /// Members.
    pub users: u32,
    /// Created by a user (not predefined).
    pub user_created: bool,
    /// Minimum level.
    pub level: Level,
    /// User limit.
    pub limit: u32,
    /// Topic.
    pub topic: NapText,
}

/// `<target> <setter> "<reason>" <time> <timeout>`: 616 and 421.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BanEntry {
    /// Banned ip pattern or nick.
    pub target: NapText,
    /// Who set it.
    pub setter: NapText,
    /// Reason.
    pub reason: NapText,
    /// Unix time it was set.
    pub time: u64,
    /// Seconds it lasts (0 = permanent).
    pub timeout: u64,
}

/// The moderator part of 604.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhoisMod {
    /// Total downloads (bytes).
    pub total_down: u64,
    /// Total uploads (bytes).
    pub total_up: u64,
    /// Address as sent.
    pub ip: NapText,
    /// Connection port.
    pub conn_port: u32,
    /// Data port.
    pub data_port: u32,
    /// Email.
    pub email: NapText,
    /// Server name (admins).
    pub server: Option<NapText>,
}

/// `604`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NapWhois {
    /// Nick.
    pub nick: NapText,
    /// Level.
    pub level: Level,
    /// Seconds online.
    pub online_secs: u64,
    /// Channels the user is in.
    pub channels: Vec<NapText>,
    /// `Active`, `Friend`, `Muzzled`, ...
    pub status: NapText,
    /// Files shared.
    pub shared: u32,
    /// Downloads in progress.
    pub downloads: u32,
    /// Uploads in progress.
    pub uploads: u32,
    /// Speed.
    pub speed: LinkSpeed,
    /// Client string.
    pub client: NapText,
    /// Moderator extras.
    pub extra: Option<WhoisMod>,
}

/// Every server → client message of 07.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerMsg {
    /// 0.
    Error(NapText),
    /// 3.
    LoginAck {
        /// Registered or dummy address.
        email: NapText,
    },
    /// 4.
    VersionReply(NapText),
    /// 5 (clients ignore it).
    Upgrade(NapText),
    /// 8.
    NickFree,
    /// 9.
    NickRegistered,
    /// 10.
    NickInvalid(NapText),
    /// 621.
    Motd(NapText),
    /// 214.
    Stats(Stats),
    /// 404.
    Notice(NapText),
    /// 316.
    Disconnect(NapText),
    /// 748.
    DuplicateLogin(NapText),
    /// 201.
    SearchResult(SearchHit),
    /// 202.
    SearchEnd,
    /// 204.
    DownloadAck(FileOffer),
    /// 501.
    Push(FileOffer),
    /// 206.
    DownloadError(NickPath),
    /// 607.
    UploadRequest {
        /// The downloader.
        nick: NapText,
        /// The file.
        path: NapText,
        /// The downloader's speed, when relayed over a link.
        speed: Option<LinkSpeed>,
    },
    /// 620.
    LimitNotice {
        /// Uploader.
        nick: NapText,
        /// File.
        path: NapText,
        /// Bytes.
        size: u64,
        /// Limit.
        limit: u32,
    },
    /// 626.
    CantConnect(NapText),
    /// 205.
    PrivateMsg {
        /// Sender.
        nick: NapText,
        /// Text.
        text: NapText,
    },
    /// 209.
    UserOnline {
        /// Nick.
        nick: NapText,
        /// Speed.
        speed: LinkSpeed,
    },
    /// 210.
    UserOffline(NapText),
    /// 601.
    SpeedReply {
        /// Nick.
        nick: NapText,
        /// Speed.
        speed: LinkSpeed,
    },
    /// 212.
    BrowseEntry {
        /// Owner.
        nick: NapText,
        /// The file.
        file: NapShareFile,
    },
    /// 213.
    BrowseEnd {
        /// Owner.
        nick: NapText,
        /// Owner's address when it shares files.
        ip: Option<Ipv4Addr>,
    },
    /// 216.
    ResumeHit(ResumeHit),
    /// 217.
    ResumeEnd,
    /// 301.
    HotlistAck(NapText),
    /// 302.
    HotlistError(NapText),
    /// 321.
    IgnoreEntry(NapText),
    /// 320.
    IgnoreListEnd(u32),
    /// 322.
    IgnoreAdded(NapText),
    /// 323.
    IgnoreRemoved(NapText),
    /// 324.
    NotIgnored(NapText),
    /// 325.
    AlreadyIgnored(NapText),
    /// 326.
    IgnoreCleared(u32),
    /// 110.
    Unshared(u32),
    /// 401.
    PartEcho(NapText),
    /// 405.
    ChannelJoinOk(NapText),
    /// 406.
    ChannelUserJoined(ChannelMember),
    /// 407.
    ChannelUserLeft(ChannelMember),
    /// 408.
    ChannelMember(ChannelMember),
    /// 409.
    ChannelMembersEnd(NapText),
    /// 410.
    ChannelTopic {
        /// Channel.
        channel: NapText,
        /// Topic.
        topic: NapText,
    },
    /// 403.
    ChannelMessage {
        /// Channel.
        channel: NapText,
        /// Speaker.
        nick: NapText,
        /// Text.
        text: NapText,
    },
    /// 824.
    ChannelEmote {
        /// Channel.
        channel: NapText,
        /// Speaker.
        nick: NapText,
        /// Text.
        text: NapText,
    },
    /// 618.
    ChannelListEntry(ChannelInfo),
    /// 617.
    ChannelListEnd,
    /// 828.
    ChannelListExtEntry(ChannelInfoExt),
    /// 827.
    ChannelListExtEnd,
    /// 825.
    ChannelUserEntry(ChannelMember),
    /// 830.
    ChannelUsersEnd,
    /// 421.
    ChannelBanEntry(BanEntry),
    /// 420.
    ChannelBanListEnd,
    /// 616.
    BanEntry(BanEntry),
    /// 629.
    BanNickEntry(NapText),
    /// 615.
    BanListEnd,
    /// 604.
    Whois(NapWhois),
    /// 605.
    WhoisOffline {
        /// Nick.
        nick: NapText,
        /// Level.
        level: Level,
        /// Unix time last seen.
        last_seen: u64,
    },
    /// 613.
    ForcePort(u16),
    /// 627.
    ModMessage {
        /// Sender.
        nick: NapText,
        /// Text.
        text: NapText,
    },
    /// 628.
    GlobalMessage {
        /// Sender.
        nick: NapText,
        /// Text.
        text: NapText,
    },
    /// 640: a user wants to browse you. `connect` is present when you are firewalled.
    DirectBrowse {
        /// The browser.
        browser: NapText,
        /// The browser's address and port for the back-connect.
        connect: Option<(Ipv4Addr, u16)>,
    },
    /// 641: connect here to browse.
    DirectBrowseAccepted {
        /// Target.
        nick: NapText,
        /// Its address.
        ip: Ipv4Addr,
        /// Its port.
        port: u16,
    },
    /// 642.
    DirectBrowseError {
        /// Target.
        nick: NapText,
        /// Text.
        text: NapText,
    },
    /// 750 (echo, possibly with a server name).
    PingServer(NapText),
    /// 751.
    PingUser(PingMsg),
    /// 752.
    Pong(PingMsg),
    /// 821.
    Redirect {
        /// Host.
        host: NapText,
        /// Port.
        port: u16,
    },
    /// 822.
    Reconnect {
        /// Metaserver host.
        host: NapText,
    },
    /// A number not in the catalogue, preserved raw.
    Unknown(NapFrame),
}

fn member(r: &mut Rd<'_>) -> Result<ChannelMember, Error> {
    let channel = r.word("missing channel")?;
    let nick = r.word("missing nick")?;
    // Some servers omit the counters in 407.
    let shared = if r.rest_empty() {
        0
    } else {
        r.num32("bad shared count")?
    };
    let speed = if r.rest_empty() {
        LinkSpeed::Unknown
    } else {
        r.speed()?
    };
    Ok(ChannelMember {
        channel,
        nick,
        shared,
        speed,
    })
}

fn member_out(m: &ChannelMember) -> Bytes {
    Out::new()
        .word(&m.channel)
        .word(&m.nick)
        .num(m.shared)
        .num(m.speed.as_u8())
        .finish()
}

fn offer(r: &mut Rd<'_>) -> Result<FileOffer, Error> {
    Ok(FileOffer {
        nick: r.word("missing nick")?,
        ip: r.ip()?,
        port: r.port("bad port")?,
        path: r.field("missing path")?,
        md5: r.field("missing hash")?,
        speed: r.speed()?,
    })
}

fn offer_out(o: &FileOffer) -> Bytes {
    Out::new()
        .word(&o.nick)
        .num(ip_to_u32(o.ip))
        .num(o.port)
        .quoted(&o.path)
        .word(&o.md5)
        .num(o.speed.as_u8())
        .finish()
}

fn ban_entry(r: &mut Rd<'_>) -> Result<BanEntry, Error> {
    Ok(BanEntry {
        target: r.word("missing target")?,
        setter: r.word("missing setter")?,
        reason: r.field("missing reason")?,
        time: r.num("bad time")?,
        timeout: r.num("bad timeout")?,
    })
}

fn ban_out(b: &BanEntry) -> Bytes {
    Out::new()
        .word(&b.target)
        .word(&b.setter)
        .quoted(&b.reason)
        .num(b.time)
        .num(b.timeout)
        .finish()
}

fn whois(r: &mut Rd<'_>) -> Result<NapWhois, Error> {
    let nick = r.word("missing nick")?;
    let level = r.level()?;
    let online_secs = r.num("bad online time")?;
    let channels = Args::new(&r.field("missing channels")?)
        .collect_words()
        .into_iter()
        .map(NapText::from)
        .collect();
    let status = r.field("missing status")?;
    let shared = r.num32("bad shared count")?;
    let downloads = r.num32("bad downloads")?;
    let uploads = r.num32("bad uploads")?;
    let speed = r.speed()?;
    let client = r.field("missing client")?;
    // Moderator extras: all or nothing.
    let extra = (|| {
        let mut m = Rd::new(r.ty, r.a.remaining());
        let total_down = m.num("").ok()?;
        let total_up = m.num("").ok()?;
        let ip = m.opt_field()?;
        let conn_port = m.num32("").ok()?;
        let data_port = m.num32("").ok()?;
        let email = m.opt_field()?;
        let server = m.opt_field();
        Some(WhoisMod {
            total_down,
            total_up,
            ip,
            conn_port,
            data_port,
            email,
            server,
        })
    })();
    Ok(NapWhois {
        nick,
        level,
        online_secs,
        channels,
        status,
        shared,
        downloads,
        uploads,
        speed,
        client,
        extra,
    })
}

fn whois_out(w: &NapWhois) -> Bytes {
    let mut chans = Vec::new();
    chans.push(b' ');
    for c in &w.channels {
        chans.extend_from_slice(c);
        chans.push(b' ');
    }
    let mut out = Out::new()
        .word(&w.nick)
        .quoted(w.level.name().as_bytes())
        .num(w.online_secs)
        .quoted(&chans)
        .quoted(&w.status)
        .num(w.shared)
        .num(w.downloads)
        .num(w.uploads)
        .num(w.speed.as_u8())
        .quoted(&w.client);
    if let Some(m) = &w.extra {
        out = out
            .num(m.total_down)
            .num(m.total_up)
            .word(&m.ip)
            .num(m.conn_port)
            .num(m.data_port)
            .word(if m.email.is_empty() {
                b"unknown"
            } else {
                &m.email
            })
            .opt_word(m.server.as_deref());
    }
    out.finish()
}

fn stats(r: &mut Rd<'_>) -> Result<Stats, Error> {
    let inner = r.field_or_rest();
    let mut a = Args::new(&inner);
    let mut n = || a.number().ok_or_else(|| r.err("bad statistics"));
    Ok(Stats {
        users: n()?,
        files: n()?,
        gigs: n()?,
    })
}

fn opt_nonzero_ip(r: &mut Rd<'_>) -> Result<Option<Ipv4Addr>, Error> {
    if r.rest_empty() {
        return Ok(None);
    }
    let n = r.num32("bad address")?;
    Ok((n != 0).then(|| super::types::u32_to_ip(n)))
}

impl ServerMsg {
    /// Decode a frame received by a client.
    ///
    /// Numbers outside the catalogue decode to [`ServerMsg::Unknown`]; a known number whose
    /// payload does not parse is an error (clients treat it like an unknown frame).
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
        Ok(match ty {
            ty::ERROR => Self::Error(r.rest_unquoted()),
            ty::LOGIN_ACK => Self::LoginAck {
                email: r.field_or_rest(),
            },
            ty::VERSION_CHECK => Self::VersionReply(r.rest()),
            ty::UPGRADE => Self::Upgrade(r.rest()),
            ty::NICK_FREE => Self::NickFree,
            ty::NICK_REGISTERED => Self::NickRegistered,
            ty::NICK_INVALID => Self::NickInvalid(r.field_or_rest()),
            ty::MOTD => Self::Motd(NapText::copy(payload)),
            ty::STATS => Self::Stats(stats(&mut r)?),
            ty::NOTICE => Self::Notice(r.rest_unquoted()),
            ty::DISCONNECT => Self::Disconnect(r.rest()),
            ty::DUPLICATE_LOGIN => Self::DuplicateLogin(r.rest()),
            ty::SEARCH_RESULT => {
                let file = NapShareFile::read(ty, &mut r.a)?;
                Self::SearchResult(SearchHit {
                    file,
                    nick: r.word("missing nick")?,
                    ip: r.ip()?,
                    speed: r.speed()?,
                })
            }
            ty::SEARCH_END => Self::SearchEnd,
            ty::DOWNLOAD_ACK => Self::DownloadAck(offer(&mut r)?),
            ty::PUSH => Self::Push(offer(&mut r)?),
            ty::DOWNLOAD_ERROR => Self::DownloadError(nick_path(&mut r)?),
            ty::UPLOAD_REQUEST => Self::UploadRequest {
                nick: r.word("missing nick")?,
                path: r.field("missing path")?,
                speed: if r.rest_empty() {
                    None
                } else {
                    Some(r.speed()?)
                },
            },
            ty::LIMIT_NOTICE => {
                let np = nick_path(&mut r)?;
                Self::LimitNotice {
                    nick: np.nick,
                    path: np.path,
                    size: r.num("bad size")?,
                    limit: r.num32("bad limit")?,
                }
            }
            ty::CANT_CONNECT => Self::CantConnect(r.word("missing nick")?),
            ty::PRIVATE_MSG => Self::PrivateMsg {
                nick: r.word("missing nick")?,
                text: r.rest(),
            },
            ty::USER_ONLINE => Self::UserOnline {
                nick: r.word("missing nick")?,
                speed: r.speed()?,
            },
            ty::USER_OFFLINE => Self::UserOffline(r.word("missing nick")?),
            ty::SPEED_REPLY => Self::SpeedReply {
                nick: r.word("missing nick")?,
                speed: r.speed()?,
            },
            ty::BROWSE_ENTRY => {
                let nick = r.word("missing nick")?;
                Self::BrowseEntry {
                    nick,
                    file: NapShareFile::read(ty, &mut r.a)?,
                }
            }
            ty::BROWSE_END => {
                let nick = r.word("missing nick")?;
                Self::BrowseEnd {
                    nick,
                    ip: opt_nonzero_ip(&mut r)?,
                }
            }
            ty::RESUME_RESULT => Self::ResumeHit(ResumeHit {
                nick: r.word("missing nick")?,
                ip: r.ip()?,
                port: r.port("bad port")?,
                path: r.field("missing path")?,
                md5: r.field("missing hash")?,
                size: r.num("bad size")?,
                speed: r.speed()?,
            }),
            ty::RESUME_END => Self::ResumeEnd,
            ty::HOTLIST_ACK => Self::HotlistAck(r.word("missing nick")?),
            ty::HOTLIST_ERROR => Self::HotlistError(r.word("missing nick")?),
            ty::IGNORE_ENTRY => Self::IgnoreEntry(r.word("missing nick")?),
            ty::IGNORE_LIST => Self::IgnoreListEnd(r.a.number32().unwrap_or(0)),
            ty::IGNORE_ADD => Self::IgnoreAdded(r.word("missing nick")?),
            ty::IGNORE_REMOVE => Self::IgnoreRemoved(r.word("missing nick")?),
            ty::NOT_IGNORED => Self::NotIgnored(r.word("missing nick")?),
            ty::ALREADY_IGNORED => Self::AlreadyIgnored(r.word("missing nick")?),
            ty::IGNORE_CLEAR => Self::IgnoreCleared(r.a.number32().unwrap_or(0)),
            ty::UNSHARE_ALL => Self::Unshared(r.a.number32().unwrap_or(0)),
            ty::CHANNEL_PART => Self::PartEcho(r.word("missing channel")?),
            ty::CHANNEL_JOIN_OK => Self::ChannelJoinOk(r.word("missing channel")?),
            ty::CHANNEL_USER_JOINED => Self::ChannelUserJoined(member(&mut r)?),
            ty::CHANNEL_USER_LEFT => Self::ChannelUserLeft(member(&mut r)?),
            ty::CHANNEL_MEMBER => Self::ChannelMember(member(&mut r)?),
            ty::CHANNEL_MEMBERS_END => Self::ChannelMembersEnd(r.word("missing channel")?),
            ty::CHANNEL_TOPIC => Self::ChannelTopic {
                channel: r.word("missing channel")?,
                topic: r.rest(),
            },
            ty::CHANNEL_MESSAGE => Self::ChannelMessage {
                channel: r.word("missing channel")?,
                nick: r.word("missing nick")?,
                text: r.rest(),
            },
            ty::CHANNEL_EMOTE => Self::ChannelEmote {
                channel: r.word("missing channel")?,
                nick: r.word("missing nick")?,
                text: r.field_or_rest(),
            },
            ty::CHANNEL_LIST_ENTRY => Self::ChannelListEntry(ChannelInfo {
                channel: r.word("missing channel")?,
                users: r.num32("bad count")?,
                topic: r.rest(),
            }),
            ty::CHANNEL_LIST => Self::ChannelListEnd,
            ty::CHANNEL_LIST_EXT_ENTRY => Self::ChannelListExtEntry(ChannelInfoExt {
                channel: r.word("missing channel")?,
                users: r.num32("bad count")?,
                user_created: r.num("bad flag")? != 0,
                level: r.level()?,
                limit: r.num32("bad limit")?,
                topic: r.field_or_rest(),
            }),
            ty::CHANNEL_LIST_EXT => Self::ChannelListExtEnd,
            ty::CHANNEL_USER_ENTRY => Self::ChannelUserEntry(member(&mut r)?),
            ty::CHANNEL_USERS => Self::ChannelUsersEnd,
            ty::CHANNEL_BAN_ENTRY => Self::ChannelBanEntry(ban_entry(&mut r)?),
            ty::CHANNEL_BAN_LIST => Self::ChannelBanListEnd,
            ty::BAN_ENTRY => Self::BanEntry(ban_entry(&mut r)?),
            ty::BAN_NICK_ENTRY => Self::BanNickEntry(r.word("missing nick")?),
            ty::BAN_LIST => Self::BanListEnd,
            ty::WHOIS_REPLY => Self::Whois(whois(&mut r)?),
            ty::WHOIS_OFFLINE => Self::WhoisOffline {
                nick: r.word("missing nick")?,
                level: r.level()?,
                last_seen: r.num("bad time")?,
            },
            ty::FORCE_PORT => Self::ForcePort(r.port("bad port")?),
            ty::MOD_MESSAGE => Self::ModMessage {
                nick: r.word("missing nick")?,
                text: r.rest(),
            },
            ty::GLOBAL_MESSAGE => Self::GlobalMessage {
                nick: r.word("missing nick")?,
                text: r.rest(),
            },
            ty::DIRECT_BROWSE => {
                let browser = r.word("missing nick")?;
                let connect = if r.rest_empty() {
                    None
                } else {
                    Some((r.ip()?, r.port("bad port")?))
                };
                Self::DirectBrowse { browser, connect }
            }
            ty::DIRECT_BROWSE_ACCEPT => Self::DirectBrowseAccepted {
                nick: r.word("missing nick")?,
                ip: r.ip()?,
                port: r.port("bad port")?,
            },
            ty::DIRECT_BROWSE_ERROR => Self::DirectBrowseError {
                nick: r.word("missing nick")?,
                text: r.field_or_rest(),
            },
            ty::PING_SERVER => Self::PingServer(r.rest()),
            ty::PING_USER => Self::PingUser(ping(&mut r)?),
            ty::PONG_USER => Self::Pong(ping(&mut r)?),
            ty::REDIRECT => Self::Redirect {
                host: r.word("missing host")?,
                port: r.port("bad port")?,
            },
            ty::RECONNECT => Self::Reconnect {
                host: r.word("missing host")?,
            },
            _ => Self::Unknown(NapFrame::new(ty, Bytes::copy_from_slice(payload))),
        })
    }

    /// The frame for this message.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn encode(&self) -> NapFrame {
        let o = Out::new;
        let f = NapFrame::new;
        match self {
            Self::Error(t) => f(ty::ERROR, o().rest(t).finish()),
            Self::LoginAck { email } => f(ty::LOGIN_ACK, o().rest(email).finish()),
            Self::VersionReply(t) => f(ty::VERSION_CHECK, o().rest(t).finish()),
            Self::Upgrade(t) => f(ty::UPGRADE, o().rest(t).finish()),
            Self::NickFree => NapFrame::empty(ty::NICK_FREE),
            Self::NickRegistered => NapFrame::empty(ty::NICK_REGISTERED),
            Self::NickInvalid(t) => f(ty::NICK_INVALID, o().rest(t).finish()),
            Self::Motd(t) => f(ty::MOTD, Bytes::copy_from_slice(t)),
            Self::Stats(s) => f(
                ty::STATS,
                o().num(s.users).num(s.files).num(s.gigs).finish(),
            ),
            Self::Notice(t) => f(ty::NOTICE, o().rest(t).finish()),
            Self::Disconnect(t) => f(ty::DISCONNECT, o().rest(t).finish()),
            Self::DuplicateLogin(t) => f(ty::DUPLICATE_LOGIN, o().rest(t).finish()),
            Self::SearchResult(h) => f(
                ty::SEARCH_RESULT,
                h.file
                    .write(o())
                    .word(&h.nick)
                    .num(ip_to_u32(h.ip))
                    .num(h.speed.as_u8())
                    .finish(),
            ),
            Self::SearchEnd => NapFrame::empty(ty::SEARCH_END),
            Self::DownloadAck(x) => f(ty::DOWNLOAD_ACK, offer_out(x)),
            Self::Push(x) => f(ty::PUSH, offer_out(x)),
            Self::DownloadError(n) => f(ty::DOWNLOAD_ERROR, nick_path_out(n)),
            Self::UploadRequest { nick, path, speed } => f(
                ty::UPLOAD_REQUEST,
                o().word(nick)
                    .quoted(path)
                    .opt_num(speed.map(LinkSpeed::as_u8))
                    .finish(),
            ),
            Self::LimitNotice {
                nick,
                path,
                size,
                limit,
            } => f(
                ty::LIMIT_NOTICE,
                o().word(nick).quoted(path).num(size).num(limit).finish(),
            ),
            Self::CantConnect(n) => f(ty::CANT_CONNECT, o().word(n).finish()),
            Self::PrivateMsg { nick, text } => {
                f(ty::PRIVATE_MSG, o().word(nick).rest(text).finish())
            }
            Self::UserOnline { nick, speed } => {
                f(ty::USER_ONLINE, o().word(nick).num(speed.as_u8()).finish())
            }
            Self::UserOffline(n) => f(ty::USER_OFFLINE, o().word(n).finish()),
            Self::SpeedReply { nick, speed } => {
                f(ty::SPEED_REPLY, o().word(nick).num(speed.as_u8()).finish())
            }
            Self::BrowseEntry { nick, file } => {
                f(ty::BROWSE_ENTRY, file.write(o().word(nick)).finish())
            }
            Self::BrowseEnd { nick, ip } => f(
                ty::BROWSE_END,
                o().word(nick).opt_num(ip.map(ip_to_u32)).finish(),
            ),
            Self::ResumeHit(h) => f(
                ty::RESUME_RESULT,
                o().word(&h.nick)
                    .num(ip_to_u32(h.ip))
                    .num(h.port)
                    .quoted(&h.path)
                    .word(&h.md5)
                    .num(h.size)
                    .num(h.speed.as_u8())
                    .finish(),
            ),
            Self::ResumeEnd => NapFrame::empty(ty::RESUME_END),
            Self::HotlistAck(n) => f(ty::HOTLIST_ACK, o().word(n).finish()),
            Self::HotlistError(n) => f(ty::HOTLIST_ERROR, o().word(n).finish()),
            Self::IgnoreEntry(n) => f(ty::IGNORE_ENTRY, o().word(n).finish()),
            Self::IgnoreListEnd(c) => f(ty::IGNORE_LIST, o().num(c).finish()),
            Self::IgnoreAdded(n) => f(ty::IGNORE_ADD, o().word(n).finish()),
            Self::IgnoreRemoved(n) => f(ty::IGNORE_REMOVE, o().word(n).finish()),
            Self::NotIgnored(n) => f(ty::NOT_IGNORED, o().word(n).finish()),
            Self::AlreadyIgnored(n) => f(ty::ALREADY_IGNORED, o().word(n).finish()),
            Self::IgnoreCleared(c) => f(ty::IGNORE_CLEAR, o().num(c).finish()),
            Self::Unshared(c) => f(ty::UNSHARE_ALL, o().num(c).finish()),
            Self::PartEcho(c) => f(ty::CHANNEL_PART, o().word(c).finish()),
            Self::ChannelJoinOk(c) => f(ty::CHANNEL_JOIN_OK, o().word(c).finish()),
            Self::ChannelUserJoined(m) => f(ty::CHANNEL_USER_JOINED, member_out(m)),
            Self::ChannelUserLeft(m) => f(ty::CHANNEL_USER_LEFT, member_out(m)),
            Self::ChannelMember(m) => f(ty::CHANNEL_MEMBER, member_out(m)),
            Self::ChannelMembersEnd(c) => f(ty::CHANNEL_MEMBERS_END, o().word(c).finish()),
            Self::ChannelTopic { channel, topic } => {
                f(ty::CHANNEL_TOPIC, o().word(channel).rest(topic).finish())
            }
            Self::ChannelMessage {
                channel,
                nick,
                text,
            } => f(
                ty::CHANNEL_MESSAGE,
                o().word(channel).word(nick).rest(text).finish(),
            ),
            Self::ChannelEmote {
                channel,
                nick,
                text,
            } => f(
                ty::CHANNEL_EMOTE,
                o().word(channel).word(nick).quoted(text).finish(),
            ),
            Self::ChannelListEntry(c) => f(
                ty::CHANNEL_LIST_ENTRY,
                o().word(&c.channel).num(c.users).rest(&c.topic).finish(),
            ),
            Self::ChannelListEnd => NapFrame::empty(ty::CHANNEL_LIST),
            Self::ChannelListExtEntry(c) => f(
                ty::CHANNEL_LIST_EXT_ENTRY,
                o().word(&c.channel)
                    .num(c.users)
                    .num(u8::from(c.user_created))
                    .num(c.level.as_u8())
                    .num(c.limit)
                    .quoted(&c.topic)
                    .finish(),
            ),
            Self::ChannelListExtEnd => NapFrame::empty(ty::CHANNEL_LIST_EXT),
            Self::ChannelUserEntry(m) => f(ty::CHANNEL_USER_ENTRY, member_out(m)),
            Self::ChannelUsersEnd => NapFrame::empty(ty::CHANNEL_USERS),
            Self::ChannelBanEntry(b) => f(ty::CHANNEL_BAN_ENTRY, ban_out(b)),
            Self::ChannelBanListEnd => NapFrame::empty(ty::CHANNEL_BAN_LIST),
            Self::BanEntry(b) => f(ty::BAN_ENTRY, ban_out(b)),
            Self::BanNickEntry(n) => f(ty::BAN_NICK_ENTRY, o().word(n).finish()),
            Self::BanListEnd => NapFrame::empty(ty::BAN_LIST),
            Self::Whois(w) => f(ty::WHOIS_REPLY, whois_out(w)),
            Self::WhoisOffline {
                nick,
                level,
                last_seen,
            } => f(
                ty::WHOIS_OFFLINE,
                o().word(nick)
                    .quoted(level.name().as_bytes())
                    .num(last_seen)
                    .finish(),
            ),
            Self::ForcePort(p) => f(ty::FORCE_PORT, o().num(p).finish()),
            Self::ModMessage { nick, text } => {
                f(ty::MOD_MESSAGE, o().word(nick).rest(text).finish())
            }
            Self::GlobalMessage { nick, text } => {
                f(ty::GLOBAL_MESSAGE, o().word(nick).rest(text).finish())
            }
            Self::DirectBrowse { browser, connect } => {
                let out = o().word(browser);
                let out = match connect {
                    Some((ip, port)) => out.num(ip_to_u32(*ip)).num(port),
                    None => out,
                };
                f(ty::DIRECT_BROWSE, out.finish())
            }
            Self::DirectBrowseAccepted { nick, ip, port } => f(
                ty::DIRECT_BROWSE_ACCEPT,
                o().word(nick).num(ip_to_u32(*ip)).num(port).finish(),
            ),
            Self::DirectBrowseError { nick, text } => f(
                ty::DIRECT_BROWSE_ERROR,
                o().word(nick).quoted(text).finish(),
            ),
            Self::PingServer(t) => f(ty::PING_SERVER, o().rest(t).finish()),
            Self::PingUser(p) => f(ty::PING_USER, o().word(&p.nick).rest(&p.text).finish()),
            Self::Pong(p) => f(ty::PONG_USER, o().word(&p.nick).rest(&p.text).finish()),
            Self::Redirect { host, port } => f(ty::REDIRECT, o().word(host).num(port).finish()),
            Self::Reconnect { host } => f(ty::RECONNECT, o().word(host).finish()),
            Self::Unknown(fr) => fr.clone(),
        }
    }
}
