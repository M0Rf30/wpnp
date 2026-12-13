//! Client → server messages (`C→S`, 07).

use super::args::Out;
use super::frame::Frame;
use super::rd::Rd;
use super::text::Text;
use super::ty;
use super::types::{AudioInfo, DirFile, Level, LinkSpeed, MediaType, SearchRequest, ShareFile};
use crate::error::Error;

/// `2 <nick> <password> <port> "<client-info>" <speed> [<build> …]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login {
    /// Nick.
    pub nick: Text,
    /// Plain-text password.
    pub password: Text,
    /// Data port; 0 means firewalled.
    pub port: u16,
    /// Client string, e.g. `WinMX v3.54 beta 4`.
    pub client: Text,
    /// Link speed.
    pub speed: LinkSpeed,
    /// Further fields (a Napster build number), empty for WinMX.
    pub extra: Text,
}

/// `6 <nick> <password> <port> "<client-info>" <speed> <email>`: register and log in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewUser {
    /// The login fields (`extra` is unused).
    pub login: Login,
    /// Email address to store.
    pub email: Text,
}

/// `870 "<dir>" "<name>" <md5> <size> <bitrate> <freq> <duration> [...]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareDir {
    /// Directory (virtual path).
    pub dir: Text,
    /// Files of that directory.
    pub files: Vec<DirFile>,
}

/// `10300 "<path>" <size> <md5> <type>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareTyped {
    /// Path.
    pub path: Text,
    /// Bytes.
    pub size: u64,
    /// Hash field.
    pub md5: Text,
    /// `audio`, `video`, `application`, `image` or `text`.
    pub media: MediaType,
}

/// `<nick> "<path>"`: 203, 500, 608, 609 (C→S) and 607, 206 (S→C).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NickPath {
    /// The other party.
    pub nick: Text,
    /// File path exactly as in 201/212.
    pub path: Text,
}

/// `<nick> [text]`: 751 and 752.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingMsg {
    /// Target (C→S) or sender (S→C).
    pub nick: Text,
    /// Optional text.
    pub text: Text,
}

/// The channel-user commands of the `10204`..`10214` family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelUserOp {
    /// 10204.
    Op,
    /// 10205.
    Deop,
    /// 10211.
    Voice,
    /// 10212.
    Unvoice,
    /// 10213 channel muzzle.
    Muzzle,
    /// 10214 channel unmuzzle.
    Unmuzzle,
}

impl ChannelUserOp {
    /// The message number.
    #[must_use]
    pub fn ty(self) -> u16 {
        match self {
            Self::Op => ty::CHANNEL_OP,
            Self::Deop => ty::CHANNEL_DEOP,
            Self::Voice => ty::CHANNEL_VOICE,
            Self::Unvoice => ty::CHANNEL_UNVOICE,
            Self::Muzzle => ty::CHANNEL_MUZZLE,
            Self::Unmuzzle => ty::CHANNEL_UNMUZZLE,
        }
    }

    fn from_ty(t: u16) -> Option<Self> {
        Some(match t {
            ty::CHANNEL_OP => Self::Op,
            ty::CHANNEL_DEOP => Self::Deop,
            ty::CHANNEL_VOICE => Self::Voice,
            ty::CHANNEL_UNVOICE => Self::Unvoice,
            ty::CHANNEL_MUZZLE => Self::Muzzle,
            ty::CHANNEL_UNMUZZLE => Self::Unmuzzle,
            _ => return None,
        })
    }
}

/// Every client → server message of 07.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientMsg {
    // -- session --
    /// 2.
    Login(Login),
    /// 6.
    NewUser(NewUser),
    /// 7.
    NickCheck(Text),
    /// 4.
    VersionCheck(Text),
    /// 14 (ignored by servers).
    LoginOptions(Text),
    /// 300 (ignored by servers).
    OptionalPorts(Text),
    /// 700.
    ChangeSpeed(LinkSpeed),
    /// 701.
    ChangePassword(Text),
    /// 702.
    ChangeEmail(Text),
    /// 703; 0 = firewalled.
    ChangePort(u16),
    // -- sharing --
    /// 100.
    ShareAdd(ShareFile),
    /// 870.
    ShareAddDir(ShareDir),
    /// 10300.
    ShareAddTyped(ShareTyped),
    /// 102.
    ShareRemove(Text),
    /// 110.
    UnshareAll,
    // -- search --
    /// 200.
    Search(SearchRequest),
    /// 215.
    ResumeSearch {
        /// Hash field.
        md5: Text,
        /// Bytes.
        size: u64,
    },
    // -- transfers --
    /// 203.
    DownloadRequest(NickPath),
    /// 500.
    PushRequest(NickPath),
    /// 608.
    UploadAccept(NickPath),
    /// 609.
    AcceptFailed(NickPath),
    /// 619.
    LimitReached {
        /// Downloader.
        nick: Text,
        /// File.
        path: Text,
        /// Simultaneous downloads allowed.
        limit: u32,
    },
    /// 626.
    CantConnect(Text),
    /// 218.
    DownloadBegin,
    /// 219.
    DownloadEnd,
    /// 220.
    UploadBegin,
    /// 221.
    UploadEnd,
    // -- browse --
    /// 211.
    Browse {
        /// Target.
        nick: Text,
        /// Result cap.
        max: Option<u32>,
    },
    /// 640.
    DirectBrowse(Text),
    /// 641.
    DirectBrowseAccept(Text),
    // -- people --
    /// 207.
    HotlistAdd(Text),
    /// 208.
    HotlistAdd2(Text),
    /// 303.
    HotlistRemove(Text),
    /// 320.
    IgnoreList,
    /// 322.
    IgnoreAdd(Text),
    /// 323.
    IgnoreRemove(Text),
    /// 326.
    IgnoreClear,
    /// 205.
    PrivateMsg {
        /// Target.
        nick: Text,
        /// Text (rest of the line).
        text: Text,
    },
    /// 603.
    Whois(Text),
    /// 600.
    SpeedRequest(Text),
    /// 750.
    PingServer(Option<Text>),
    /// 751.
    PingUser(PingMsg),
    /// 752.
    Pong(PingMsg),
    /// 621 (empty).
    MotdRequest,
    /// 214 (empty).
    StatsRequest,
    // -- channels --
    /// 400.
    Join(Text),
    /// 401.
    Part(Text),
    /// 402.
    Public {
        /// Channel.
        channel: Text,
        /// Text.
        text: Text,
    },
    /// 824.
    Emote {
        /// Channel.
        channel: Text,
        /// Text.
        text: Text,
    },
    /// 410.
    SetTopic {
        /// Channel.
        channel: Text,
        /// Topic.
        topic: Text,
    },
    /// 617.
    ListChannels,
    /// 827.
    ListChannelsExt,
    /// 830.
    ChannelUsers(Text),
    /// 829.
    Kick {
        /// Channel.
        channel: Text,
        /// Victim.
        nick: Text,
        /// Reason.
        reason: Option<Text>,
    },
    /// 820.
    ClearChannel {
        /// Channel.
        channel: Text,
        /// Reason.
        reason: Option<Text>,
    },
    /// 823.
    ChannelLevel {
        /// Channel.
        channel: Text,
        /// `None` asks for the current level.
        level: Option<Level>,
    },
    /// 826.
    ChannelLimit {
        /// Channel.
        channel: Text,
        /// `None` asks for the current limit.
        limit: Option<u32>,
    },
    /// 420.
    ChannelBanList(Text),
    /// 422.
    ChannelBan {
        /// Channel.
        channel: Text,
        /// `nick` or `nick!ip`.
        target: Text,
        /// Reason.
        reason: Option<Text>,
    },
    /// 423.
    ChannelUnban {
        /// Channel.
        channel: Text,
        /// `nick` or `nick!ip`.
        target: Text,
        /// Reason.
        reason: Option<Text>,
    },
    /// 424.
    ChannelClearBans(Text),
    /// 10204, 10205, 10211-10214.
    ChannelUser {
        /// Which command.
        op: ChannelUserOp,
        /// Channel.
        channel: Text,
        /// Targets.
        nicks: Vec<Text>,
    },
    /// 10208.
    ChannelWallop {
        /// Channel.
        channel: Text,
        /// Text.
        text: Text,
    },
    /// 10209.
    ChannelMode {
        /// Channel.
        channel: Text,
        /// `±MODE` words.
        modes: Vec<Text>,
    },
    /// 10210.
    ChannelInvite {
        /// Channel.
        channel: Text,
        /// Invitee.
        nick: Text,
    },
    /// 10206 (ng-only).
    ChannelOpList(Text),
    /// 10207 (ng-only).
    ChannelDrop(Text),
    // -- moderation and administration --
    /// 606.
    SetLevel {
        /// Target.
        nick: Text,
        /// New level.
        level: Level,
    },
    /// 610.
    Kill {
        /// Target.
        nick: Text,
        /// Reason.
        reason: Option<Text>,
    },
    /// 611.
    Nuke {
        /// Target.
        nick: Text,
        /// Reason.
        reason: Option<Text>,
    },
    /// 624.
    Unnuke(Text),
    /// 612.
    Ban {
        /// `nick`, ip pattern or `nick!ip`.
        target: Text,
        /// Reason.
        reason: Option<Text>,
        /// Seconds.
        secs: Option<u32>,
    },
    /// 614.
    Unban {
        /// Target.
        target: Text,
        /// Reason.
        reason: Option<Text>,
    },
    /// 615.
    BanList,
    /// 622.
    Muzzle {
        /// Target.
        nick: Text,
        /// Reason.
        reason: Option<Text>,
    },
    /// 623.
    Unmuzzle {
        /// Target.
        nick: Text,
        /// Reason.
        reason: Option<Text>,
    },
    /// 613.
    ForcePort {
        /// Target.
        nick: Text,
        /// New port.
        port: u16,
        /// Reason.
        reason: Option<Text>,
    },
    /// 625.
    SetUserSpeed {
        /// Target.
        nick: Text,
        /// New speed.
        speed: LinkSpeed,
    },
    /// 627.
    ModMessage(Text),
    /// 628.
    GlobalMessage(Text),
    /// 652.
    Cloak(Option<bool>),
    /// 753.
    SetPassword {
        /// Target.
        nick: Text,
        /// New password.
        password: Text,
        /// Reason.
        reason: Option<Text>,
    },
    /// 800.
    ConfigReset(Text),
    /// 801.
    ServerVersion,
    /// 810.
    Config {
        /// Variable.
        var: Option<Text>,
        /// New value.
        value: Option<Text>,
    },
    /// 821.
    Redirect {
        /// Target.
        nick: Text,
        /// Server host.
        host: Text,
        /// Server port.
        port: u16,
    },
    /// 822.
    Reconnect {
        /// Target.
        nick: Text,
        /// Metaserver host.
        host: Text,
    },
    /// 10050.
    UserFlags {
        /// Target.
        nick: Text,
        /// Flags text.
        flags: Text,
    },
    /// 10100.
    LinkServer {
        /// Peer name.
        server: Text,
        /// Via.
        via: Option<Text>,
    },
    /// 10101.
    UnlinkServer {
        /// Peer name.
        server: Text,
        /// Reason.
        reason: Option<Text>,
    },
    /// 10200.
    Register {
        /// Nick.
        nick: Text,
        /// Password.
        password: Text,
        /// Email.
        email: Text,
        /// Level.
        level: Option<Level>,
    },
    /// 10203.
    UserMode(Vec<Text>),
    /// The admin/statistics commands whose payload is not modelled further: 10110-10112,
    /// 10115-10125, 10301-10304 and the rest of 10xxx.
    Admin {
        /// Message number.
        ty: u16,
        /// Payload text.
        args: Text,
    },
    /// A number not in the catalogue, preserved raw.
    Unknown(Frame),
}

fn nick_reason(r: &mut Rd<'_>) -> Result<(Text, Option<Text>), Error> {
    Ok((r.word("missing nick")?, r.opt_reason()))
}

fn chan_nick_reason(r: &mut Rd<'_>) -> Result<(Text, Text, Option<Text>), Error> {
    let c = r.word("missing channel")?;
    let n = r.word("missing nick")?;
    Ok((c, n, r.opt_reason()))
}

fn login_fields(r: &mut Rd<'_>) -> Result<Login, Error> {
    let nick = r.word("missing nick")?;
    let password = r.word("missing password")?;
    let port = r.port("bad port")?;
    let client = r.field("missing client info")?;
    let speed = r.speed_strict()?;
    Ok(Login {
        nick,
        password,
        port,
        client,
        speed,
        extra: Text::default(),
    })
}

#[allow(clippy::ref_option)] // every caller holds a `&Option<Text>` from a match on `&self`
fn put_reason(out: Out, reason: &Option<Text>) -> Out {
    out.opt_quoted(reason.as_deref())
}

fn read_words(r: &mut Rd<'_>) -> Vec<Text> {
    std::iter::from_fn(|| r.opt_word()).collect()
}

impl ClientMsg {
    /// Decode a frame received by a server.
    ///
    /// Numbers outside the catalogue decode to [`ClientMsg::Unknown`]; a known number with a
    /// payload that does not parse is an error (the reference server answers `404`).
    #[allow(clippy::too_many_lines)]
    pub fn decode(ty: u16, payload: &[u8]) -> Result<Self, Error> {
        let mut r = Rd::new(ty, payload);
        Ok(match ty {
            ty::LOGIN => {
                let mut l = login_fields(&mut r)?;
                l.extra = r.rest();
                Self::Login(l)
            }
            ty::NEW_USER_LOGIN => {
                let login = login_fields(&mut r)?;
                let email = r.field_or_rest();
                Self::NewUser(NewUser { login, email })
            }
            ty::NICK_CHECK => Self::NickCheck(r.word("missing nick")?),
            ty::VERSION_CHECK => Self::VersionCheck(r.rest()),
            ty::LOGIN_OPTIONS => Self::LoginOptions(r.rest()),
            ty::OPTIONAL_PORTS => Self::OptionalPorts(r.rest()),
            ty::CHANGE_SPEED => Self::ChangeSpeed(r.speed_strict()?),
            ty::CHANGE_PASSWORD => Self::ChangePassword(r.field_or_rest()),
            ty::CHANGE_EMAIL => Self::ChangeEmail(r.field_or_rest()),
            ty::CHANGE_PORT => Self::ChangePort(r.port("bad port")?),
            ty::SHARE_ADD => Self::ShareAdd(ShareFile::read(ty, &mut r.a)?),
            ty::SHARE_ADD_DIR => {
                let dir = r.field("missing directory")?;
                let mut files = Vec::new();
                while !r.rest_empty() {
                    let name = r.field("missing name")?;
                    let md5 = r.field("missing hash")?;
                    let size = r.num("bad size")?;
                    let bitrate = r.num32("bad bitrate")?;
                    let freq = r.num32("bad frequency")?;
                    let duration = r.num32("bad duration")?;
                    files.push(DirFile {
                        name,
                        md5,
                        size,
                        audio: AudioInfo {
                            bitrate,
                            freq,
                            duration,
                        },
                    });
                }
                Self::ShareAddDir(ShareDir { dir, files })
            }
            ty::SHARE_ADD_TYPED => {
                let path = r.field("missing path")?;
                let size = r.num("bad size")?;
                let md5 = r.field("missing hash")?;
                let media =
                    r.a.field()
                        .and_then(MediaType::from_keyword)
                        .filter(|m| !matches!(m, MediaType::Mp3 | MediaType::Any))
                        .ok_or_else(|| r.err("invalid media type"))?;
                Self::ShareAddTyped(ShareTyped {
                    path,
                    size,
                    md5,
                    media,
                })
            }
            ty::SHARE_REMOVE => Self::ShareRemove(r.field_or_rest()),
            ty::UNSHARE_ALL => Self::UnshareAll,
            ty::SEARCH => Self::Search(SearchRequest::parse(ty, payload)?),
            ty::RESUME_SEARCH => Self::ResumeSearch {
                md5: r.field("missing hash")?,
                size: r.num("bad size")?,
            },
            ty::DOWNLOAD_REQUEST => Self::DownloadRequest(nick_path(&mut r)?),
            ty::PUSH_REQUEST => Self::PushRequest(nick_path(&mut r)?),
            ty::UPLOAD_ACCEPT => Self::UploadAccept(nick_path(&mut r)?),
            ty::ACCEPT_FAILED => Self::AcceptFailed(nick_path(&mut r)?),
            ty::LIMIT_REACHED => {
                let np = nick_path(&mut r)?;
                Self::LimitReached {
                    nick: np.nick,
                    path: np.path,
                    limit: r.num32("bad limit")?,
                }
            }
            ty::CANT_CONNECT => Self::CantConnect(r.word("missing nick")?),
            ty::DOWNLOAD_BEGIN => Self::DownloadBegin,
            ty::DOWNLOAD_END => Self::DownloadEnd,
            ty::UPLOAD_BEGIN => Self::UploadBegin,
            ty::UPLOAD_END => Self::UploadEnd,
            ty::BROWSE => Self::Browse {
                nick: r.word("missing nick")?,
                max: r.a.number32(),
            },
            ty::DIRECT_BROWSE => Self::DirectBrowse(r.word("missing nick")?),
            ty::DIRECT_BROWSE_ACCEPT => Self::DirectBrowseAccept(r.word("missing nick")?),
            ty::HOTLIST_ADD => Self::HotlistAdd(r.word("missing nick")?),
            ty::HOTLIST_ADD2 => Self::HotlistAdd2(r.word("missing nick")?),
            ty::HOTLIST_REMOVE => Self::HotlistRemove(r.word("missing nick")?),
            ty::IGNORE_LIST => Self::IgnoreList,
            ty::IGNORE_ADD => Self::IgnoreAdd(r.word("missing nick")?),
            ty::IGNORE_REMOVE => Self::IgnoreRemove(r.word("missing nick")?),
            ty::IGNORE_CLEAR => Self::IgnoreClear,
            ty::PRIVATE_MSG => Self::PrivateMsg {
                nick: r.word("missing nick")?,
                text: r.rest(),
            },
            ty::WHOIS => Self::Whois(r.word("missing nick")?),
            ty::SPEED_REQUEST => Self::SpeedRequest(r.word("missing nick")?),
            ty::PING_SERVER => Self::PingServer(r.opt_word()),
            ty::PING_USER => Self::PingUser(ping(&mut r)?),
            ty::PONG_USER => Self::Pong(ping(&mut r)?),
            ty::MOTD => Self::MotdRequest,
            ty::STATS => Self::StatsRequest,
            ty::CHANNEL_JOIN => Self::Join(r.word("missing channel")?),
            ty::CHANNEL_PART => Self::Part(r.word("missing channel")?),
            ty::CHANNEL_PUBLIC => Self::Public {
                channel: r.word("missing channel")?,
                text: r.rest(),
            },
            ty::CHANNEL_EMOTE => Self::Emote {
                channel: r.word("missing channel")?,
                text: r.field_or_rest(),
            },
            ty::CHANNEL_TOPIC => Self::SetTopic {
                channel: r.word("missing channel")?,
                topic: r.rest(),
            },
            ty::CHANNEL_LIST => Self::ListChannels,
            ty::CHANNEL_LIST_EXT => Self::ListChannelsExt,
            ty::CHANNEL_USERS => Self::ChannelUsers(r.word("missing channel")?),
            ty::CHANNEL_KICK => {
                let (channel, nick, reason) = chan_nick_reason(&mut r)?;
                Self::Kick {
                    channel,
                    nick,
                    reason,
                }
            }
            ty::CHANNEL_CLEAR => Self::ClearChannel {
                channel: r.word("missing channel")?,
                reason: r.opt_reason(),
            },
            ty::CHANNEL_LEVEL => {
                let channel = r.word("missing channel")?;
                let level = if r.rest_empty() {
                    None
                } else {
                    Some(r.level()?)
                };
                Self::ChannelLevel { channel, level }
            }
            ty::CHANNEL_LIMIT => {
                let channel = r.word("missing channel")?;
                let limit = if r.rest_empty() {
                    None
                } else {
                    Some(r.num32("bad limit")?)
                };
                Self::ChannelLimit { channel, limit }
            }
            ty::CHANNEL_BAN_LIST => Self::ChannelBanList(r.word("missing channel")?),
            ty::CHANNEL_BAN => {
                let (channel, target, reason) = chan_nick_reason(&mut r)?;
                Self::ChannelBan {
                    channel,
                    target,
                    reason,
                }
            }
            ty::CHANNEL_UNBAN => {
                let (channel, target, reason) = chan_nick_reason(&mut r)?;
                Self::ChannelUnban {
                    channel,
                    target,
                    reason,
                }
            }
            ty::CHANNEL_CLEAR_BANS => Self::ChannelClearBans(r.word("missing channel")?),
            ty::CHANNEL_OP
            | ty::CHANNEL_DEOP
            | ty::CHANNEL_VOICE
            | ty::CHANNEL_UNVOICE
            | ty::CHANNEL_MUZZLE
            | ty::CHANNEL_UNMUZZLE => {
                let op = ChannelUserOp::from_ty(ty).ok_or_else(|| r.err("unreachable"))?;
                Self::ChannelUser {
                    op,
                    channel: r.word("missing channel")?,
                    nicks: read_words(&mut r),
                }
            }
            ty::CHANNEL_WALLOP => Self::ChannelWallop {
                channel: r.word("missing channel")?,
                text: r.rest(),
            },
            ty::CHANNEL_MODE => Self::ChannelMode {
                channel: r.word("missing channel")?,
                modes: read_words(&mut r),
            },
            ty::CHANNEL_INVITE => Self::ChannelInvite {
                channel: r.word("missing channel")?,
                nick: r.word("missing nick")?,
            },
            ty::CHANNEL_OP_LIST => Self::ChannelOpList(r.word("missing channel")?),
            ty::CHANNEL_DROP => Self::ChannelDrop(r.word("missing channel")?),
            ty::SET_LEVEL => Self::SetLevel {
                nick: r.word("missing nick")?,
                level: r.level()?,
            },
            ty::KILL => {
                let (nick, reason) = nick_reason(&mut r)?;
                Self::Kill { nick, reason }
            }
            ty::NUKE => {
                let (nick, reason) = nick_reason(&mut r)?;
                Self::Nuke { nick, reason }
            }
            ty::UNNUKE => Self::Unnuke(r.word("missing nick")?),
            ty::BAN => {
                let target = r.word("missing target")?;
                let reason = r.opt_field();
                let secs = r.a.number32();
                Self::Ban {
                    target,
                    reason,
                    secs,
                }
            }
            ty::UNBAN => {
                let (target, reason) = nick_reason(&mut r)?;
                Self::Unban { target, reason }
            }
            ty::BAN_LIST => Self::BanList,
            ty::MUZZLE => {
                let (nick, reason) = nick_reason(&mut r)?;
                Self::Muzzle { nick, reason }
            }
            ty::UNMUZZLE => {
                let (nick, reason) = nick_reason(&mut r)?;
                Self::Unmuzzle { nick, reason }
            }
            ty::FORCE_PORT => Self::ForcePort {
                nick: r.word("missing nick")?,
                port: r.port("bad port")?,
                reason: r.opt_reason(),
            },
            ty::SET_USER_SPEED => Self::SetUserSpeed {
                nick: r.word("missing nick")?,
                speed: r.speed_strict()?,
            },
            ty::MOD_MESSAGE => Self::ModMessage(r.rest()),
            ty::GLOBAL_MESSAGE => Self::GlobalMessage(r.rest()),
            ty::CLOAK => Self::Cloak(r.a.number().map(|n| n != 0)),
            ty::SET_PASSWORD => Self::SetPassword {
                nick: r.word("missing nick")?,
                password: r.word("missing password")?,
                reason: r.opt_reason(),
            },
            ty::CONFIG_RESET => Self::ConfigReset(r.word("missing variable")?),
            ty::SERVER_VERSION => Self::ServerVersion,
            ty::CONFIG => Self::Config {
                var: r.opt_word(),
                value: if r.rest_empty() {
                    None
                } else {
                    Some(r.field_or_rest())
                },
            },
            ty::REDIRECT => Self::Redirect {
                nick: r.word("missing nick")?,
                host: r.word("missing host")?,
                port: r.port("bad port")?,
            },
            ty::RECONNECT => Self::Reconnect {
                nick: r.word("missing nick")?,
                host: r.word("missing host")?,
            },
            ty::USER_FLAGS => Self::UserFlags {
                nick: r.word("missing nick")?,
                flags: r.rest(),
            },
            ty::LINK_SERVER => Self::LinkServer {
                server: r.word("missing server")?,
                via: r.opt_word(),
            },
            ty::UNLINK_SERVER => {
                let (server, reason) = nick_reason(&mut r)?;
                Self::UnlinkServer { server, reason }
            }
            ty::REGISTER => {
                let nick = r.word("missing nick")?;
                let password = r.word("missing password")?;
                let email = r.field("missing email")?;
                let level = if r.rest_empty() {
                    None
                } else {
                    Some(r.level()?)
                };
                Self::Register {
                    nick,
                    password,
                    email,
                    level,
                }
            }
            ty::USER_MODE => Self::UserMode(read_words(&mut r)),
            ty::KILL_SERVER
            | ty::REMOVE_SERVER
            | ty::LIST_LINKS
            | ty::STATS_USAGE
            | ty::STATS_SEARCH_CACHE
            | ty::REHASH
            | ty::STATS_CLIENTS
            | ty::WHICH_SERVER
            | ty::PING_ALL_SERVERS
            | ty::WHO_WAS
            | ty::MASS_KILL
            | ty::HISTOGRAMS
            | ty::STATS_ADMIN
            | ty::BROWSE_TYPED => Self::Admin {
                ty,
                args: Text::copy(payload),
            },
            _ => Self::Unknown(Frame::new(ty, bytes::Bytes::copy_from_slice(payload))),
        })
    }

    /// The frame for this message.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn encode(&self) -> Frame {
        let o = Out::new;
        let f = Frame::new;
        match self {
            Self::Login(l) => {
                let out = login_out(o(), l).rest(&l.extra);
                f(ty::LOGIN, out.finish())
            }
            Self::NewUser(n) => {
                let out = login_out(o(), &n.login);
                let out = if n.email.contains(&b' ') {
                    out.quoted(&n.email)
                } else {
                    out.word(&n.email)
                };
                f(ty::NEW_USER_LOGIN, out.finish())
            }
            Self::NickCheck(n) => f(ty::NICK_CHECK, o().word(n).finish()),
            Self::VersionCheck(t) => f(ty::VERSION_CHECK, o().rest(t).finish()),
            Self::LoginOptions(t) => f(ty::LOGIN_OPTIONS, o().rest(t).finish()),
            Self::OptionalPorts(t) => f(ty::OPTIONAL_PORTS, o().rest(t).finish()),
            Self::ChangeSpeed(s) => f(ty::CHANGE_SPEED, o().num(s.as_u8()).finish()),
            Self::ChangePassword(t) => f(ty::CHANGE_PASSWORD, o().rest(t).finish()),
            Self::ChangeEmail(t) => f(ty::CHANGE_EMAIL, o().rest(t).finish()),
            Self::ChangePort(p) => f(ty::CHANGE_PORT, o().num(p).finish()),
            Self::ShareAdd(s) => f(ty::SHARE_ADD, s.write(o()).finish()),
            Self::ShareAddDir(d) => {
                let mut out = o().quoted(&d.dir);
                for x in &d.files {
                    out = out
                        .quoted(&x.name)
                        .word(&x.md5)
                        .num(x.size)
                        .num(x.audio.bitrate)
                        .num(x.audio.freq)
                        .num(x.audio.duration);
                }
                f(ty::SHARE_ADD_DIR, out.finish())
            }
            Self::ShareAddTyped(t) => f(
                ty::SHARE_ADD_TYPED,
                o().quoted(&t.path)
                    .num(t.size)
                    .word(&t.md5)
                    .word(t.media.keyword().as_bytes())
                    .finish(),
            ),
            Self::ShareRemove(p) => f(ty::SHARE_REMOVE, o().quoted(p).finish()),
            Self::UnshareAll => Frame::empty(ty::UNSHARE_ALL),
            Self::Search(s) => f(ty::SEARCH, s.write(o()).finish()),
            Self::ResumeSearch { md5, size } => {
                f(ty::RESUME_SEARCH, o().word(md5).num(size).finish())
            }
            Self::DownloadRequest(n) => f(ty::DOWNLOAD_REQUEST, nick_path_out(n)),
            Self::PushRequest(n) => f(ty::PUSH_REQUEST, nick_path_out(n)),
            Self::UploadAccept(n) => f(ty::UPLOAD_ACCEPT, nick_path_out(n)),
            Self::AcceptFailed(n) => f(ty::ACCEPT_FAILED, nick_path_out(n)),
            Self::LimitReached { nick, path, limit } => f(
                ty::LIMIT_REACHED,
                o().word(nick).quoted(path).num(limit).finish(),
            ),
            Self::CantConnect(n) => f(ty::CANT_CONNECT, o().word(n).finish()),
            Self::DownloadBegin => Frame::empty(ty::DOWNLOAD_BEGIN),
            Self::DownloadEnd => Frame::empty(ty::DOWNLOAD_END),
            Self::UploadBegin => Frame::empty(ty::UPLOAD_BEGIN),
            Self::UploadEnd => Frame::empty(ty::UPLOAD_END),
            Self::Browse { nick, max } => f(ty::BROWSE, o().word(nick).opt_num(*max).finish()),
            Self::DirectBrowse(n) => f(ty::DIRECT_BROWSE, o().word(n).finish()),
            Self::DirectBrowseAccept(n) => f(ty::DIRECT_BROWSE_ACCEPT, o().word(n).finish()),
            Self::HotlistAdd(n) => f(ty::HOTLIST_ADD, o().word(n).finish()),
            Self::HotlistAdd2(n) => f(ty::HOTLIST_ADD2, o().word(n).finish()),
            Self::HotlistRemove(n) => f(ty::HOTLIST_REMOVE, o().word(n).finish()),
            Self::IgnoreList => Frame::empty(ty::IGNORE_LIST),
            Self::IgnoreAdd(n) => f(ty::IGNORE_ADD, o().word(n).finish()),
            Self::IgnoreRemove(n) => f(ty::IGNORE_REMOVE, o().word(n).finish()),
            Self::IgnoreClear => Frame::empty(ty::IGNORE_CLEAR),
            Self::PrivateMsg { nick, text } => {
                f(ty::PRIVATE_MSG, o().word(nick).rest(text).finish())
            }
            Self::Whois(n) => f(ty::WHOIS, o().word(n).finish()),
            Self::SpeedRequest(n) => f(ty::SPEED_REQUEST, o().word(n).finish()),
            Self::PingServer(s) => f(ty::PING_SERVER, o().opt_word(s.as_deref()).finish()),
            Self::PingUser(p) => f(ty::PING_USER, o().word(&p.nick).rest(&p.text).finish()),
            Self::Pong(p) => f(ty::PONG_USER, o().word(&p.nick).rest(&p.text).finish()),
            Self::MotdRequest => Frame::empty(ty::MOTD),
            Self::StatsRequest => Frame::empty(ty::STATS),
            Self::Join(c) => f(ty::CHANNEL_JOIN, o().word(c).finish()),
            Self::Part(c) => f(ty::CHANNEL_PART, o().word(c).finish()),
            Self::Public { channel, text } => {
                f(ty::CHANNEL_PUBLIC, o().word(channel).rest(text).finish())
            }
            Self::Emote { channel, text } => {
                f(ty::CHANNEL_EMOTE, o().word(channel).quoted(text).finish())
            }
            Self::SetTopic { channel, topic } => {
                f(ty::CHANNEL_TOPIC, o().word(channel).rest(topic).finish())
            }
            Self::ListChannels => Frame::empty(ty::CHANNEL_LIST),
            Self::ListChannelsExt => Frame::empty(ty::CHANNEL_LIST_EXT),
            Self::ChannelUsers(c) => f(ty::CHANNEL_USERS, o().word(c).finish()),
            Self::Kick {
                channel,
                nick,
                reason,
            } => f(
                ty::CHANNEL_KICK,
                put_reason(o().word(channel).word(nick), reason).finish(),
            ),
            Self::ClearChannel { channel, reason } => f(
                ty::CHANNEL_CLEAR,
                put_reason(o().word(channel), reason).finish(),
            ),
            Self::ChannelLevel { channel, level } => f(
                ty::CHANNEL_LEVEL,
                o().word(channel)
                    .opt_word(level.map(Level::name).map(str::as_bytes))
                    .finish(),
            ),
            Self::ChannelLimit { channel, limit } => f(
                ty::CHANNEL_LIMIT,
                o().word(channel).opt_num(*limit).finish(),
            ),
            Self::ChannelBanList(c) => f(ty::CHANNEL_BAN_LIST, o().word(c).finish()),
            Self::ChannelBan {
                channel,
                target,
                reason,
            } => f(
                ty::CHANNEL_BAN,
                put_reason(o().word(channel).word(target), reason).finish(),
            ),
            Self::ChannelUnban {
                channel,
                target,
                reason,
            } => f(
                ty::CHANNEL_UNBAN,
                put_reason(o().word(channel).word(target), reason).finish(),
            ),
            Self::ChannelClearBans(c) => f(ty::CHANNEL_CLEAR_BANS, o().word(c).finish()),
            Self::ChannelUser { op, channel, nicks } => {
                let mut out = o().word(channel);
                for n in nicks {
                    out = out.word(n);
                }
                f(op.ty(), out.finish())
            }
            Self::ChannelWallop { channel, text } => {
                f(ty::CHANNEL_WALLOP, o().word(channel).rest(text).finish())
            }
            Self::ChannelMode { channel, modes } => {
                let mut out = o().word(channel);
                for m in modes {
                    out = out.word(m);
                }
                f(ty::CHANNEL_MODE, out.finish())
            }
            Self::ChannelInvite { channel, nick } => {
                f(ty::CHANNEL_INVITE, o().word(channel).word(nick).finish())
            }
            Self::ChannelOpList(c) => f(ty::CHANNEL_OP_LIST, o().word(c).finish()),
            Self::ChannelDrop(c) => f(ty::CHANNEL_DROP, o().word(c).finish()),
            Self::SetLevel { nick, level } => f(
                ty::SET_LEVEL,
                o().word(nick).word(level.name().as_bytes()).finish(),
            ),
            Self::Kill { nick, reason } => f(ty::KILL, put_reason(o().word(nick), reason).finish()),
            Self::Nuke { nick, reason } => f(ty::NUKE, put_reason(o().word(nick), reason).finish()),
            Self::Unnuke(n) => f(ty::UNNUKE, o().word(n).finish()),
            Self::Ban {
                target,
                reason,
                secs,
            } => {
                let out = put_reason(o().word(target), reason);
                // The duration only follows a reason; without one it is sent as `""`.
                let out = match (reason, secs) {
                    (None, Some(_)) => out.quoted(b""),
                    _ => out,
                };
                f(ty::BAN, out.opt_num(*secs).finish())
            }
            Self::Unban { target, reason } => {
                f(ty::UNBAN, put_reason(o().word(target), reason).finish())
            }
            Self::BanList => Frame::empty(ty::BAN_LIST),
            Self::Muzzle { nick, reason } => {
                f(ty::MUZZLE, put_reason(o().word(nick), reason).finish())
            }
            Self::Unmuzzle { nick, reason } => {
                f(ty::UNMUZZLE, put_reason(o().word(nick), reason).finish())
            }
            Self::ForcePort { nick, port, reason } => f(
                ty::FORCE_PORT,
                put_reason(o().word(nick).num(port), reason).finish(),
            ),
            Self::SetUserSpeed { nick, speed } => f(
                ty::SET_USER_SPEED,
                o().word(nick).num(speed.as_u8()).finish(),
            ),
            Self::ModMessage(t) => f(ty::MOD_MESSAGE, o().rest(t).finish()),
            Self::GlobalMessage(t) => f(ty::GLOBAL_MESSAGE, o().rest(t).finish()),
            Self::Cloak(c) => f(ty::CLOAK, o().opt_num(c.map(u8::from)).finish()),
            Self::SetPassword {
                nick,
                password,
                reason,
            } => f(
                ty::SET_PASSWORD,
                put_reason(o().word(nick).word(password), reason).finish(),
            ),
            Self::ConfigReset(v) => f(ty::CONFIG_RESET, o().word(v).finish()),
            Self::ServerVersion => Frame::empty(ty::SERVER_VERSION),
            Self::Config { var, value } => f(
                ty::CONFIG,
                o().opt_word(var.as_deref())
                    .opt_word(value.as_deref())
                    .finish(),
            ),
            Self::Redirect { nick, host, port } => {
                f(ty::REDIRECT, o().word(nick).word(host).num(port).finish())
            }
            Self::Reconnect { nick, host } => f(ty::RECONNECT, o().word(nick).word(host).finish()),
            Self::UserFlags { nick, flags } => {
                f(ty::USER_FLAGS, o().word(nick).rest(flags).finish())
            }
            Self::LinkServer { server, via } => f(
                ty::LINK_SERVER,
                o().word(server).opt_word(via.as_deref()).finish(),
            ),
            Self::UnlinkServer { server, reason } => f(
                ty::UNLINK_SERVER,
                put_reason(o().word(server), reason).finish(),
            ),
            Self::Register {
                nick,
                password,
                email,
                level,
            } => f(
                ty::REGISTER,
                o().word(nick)
                    .word(password)
                    .word(email)
                    .opt_word(level.map(Level::name).map(str::as_bytes))
                    .finish(),
            ),
            Self::UserMode(m) => {
                let mut out = o();
                for w in m {
                    out = out.word(w);
                }
                f(ty::USER_MODE, out.finish())
            }
            Self::Admin { ty, args } => f(*ty, bytes::Bytes::copy_from_slice(args)),
            Self::Unknown(fr) => fr.clone(),
        }
    }
}

fn login_out(out: Out, l: &Login) -> Out {
    out.word(&l.nick)
        .word(&l.password)
        .num(l.port)
        .quoted(&l.client)
        .num(l.speed.as_u8())
}

pub(crate) fn nick_path(r: &mut Rd<'_>) -> Result<NickPath, Error> {
    Ok(NickPath {
        nick: r.word("missing nick")?,
        path: r.field("missing path")?,
    })
}

pub(crate) fn nick_path_out(n: &NickPath) -> bytes::Bytes {
    Out::new().word(&n.nick).quoted(&n.path).finish()
}

pub(crate) fn ping(r: &mut Rd<'_>) -> Result<PingMsg, Error> {
    Ok(PingMsg {
        nick: r.word("missing nick")?,
        text: r.rest(),
    })
}
