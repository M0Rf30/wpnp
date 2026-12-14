//! Client → server messages (`C→S`, 07).

use super::args::Out;
use super::frame::NapFrame;
use super::rd::Rd;
use super::text::{NapSecret, NapText};
use super::ty;
use super::types::{AudioInfo, DirFile, Level, LinkSpeed, MediaType, NapShareFile, SearchRequest};
use crate::error::Error;

mod decode;
mod encode;

/// `2 <nick> <password> <port> "<client-info>" <speed> [<build> …]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login {
    /// Nick.
    pub nick: NapText,
    /// Plain-text password.
    pub password: NapSecret,
    /// Data port; 0 means firewalled.
    pub port: u16,
    /// Client string, e.g. `WinMX v3.54 beta 4`.
    pub client: NapText,
    /// Link speed.
    pub speed: LinkSpeed,
    /// Further fields (a Napster build number), empty for WinMX.
    pub extra: NapText,
}

/// `6 <nick> <password> <port> "<client-info>" <speed> <email>`: register and log in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewUser {
    /// The login fields (`extra` is unused).
    pub login: Login,
    /// Email address to store.
    pub email: NapText,
}

/// `870 "<dir>" "<name>" <md5> <size> <bitrate> <freq> <duration> [...]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareDir {
    /// Directory (virtual path).
    pub dir: NapText,
    /// Files of that directory.
    pub files: Vec<DirFile>,
}

/// `10300 "<path>" <size> <md5> <type>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareTyped {
    /// Path.
    pub path: NapText,
    /// Bytes.
    pub size: u64,
    /// Hash field.
    pub md5: NapText,
    /// `audio`, `video`, `application`, `image` or `text`.
    pub media: MediaType,
}

/// `<nick> "<path>"`: 203, 500, 608, 609 (C→S) and 607, 206 (S→C).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NickPath {
    /// The other party.
    pub nick: NapText,
    /// File path exactly as in 201/212.
    pub path: NapText,
}

/// `<nick> [text]`: 751 and 752.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingMsg {
    /// Target (C→S) or sender (S→C).
    pub nick: NapText,
    /// Optional text.
    pub text: NapText,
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
    NickCheck(NapText),
    /// 4.
    VersionCheck(NapText),
    /// 14 (ignored by servers).
    LoginOptions(NapText),
    /// 300 (ignored by servers).
    OptionalPorts(NapText),
    /// 700.
    ChangeSpeed(LinkSpeed),
    /// 701.
    ChangePassword(NapSecret),
    /// 702.
    ChangeEmail(NapText),
    /// 703; 0 = firewalled.
    ChangePort(u16),
    // -- sharing --
    /// 100.
    ShareAdd(NapShareFile),
    /// 870.
    ShareAddDir(ShareDir),
    /// 10300.
    ShareAddTyped(ShareTyped),
    /// 102.
    ShareRemove(NapText),
    /// 110.
    UnshareAll,
    // -- search --
    /// 200.
    Search(SearchRequest),
    /// 215.
    ResumeSearch {
        /// Hash field.
        md5: NapText,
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
        nick: NapText,
        /// File.
        path: NapText,
        /// Simultaneous downloads allowed.
        limit: u32,
    },
    /// 626.
    CantConnect(NapText),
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
        nick: NapText,
        /// Result cap.
        max: Option<u32>,
    },
    /// 640.
    DirectBrowse(NapText),
    /// 641.
    DirectBrowseAccept(NapText),
    // -- people --
    /// 207.
    HotlistAdd(NapText),
    /// 208.
    HotlistAdd2(NapText),
    /// 303.
    HotlistRemove(NapText),
    /// 320.
    IgnoreList,
    /// 322.
    IgnoreAdd(NapText),
    /// 323.
    IgnoreRemove(NapText),
    /// 326.
    IgnoreClear,
    /// 205.
    PrivateMsg {
        /// Target.
        nick: NapText,
        /// Text (rest of the line).
        text: NapText,
    },
    /// 603.
    Whois(NapText),
    /// 600.
    SpeedRequest(NapText),
    /// 750.
    PingServer(Option<NapText>),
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
    Join(NapText),
    /// 401.
    Part(NapText),
    /// 402.
    Public {
        /// Channel.
        channel: NapText,
        /// Text.
        text: NapText,
    },
    /// 824.
    Emote {
        /// Channel.
        channel: NapText,
        /// Text.
        text: NapText,
    },
    /// 410.
    SetTopic {
        /// Channel.
        channel: NapText,
        /// Topic.
        topic: NapText,
    },
    /// 617.
    ListChannels,
    /// 827.
    ListChannelsExt,
    /// 830.
    ChannelUsers(NapText),
    /// 829.
    Kick {
        /// Channel.
        channel: NapText,
        /// Victim.
        nick: NapText,
        /// Reason.
        reason: Option<NapText>,
    },
    /// 820.
    ClearChannel {
        /// Channel.
        channel: NapText,
        /// Reason.
        reason: Option<NapText>,
    },
    /// 823.
    ChannelLevel {
        /// Channel.
        channel: NapText,
        /// `None` asks for the current level.
        level: Option<Level>,
    },
    /// 826.
    ChannelLimit {
        /// Channel.
        channel: NapText,
        /// `None` asks for the current limit.
        limit: Option<u32>,
    },
    /// 420.
    ChannelBanList(NapText),
    /// 422.
    ChannelBan {
        /// Channel.
        channel: NapText,
        /// `nick` or `nick!ip`.
        target: NapText,
        /// Reason.
        reason: Option<NapText>,
    },
    /// 423.
    ChannelUnban {
        /// Channel.
        channel: NapText,
        /// `nick` or `nick!ip`.
        target: NapText,
        /// Reason.
        reason: Option<NapText>,
    },
    /// 424.
    ChannelClearBans(NapText),
    /// 10204, 10205, 10211-10214.
    ChannelUser {
        /// Which command.
        op: ChannelUserOp,
        /// Channel.
        channel: NapText,
        /// Targets.
        nicks: Vec<NapText>,
    },
    /// 10208.
    ChannelWallop {
        /// Channel.
        channel: NapText,
        /// Text.
        text: NapText,
    },
    /// 10209.
    ChannelMode {
        /// Channel.
        channel: NapText,
        /// `±MODE` words.
        modes: Vec<NapText>,
    },
    /// 10210.
    ChannelInvite {
        /// Channel.
        channel: NapText,
        /// Invitee.
        nick: NapText,
    },
    /// 10206 (ng-only).
    ChannelOpList(NapText),
    /// 10207 (ng-only).
    ChannelDrop(NapText),
    // -- moderation and administration --
    /// 606.
    SetLevel {
        /// Target.
        nick: NapText,
        /// New level.
        level: Level,
    },
    /// 610.
    Kill {
        /// Target.
        nick: NapText,
        /// Reason.
        reason: Option<NapText>,
    },
    /// 611.
    Nuke {
        /// Target.
        nick: NapText,
        /// Reason.
        reason: Option<NapText>,
    },
    /// 624.
    Unnuke(NapText),
    /// 612.
    Ban {
        /// `nick`, ip pattern or `nick!ip`.
        target: NapText,
        /// Reason.
        reason: Option<NapText>,
        /// Seconds.
        secs: Option<u32>,
    },
    /// 614.
    Unban {
        /// Target.
        target: NapText,
        /// Reason.
        reason: Option<NapText>,
    },
    /// 615.
    BanList,
    /// 622.
    Muzzle {
        /// Target.
        nick: NapText,
        /// Reason.
        reason: Option<NapText>,
    },
    /// 623.
    Unmuzzle {
        /// Target.
        nick: NapText,
        /// Reason.
        reason: Option<NapText>,
    },
    /// 613.
    ForcePort {
        /// Target.
        nick: NapText,
        /// New port.
        port: u16,
        /// Reason.
        reason: Option<NapText>,
    },
    /// 625.
    SetUserSpeed {
        /// Target.
        nick: NapText,
        /// New speed.
        speed: LinkSpeed,
    },
    /// 627.
    ModMessage(NapText),
    /// 628.
    GlobalMessage(NapText),
    /// 652.
    Cloak(Option<bool>),
    /// 753.
    SetPassword {
        /// Target.
        nick: NapText,
        /// New password.
        password: NapSecret,
        /// Reason.
        reason: Option<NapText>,
    },
    /// 800.
    ConfigReset(NapText),
    /// 801.
    ServerVersion,
    /// 810.
    Config {
        /// Variable.
        var: Option<NapText>,
        /// New value.
        value: Option<NapText>,
    },
    /// 821.
    Redirect {
        /// Target.
        nick: NapText,
        /// Server host.
        host: NapText,
        /// Server port.
        port: u16,
    },
    /// 822.
    Reconnect {
        /// Target.
        nick: NapText,
        /// Metaserver host.
        host: NapText,
    },
    /// 10050.
    UserFlags {
        /// Target.
        nick: NapText,
        /// Flags text.
        flags: NapText,
    },
    /// 10100.
    LinkServer {
        /// Peer name.
        server: NapText,
        /// Via.
        via: Option<NapText>,
    },
    /// 10101.
    UnlinkServer {
        /// Peer name.
        server: NapText,
        /// Reason.
        reason: Option<NapText>,
    },
    /// 10200.
    Register {
        /// Nick.
        nick: NapText,
        /// Password.
        password: NapSecret,
        /// Email.
        email: NapText,
        /// Level.
        level: Option<Level>,
    },
    /// 10203.
    UserMode(Vec<NapText>),
    /// The admin/statistics commands whose payload is not modelled further: 10110-10112,
    /// 10115-10125, 10301-10304 and the rest of 10xxx.
    Admin {
        /// Message number.
        ty: u16,
        /// Payload text.
        args: NapText,
    },
    /// A number not in the catalogue, preserved raw.
    Unknown(NapFrame),
}

fn nick_reason(r: &mut Rd<'_>) -> Result<(NapText, Option<NapText>), Error> {
    Ok((r.word("missing nick")?, r.opt_reason()))
}

fn chan_nick_reason(r: &mut Rd<'_>) -> Result<(NapText, NapText, Option<NapText>), Error> {
    let c = r.word("missing channel")?;
    let n = r.word("missing nick")?;
    Ok((c, n, r.opt_reason()))
}

fn login_fields(r: &mut Rd<'_>) -> Result<Login, Error> {
    let nick = r.word("missing nick")?;
    let password = r.word("missing password")?.into();
    let port = r.port("bad port")?;
    let client = r.field("missing client info")?;
    let speed = r.speed_strict()?;
    Ok(Login {
        nick,
        password,
        port,
        client,
        speed,
        extra: NapText::default(),
    })
}

#[allow(clippy::ref_option)] // every caller holds a `&Option<NapText>` from a match on `&self`
fn put_reason(out: Out, reason: &Option<NapText>) -> Out {
    out.opt_quoted(reason.as_deref())
}

fn read_words(r: &mut Rd<'_>) -> Vec<NapText> {
    std::iter::from_fn(|| r.opt_word()).collect()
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
