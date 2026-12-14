//! Decoding a client message from a frame.

use super::{
    AudioInfo, ChannelUserOp, ClientMsg, DirFile, Error, MediaType, NapFrame, NapShareFile,
    NapText, NewUser, Rd, SearchRequest, ShareDir, ShareTyped, chan_nick_reason, login_fields,
    nick_path, nick_reason, ping, read_words, ty,
};

impl ClientMsg {
    /// Decode a frame received by a server.
    ///
    /// Numbers outside the catalogue decode to [`ClientMsg::Unknown`]; a known number with a
    /// payload that does not parse is an error (the reference server answers `404`).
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
            ty::CHANGE_PASSWORD => Self::ChangePassword(r.field_or_rest().into()),
            ty::CHANGE_EMAIL => Self::ChangeEmail(r.field_or_rest()),
            ty::CHANGE_PORT => Self::ChangePort(r.port("bad port")?),
            ty::SHARE_ADD => Self::ShareAdd(NapShareFile::read(ty, &mut r.a)?),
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
                password: r.word("missing password")?.into(),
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
                let password = r.word("missing password")?.into();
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
                args: NapText::copy(payload),
            },
            _ => Self::Unknown(NapFrame::new(ty, bytes::Bytes::copy_from_slice(payload))),
        })
    }
}
