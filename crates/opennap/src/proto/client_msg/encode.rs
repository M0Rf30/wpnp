//! Encoding a client message into a frame.

use super::{ClientMsg, Level, NapFrame, Out, login_out, nick_path_out, put_reason, ty};

impl ClientMsg {
    /// The frame for this message.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn encode(&self) -> NapFrame {
        let o = Out::new;
        let f = NapFrame::new;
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
            Self::UnshareAll => NapFrame::empty(ty::UNSHARE_ALL),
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
            Self::DownloadBegin => NapFrame::empty(ty::DOWNLOAD_BEGIN),
            Self::DownloadEnd => NapFrame::empty(ty::DOWNLOAD_END),
            Self::UploadBegin => NapFrame::empty(ty::UPLOAD_BEGIN),
            Self::UploadEnd => NapFrame::empty(ty::UPLOAD_END),
            Self::Browse { nick, max } => f(ty::BROWSE, o().word(nick).opt_num(*max).finish()),
            Self::DirectBrowse(n) => f(ty::DIRECT_BROWSE, o().word(n).finish()),
            Self::DirectBrowseAccept(n) => f(ty::DIRECT_BROWSE_ACCEPT, o().word(n).finish()),
            Self::HotlistAdd(n) => f(ty::HOTLIST_ADD, o().word(n).finish()),
            Self::HotlistAdd2(n) => f(ty::HOTLIST_ADD2, o().word(n).finish()),
            Self::HotlistRemove(n) => f(ty::HOTLIST_REMOVE, o().word(n).finish()),
            Self::IgnoreList => NapFrame::empty(ty::IGNORE_LIST),
            Self::IgnoreAdd(n) => f(ty::IGNORE_ADD, o().word(n).finish()),
            Self::IgnoreRemove(n) => f(ty::IGNORE_REMOVE, o().word(n).finish()),
            Self::IgnoreClear => NapFrame::empty(ty::IGNORE_CLEAR),
            Self::PrivateMsg { nick, text } => {
                f(ty::PRIVATE_MSG, o().word(nick).rest(text).finish())
            }
            Self::Whois(n) => f(ty::WHOIS, o().word(n).finish()),
            Self::SpeedRequest(n) => f(ty::SPEED_REQUEST, o().word(n).finish()),
            Self::PingServer(s) => f(ty::PING_SERVER, o().opt_word(s.as_deref()).finish()),
            Self::PingUser(p) => f(ty::PING_USER, o().word(&p.nick).rest(&p.text).finish()),
            Self::Pong(p) => f(ty::PONG_USER, o().word(&p.nick).rest(&p.text).finish()),
            Self::MotdRequest => NapFrame::empty(ty::MOTD),
            Self::StatsRequest => NapFrame::empty(ty::STATS),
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
            Self::ListChannels => NapFrame::empty(ty::CHANNEL_LIST),
            Self::ListChannelsExt => NapFrame::empty(ty::CHANNEL_LIST_EXT),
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
            Self::BanList => NapFrame::empty(ty::BAN_LIST),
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
            Self::ServerVersion => NapFrame::empty(ty::SERVER_VERSION),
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
