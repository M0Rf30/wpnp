//! Typed commands for the account, moderators, administrators and channel operators (07 §2.6,
//! §7, §8, §10.2), and the nick check that runs before a login.
//!
//! Commands without an answer return as soon as they are queued; whether the server accepted
//! them shows in [`NapEvent::Notice`](super::NapEvent) (`404 "permission denied"`, …) and in
//! the notices moderators receive. Requests with an answer are `async` and return it.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::Framed;

use super::session::Cmd;
use super::{NapClient, tcp};
use crate::error::{Error, Result};
use crate::proto::{
    BanEntry, ChannelUserOp, ClientMsg, Level, LinkSpeed, NapCodec, NapText, ResumeHit, ServerMsg,
    ty,
};

/// What the server says about a nick before anybody logs in with it (`7` → `8`, `9`, `10`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NickStatus {
    /// Nobody uses it and it is not registered.
    Free,
    /// An account with that nick exists.
    Registered,
    /// The server refuses the nick (the text says why).
    Invalid(NapText),
}

/// A password, e-mail address or nick sent as a bare word must survive the encoding.
fn word(w: &[u8], what: &'static str) -> Result<()> {
    if w.is_empty() || !w.iter().copied().all(crate::proto::is_word_byte) {
        return Err(Error::Invalid(what));
    }
    Ok(())
}

impl NapClient {
    // ---- the account ----

    /// Change the password of this account (`701`). Refused when it holds a space, a quote or
    /// a control character: the next login could not send it.
    ///
    /// # Errors
    /// [`Error::Invalid`] for such a password; [`Error::Closed`] after the session ended.
    pub fn set_password(&self, password: impl Into<NapText>) -> Result<()> {
        let password = password.into();
        if password.contains(&b' ') {
            return Err(Error::Invalid("password contains a space"));
        }
        word(
            &password,
            "password is empty or contains a quote or control character",
        )?;
        self.send(ClientMsg::ChangePassword(password.into()))
    }

    /// Change the e-mail address of this account (`702`).
    ///
    /// # Errors
    /// [`Error::Closed`] after the session ended.
    pub fn set_email(&self, email: impl Into<NapText>) -> Result<()> {
        self.send(ClientMsg::ChangeEmail(email.into()))
    }

    /// Change the announced data port (`703`); 0 announces a firewalled client.
    ///
    /// # Errors
    /// [`Error::Closed`] after the session ended.
    pub fn set_port(&self, port: u16) -> Result<()> {
        self.send(ClientMsg::ChangePort(port))
    }

    // ---- requests with an answer ----

    /// The link speed the server holds for `nick` (`600` → `601`).
    ///
    /// # Errors
    /// [`Error::Timeout`] when the server does not answer (it does not for unknown users).
    pub async fn user_speed(&self, nick: impl Into<NapText>) -> Result<LinkSpeed> {
        let nick = nick.into();
        self.request(
            |reply| Cmd::UserSpeed { nick, reply },
            self.limit(),
            "user speed",
        )
        .await
    }

    /// Look for other sources of a file by its hash and size (`215` → `216` … `217`). Only
    /// users of the server itself are searched: the request is not forwarded over links.
    ///
    /// # Errors
    /// [`Error::Timeout`] when no end marker arrives.
    pub async fn resume_search(
        &self,
        md5: impl Into<NapText>,
        size: u64,
    ) -> Result<Vec<ResumeHit>> {
        let md5 = md5.into();
        self.request(
            |reply| Cmd::ResumeSearch { md5, size, reply },
            self.h.sh.cfg.search_timeout,
            "resume search",
        )
        .await
    }

    /// The IP bans (`615` → `616` … `615`); a moderator command.
    ///
    /// # Errors
    /// [`Error::Timeout`] when the server answers nothing (a user below moderator gets only a
    /// [`NapEvent::Notice`](super::NapEvent)).
    pub async fn ban_list(&self) -> Result<Vec<BanEntry>> {
        self.request(|reply| Cmd::BanList { reply }, self.limit(), "ban list")
            .await
    }

    /// The bans of a channel (`420` → `421` … `420`).
    ///
    /// # Errors
    /// [`Error::Timeout`] when the server answers nothing.
    pub async fn channel_ban_list(&self, channel: impl Into<NapText>) -> Result<Vec<BanEntry>> {
        let channel = channel.into();
        self.request(
            |reply| Cmd::ChannelBanList { channel, reply },
            self.limit(),
            "channel ban list",
        )
        .await
    }

    // ---- moderators (07 §8) ----

    /// Set a user's level (`606`; admin).
    pub fn set_level(&self, nick: impl Into<NapText>, level: Level) -> Result<()> {
        self.send(ClientMsg::SetLevel {
            nick: nick.into(),
            level,
        })
    }

    /// Disconnect a user (`610`).
    pub fn kill(&self, nick: impl Into<NapText>, reason: Option<NapText>) -> Result<()> {
        self.send(ClientMsg::Kill {
            nick: nick.into(),
            reason,
        })
    }

    /// Delete a user's registration and disconnect it (`611`; admin).
    pub fn nuke(&self, nick: impl Into<NapText>, reason: Option<NapText>) -> Result<()> {
        self.send(ClientMsg::Nuke {
            nick: nick.into(),
            reason,
        })
    }

    /// Undo [`NapClient::nuke`] (`624`; admin).
    pub fn unnuke(&self, nick: impl Into<NapText>) -> Result<()> {
        self.send(ClientMsg::Unnuke(nick.into()))
    }

    /// Ban a nick, an IP pattern or `nick!ip` (`612`), for `secs` seconds or for good.
    pub fn ban(
        &self,
        target: impl Into<NapText>,
        reason: Option<NapText>,
        secs: Option<u32>,
    ) -> Result<()> {
        self.send(ClientMsg::Ban {
            target: target.into(),
            reason,
            secs,
        })
    }

    /// Lift a ban (`614`).
    pub fn unban(&self, target: impl Into<NapText>, reason: Option<NapText>) -> Result<()> {
        self.send(ClientMsg::Unban {
            target: target.into(),
            reason,
        })
    }

    /// Stop a user speaking in channels (`622`).
    pub fn muzzle(&self, nick: impl Into<NapText>, reason: Option<NapText>) -> Result<()> {
        self.send(ClientMsg::Muzzle {
            nick: nick.into(),
            reason,
        })
    }

    /// Undo [`NapClient::muzzle`] (`623`).
    pub fn unmuzzle(&self, nick: impl Into<NapText>, reason: Option<NapText>) -> Result<()> {
        self.send(ClientMsg::Unmuzzle {
            nick: nick.into(),
            reason,
        })
    }

    /// Force a user's data port (`613`).
    pub fn force_port(
        &self,
        nick: impl Into<NapText>,
        port: u16,
        reason: Option<NapText>,
    ) -> Result<()> {
        self.send(ClientMsg::ForcePort {
            nick: nick.into(),
            port,
            reason,
        })
    }

    /// Override a user's link speed (`625`).
    pub fn set_user_speed(&self, nick: impl Into<NapText>, speed: LinkSpeed) -> Result<()> {
        self.send(ClientMsg::SetUserSpeed {
            nick: nick.into(),
            speed,
        })
    }

    /// Message every moderator (`627`).
    pub fn mod_message(&self, text: impl Into<NapText>) -> Result<()> {
        self.send(ClientMsg::ModMessage(text.into()))
    }

    /// Announce something to everybody (`628`; admin).
    pub fn global_message(&self, text: impl Into<NapText>) -> Result<()> {
        self.send(ClientMsg::GlobalMessage(text.into()))
    }

    /// Hide (`Some(true)`), show (`Some(false)`) or toggle (`None`) the channel membership
    /// of this user (`652`).
    pub fn cloak(&self, on: Option<bool>) -> Result<()> {
        self.send(ClientMsg::Cloak(on))
    }

    /// Change another user's password (`753`; admin). Same restrictions as
    /// [`NapClient::set_password`].
    ///
    /// # Errors
    /// [`Error::Invalid`] for a password the user could not log in with.
    pub fn set_user_password(
        &self,
        nick: impl Into<NapText>,
        password: impl Into<NapText>,
        reason: Option<NapText>,
    ) -> Result<()> {
        let password = password.into();
        if password.contains(&b' ') {
            return Err(Error::Invalid("password contains a space"));
        }
        word(
            &password,
            "password is empty or contains a quote or control character",
        )?;
        self.send(ClientMsg::SetPassword {
            nick: nick.into(),
            password: password.into(),
            reason,
        })
    }

    /// Create an account (`10200`; admin).
    ///
    /// # Errors
    /// [`Error::Invalid`] for a password the user could not log in with.
    pub fn register_user(
        &self,
        nick: impl Into<NapText>,
        password: impl Into<NapText>,
        email: impl Into<NapText>,
        level: Option<Level>,
    ) -> Result<()> {
        let password = password.into();
        if password.contains(&b' ') {
            return Err(Error::Invalid("password contains a space"));
        }
        word(
            &password,
            "password is empty or contains a quote or control character",
        )?;
        self.send(ClientMsg::Register {
            nick: nick.into(),
            password: password.into(),
            email: email.into(),
            level,
        })
    }

    /// Set the notices this user receives (`10203`: `ERROR`, `BAN`, …, `ALL`).
    pub fn user_mode(&self, modes: Vec<NapText>) -> Result<()> {
        self.send(ClientMsg::UserMode(modes))
    }

    /// Set flags on a user (`10050`).
    pub fn user_flags(&self, nick: impl Into<NapText>, flags: impl Into<NapText>) -> Result<()> {
        self.send(ClientMsg::UserFlags {
            nick: nick.into(),
            flags: flags.into(),
        })
    }

    // ---- server administration (07 §8) ----

    /// Reset a configuration variable to its default (`800`; admin).
    pub fn config_reset(&self, var: impl Into<NapText>) -> Result<()> {
        self.send(ClientMsg::ConfigReset(var.into()))
    }

    /// Ask for the server's version text (`801`); the answer is a [`NapEvent::Notice`](super::NapEvent).
    pub fn server_version(&self) -> Result<()> {
        self.send(ClientMsg::ServerVersion)
    }

    /// List (`None, None`), read (`Some(var), None`) or set (`Some(var), Some(value)`)
    /// configuration variables (`810`; admin). The answers are notices.
    pub fn config(&self, var: Option<NapText>, value: Option<NapText>) -> Result<()> {
        self.send(ClientMsg::Config { var, value })
    }

    /// Send a client to another server (`821`; admin).
    pub fn redirect(
        &self,
        nick: impl Into<NapText>,
        host: impl Into<NapText>,
        port: u16,
    ) -> Result<()> {
        self.send(ClientMsg::Redirect {
            nick: nick.into(),
            host: host.into(),
            port,
        })
    }

    /// Make a client start its login over through a metaserver (`822`; admin).
    pub fn reconnect(&self, nick: impl Into<NapText>, host: impl Into<NapText>) -> Result<()> {
        self.send(ClientMsg::Reconnect {
            nick: nick.into(),
            host: host.into(),
        })
    }

    /// Link to a configured peer server (`10100`; admin), optionally through `via`.
    pub fn link_server(&self, server: impl Into<NapText>, via: Option<NapText>) -> Result<()> {
        self.send(ClientMsg::LinkServer {
            server: server.into(),
            via,
        })
    }

    /// Unlink a peer server (`10101`; admin).
    pub fn unlink_server(&self, server: impl Into<NapText>, reason: Option<NapText>) -> Result<()> {
        self.send(ClientMsg::UnlinkServer {
            server: server.into(),
            reason,
        })
    }

    /// Any other administrative or statistics command (`10110`–`10125`, …) with its payload
    /// as text; the answer arrives as notices.
    pub fn admin_command(&self, ty: u16, args: impl Into<NapText>) -> Result<()> {
        self.send(ClientMsg::Admin {
            ty,
            args: args.into(),
        })
    }

    /// Ask the server to list its links (`10112`; admin); the answer arrives as notices.
    pub fn list_links(&self) -> Result<()> {
        self.admin_command(ty::LIST_LINKS, NapText::default())
    }

    // ---- channel operators (07 §7) ----

    /// Remove a user from a channel (`829`).
    pub fn kick(
        &self,
        channel: impl Into<NapText>,
        nick: impl Into<NapText>,
        reason: Option<NapText>,
    ) -> Result<()> {
        self.send(ClientMsg::Kick {
            channel: channel.into(),
            nick: nick.into(),
            reason,
        })
    }

    /// Remove everybody from a channel (`820`).
    pub fn clear_channel(
        &self,
        channel: impl Into<NapText>,
        reason: Option<NapText>,
    ) -> Result<()> {
        self.send(ClientMsg::ClearChannel {
            channel: channel.into(),
            reason,
        })
    }

    /// Set (`Some`) or ask for (`None`) the minimum level of a channel (`823`).
    pub fn set_channel_level(
        &self,
        channel: impl Into<NapText>,
        level: Option<Level>,
    ) -> Result<()> {
        self.send(ClientMsg::ChannelLevel {
            channel: channel.into(),
            level,
        })
    }

    /// Set (`Some`) or ask for (`None`) the user limit of a channel (`826`).
    pub fn set_channel_limit(&self, channel: impl Into<NapText>, limit: Option<u32>) -> Result<()> {
        self.send(ClientMsg::ChannelLimit {
            channel: channel.into(),
            limit,
        })
    }

    /// Ban a nick or `nick!ip` from a channel (`422`).
    pub fn channel_ban(
        &self,
        channel: impl Into<NapText>,
        target: impl Into<NapText>,
        reason: Option<NapText>,
    ) -> Result<()> {
        self.send(ClientMsg::ChannelBan {
            channel: channel.into(),
            target: target.into(),
            reason,
        })
    }

    /// Lift a channel ban (`423`).
    pub fn channel_unban(
        &self,
        channel: impl Into<NapText>,
        target: impl Into<NapText>,
        reason: Option<NapText>,
    ) -> Result<()> {
        self.send(ClientMsg::ChannelUnban {
            channel: channel.into(),
            target: target.into(),
            reason,
        })
    }

    /// Lift every ban of a channel (`424`).
    pub fn channel_clear_bans(&self, channel: impl Into<NapText>) -> Result<()> {
        self.send(ClientMsg::ChannelClearBans(channel.into()))
    }

    /// Op, deop, voice, unvoice, muzzle or unmuzzle users of a channel (`10204`, `10205`,
    /// `10211`–`10214`).
    pub fn channel_user(
        &self,
        op: ChannelUserOp,
        channel: impl Into<NapText>,
        nicks: Vec<NapText>,
    ) -> Result<()> {
        self.send(ClientMsg::ChannelUser {
            op,
            channel: channel.into(),
            nicks,
        })
    }

    /// Message the operators of a channel (`10208`).
    pub fn channel_wallop(
        &self,
        channel: impl Into<NapText>,
        text: impl Into<NapText>,
    ) -> Result<()> {
        self.send(ClientMsg::ChannelWallop {
            channel: channel.into(),
            text: text.into(),
        })
    }

    /// Change channel modes (`10209`: `+PRIVATE`, `-MODERATED`, …).
    pub fn channel_mode(&self, channel: impl Into<NapText>, modes: Vec<NapText>) -> Result<()> {
        self.send(ClientMsg::ChannelMode {
            channel: channel.into(),
            modes,
        })
    }

    /// Invite a user to a channel (`10210`).
    pub fn channel_invite(
        &self,
        channel: impl Into<NapText>,
        nick: impl Into<NapText>,
    ) -> Result<()> {
        self.send(ClientMsg::ChannelInvite {
            channel: channel.into(),
            nick: nick.into(),
        })
    }

    /// Ask for the operators of a channel (`10206`); the answer arrives as notices.
    pub fn channel_op_list(&self, channel: impl Into<NapText>) -> Result<()> {
        self.send(ClientMsg::ChannelOpList(channel.into()))
    }

    /// Delete a channel (`10207`).
    pub fn channel_drop(&self, channel: impl Into<NapText>) -> Result<()> {
        self.send(ClientMsg::ChannelDrop(channel.into()))
    }

    // ---- before a login ----

    /// Ask a server whether `nick` is free, registered or invalid (`7` → `8`, `9`, `10`) on
    /// a connection of its own that logs nobody in. Uses the default connect and request
    /// timeouts of [`NapClientConfig`](super::NapClientConfig).
    ///
    /// # Errors
    /// Connection failures, [`Error::Timeout`], or [`Error::Protocol`] when the server answers
    /// something else.
    pub async fn check_nick(
        addr: std::net::SocketAddrV4,
        nick: impl Into<NapText>,
    ) -> Result<NickStatus> {
        let cfg = super::NapClientConfig::new(NapText::default());
        let stream = tcp(addr, &cfg).await?;
        check_nick_on(stream, nick.into(), cfg.request_timeout).await
    }

    /// [`NapClient::check_nick`] on an established stream.
    ///
    /// # Errors
    /// As [`NapClient::check_nick`].
    pub async fn check_nick_stream<S>(stream: S, nick: impl Into<NapText>) -> Result<NickStatus>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let limit = super::NapClientConfig::new(NapText::default()).request_timeout;
        check_nick_on(stream, nick.into(), limit).await
    }
}

async fn check_nick_on<S>(stream: S, nick: NapText, limit: Duration) -> Result<NickStatus>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    word(&nick, "nick is empty or contains a space or quote")?;
    let mut io = Framed::new(stream, NapCodec::with_max_payload(usize::from(u16::MAX)));
    let ask = async {
        io.send(ClientMsg::NickCheck(nick).encode()).await?;
        loop {
            let Some(frame) = io.next().await else {
                return Err(Error::Closed);
            };
            let frame = frame?;
            match ServerMsg::decode(frame.ty, &frame.payload) {
                Ok(ServerMsg::NickFree) => return Ok(NickStatus::Free),
                Ok(ServerMsg::NickRegistered) => return Ok(NickStatus::Registered),
                Ok(ServerMsg::NickInvalid(t)) => return Ok(NickStatus::Invalid(t)),
                // a server may send MOTD or notices first
                Ok(ServerMsg::Notice(_) | ServerMsg::Motd(_)) | Err(_) => {}
                Ok(_) => return Err(Error::Protocol("unexpected answer to the nick check")),
            }
        }
    };
    tokio::time::timeout(limit, ask)
        .await
        .map_err(|_| Error::Timeout("nick check"))?
}
