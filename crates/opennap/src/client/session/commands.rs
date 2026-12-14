//! Commands from the `NapClient` handle.

use super::{
    AsyncRead, AsyncWrite, Browse, BrowseFeed, ClientMsg, Cmd, End, Error, Instant, NapText,
    NickPath, PingMsg, Result, SearchSlot, Session, Wait,
};

impl<S> Session<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // ---- commands ----

    #[allow(clippy::too_many_lines)]
    pub(super) async fn on_cmd(&mut self, cmd: Cmd) -> Result<(), End> {
        match cmd {
            Cmd::Send(m) => self.send(m).await?,
            Cmd::Frame(f) => self.send_frame(f).await?,
            Cmd::Search { request, tx } => {
                self.searches.push_back(SearchSlot {
                    request,
                    tx,
                    started: None,
                });
                self.start_next_search().await?;
            }
            Cmd::Browse { nick, max, reply } => {
                let acc = Browse {
                    nick: nick.clone(),
                    files: Vec::new(),
                    ip: None,
                    online: true,
                };
                self.browses.push(Wait::new(nick.clone(), acc, reply));
                self.send(ClientMsg::Browse { nick, max }).await?;
            }
            Cmd::BrowseStream { nick, max, tx, end } => {
                self.feeds.push(BrowseFeed {
                    nick: nick.clone(),
                    tx,
                    end,
                    files: 0,
                    online: true,
                    since: Instant::now(),
                });
                self.send(ClientMsg::Browse { nick, max }).await?;
            }
            Cmd::DirectBrowse { nick, reply } => {
                self.direct.push(Wait::new(nick.clone(), (), reply));
                self.send(ClientMsg::DirectBrowse(nick)).await?;
            }
            Cmd::Whois { nick, reply } => {
                self.whois.push(Wait::new(nick.clone(), (), reply));
                self.send(ClientMsg::Whois(nick)).await?;
            }
            Cmd::Ping { nick, reply } => {
                self.pings.push(Wait::new(nick.clone(), (), reply));
                self.send(ClientMsg::PingUser(PingMsg {
                    nick,
                    text: NapText::default(),
                }))
                .await?;
            }
            Cmd::Join { channel, reply } => {
                self.joins
                    .push(Wait::new(channel.clone(), Vec::new(), reply));
                self.send(ClientMsg::Join(channel)).await?;
            }
            Cmd::ListChannels { reply } => {
                self.chan_lists
                    .push(Wait::new(NapText::default(), Vec::new(), reply));
                self.send(ClientMsg::ListChannels).await?;
            }
            Cmd::ListChannelsExt { reply } => {
                self.chan_exts
                    .push(Wait::new(NapText::default(), Vec::new(), reply));
                self.send(ClientMsg::ListChannelsExt).await?;
            }
            Cmd::ChannelUsers { channel, reply } => {
                self.chan_users
                    .push(Wait::new(channel.clone(), Vec::new(), reply));
                self.send(ClientMsg::ChannelUsers(channel)).await?;
            }
            Cmd::IgnoreList { reply } => {
                self.ignores
                    .push(Wait::new(NapText::default(), Vec::new(), reply));
                self.send(ClientMsg::IgnoreList).await?;
            }
            Cmd::ResumeSearch { md5, size, reply } => {
                self.resumes
                    .push(Wait::new(NapText::default(), Vec::new(), reply));
                self.send(ClientMsg::ResumeSearch { md5, size }).await?;
            }
            Cmd::UserSpeed { nick, reply } => {
                self.speeds.push(Wait::new(nick.clone(), (), reply));
                self.send(ClientMsg::SpeedRequest(nick)).await?;
            }
            Cmd::BanList { reply } => {
                self.bans
                    .push(Wait::new(NapText::default(), Vec::new(), reply));
                self.send(ClientMsg::BanList).await?;
            }
            Cmd::ChannelBanList { channel, reply } => {
                self.chan_bans
                    .push(Wait::new(NapText::default(), Vec::new(), reply));
                self.send(ClientMsg::ChannelBanList(channel)).await?;
            }
            Cmd::Download(d) => {
                if self
                    .downloads
                    .iter()
                    .any(|o| o.req.nick.eq_nocase(&d.req.nick) && o.req.path == d.req.path)
                {
                    let _ = d
                        .reply
                        .send(Err(Error::Invalid("that file is already requested")));
                    return Ok(());
                }
                if d.req.queue_probe {
                    self.send(ClientMsg::PrivateMsg {
                        nick: d.req.nick.clone(),
                        text: NapText::from("//WantQueue"),
                    })
                    .await?;
                }
                self.send(ClientMsg::DownloadRequest(NickPath {
                    nick: d.req.nick.clone(),
                    path: d.req.path.clone(),
                }))
                .await?;
                self.downloads.push(d);
            }
            Cmd::ResyncShares => self.resync_shares().await?,
        }
        Ok(())
    }
}
