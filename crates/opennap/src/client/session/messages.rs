//! Messages from the server: frames, replies, notices and file offers.

use super::{
    Arc, AsyncRead, AsyncWrite, BrowseSummary, ChannelEvent, ChannelJoin, ClientMsg, Duration, End,
    Error, Instant, IpAddr, MAX_MOTD_LINES, NapEvent, NapFrame, NapText, NapWhoisReply, NickPath,
    PingMsg, Result, ServerMsg, Session, SocketAddr, Source, answer_upload_request, position,
    push_capped, push_list, run_download, start_push, take,
};

impl<S> Session<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // ---- server messages ----

    pub(super) async fn on_frame(&mut self, f: NapFrame) -> Result<(), End> {
        match ServerMsg::decode(f.ty, &f.payload) {
            Ok(m) => self.on_msg(m).await,
            Err(e) => {
                tracing::debug!("ignoring undecodable message: {e}");
                Ok(())
            }
        }
    }

    pub(super) fn emit(&self, e: NapEvent) {
        self.sh.emit(e);
    }

    pub(super) fn channel(&self, e: ChannelEvent) {
        self.sh.emit(NapEvent::Channel(e));
    }

    #[allow(clippy::too_many_lines)]
    pub(super) async fn on_msg(&mut self, msg: ServerMsg) -> Result<(), End> {
        match msg {
            ServerMsg::Error(t) => self.emit(NapEvent::ServerError(t)),
            ServerMsg::Motd(t) => {
                {
                    let mut info = self.sh.lock_info();
                    if let Some(v) = t.strip_prefix(b"VERSION ") {
                        info.version = Some(NapText::copy(v));
                    } else if let Some(n) = t.strip_prefix(b"SERVER ") {
                        info.name = Some(NapText::copy(n));
                    }
                    if info.motd.len() < MAX_MOTD_LINES {
                        info.motd.push(t.clone());
                    }
                }
                self.emit(NapEvent::Motd(t));
            }
            ServerMsg::Stats(s) => {
                self.sh.lock_info().stats = Some(s);
                if !self.ready {
                    self.ready = true;
                    self.emit(NapEvent::Ready(s));
                }
                self.emit(NapEvent::Stats(s));
            }
            ServerMsg::Notice(t) => {
                self.on_notice(&t);
                self.emit(NapEvent::Notice(t));
            }
            ServerMsg::SearchResult(h) => match self.searches.front() {
                Some(s) if s.started.is_some() => {
                    // a consumer that does not keep up loses the surplus results
                    let _ = s.tx.try_send(h);
                }
                _ => self.emit(NapEvent::Message(ServerMsg::SearchResult(h))),
            },
            ServerMsg::SearchEnd => {
                if self.searches.front().is_some_and(|s| s.started.is_some()) {
                    self.searches.pop_front();
                    self.start_next_search().await?;
                }
            }
            ServerMsg::DownloadAck(offer) => self.on_offer(offer).await?,
            ServerMsg::Push(offer) => start_push(&self.sh.data, offer),
            ServerMsg::DownloadError(np) => {
                if let Some(i) = self.find_download(&np.nick, &np.path) {
                    let d = self.downloads.remove(i);
                    self.fail_download(
                        d,
                        Error::Refused(NapText::from("the file is not available")),
                    );
                } else {
                    self.emit(NapEvent::Message(ServerMsg::DownloadError(np)));
                }
            }
            ServerMsg::UploadRequest { nick, path, .. } => {
                answer_upload_request(&self.sh, &NickPath { nick, path });
            }
            ServerMsg::LimitNotice {
                nick,
                path,
                size,
                limit,
            } => {
                if let Some(i) = self.find_download(&nick, &path) {
                    let d = self.downloads.remove(i);
                    self.fail_download(
                        d,
                        Error::Transfer(format!("queue limit of {limit} reached")),
                    );
                }
                let _ = size;
                self.emit(NapEvent::Transfer(
                    super::super::events::NapTransferEvent::QueueLimit { nick, path, limit },
                ));
            }
            ServerMsg::PrivateMsg { nick, text } => {
                self.emit(NapEvent::PrivateMessage { from: nick, text });
            }
            ServerMsg::UserOnline { nick, speed } => {
                self.emit(NapEvent::UserOnline { nick, speed });
            }
            ServerMsg::UserOffline(nick) => {
                if let Some(i) = position(&self.browses, &nick) {
                    self.browses[i].acc.online = false;
                }
                if let Some(f) = self.feeds.iter_mut().find(|f| f.nick.eq_nocase(&nick)) {
                    f.online = false;
                }
                self.emit(NapEvent::UserOffline(nick));
            }
            ServerMsg::BrowseEntry { nick, file } => {
                if let Some(f) = self.feeds.iter_mut().find(|f| f.nick.eq_nocase(&nick)) {
                    if f.files < self.sh.cfg.max_browse_entries {
                        f.files += 1;
                        let _ = f.tx.send(file);
                    }
                } else if let Some(i) = position(&self.browses, &nick) {
                    let w = &mut self.browses[i];
                    let cost = super::entry_cost(&file);
                    if w.acc.files.len() < self.sh.cfg.max_browse_entries
                        && w.bytes.saturating_add(cost) <= self.sh.cfg.max_browse_bytes
                    {
                        w.bytes += cost;
                        w.acc.files.push(file);
                    }
                } else {
                    self.emit(NapEvent::Message(ServerMsg::BrowseEntry { nick, file }));
                }
            }
            ServerMsg::BrowseEnd { nick, ip }
                if self.feeds.iter().any(|f| f.nick.eq_nocase(&nick)) =>
            {
                if let Some(i) = self.feeds.iter().position(|f| f.nick.eq_nocase(&nick)) {
                    let f = self.feeds.remove(i);
                    let _ = f.end.send(BrowseSummary {
                        nick: f.nick,
                        files: f.files,
                        ip,
                        online: f.online,
                    });
                }
            }
            ServerMsg::BrowseEnd { nick, ip } => match take(&mut self.browses, &nick) {
                Some(mut w) => {
                    w.acc.ip = ip;
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(NapEvent::Message(ServerMsg::BrowseEnd { nick, ip })),
            },
            ServerMsg::IgnoreEntry(n) => match position(&self.ignores, b"") {
                Some(i) => push_capped(&mut self.ignores[i].acc, n, self.sh.cfg.max_list_entries),
                None => self.emit(NapEvent::Message(ServerMsg::IgnoreEntry(n))),
            },
            ServerMsg::IgnoreListEnd(c) => match take(&mut self.ignores, b"") {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(NapEvent::Message(ServerMsg::IgnoreListEnd(c))),
            },
            ServerMsg::ResumeHit(h) => match position(&self.resumes, b"") {
                Some(i) => push_capped(&mut self.resumes[i].acc, h, self.sh.cfg.max_list_entries),
                None => self.emit(NapEvent::Message(ServerMsg::ResumeHit(h))),
            },
            ServerMsg::ResumeEnd => match take(&mut self.resumes, b"") {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(NapEvent::Message(ServerMsg::ResumeEnd)),
            },
            ServerMsg::SpeedReply { nick, speed } => match take(&mut self.speeds, &nick) {
                Some(w) => {
                    let _ = w.reply.send(Ok(speed));
                }
                None => self.emit(NapEvent::Message(ServerMsg::SpeedReply { nick, speed })),
            },
            ServerMsg::BanEntry(b) => match position(&self.bans, b"") {
                Some(i) => push_capped(&mut self.bans[i].acc, b, self.sh.cfg.max_list_entries),
                None => self.emit(NapEvent::Message(ServerMsg::BanEntry(b))),
            },
            ServerMsg::BanListEnd => match take(&mut self.bans, b"") {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(NapEvent::Message(ServerMsg::BanListEnd)),
            },
            ServerMsg::ChannelBanEntry(b) => match position(&self.chan_bans, b"") {
                Some(i) => push_capped(&mut self.chan_bans[i].acc, b, self.sh.cfg.max_list_entries),
                None => self.emit(NapEvent::Message(ServerMsg::ChannelBanEntry(b))),
            },
            ServerMsg::ChannelBanListEnd => match take(&mut self.chan_bans, b"") {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(NapEvent::Message(ServerMsg::ChannelBanListEnd)),
            },
            ServerMsg::PartEcho(c) => self.channel(ChannelEvent::Parted(c)),
            ServerMsg::ChannelJoinOk(c) => self.channel(ChannelEvent::Joined(c)),
            ServerMsg::ChannelUserJoined(m) => self.channel(ChannelEvent::UserJoined(m)),
            ServerMsg::ChannelUserLeft(m) => self.channel(ChannelEvent::UserLeft(m)),
            ServerMsg::ChannelMember(m) => {
                if let Some(i) = position(&self.joins, &m.channel) {
                    push_capped(
                        &mut self.joins[i].acc,
                        m.clone(),
                        self.sh.cfg.max_list_entries,
                    );
                }
                self.channel(ChannelEvent::Member(m));
            }
            ServerMsg::ChannelMembersEnd(c) => {
                if let Some(w) = take(&mut self.joins, &c) {
                    let _ = w.reply.send(Ok(ChannelJoin {
                        channel: c.clone(),
                        members: w.acc,
                    }));
                }
                self.channel(ChannelEvent::MembersEnd(c));
            }
            ServerMsg::ChannelTopic { channel, topic } => {
                self.channel(ChannelEvent::Topic { channel, topic });
            }
            ServerMsg::ChannelMessage {
                channel,
                nick,
                text,
            } => self.channel(ChannelEvent::Message {
                channel,
                nick,
                text,
            }),
            ServerMsg::ChannelEmote {
                channel,
                nick,
                text,
            } => self.channel(ChannelEvent::Emote {
                channel,
                nick,
                text,
            }),
            ServerMsg::ChannelListEntry(i) => match position(&self.chan_lists, b"") {
                Some(p) => {
                    push_capped(&mut self.chan_lists[p].acc, i, self.sh.cfg.max_list_entries);
                }
                None => self.emit(NapEvent::Message(ServerMsg::ChannelListEntry(i))),
            },
            ServerMsg::ChannelListEnd => match take(&mut self.chan_lists, b"") {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(NapEvent::Message(ServerMsg::ChannelListEnd)),
            },
            ServerMsg::ChannelListExtEntry(i) => match position(&self.chan_exts, b"") {
                Some(p) => push_capped(&mut self.chan_exts[p].acc, i, self.sh.cfg.max_list_entries),
                None => self.emit(NapEvent::Message(ServerMsg::ChannelListExtEntry(i))),
            },
            ServerMsg::ChannelListExtEnd => match take(&mut self.chan_exts, b"") {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(NapEvent::Message(ServerMsg::ChannelListExtEnd)),
            },
            ServerMsg::ChannelUserEntry(m) => match position(&self.chan_users, &m.channel) {
                Some(p) => {
                    push_capped(&mut self.chan_users[p].acc, m, self.sh.cfg.max_list_entries);
                }
                None => self.emit(NapEvent::Message(ServerMsg::ChannelUserEntry(m))),
            },
            ServerMsg::ChannelUsersEnd => match take(&mut self.chan_users, b"") {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.acc));
                }
                None => self.emit(NapEvent::Message(ServerMsg::ChannelUsersEnd)),
            },
            ServerMsg::Whois(w) => match take(&mut self.whois, &w.nick) {
                Some(p) => {
                    let _ = p.reply.send(Ok(NapWhoisReply::Online(Box::new(w))));
                }
                None => self.emit(NapEvent::Message(ServerMsg::Whois(w))),
            },
            ServerMsg::WhoisOffline {
                nick,
                level,
                last_seen,
            } => match take(&mut self.whois, &nick) {
                Some(p) => {
                    let _ = p.reply.send(Ok(NapWhoisReply::Offline {
                        nick,
                        level,
                        last_seen,
                    }));
                }
                None => self.emit(NapEvent::Message(ServerMsg::WhoisOffline {
                    nick,
                    level,
                    last_seen,
                })),
            },
            ServerMsg::DirectBrowse { browser, connect } => {
                if self.sh.cfg.serve_browse && (connect.is_some() || !self.sh.firewalled()) {
                    if connect.is_none() {
                        self.sh
                            .transfers
                            .grant_list(self.sh.cfg.reservation_timeout);
                    }
                    self.send(ClientMsg::DirectBrowseAccept(browser)).await?;
                    if let Some((ip, port)) = connect {
                        push_list(&self.sh.data, ip, port);
                    }
                }
            }
            ServerMsg::DirectBrowseAccepted { nick, ip, port } => {
                match take(&mut self.direct, &nick) {
                    Some(w) => {
                        let _ = w.reply.send(Ok((ip, port)));
                    }
                    None => self.emit(NapEvent::Message(ServerMsg::DirectBrowseAccepted {
                        nick,
                        ip,
                        port,
                    })),
                }
            }
            ServerMsg::DirectBrowseError { nick, text } => match take(&mut self.direct, &nick) {
                Some(w) => {
                    let _ = w.reply.send(Err(Error::Refused(text)));
                }
                None => self.emit(NapEvent::BrowseRefused { nick, text }),
            },
            ServerMsg::PingUser(p) => {
                self.send(ClientMsg::Pong(PingMsg {
                    nick: p.nick,
                    text: p.text,
                }))
                .await?;
            }
            ServerMsg::Pong(p) => match take(&mut self.pings, &p.nick) {
                Some(w) => {
                    let _ = w.reply.send(Ok(w.since.elapsed()));
                }
                None => self.emit(NapEvent::Message(ServerMsg::Pong(p))),
            },
            ServerMsg::PingServer(_)
            | ServerMsg::LoginAck { .. }
            | ServerMsg::NickFree
            | ServerMsg::NickRegistered
            | ServerMsg::VersionReply(_) => {}
            ServerMsg::Redirect { host, port } => self.emit(NapEvent::Redirect { host, port }),
            other => self.emit(NapEvent::Message(other)),
        }
        Ok(())
    }

    /// Text notices that answer a pending request with a failure.
    pub(super) fn on_notice(&mut self, t: &NapText) {
        let l = t.to_lowercase();
        let l = l.as_bytes();
        let find = |needle: &[u8]| l.windows(needle.len()).position(|w| w == needle);
        let has = |needle: &[u8]| find(needle).is_some();
        // the nick a refusal of a transfer names, when the text has one
        let named =
            if let Some(p) = find(b" is ignoring you").or_else(|| find(b" is not firewalled")) {
                Some(&t[..p])
            } else if l.starts_with(b"both you and ")
                && let Some(p) = find(b" are firewalled")
            {
                Some(&t[b"both you and ".len()..p])
            } else {
                None
            };
        if l.starts_with(b"channel join failed") {
            if let Some(w) = take(&mut self.joins, b"") {
                let _ = w.reply.send(Err(Error::Refused(t.clone())));
            }
        } else if named.is_some_and(|n| self.refuse_download(Some(n), t)) {
            // a download (203/500) the server will not carry out
        } else if has(b"permission denied: you are a leech") {
            self.refuse_download(None, t);
        } else if has(b"is not a known user") {
            if let Some(w) = take(&mut self.whois, b"") {
                let _ = w.reply.send(Err(Error::Refused(t.clone())));
                self.unknown_user_at = Some(Instant::now());
            }
        } else if has(b"not currently online") {
            if self
                .unknown_user_at
                .take()
                .is_some_and(|at| at.elapsed() < Duration::from_secs(2))
            {
                return;
            }
            // answers a whois, a direct browse or a download request: the oldest that waits
            let whois = self.whois.first().map(|w| w.since);
            let direct = self.direct.first().map(|w| w.since);
            if direct.is_some_and(|d| whois.is_none_or(|w| d < w)) {
                if let Some(w) = take(&mut self.direct, b"") {
                    let _ = w.reply.send(Err(Error::Refused(t.clone())));
                }
            } else if let Some(w) = take(&mut self.whois, b"") {
                let _ = w.reply.send(Err(Error::Refused(t.clone())));
            } else {
                self.refuse_download(None, t);
            }
        } else if (l.starts_with(b"ping failed") || has(b"is ignoring you"))
            && let Some(w) = take(&mut self.pings, b"")
        {
            let _ = w.reply.send(Err(Error::Refused(t.clone())));
        }
    }

    /// The server refused a download: end the oldest one that waits (for `nick`, when given)
    /// for the `204` or for the push, with the server's text. `true` when one was found.
    pub(super) fn refuse_download(&mut self, nick: Option<&[u8]>, t: &NapText) -> bool {
        let i = self
            .downloads
            .iter()
            .position(|d| nick.is_none_or(|n| d.req.nick.eq_nocase(n)));
        if let Some(i) = i {
            let d = self.downloads.remove(i);
            self.fail_download(d, Error::Refused(t.clone()));
            return true;
        }
        self.sh.transfers.refuse_push(nick, t)
    }

    pub(super) fn find_download(&self, nick: &NapText, path: &NapText) -> Option<usize> {
        self.downloads
            .iter()
            .position(|d| d.req.nick.eq_nocase(nick) && d.req.path == *path)
    }

    /// `204`: where to fetch the file.
    pub(super) async fn on_offer(&mut self, offer: crate::proto::FileOffer) -> Result<(), End> {
        let Some(i) = self.find_download(&offer.nick, &offer.path) else {
            self.emit(NapEvent::Message(ServerMsg::DownloadAck(offer)));
            return Ok(());
        };
        let d = self.downloads.remove(i);
        let source = if offer.port == 0 {
            if self.sh.firewalled() {
                self.fail_download(
                    d,
                    Error::Transfer("both you and the uploader are firewalled".into()),
                );
                return Ok(());
            }
            let wait = self.sh.transfers.expect_push(&d.req.nick, &d.req.path);
            self.send(ClientMsg::PushRequest(NickPath {
                nick: d.req.nick.clone(),
                path: d.req.path.clone(),
            }))
            .await?;
            Source::Push(wait)
        } else {
            Source::Direct(SocketAddr::new(IpAddr::V4(offer.ip), offer.port))
        };
        tokio::spawn(run_download(Arc::clone(&self.sh.data), d, source));
        Ok(())
    }
}
