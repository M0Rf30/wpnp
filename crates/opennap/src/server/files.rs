//! Sharing, searching and browsing (07 §3, §4, §5, §10.2).

use std::sync::atomic::Ordering;

use tokio::time::Instant;

use super::UserId;
use super::actor::Actor;
use super::core::{Core, both_firewalled, clip_bytes, frame, lossy};
use super::index::{AddError, AddLimits, FileKey, FileRec, ShareKind, media_matches};
use super::link::SearchOrigin;
use crate::proto::{
    Args, ClientMsg, Level, MediaType, NapFrame, NapText, Out, SearchRequest, quantize_bitrate,
    quantize_freq, ty,
};

/// A search hit ready to render.
pub(crate) struct Hit {
    pub key: FileKey,
}

/// A refused share with what the refusal text needs.
struct ShareFail {
    e: AddError,
    path: NapText,
    size: u64,
}

fn lower_hash(h: &[u8]) -> NapText {
    NapText::copy(clip_bytes(&h.to_ascii_lowercase(), super::index::MAX_HASH))
}

impl Core {
    fn add_limits(&self) -> AddLimits {
        AddLimits {
            max_files: self.cfg.max_shared,
            max_user_bytes: self.cfg.max_index_bytes,
            min_size: self.cfg.min_share_size,
        }
    }

    fn try_add(&mut self, id: UserId, rec: FileRec) -> Result<(), ShareFail> {
        let lim = self.add_limits();
        let (path, size) = (rec.path.clone(), rec.size);
        let Some(u) = self.users.get_mut(&id) else {
            return Ok(());
        };
        self.index
            .add(id, &mut u.files, rec, lim)
            .map_err(|e| ShareFail { e, path, size })
    }

    fn share_error(&mut self, id: UserId, fail: ShareFail) {
        let text = match fail.e {
            AddError::Blocked => return,
            AddError::Duplicate => "duplicate file".to_owned(),
            AddError::PathTooLong => "filename too long".to_owned(),
            AddError::Unparsable => format!(
                "Sorry, unable to parse '{}'",
                lossy(clip_bytes(&fail.path, 255))
            ),
            AddError::TooSmall => format!(
                "Size {} too small ({} min)",
                fail.size, self.cfg.min_share_size
            ),
            AddError::TooManyFiles | AddError::IndexFull => {
                // Said once; further overflow is ignored silently (07 §3).
                let warned = self
                    .users
                    .get_mut(&id)
                    .and_then(|u| u.conn.as_mut())
                    .is_none_or(|c| std::mem::replace(&mut c.share_warned, true));
                if warned {
                    return;
                }
                format!("You may only share {} files", self.cfg.max_shared)
            }
        };
        self.send_notice(id, text);
    }

    fn mark_shares_dirty(&mut self, id: UserId) {
        self.dirty_shares.insert(id);
    }

    /// Flood `10012` for users whose share totals changed.
    pub fn flush_share_totals(&mut self) {
        if self.dirty_shares.is_empty() {
            return;
        }
        let ids: Vec<UserId> = self.dirty_shares.drain().collect();
        if self.links.is_empty() {
            return;
        }
        for id in ids {
            let Some(u) = self.users.get(&id) else {
                continue;
            };
            if !u.is_local() {
                continue;
            }
            let f = frame(
                ty::LINK_USER_SHARES,
                Out::new()
                    .word(u.nick.as_bytes())
                    .num(u.shared_count())
                    .num(u.shared_kb()),
            );
            self.link_flood(&f, None);
        }
    }

    /// `100`, `870`, `10300`.
    pub fn on_share(&mut self, id: UserId, f: &NapFrame) {
        if self.level_of(id) == Level::Leech {
            self.send_notice(id, "permission denied: you are a leech");
            return;
        }
        let Ok(msg) = ClientMsg::decode(f.ty, &f.payload) else {
            self.send_notice(id, "parameters are unparsable");
            return;
        };
        match msg {
            ClientMsg::ShareAdd(s) => {
                let rec = FileRec {
                    path: s.path,
                    md5: lower_hash(&s.md5),
                    size: s.size,
                    bitrate: quantize_bitrate(s.audio.bitrate),
                    freq: quantize_freq(s.audio.freq),
                    duration: s.audio.duration,
                    kind: ShareKind::Mp3,
                };
                if let Err(e) = self.try_add(id, rec) {
                    self.share_error(id, e);
                }
            }
            ClientMsg::ShareAddDir(d) => {
                for file in d.files {
                    if file.size < 1 {
                        self.send_notice(id, "invalid size");
                        continue;
                    }
                    let mut path = d.dir.to_vec();
                    path.push(b'\\');
                    path.extend_from_slice(&file.name);
                    let rec = FileRec {
                        path: NapText::from(path),
                        md5: lower_hash(&file.md5),
                        size: file.size,
                        bitrate: quantize_bitrate(file.audio.bitrate),
                        freq: quantize_freq(file.audio.freq),
                        duration: file.audio.duration,
                        kind: ShareKind::Mp3,
                    };
                    if let Err(e) = self.try_add(id, rec) {
                        self.share_error(id, e);
                    }
                }
            }
            ClientMsg::ShareAddTyped(t) => {
                if matches!(t.media, MediaType::Mp3 | MediaType::Any) {
                    self.send_notice(id, format!("{} is not a valid type", t.media.keyword()));
                    return;
                }
                let rec = FileRec {
                    path: t.path,
                    md5: lower_hash(&t.md5),
                    size: t.size,
                    bitrate: 0,
                    freq: 0,
                    duration: 0,
                    kind: ShareKind::Typed(t.media),
                };
                if let Err(e) = self.try_add(id, rec) {
                    self.share_error(id, e);
                }
            }
            _ => return,
        }
        self.mark_shares_dirty(id);
    }

    /// `102`.
    pub fn on_unshare(&mut self, id: UserId, p: &[u8]) {
        let path = Args::new(p).field_or_rest().to_vec();
        let Some(u) = self.users.get_mut(&id) else {
            return;
        };
        if self.index.remove(id, &mut u.files, &path) {
            self.mark_shares_dirty(id);
        }
    }

    /// `110`.
    pub fn on_unshare_all(&mut self, id: UserId) {
        let Some(u) = self.users.get_mut(&id) else {
            return;
        };
        let n = self.index.clear_user(id, &mut u.files);
        if let Some(c) = u.conn.as_mut() {
            c.share_warned = false;
        }
        self.send(id, frame(ty::UNSHARE_ALL, Out::new().num(n)));
        self.mark_shares_dirty(id);
    }

    // ---- search ----

    /// Does the file at `key` satisfy the owner-dependent filters of `req`?
    fn hit_ok(
        &self,
        req: &SearchRequest,
        key: FileKey,
        searcher: Option<UserId>,
        searcher_port: u16,
    ) -> bool {
        if Some(key.user) == searcher {
            return false;
        }
        let Some(u) = self.users.get(&key.user) else {
            return false;
        };
        if !u.is_local() || u.level == Level::Leech {
            return false;
        }
        if u.port == 0 && searcher_port == 0 {
            return false;
        }
        let Some(rec) = u.files.get(key.id) else {
            return false;
        };
        if !media_matches(req, rec.kind) {
            return false;
        }
        if let Some((c, n)) = req.linespeed
            && !c.holds(u64::from(u.speed), n)
        {
            return false;
        }
        let num =
            |c: Option<(crate::proto::Cmp, u64)>, v: u64| c.is_none_or(|(c, n)| c.holds(v, n));
        num(req.bitrate, u64::from(rec.bitrate))
            && num(req.freq, u64::from(rec.freq))
            && num(req.size, rec.size)
            && num(req.duration, u64::from(rec.duration))
    }

    /// Search the local index. `None` when the request has no usable words.
    pub fn local_search(
        &self,
        req: &SearchRequest,
        searcher: Option<UserId>,
        searcher_port: u16,
        limit: usize,
    ) -> Option<Vec<Hit>> {
        let q = self.index.compile(req)?;
        let mut hits = Vec::new();
        self.index.walk(&q, limit, |key| {
            if self.hit_ok(req, key, searcher, searcher_port) {
                hits.push(Hit { key });
                true
            } else {
                false
            }
        });
        Some(hits)
    }

    pub fn result_limit(&self, req: &SearchRequest) -> usize {
        match req.max_results {
            Some(n) if n > 0 => (n as usize).min(self.cfg.max_results),
            _ => self.cfg.max_results,
        }
    }

    /// `201` for a local hit.
    fn hit_frame(&self, hit: &Hit) -> Option<NapFrame> {
        let u = self.users.get(&hit.key.user)?;
        let r = u.files.get(hit.key.id)?;
        Some(frame(
            ty::SEARCH_RESULT,
            Out::new()
                .quoted(&r.path)
                .word(&md5_or_zeros(&r.md5))
                .num(r.size)
                .num(r.bitrate)
                .num(r.freq)
                .num(r.duration)
                .word(u.nick.as_bytes())
                .num(u.ip_num())
                .num(u.speed),
        ))
    }

    /// `200`.
    pub fn on_search(&mut self, id: UserId, f: &NapFrame) {
        let Some(u) = self.users.get(&id) else { return };
        let (level, port) = (u.level, u.port);
        let end = |this: &mut Self| this.send_empty(id, ty::SEARCH_END);
        if level == Level::Leech {
            end(self);
            return;
        }
        let Ok(req) = SearchRequest::parse(f.ty, &f.payload) else {
            self.send_notice(id, "invalid search request");
            end(self);
            return;
        };
        // Flood detector and pending limit.
        let now = Instant::now();
        let (grace_n, grace_s, per_min) = (
            self.cfg.search_grace_count,
            self.cfg.search_grace_secs,
            self.cfg.searches_per_minute,
        );
        let pending = self
            .searches
            .values()
            .filter(|s| matches!(s.origin, SearchOrigin::Local(i) if i == id))
            .count();
        if let Some(u) = self.users.get_mut(&id) {
            let online = now.duration_since(u.online_since).as_secs();
            if let Some(c) = u.conn.as_mut() {
                c.search_total += 1;
                // Only the newest `per_min` timestamps matter: `per_min` searches within the
                // last minute trip the limit, so nothing older (and nothing from a refused
                // search) is kept.
                if per_min != 0 {
                    while c
                        .searches
                        .front()
                        .is_some_and(|t| now.duration_since(*t).as_secs() >= 60)
                    {
                        c.searches.pop_front();
                    }
                    if (c.search_total > grace_n || online >= grace_s)
                        && c.searches.len() >= per_min
                    {
                        self.send_notice(
                            id,
                            "search failed: Your client is thrashing on the network, slow down",
                        );
                        end(self);
                        return;
                    }
                    c.searches.push_back(now);
                    while c.searches.len() > per_min {
                        c.searches.pop_front();
                    }
                }
            }
        }
        if pending >= self.cfg.max_searches {
            self.send_notice(id, "search failed: too many pending searches");
            end(self);
            return;
        }
        let limit = self.result_limit(&req);
        let Some(hits) = self.local_search(&req, Some(id), port, limit) else {
            self.send_notice(id, "search failed: request contained no valid words");
            end(self);
            return;
        };
        self.metrics.searches.fetch_add(1, Ordering::Relaxed);
        let frames: Vec<NapFrame> = hits.iter().filter_map(|h| self.hit_frame(h)).collect();
        let n = frames.len();
        for fr in frames {
            self.send(id, fr);
        }
        let remaining = limit.saturating_sub(n);
        if !req.local_only && remaining > 0 && !self.links.is_empty() {
            let me = self.nick_of(id);
            let sid = self.start_link_search(SearchOrigin::Local(id), &me, &req, remaining, None);
            if sid.is_some() {
                return; // 202 follows when the peers have answered or time ran out
            }
        }
        end(self);
    }

    /// `215`: resume search by hash and size.
    pub fn on_resume_search(&mut self, id: UserId, p: &[u8]) {
        let mut a = Args::new(p);
        let (Some(md5), Some(size)) = (a.word().map(<[u8]>::to_vec), a.number()) else {
            self.send_notice(id, "parameters are unparsable");
            return;
        };
        let Some(u) = self.users.get(&id) else { return };
        let (me_port, level) = (u.port, u.level);
        let mut out = Vec::new();
        if level != Level::Leech {
            for key in self.index.by_hash(&md5, size) {
                if out.len() >= self.cfg.max_results {
                    break;
                }
                if key.user == id {
                    continue;
                }
                let Some(o) = self.users.get(&key.user) else {
                    continue;
                };
                if !o.is_local() || (o.port == 0 && me_port == 0) {
                    continue;
                }
                let Some(r) = o.files.get(key.id) else {
                    continue;
                };
                out.push(frame(
                    ty::RESUME_RESULT,
                    Out::new()
                        .word(o.nick.as_bytes())
                        .num(o.ip_num())
                        .num(o.port)
                        .quoted(&r.path)
                        .word(&md5_or_zeros(&r.md5))
                        .num(r.size)
                        .num(o.speed),
                ));
            }
        }
        for f in out {
            self.send(id, f);
        }
        self.send_empty(id, ty::RESUME_END);
    }

    // ---- browse ----

    fn reply_to(&mut self, a: &Actor, ty: u16, from: &str, rest: &[u8]) {
        if let Some(id) = a.id {
            self.deliver(id, ty, from, rest);
        }
    }

    /// `211` from a local user or relayed from a link.
    pub fn on_browse(&mut self, a: &Actor, p: &[u8]) {
        let mut args = Args::new(p);
        let Some(nick) = args.word().map(<[u8]>::to_vec) else {
            return;
        };
        let max = args.number().map(|n| n as usize);
        let nick_s = lossy(&nick);
        if a.level == Level::Leech {
            self.reply_to(a, ty::BROWSE_END, &nick_s, b"0");
            return;
        }
        let Some(target) = self.find(&nick) else {
            if a.local
                && let Some(id) = a.id
            {
                self.send(id, frame(ty::USER_OFFLINE, Out::new().word(&nick)));
            }
            self.reply_to(a, ty::BROWSE_END, &nick_s, b"");
            return;
        };
        if !self.users[&target].is_local() {
            let fwd = Out::new().word(&nick).num(max.unwrap_or(500)).finish();
            self.route(a, ty::BROWSE, target, &fwd);
            return;
        }
        let tnick = self.nick_of(target);
        if self.users[&target].ignores(&a.name) {
            self.reply_notice(a, &format!("{tnick} is ignoring you"));
            self.reply_to(a, ty::BROWSE_END, &tnick, b"");
            return;
        }
        let cap = if a.level >= Level::Moderator {
            usize::MAX
        } else {
            self.cfg.max_browse_result
        };
        let cap = max.filter(|m| *m > 0).map_or(cap, |m| m.min(cap));
        let rows: Vec<Vec<u8>> = self.users[&target]
            .files
            .iter()
            .take(cap)
            .map(|(_, r)| {
                Out::new()
                    .quoted(&r.path)
                    .word(&md5_or_zeros(&r.md5))
                    .num(r.size)
                    .num(r.bitrate)
                    .num(r.freq)
                    .num(r.duration)
                    .finish()
                    .to_vec()
            })
            .collect();
        let shares = self.users[&target].files.count() > 0;
        let ip = self.users[&target].ip_num();
        for r in rows {
            self.reply_to(a, ty::BROWSE_ENTRY, &tnick, &r);
        }
        let tail = if shares {
            ip.to_string()
        } else {
            "0".to_owned()
        };
        self.reply_to(a, ty::BROWSE_END, &tnick, tail.as_bytes());
    }

    fn browse_error(&mut self, a: &Actor, nick: &str, text: &str) {
        let rest = Out::new().quoted(text.as_bytes()).finish();
        self.reply_to(a, ty::DIRECT_BROWSE_ERROR, nick, &rest);
    }

    /// `640`: ask a user to be browsed directly.
    pub fn on_direct_browse(&mut self, a: &Actor, p: &[u8]) {
        let Some(nick) = Args::new(p).word().map(<[u8]>::to_vec) else {
            return;
        };
        let nick_s = lossy(&nick);
        let Some(me) = a.id else { return };
        if a.level == Level::Leech {
            self.browse_error(a, &nick_s, "permission denied: you are a leech");
            return;
        }
        let Some(target) = self.find(&nick) else {
            self.reply_notice(a, "User is not currently online.");
            return;
        };
        let (tnick, tport, tshared, ignored) = {
            let t = &self.users[&target];
            (t.nick.clone(), t.port, t.shared_count(), t.ignores(&a.name))
        };
        let (mport, mip) = self.users.get(&me).map_or((0, 0), |u| (u.port, u.ip_num()));
        if ignored {
            self.browse_error(a, &tnick, &format!("{tnick} is not online"));
            return;
        }
        if mport == 0 && tport == 0 {
            self.browse_error(a, &tnick, &both_firewalled(&tnick));
            return;
        }
        if tshared == 0 {
            self.browse_error(a, &tnick, &format!("{tnick} is not sharing any files"));
            return;
        }
        if !self.users[&target].is_local() {
            self.route(a, ty::DIRECT_BROWSE, target, p);
            return;
        }
        let rest = if tport == 0 {
            format!("{mip} {mport}")
        } else {
            String::new()
        };
        self.deliver(target, ty::DIRECT_BROWSE, &a.name, rest.as_bytes());
    }

    /// `641`: the target accepts; the browser learns where to connect.
    pub fn on_direct_browse_accept(&mut self, a: &Actor, p: &[u8]) {
        let Some(nick) = Args::new(p).word().map(<[u8]>::to_vec) else {
            return;
        };
        let Some(browser) = self.find(&nick) else {
            return;
        };
        let Some(me) = a.id else { return };
        let (ip, port) = self.users.get(&me).map_or((0, 0), |u| (u.ip_num(), u.port));
        let rest = format!("{ip} {port}");
        self.deliver(browser, ty::DIRECT_BROWSE_ACCEPT, &a.name, rest.as_bytes());
    }
}

pub(crate) fn md5_or_zeros(m: &[u8]) -> Vec<u8> {
    if m.is_empty() {
        vec![b'0'; 32]
    } else {
        m.to_vec()
    }
}
