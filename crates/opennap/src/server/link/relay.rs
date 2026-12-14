//! Relayed traffic and distributed search.

use super::{
    Actor, Args, Bytes, Core, HashSet, Instant, LinkId, LinkMsg, NapFrame, NapText, Out,
    PASS_THROUGH, PendingSearch, SearchOrigin, SearchRequest, after, frame, lossy, md5_or_zeros,
    parse_search_id, search_id, ty,
};

impl Core {
    // ---- relayed traffic ----

    /// `641 :<target> <browser>`: build the client's `641 <target> <ip> <port>` from our record.
    pub(super) fn on_relayed_browse_accept(&mut self, target: &str, rest: &[u8]) {
        let Some(browser) = Args::new(rest).word().and_then(|n| self.find(n)) else {
            return;
        };
        let Some(t) = self.find_str(target).and_then(|t| self.users.get(&t)) else {
            return;
        };
        let (nick, text) = (t.nick.clone(), format!("{} {}", t.ip_num(), t.port));
        self.deliver(browser, ty::DIRECT_BROWSE_ACCEPT, &nick, text.as_bytes());
    }

    /// A message of the `:<origin> …` form.
    pub(super) fn on_link_relay(&mut self, l: LinkId, f: NapFrame) {
        let Some(body) = f.payload.strip_prefix(b":") else {
            return;
        };
        let end = body.iter().position(|&b| b == b' ').unwrap_or(body.len());
        let origin = lossy(&body[..end]);
        let rest = if end < body.len() {
            body[end + 1..].to_vec()
        } else {
            Vec::new()
        };
        if f.ty == ty::DIRECT_BROWSE_ACCEPT {
            self.on_relayed_browse_accept(&origin, &rest);
            return;
        }
        if PASS_THROUGH.contains(&f.ty) {
            self.pass_through(l, f.ty, &origin, &rest);
            return;
        }
        // a server name wins over a user nick of the same spelling
        let server_known = self
            .servers
            .get(&origin.to_ascii_lowercase())
            .is_some_and(|s| s.via == Some(l));
        let actor = if let Some(id) = self.find_str(&origin).filter(|_| !server_known) {
            if self.users[&id].via != Some(l) {
                return; // a message coming back from the wrong side: a ghost
            }
            match self.actor(id) {
                Some(a) => a,
                None => return,
            }
        } else {
            let known = self
                .servers
                .get(&origin.to_ascii_lowercase())
                .is_some_and(|s| s.via == Some(l));
            if !known {
                return;
            }
            Actor::server(&origin)
        };
        // Messages routed to one user must not be sent back the way they came.
        if matches!(
            f.ty,
            ty::PRIVATE_MSG
                | ty::PING_USER
                | ty::PONG_USER
                | ty::DOWNLOAD_REQUEST
                | ty::PUSH_REQUEST
                | ty::BROWSE
                | ty::DIRECT_BROWSE
        ) && let Some(t) = Args::new(&rest).word().and_then(|n| self.find(n))
            && self.users[&t].via == Some(l)
        {
            return;
        }
        let inner = NapFrame {
            ty: f.ty,
            payload: Bytes::from(rest),
        };
        self.dispatch_actor(&actor, &inner, Some(l));
    }

    pub(super) fn pass_through(&mut self, l: LinkId, t: u16, origin: &str, rest: &[u8]) {
        let mut args = Args::new(rest);
        let Some(target) = args.word().map(<[u8]>::to_vec) else {
            return;
        };
        let body = args
            .remaining()
            .strip_prefix(b" ")
            .unwrap_or(args.remaining());
        let Some(id) = self.find(&target) else { return };
        let (local, via) = {
            let u = &self.users[&id];
            (u.is_local(), u.via)
        };
        if local {
            let f = if t == ty::NOTICE || t == ty::USER_ONLINE {
                NapFrame {
                    ty: t,
                    payload: Bytes::copy_from_slice(body),
                }
            } else {
                frame(t, Out::new().word(origin.as_bytes()).rest(body))
            };
            self.send(id, f);
        } else if let Some(v) = via.filter(|v| *v != l) {
            let f = NapFrame {
                ty: t,
                payload: Bytes::from([b":", origin.as_bytes(), b" ", rest].concat()),
            };
            self.link_send(v, f);
        }
    }

    // ---- distributed search ----

    /// Forward a search to the peers (all but `except`). `None` when there is nobody to ask.
    pub fn start_link_search(
        &mut self,
        origin: SearchOrigin,
        searcher: &str,
        req: &SearchRequest,
        remaining: usize,
        except: Option<LinkId>,
    ) -> Option<u32> {
        let targets: HashSet<LinkId> = self
            .links
            .keys()
            .copied()
            .filter(|l| Some(*l) != except)
            .collect();
        if targets.is_empty() {
            return None;
        }
        let id = self.next_search;
        self.next_search = self.next_search.wrapping_add(1).max(1);
        let mut req = req.clone();
        req.max_results = Some(u32::try_from(remaining).unwrap_or(u32::MAX));
        let f = LinkMsg::Search {
            origin: NapText::from(searcher),
            id: NapText::from(search_id(id)),
            request: req,
        }
        .encode();
        for l in &targets {
            self.link_send(*l, f.clone());
        }
        self.searches.insert(
            id,
            PendingSearch {
                origin,
                remaining,
                waiting: targets,
                deadline: after(Instant::now(), self.cfg.search_timeout),
            },
        );
        Some(id)
    }

    /// Close a pending search towards its origin.
    pub fn finish_search(&mut self, id: u32) {
        let Some(s) = self.searches.remove(&id) else {
            return;
        };
        match s.origin {
            SearchOrigin::Local(u) => self.send_empty(u, ty::SEARCH_END),
            SearchOrigin::Link { link, id } => {
                self.link_send(link, LinkMsg::SearchEnd(id).encode());
            }
        }
    }

    pub(super) fn on_link_search(&mut self, l: LinkId, f: &NapFrame) {
        let Ok(LinkMsg::Search {
            origin,
            id,
            request,
        }) = LinkMsg::decode(f.ty, &f.payload)
        else {
            return;
        };
        let searcher = self.find(&origin).filter(|i| self.users[i].via == Some(l));
        let port = searcher.map_or(0, |i| self.users[&i].port);
        let limit = self.result_limit(&request);
        let hits = self
            .local_search(&request, searcher, port, limit)
            .unwrap_or_default();
        let mut rows = Vec::new();
        for h in &hits {
            let Some(u) = self.users.get(&h.key.user) else {
                continue;
            };
            let Some(r) = u.files.get(h.key.id) else {
                continue;
            };
            rows.push(frame(
                ty::LINK_SEARCH_RESULT,
                Out::new()
                    .word(&id)
                    .word(u.nick.as_bytes())
                    .quoted(&r.path)
                    .word(&md5_or_zeros(&r.md5))
                    .num(r.size)
                    .num(r.bitrate)
                    .num(r.freq)
                    .num(r.duration),
            ));
        }
        let n = rows.len();
        for r in rows {
            self.link_send(l, r);
        }
        let remaining = limit.saturating_sub(n);
        if !request.local_only && remaining > 0 && self.links.len() > 1 {
            let started = self.start_link_search(
                SearchOrigin::Link {
                    link: l,
                    id: id.clone(),
                },
                &lossy(&origin),
                &request,
                remaining,
                Some(l),
            );
            if started.is_some() {
                return;
            }
        }
        self.link_send(l, LinkMsg::SearchEnd(id).encode());
    }

    pub(super) fn on_link_search_result(&mut self, l: LinkId, p: &[u8]) {
        let Some(sid) = Args::new(p).word().and_then(parse_search_id) else {
            return;
        };
        let Some(s) = self.searches.get_mut(&sid) else {
            return;
        };
        if !s.waiting.contains(&l) || s.remaining == 0 {
            return;
        }
        s.remaining -= 1;
        let (origin, remaining) = (s.origin.clone(), s.remaining);
        let mut a = Args::new(p);
        let _ = a.word();
        let Some(nick) = a.word().map(<[u8]>::to_vec) else {
            return;
        };
        let rest = a
            .remaining()
            .strip_prefix(b" ")
            .unwrap_or(a.remaining())
            .to_vec();
        match origin {
            SearchOrigin::Local(uid) => {
                let Some(owner) = self.find(&nick).and_then(|i| self.users.get(&i)) else {
                    return;
                };
                let (ip, speed, onick) = (owner.ip_num(), owner.speed, owner.nick.clone());
                // `<path> <md5> <size> <bitrate> <freq> <duration>` + nick ip speed
                let f = frame(
                    ty::SEARCH_RESULT,
                    Out::new()
                        .raw(&rest)
                        .word(onick.as_bytes())
                        .num(ip)
                        .num(speed),
                );
                self.send(uid, f);
            }
            SearchOrigin::Link { link, id } => {
                let f = frame(
                    ty::LINK_SEARCH_RESULT,
                    Out::new().word(&id).word(&nick).raw(&rest),
                );
                self.link_send(link, f);
            }
        }
        if remaining == 0 {
            self.finish_search(sid);
        }
    }
}
