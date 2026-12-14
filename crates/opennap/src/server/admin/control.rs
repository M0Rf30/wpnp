//! Server control: links, redirects and kills.

use super::{Actor, Args, Core, Level, LinkId, Out, UserId, frame, lossy, ty};

impl Core {
    // ---- server control ----

    /// `10100 <server>`: link to a configured peer.
    pub fn on_link_server(&mut self, id: UserId, p: &[u8]) {
        if self.level_of(id) < Level::Admin {
            self.send_notice(id, "permission denied");
            return;
        }
        let Some(name) = Args::new(p).word().map(lossy) else {
            self.send_notice(id, "usage: <server>");
            return;
        };
        let Some(peer) = self
            .cfg
            .peers
            .iter()
            .find(|x| x.name.eq_ignore_ascii_case(&name))
            .cloned()
        else {
            self.send_notice(id, format!("{name} is not a configured peer"));
            return;
        };
        if self
            .links
            .values()
            .any(|l| l.name.eq_ignore_ascii_case(&peer.name))
        {
            self.send_notice(id, format!("already linked to {name}"));
            return;
        }
        let _ = self
            .dial
            .try_send(crate::server::core::DialRequest { peer });
        self.send_notice(id, format!("linking to {name}"));
    }

    /// `10101 <server> ["<reason>"]`.
    pub fn on_unlink_server(&mut self, id: UserId, p: &[u8]) {
        if self.level_of(id) < Level::Admin {
            self.send_notice(id, "permission denied");
            return;
        }
        let Some(name) = Args::new(p).word().map(lossy) else {
            self.send_notice(id, "usage: <server>");
            return;
        };
        let found = self
            .links
            .iter()
            .find(|(_, l)| l.name.eq_ignore_ascii_case(&name))
            .map(|(i, _)| *i);
        match found {
            Some(l) => {
                let me = self.nick_of(id);
                self.drop_link(l, &format!("unlinked by {me}"));
                self.send_notice(id, format!("unlinked {name}"));
            }
            None => self.send_notice(id, format!("{name} is not linked")),
        }
    }

    /// `10110 <server>`: ask a server (maybe this one) to stop.
    pub fn on_kill_server(&mut self, a: &Actor, p: &[u8], src: Option<LinkId>) {
        if !self.require(a, Level::Elite) {
            return;
        }
        let Some(name) = Args::new(p).word().map(lossy) else {
            return;
        };
        if name.eq_ignore_ascii_case(&self.cfg.name) {
            self.stop_requested = true;
            return;
        }
        self.relay(ty::KILL_SERVER, &a.name, p, src);
    }

    /// `10111 <server>`: forget a stale server entry.
    pub fn on_remove_server(&mut self, id: UserId, p: &[u8]) {
        if self.level_of(id) < Level::Admin {
            self.send_notice(id, "permission denied");
            return;
        }
        let Some(name) = Args::new(p).word().map(lossy) else {
            return;
        };
        let key = name.to_ascii_lowercase();
        if self
            .links
            .values()
            .any(|l| l.name.eq_ignore_ascii_case(&name))
        {
            self.send_notice(id, format!("{name} is linked; unlink it instead"));
        } else if self.servers.remove(&key).is_some() {
            self.send_notice(id, format!("removed {name}"));
        } else {
            self.send_notice(id, format!("{name} is not known"));
        }
    }

    /// `10112`.
    pub fn on_list_links(&mut self, id: UserId) {
        if self.level_of(id) < Level::Admin {
            self.send_notice(id, "permission denied");
            return;
        }
        let mut rows: Vec<_> = self
            .servers
            .values()
            .map(|s| {
                let via = s
                    .via
                    .and_then(|l| self.links.get(&l))
                    .map_or_else(|| "-".to_owned(), |l| l.name.clone());
                (s.name.clone(), s.hops, s.port, via)
            })
            .collect();
        rows.sort();
        for (name, hops, port, via) in rows {
            let f = frame(
                ty::LIST_LINKS,
                Out::new()
                    .word(name.as_bytes())
                    .num(hops)
                    .num(port)
                    .word(via.as_bytes()),
            );
            self.send(id, f);
        }
        self.send_empty(id, ty::LIST_LINKS);
    }
}
