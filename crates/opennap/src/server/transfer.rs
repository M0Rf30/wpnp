//! Download and upload relay (07 §9): `203`/`500` requests, `607`/`608` handshake, `204`/`501`
//! answers, refusals and the transfer counters.

use std::time::Duration;

use tokio::time::Instant;

use super::UserId;
use super::actor::Actor;
use super::core::{Core, both_firewalled, lossy};
use super::files::md5_or_zeros;
use crate::proto::{Args, Level, Out, ty};

/// Requests a downloader may have outstanding at once; the oldest makes room for a new one,
/// so one user can never crowd out the transfers of the others.
const MAX_PENDING_PER_DOWNLOADER: usize = 64;

impl Core {
    fn reply_raw(&mut self, a: &Actor, ty: u16, from: &str, rest: &[u8]) {
        if let Some(id) = a.id {
            self.deliver(id, ty, from, rest);
        }
    }

    /// `203` (download) and `500` (push request), local or relayed.
    pub fn on_download_request(&mut self, a: &Actor, ty: u16, p: &[u8]) {
        let mut args = Args::new(p);
        let (Some(nick), Some(path)) = (
            args.word().map(<[u8]>::to_vec),
            args.field().map(<[u8]>::to_vec),
        ) else {
            self.reply_notice(a, "parameters are unparsable");
            return;
        };
        let nick_s = lossy(&nick);
        let quoted = Out::new().quoted(&path).finish();
        if a.level == Level::Leech {
            self.reply_notice(a, "permission denied: you are a leech");
            return;
        }
        let Some(up) = self.find(&nick) else {
            self.reply_raw(a, ty::DOWNLOAD_ERROR, &nick_s, &quoted);
            return;
        };
        if !self.users[&up].is_local() {
            let firewalled = self.users[&up].port == 0;
            if ty == ty::DOWNLOAD_REQUEST && firewalled {
                // the uploader's server answers with an encapsulated 204 (port 0)
                self.route(a, ty::DOWNLOAD_REQUEST, up, p);
            } else {
                // a download of a reachable uploader, or a push request (500): both cross as a 607
                let speed = a.id.and_then(|i| self.users.get(&i)).map_or(0, |u| u.speed);
                let rest = Out::new().quoted(&path).num(speed).finish();
                self.deliver(up, ty::UPLOAD_REQUEST, &a.name, &rest);
            }
            return;
        }
        let u = &self.users[&up];
        let (unick, uport, uip, uspeed) = (u.nick.clone(), u.port, u.ip_num(), u.speed);
        if u.ignores(&a.name) {
            self.reply_notice(a, &format!("{unick} is ignoring you"));
            return;
        }
        let Some(rec) = u.files.find(&path) else {
            self.reply_raw(a, ty::DOWNLOAD_ERROR, &unick, &quoted);
            return;
        };
        let md5 = md5_or_zeros(&rec.md5);
        let Some(dl) = a.id else { return };
        let dl_port = self.users.get(&dl).map_or(0, |u| u.port);
        if ty == ty::PUSH_REQUEST {
            if uport != 0 {
                self.reply_notice(a, &format!("{unick} is not firewalled"));
                return;
            }
            if dl_port == 0 {
                self.reply_notice(a, &both_firewalled(&unick));
                return;
            }
        } else if uport == 0 {
            // A firewalled uploader: port 0 tells the downloader to ask for a push. When the
            // downloader is firewalled too the reference answers the same way and the client
            // fails at once on seeing that neither end can listen (07 §9.3).
            let rest = Out::new()
                .num(uip)
                .num(0)
                .quoted(&path)
                .word(&md5)
                .num(uspeed)
                .finish();
            self.reply_raw(a, ty::DOWNLOAD_ACK, &unick, &rest);
            return;
        }
        if let Some(dl) = a.id {
            self.note_pending(up, dl);
        }
        self.deliver(up, ty::UPLOAD_REQUEST, &a.name, &quoted);
    }

    /// Remember that `up` was asked by `dl`; only then may `up` answer with 608/609/619.
    fn note_pending(&mut self, up: UserId, dl: UserId) {
        let now = Instant::now();
        let q = self.pending_xfers.entry(dl).or_default();
        q.retain(|(u, _)| *u != up);
        if q.len() >= MAX_PENDING_PER_DOWNLOADER {
            q.pop_front();
        }
        q.push_back((up, now));
    }

    /// Drop requests nobody answered in time.
    pub fn expire_pending(&mut self, now: Instant) {
        let keep = Duration::from_secs(300);
        self.pending_xfers.retain(|_, q| {
            q.retain(|(_, t)| now.duration_since(*t) < keep);
            !q.is_empty()
        });
    }

    /// Consume the pending request of `dl` to `up`.
    fn take_pending(&mut self, up: UserId, dl: UserId) -> bool {
        let Some(q) = self.pending_xfers.get_mut(&dl) else {
            return false;
        };
        let Some(i) = q.iter().position(|(u, _)| *u == up) else {
            return false;
        };
        q.remove(i);
        if q.is_empty() {
            self.pending_xfers.remove(&dl);
        }
        true
    }

    /// `608`: the uploader agrees; the downloader (or, for a push, the uploader) learns where
    /// to connect.
    pub fn on_upload_accept(&mut self, a: &Actor, p: &[u8]) {
        let Some(up) = a.id.filter(|_| a.local) else {
            return;
        };
        let mut args = Args::new(p);
        let (Some(nick), Some(path)) = (
            args.word().map(<[u8]>::to_vec),
            args.field().map(<[u8]>::to_vec),
        ) else {
            self.send_notice(up, "parameters are unparsable");
            return;
        };
        let u = &self.users[&up];
        let Some(rec) = u.files.find(&path) else {
            self.send_notice(up, "Not sharing that file");
            return;
        };
        let (md5, uport, uip, uspeed) = (md5_or_zeros(&rec.md5), u.port, u.ip_num(), u.speed);
        let Some(dl) = self.find(&nick) else { return };
        if !self.take_pending(up, dl) {
            return; // nobody asked: never reveal an address on request
        }
        let (dnick, dport, dip, dspeed) = {
            let d = &self.users[&dl];
            (d.nick.clone(), d.port, d.ip_num(), d.speed)
        };
        if uport != 0 {
            let rest = Out::new()
                .num(uip)
                .num(uport)
                .quoted(&path)
                .word(&md5)
                .num(uspeed)
                .finish();
            self.deliver(dl, ty::DOWNLOAD_ACK, &a.name, &rest);
        } else if dport == 0 {
            self.send_notice(up, both_firewalled(&dnick));
        } else {
            let rest = Out::new()
                .num(dip)
                .num(dport)
                .quoted(&path)
                .word(&md5)
                .num(dspeed)
                .finish();
            self.deliver(up, ty::PUSH, &dnick, &rest);
        }
    }

    /// `609`: the uploader could not honour the request.
    pub fn on_accept_failed(&mut self, a: &Actor, p: &[u8]) {
        let mut args = Args::new(p);
        let (Some(nick), Some(path)) = (args.word(), args.field().map(<[u8]>::to_vec)) else {
            return;
        };
        let Some(up) = a.id.filter(|_| a.local) else {
            return;
        };
        if let Some(dl) = self.find(nick).filter(|dl| self.take_pending(up, *dl)) {
            let quoted = Out::new().quoted(&path).finish();
            self.deliver(dl, ty::ACCEPT_FAILED, &a.name, &quoted);
        }
    }

    /// `619`: the uploader's per-user limit is reached; the downloader gets `620`.
    pub fn on_limit_reached(&mut self, a: &Actor, p: &[u8]) {
        let mut args = Args::new(p);
        let (Some(nick), Some(path), Some(limit)) = (
            args.word().map(<[u8]>::to_vec),
            args.field().map(<[u8]>::to_vec),
            args.number(),
        ) else {
            return;
        };
        let Some(dl) = self.find(&nick) else { return };
        if a.id.is_none_or(|up| !self.take_pending(up, dl)) {
            return;
        }
        let size =
            a.id.and_then(|i| self.users.get(&i))
                .and_then(|u| u.files.find(&path))
                .map_or(0, |r| r.size);
        let rest = Out::new().quoted(&path).num(size).num(limit).finish();
        self.deliver(dl, ty::LIMIT_NOTICE, &a.name, &rest);
    }

    /// `626`: the downloader could not reach the uploader's data port.
    pub fn on_cant_connect(&mut self, a: &Actor, p: &[u8]) {
        let Some(nick) = Args::new(p).word().map(<[u8]>::to_vec) else {
            return;
        };
        if let Some(t) = self.find(&nick) {
            self.deliver(t, ty::CANT_CONNECT, &a.name, b"");
        }
    }

    /// `218`..`221`.
    pub fn on_counter(&mut self, id: UserId, ty: u16) {
        let Some(u) = self.users.get_mut(&id) else {
            return;
        };
        match ty {
            ty::DOWNLOAD_BEGIN => {
                if u.downloads < 64 {
                    u.downloads += 1;
                    u.total_down += 1;
                }
            }
            ty::DOWNLOAD_END => u.downloads = u.downloads.saturating_sub(1),
            ty::UPLOAD_BEGIN => {
                if u.uploads < 64 {
                    u.uploads += 1;
                    u.total_up += 1;
                }
            }
            _ => u.uploads = u.uploads.saturating_sub(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::{broadcast, mpsc};

    use super::*;
    use crate::server::config::ServerConfig;
    use crate::server::core::ServerMetrics;
    use crate::server::store::MemoryStore;

    fn core() -> Core {
        let (events, _) = broadcast::channel(4);
        let (dial, _) = mpsc::channel(1);
        Core::new(
            ServerConfig::default(),
            Box::new(MemoryStore::new(0)),
            events,
            Arc::new(ServerMetrics::default()),
            dial,
        )
    }

    #[test]
    fn one_downloader_cannot_crowd_out_the_requests_of_another() {
        let mut c = core();
        let victim = UserId(1);
        let flooder = UserId(2);
        c.note_pending(UserId(1000), victim);
        for up in 0..(MAX_PENDING_PER_DOWNLOADER as u64 * 3) {
            c.note_pending(UserId(2000 + up), flooder);
        }
        assert!(
            c.take_pending(UserId(1000), victim),
            "the other downloader's request is still there"
        );
        // the flooder keeps its newest requests and loses the oldest
        assert!(!c.take_pending(UserId(2000), flooder));
        let newest = MAX_PENDING_PER_DOWNLOADER as u64 * 3 - 1;
        assert!(c.take_pending(UserId(2000 + newest), flooder));
        // an answer is accepted once
        assert!(!c.take_pending(UserId(2000 + newest), flooder));
    }

    #[test]
    fn requests_nobody_answered_expire() {
        let mut c = core();
        c.note_pending(UserId(9), UserId(1));
        c.expire_pending(Instant::now() + Duration::from_secs(299));
        assert!(c.take_pending(UserId(9), UserId(1)));
        c.note_pending(UserId(9), UserId(1));
        c.expire_pending(Instant::now() + Duration::from_secs(301));
        assert!(c.pending_xfers.is_empty(), "expired entries do not linger");
    }
}
