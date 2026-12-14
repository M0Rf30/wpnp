//! Channel discovery relayed for secondaries (06-chat §10, §11).

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};

use tokio::time::Instant;
use wpnp_proto::Payload;
use wpnp_proto::chat::id::LIST_ENTRY;
use wpnp_proto::chat::{Announce, ListEntry};
use wpnp_proto::frame::Frame;
use wpnp_proto::udp::UdpMessage;

use super::{Core, SessionId};
use crate::events::NodeEvent;

/// Query tokens remembered (06-chat §11 step 1).
const TOKENS: usize = 8;
/// Announcements one channel query takes in, and from one address.
const MAX_ANSWERS: u32 = 2048;
const MAX_ANSWERS_PER_IP: u8 = 2;
/// Origins remembered for the announcement spacing.
const MAX_ANNOUNCED: usize = 4096;

/// A channel query this node flooded and the answers it has taken in.
pub(crate) struct ChannelQuery {
    token: u32,
    at: Instant,
    answers: u32,
    per_ip: HashMap<Ipv4Addr, u8>,
}

impl Core {
    fn send_list_entry(&mut self, id: SessionId, entry: &ListEntry) {
        if let Ok(payload) = entry.to_bytes() {
            self.send_frame(id, Frame::new(LIST_ENTRY, payload));
        }
    }

    /// `0x238D`: list the own channel at once and ask the mesh, at most once per query interval.
    pub(super) fn on_list_request(&mut self, id: SessionId, now: Instant) {
        let window = self.env.cfg.timers.channel_window;
        if let Some(s) = self.sessions.get_mut(&id) {
            s.channel_until = Some(now + window);
        }
        if let Some(entry) = self.channel.as_ref().and_then(|c| c.listing()) {
            self.send_list_entry(id, &entry);
        }
        let due = self
            .last_channel_query
            .is_none_or(|t| now.saturating_duration_since(t) >= self.env.cfg.timers.channel_query);
        if !due {
            return;
        }
        self.last_channel_query = Some(now);
        if let Some(f) = self.new_frame(&b"N"[..]) {
            if self.channel_tokens.len() >= TOKENS {
                self.channel_tokens.pop_front();
            }
            self.channel_tokens.push_back(ChannelQuery {
                token: f.header.sequence,
                at: now,
                answers: 0,
                per_ip: HashMap::new(),
            });
            self.flood(&f);
        }
    }

    /// UDP `'G'`: a hosting node answers one of our queries.
    pub(super) fn on_announce(&mut self, from: SocketAddrV4, a: &Announce, now: Instant) {
        let window = self.env.cfg.timers.channel_window;
        // The token proves only that the sender saw our query, so one query takes in a bounded
        // number of answers, and each address answers it a couple of times at most.
        let Some(q) = self
            .channel_tokens
            .iter_mut()
            .find(|q| q.token == a.token && now.saturating_duration_since(q.at) < window)
        else {
            return;
        };
        let asked = q.per_ip.entry(*from.ip()).or_insert(0);
        if q.answers >= MAX_ANSWERS || *asked >= MAX_ANSWERS_PER_IP {
            return;
        }
        q.answers += 1;
        *asked += 1;
        let entry = a.list_entry(*from.ip());
        let targets: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.channel_until.is_some_and(|u| now < u))
            .map(|(id, _)| *id)
            .collect();
        for id in targets {
            self.send_list_entry(id, &entry);
        }
        self.emit(NodeEvent::ChannelSeen {
            name: a.base.clone(),
            from: *from.ip(),
        });
    }

    /// A request for channel announcements (P-frame `'N'`): answer when this node
    /// hosts a visible channel.
    ///
    /// The origin of a P-frame can be forged, so nothing goes to an address that cannot be a
    /// node or to a blocklisted one, and each origin gets one announcement per
    /// [`Timers::announce_gap`](crate::config::Timers).
    pub(super) fn on_channel_query(&mut self, to: SocketAddrV4, token: u32, now: Instant) {
        let ip = *to.ip();
        if to.port() == 0 || !self.routable(ip) || self.blocked(ip) {
            return;
        }
        let gap = self.env.cfg.timers.announce_gap;
        if self
            .announced
            .get(&ip)
            .is_some_and(|t| now.saturating_duration_since(*t) < gap)
        {
            return;
        }
        let Some(a) = self.channel.as_ref().and_then(|c| c.announce(token)) else {
            return;
        };
        if self.announced.len() >= MAX_ANNOUNCED {
            self.announced
                .retain(|_, t| now.saturating_duration_since(*t) < gap);
        }
        if self.announced.len() < MAX_ANNOUNCED {
            self.announced.insert(ip, now);
        }
        self.send_udp(to, &UdpMessage::Announce(a));
    }
}
