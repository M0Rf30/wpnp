//! Transfer notices between nodes: the `M` exchange (05-transfer §3, 04-primary §11.4).

use std::net::{Ipv4Addr, SocketAddrV4};

use tokio::time::Instant;
use tracing::debug;
use wpnp_crypto::udp_token_valid;
use wpnp_proto::transfer::relay::{
    Body, FailureBody, FileRequestBody, MAX_CHALLENGES, MAX_OUTSTANDING, MAX_RETRANSMITS, Packet,
    PushRequestBody, QueuePositionBody, ReadyBody,
};
use wpnp_proto::transfer::signal::REQUEST_TIMED_OUT;
use wpnp_proto::transfer::{ClientMessage, PrimaryMessage, TransferFailure, UploadCancelled};
use wpnp_proto::types::{PeerId, RawString, UserName};
use wpnp_proto::udp::{Token, UdpMessage};

use super::sessions::UserRef;
use super::{Core, SessionId};
use crate::events::Metrics;

/// What the initiator's secondary is told when its request is never answered.
pub(crate) enum Fail {
    /// `0x1FA4` "Request timed out." (subtypes 1 and 2).
    TimedOut {
        session: SessionId,
        node: PeerId,
        user: UserName,
        path: RawString,
    },
    /// `0x1FAE` (subtype 4).
    Cancelled {
        session: SessionId,
        node: PeerId,
        user: UserName,
        path: RawString,
    },
}

/// Initiator record of an `M` exchange.
pub(crate) struct MOut {
    target: SocketAddrV4,
    tok_a: Token,
    tok_b: Option<Token>,
    body: Body,
    last: Packet,
    last_sent: Instant,
    resends: u32,
    fail: Option<Fail>,
}

/// Responder record of an `M` exchange.
pub(crate) struct MIn {
    tok_b: Token,
    touched: Instant,
    done: bool,
}

impl Core {
    /// A transfer message of a local secondary (§2).
    pub(super) fn on_transfer_request(&mut self, id: SessionId, msg: ClientMessage, now: Instant) {
        let Some(l) = self.session_user(id) else {
            return;
        };
        let name = l.name.clone();
        let line_type = l.line_type;
        let port = l.tcp_port;
        let ip = self
            .sessions
            .get(&id)
            .map_or(Ipv4Addr::UNSPECIFIED, |s| *s.addr.ip());
        let (node, body, fail) = match msg {
            ClientMessage::RequestFile(r) => {
                let body = Body::FileRequest(FileRequestBody::from_request(&r, name, line_type));
                let fail = Fail::TimedOut {
                    session: id,
                    node: r.node.clone(),
                    user: r.user,
                    path: r.path,
                };
                (r.node, body, Some(fail))
            }
            ClientMessage::RequestPush(r) => {
                let body = Body::PushRequest(PushRequestBody::from_request(&r, name, ip, port));
                let fail = Fail::TimedOut {
                    session: id,
                    node: r.node.clone(),
                    user: r.user,
                    path: r.path,
                };
                (r.node, body, Some(fail))
            }
            ClientMessage::Refused(r) => (
                r.node.clone(),
                Body::Failure(FailureBody::from_refusal(&r, name)),
                None,
            ),
            ClientMessage::Queued(q) => (
                q.node.clone(),
                Body::QueuePosition(QueuePositionBody::from_queued(&q, name)),
                None,
            ),
            ClientMessage::Ready(r) => {
                let body = Body::Ready(ReadyBody::from_ready(&r, name, ip, port));
                let fail = Fail::Cancelled {
                    session: id,
                    node: r.node.clone(),
                    user: r.user,
                    path: r.path,
                };
                (r.node, body, Some(fail))
            }
        };
        Metrics::inc(&self.metrics().transfers_relayed);
        let Some((tip, tport)) = node.addr() else {
            self.run_fail(fail);
            return;
        };
        if Some(tip) == self.own_ip {
            let source = self.own_peer_id();
            if !self.deliver_m(&body, source) {
                self.run_fail(fail);
            }
            return;
        }
        if self.m_out.len() >= MAX_OUTSTANDING {
            self.run_fail(fail);
            return;
        }
        let tok_a = Self::new_token();
        let a = Packet::Offer { tok_a };
        let target = SocketAddrV4::new(tip, tport);
        self.m_out.insert(
            (tip, tok_a),
            MOut {
                target,
                tok_a,
                tok_b: None,
                body,
                last: a.clone(),
                last_sent: now,
                resends: 0,
                fail,
            },
        );
        self.send_udp(target, &UdpMessage::Transfer(a));
    }

    fn run_fail(&mut self, fail: Option<Fail>) {
        let Some(fail) = fail else {
            return;
        };
        match fail {
            Fail::TimedOut {
                session,
                node,
                user,
                path,
            } => {
                let msg = PrimaryMessage::Failure(TransferFailure {
                    node,
                    user,
                    path,
                    status: Self::raw(REQUEST_TIMED_OUT),
                });
                self.send_transfer_msg(session, &msg);
            }
            Fail::Cancelled {
                session,
                node,
                user,
                path,
            } => {
                let msg = PrimaryMessage::Cancelled(UploadCancelled { node, user, path });
                self.send_transfer_msg(session, &msg);
            }
        }
    }

    /// Hand a body to the local user it addresses; `false` when there is no such user.
    fn deliver_m(&mut self, body: &Body, source: PeerId) -> bool {
        let (dst, msg) = match body {
            Body::FileRequest(b) => (&b.dst, PrimaryMessage::UploadRequest(b.deliver(source))),
            Body::PushRequest(b) => (&b.dst, PrimaryMessage::StartUpload(b.deliver(source))),
            Body::Failure(b) => (&b.dst, PrimaryMessage::Failure(b.deliver(source))),
            Body::Ready(b) => (&b.dst, PrimaryMessage::StartDownload(b.deliver(source))),
            Body::QueuePosition(b) => (&b.dst, PrimaryMessage::QueuePosition(b.deliver(source))),
        };
        match self.lookup_user(dst.0.as_bytes()) {
            Some(UserRef::Session(sid)) => {
                self.send_transfer_msg(sid, &msg);
                true
            }
            Some(UserRef::Own) => {
                debug!("transfer notice for the node's own user dropped");
                true
            }
            None => false,
        }
    }

    pub(super) fn on_transfer_packet(&mut self, from: SocketAddrV4, p: Packet, now: Instant) {
        match p {
            Packet::Offer { tok_a } => {
                if !udp_token_valid(&tok_a) {
                    return;
                }
                let key = (from, tok_a);
                let tok_b = if let Some(e) = self.m_in.get_mut(&key) {
                    e.touched = now;
                    e.tok_b
                } else {
                    if self.m_in.len() >= MAX_CHALLENGES {
                        return;
                    }
                    let tok_b = Self::new_token();
                    self.m_in.insert(
                        key,
                        MIn {
                            tok_b,
                            touched: now,
                            done: false,
                        },
                    );
                    tok_b
                };
                self.send_udp(
                    from,
                    &UdpMessage::Transfer(Packet::Challenge { tok_a, tok_b }),
                );
            }
            Packet::Challenge { tok_a, tok_b } => {
                let Some(rec) = self.m_out.get_mut(&(*from.ip(), tok_a)) else {
                    return;
                };
                if !udp_token_valid(&tok_b) {
                    return;
                }
                match rec.tok_b {
                    Some(known) if known != tok_b => return,
                    Some(_) => {}
                    None => {
                        rec.tok_b = Some(tok_b);
                        rec.last = Packet::Message {
                            tok_a: rec.tok_a,
                            tok_b,
                            body: rec.body.clone(),
                        };
                        rec.last_sent = now;
                        rec.resends = 0;
                    }
                }
                let c = rec.last.clone();
                self.send_udp(from, &UdpMessage::Transfer(c));
            }
            Packet::Message { tok_a, tok_b, body } => {
                let Some(e) = self.m_in.get_mut(&(from, tok_a)) else {
                    return;
                };
                if e.tok_b != tok_b {
                    return;
                }
                e.touched = now;
                let d = Packet::Delivered { tok_a, tok_b };
                if e.done {
                    self.send_udp(from, &UdpMessage::Transfer(d));
                    return;
                }
                let source = PeerId::new(*from.ip(), from.port());
                if self.deliver_m(&body, source) {
                    if let Some(e) = self.m_in.get_mut(&(from, tok_a)) {
                        e.done = true;
                    }
                    self.send_udp(from, &UdpMessage::Transfer(d));
                } else {
                    // Unknown target: no reply (§3.7).
                    self.m_in.remove(&(from, tok_a));
                }
            }
            Packet::Delivered { tok_a, tok_b } => {
                let key = (*from.ip(), tok_a);
                if self.m_out.get(&key).is_some_and(|r| r.tok_b == Some(tok_b)) {
                    self.m_out.remove(&key);
                }
            }
        }
    }

    pub(super) fn tick_transfer(&mut self, now: Instant) {
        let t = self.env.cfg.timers.clone();
        self.m_in
            .retain(|_, e| now.saturating_duration_since(e.touched) < t.tx_record);
        let due: Vec<(Ipv4Addr, Token)> = self
            .m_out
            .iter()
            .filter(|(_, r)| now.saturating_duration_since(r.last_sent) >= t.tx_resend)
            .map(|(k, _)| *k)
            .collect();
        for key in due {
            let Some(rec) = self.m_out.get_mut(&key) else {
                continue;
            };
            if rec.resends >= MAX_RETRANSMITS {
                // Only an exchange that never got past `A` tells the secondary (§3.7).
                let fail = if rec.tok_b.is_none() {
                    rec.fail.take()
                } else {
                    None
                };
                self.m_out.remove(&key);
                self.run_fail(fail);
            } else {
                rec.resends += 1;
                rec.last_sent = now;
                let (to, p) = (rec.target, rec.last.clone());
                self.send_udp(to, &UdpMessage::Transfer(p));
            }
        }
    }
}
