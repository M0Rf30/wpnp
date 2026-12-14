//! Who is acting (a local user, a user learned over a link, or a server) and how the effects of
//! an action reach the rest of the network.

use bytes::Bytes;

use super::core::{Core, frame, notice};
use super::{LinkId, UserId};
use crate::proto::{Level, LinkMsg, NapFrame, NapText, Out, ty};

/// Answers for a client that travel inside a `10018` (refusals included: a bare relayed `404` is
/// dropped by the reference); everything else crosses as
/// `<ty> :<from> <target> <rest>`.
const ENCAPSULATED: [u16; 5] = [
    ty::NOTICE,
    ty::DOWNLOAD_ACK,
    ty::BROWSE_ENTRY,
    ty::BROWSE_END,
    ty::LIMIT_NOTICE,
];

/// The originator of a command.
#[derive(Clone, Debug)]
pub(crate) struct Actor {
    /// The user, `None` for a server.
    pub id: Option<UserId>,
    /// Nick, or the server name.
    pub name: String,
    /// Level (servers act with full rights).
    pub level: Level,
    /// A user connected to this server.
    pub local: bool,
}

impl Actor {
    pub fn server(name: &str) -> Self {
        Self {
            id: None,
            name: name.to_owned(),
            level: Level::Elite,
            local: false,
        }
    }
}

impl Core {
    pub fn actor(&self, id: UserId) -> Option<Actor> {
        let u = self.users.get(&id)?;
        Some(Actor {
            id: Some(id),
            name: u.nick.clone(),
            level: u.level,
            local: u.is_local(),
        })
    }

    /// Send a `:<origin> <rest>` message of type `ty` to every link except `except`.
    pub fn relay(&mut self, ty: u16, origin: &str, rest: &[u8], except: Option<LinkId>) {
        if self.links.is_empty() {
            return;
        }
        let mut payload = Vec::with_capacity(origin.len() + rest.len() + 2);
        payload.push(b':');
        payload.extend_from_slice(origin.as_bytes());
        if !rest.is_empty() {
            payload.push(b' ');
            payload.extend_from_slice(rest);
        }
        let f = NapFrame {
            ty,
            payload: Bytes::from(payload),
        };
        self.link_flood(&f, except);
    }

    /// Answer a command with a `404`, wherever the actor is.
    pub fn reply_notice(&mut self, a: &Actor, text: &str) {
        match a.id {
            Some(id) if a.local => self.send(id, notice(text)),
            Some(id) => {
                let from = self.cfg.name.clone();
                self.deliver(id, ty::NOTICE, &from, text.as_bytes());
            }
            None => {}
        }
    }

    /// Deliver a message to `target`: in client form (`<from> <rest>`) when the target is local,
    /// as `:<from> <target> <rest>` towards its server otherwise.
    pub fn deliver(&mut self, target: UserId, ty: u16, from: &str, rest: &[u8]) {
        let Some(u) = self.users.get(&target) else {
            return;
        };
        if u.is_local() {
            let f = if ty == ty::NOTICE {
                NapFrame {
                    ty,
                    payload: Bytes::copy_from_slice(rest),
                }
            } else {
                frame(ty, Out::new().word(from.as_bytes()).rest(rest))
            };
            self.send(target, f);
        } else if let Some(l) = u.via {
            let nick = u.nick.clone();
            if ty == ty::DIRECT_BROWSE_ACCEPT {
                // the browser's own server builds the client packet from the synced record
                let p = Out::new()
                    .word(format!(":{from}").as_bytes())
                    .word(nick.as_bytes())
                    .finish();
                self.link_send(l, NapFrame { ty, payload: p });
            } else if !ENCAPSULATED.contains(&ty) {
                let p = Out::new()
                    .word(format!(":{from}").as_bytes())
                    .word(nick.as_bytes())
                    .rest(rest)
                    .finish();
                self.link_send(l, NapFrame { ty, payload: p });
            } else {
                // answers for a client travel as the packet itself (07 §12.5, `10018`)
                let inner = if ty == ty::NOTICE {
                    NapFrame {
                        ty,
                        payload: Bytes::copy_from_slice(rest),
                    }
                } else {
                    frame(ty, Out::new().word(from.as_bytes()).rest(rest))
                };
                self.encapsulate(l, &nick, &inner);
            }
        }
    }

    /// Send `inner` to the local client `nick` of the server behind `l`.
    pub fn encapsulate(&mut self, l: LinkId, nick: &str, inner: &NapFrame) {
        let me = NapText::from(self.cfg.name.as_str());
        if let Ok(m) = LinkMsg::encap(me, NapText::from(nick), inner) {
            self.link_send(l, m.encode());
        }
    }

    /// Forward a command that arrived (or was typed) here to the server of `target`, unchanged
    /// except for the `:<actor>` prefix.
    pub fn route(&mut self, a: &Actor, ty: u16, target: UserId, payload: &[u8]) {
        let Some(l) = self.users.get(&target).and_then(|u| u.via) else {
            return;
        };
        let mut p = Vec::with_capacity(a.name.len() + payload.len() + 2);
        p.push(b':');
        p.extend_from_slice(a.name.as_bytes());
        p.push(b' ');
        p.extend_from_slice(payload);
        self.link_send(
            l,
            NapFrame {
                ty,
                payload: Bytes::from(p),
            },
        );
    }
}
