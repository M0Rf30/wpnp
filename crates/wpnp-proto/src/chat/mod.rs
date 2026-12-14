//! Chat channels (06-chat): client ↔ host messages, channel names, user entries, the channel
//! list messages and the UDP `'G'` announcement.
//!
//! After the `0x57`/`0x58` handshake a chat connection carries the same framing as the
//! secondary session ([`Frame`]). [`HostMessage`] is what a client decodes (H→C), [`ClientMessage`]
//! what a host decodes (C→H). Unknown IDs decode to `Unknown` and are ignored by receivers
//! (06-chat §2.1); trailing bytes inside a known message are ignored, too. The channel list
//! messages `0x238D`/`0x238E` travel on the secondary session; the `'G'` datagram on UDP.
//!
//! Pure data: no sockets, no clock.

mod channel;
mod entry;
pub mod format;
mod list;
mod names;
mod text;

use bytes::BytesMut;

pub use channel::{
    ChannelName, MAX_BASE_LISTED, MAX_BASE_RENAME, MAX_FULL_LEN, MIN_FULL_LEN, SUFFIX_LEN,
};
pub use entry::{
    InfoUpdate, Login, MAX_INFO_UPDATE, MAX_NAME_LEN, UserEntry, UserEntryReal, UserFlags, UserKey,
    UserUpdate,
};
pub use list::{
    ANNOUNCE_LETTER, ANNOUNCE_MIN_LEN, Announce, ChannelAnnouncer, ListEntry, ListRequest,
    MAX_USERS,
};
pub use names::NameRules;
pub use text::{
    ActionLine, ChatLine, Keepalive, MAX_CHAT_TEXT, MAX_SEND_TEXT, MAX_SENDER, MAX_TOPIC, Marker,
    Outgoing, Text, sanitize_outgoing,
};

use crate::Payload;
use crate::error::Result;
use crate::frame::Frame;
use crate::types::RawString;

/// Message IDs of the chat protocol (06-chat §3–§6, §10, §12).
pub mod id {
    /// `0x0064` login, C→H.
    pub const LOGIN: u16 = 0x0064;
    /// `0x0065` info update, C→H.
    pub const INFO_UPDATE: u16 = 0x0065;
    /// `0x0066` login accepted, H→C.
    pub const LOGIN_ACCEPTED: u16 = 0x0066;
    /// `0x0068` second login marker, H→C.
    pub const LOGIN_MARKER: u16 = 0x0068;
    /// `0x006E` legacy user joined (no flags), H→C.
    pub const LEGACY_JOINED: u16 = 0x006E;
    /// `0x006F` legacy user list entry (no flags), H→C.
    pub const LEGACY_LISTED: u16 = 0x006F;
    /// `0x0070` legacy user updated (no flags), H→C.
    pub const LEGACY_UPDATED: u16 = 0x0070;
    /// `0x0071` user joined, H→C.
    pub const USER_JOINED: u16 = 0x0071;
    /// `0x0072` user list entry, H→C.
    pub const USER_LISTED: u16 = 0x0072;
    /// `0x0073` user left, H→C.
    pub const USER_LEFT: u16 = 0x0073;
    /// `0x0074` user updated, H→C.
    pub const USER_UPDATED: u16 = 0x0074;
    /// `0x0075` user joined with real address, H→C.
    pub const USER_JOINED_REAL: u16 = 0x0075;
    /// `0x0078` MOTD line, H→C.
    pub const MOTD: u16 = 0x0078;
    /// `0x012C` topic, H→C.
    pub const TOPIC: u16 = 0x012C;
    /// `0x012D` channel renamed, H→C.
    pub const RENAMED: u16 = 0x012D;
    /// `0x0190` redirect, H→C.
    pub const REDIRECT: u16 = 0x0190;
    /// `0x00C8` chat text, C→H.
    pub const CHAT_TEXT: u16 = 0x00C8;
    /// `0x1450` raw chat or command line as the original client sends it, C→H (§6).
    pub const RAW_LINE: u16 = 0x1450;
    /// `0x00C9` chat line, H→C.
    pub const CHAT_LINE: u16 = 0x00C9;
    /// `0x00CA` action, C→H.
    pub const ACTION: u16 = 0x00CA;
    /// `0x00CB` action line, H→C.
    pub const ACTION_LINE: u16 = 0x00CB;
    /// `0x00D2` system line, H→C.
    pub const SYSTEM_LINE: u16 = 0x00D2;
    /// `0x00D3` "> "-prompt line, H→C (command echo, permission notice).
    pub const NAME_LINE: u16 = 0x00D3;
    /// `0x13ED` new-client marker, C→H.
    pub const NEW_CLIENT: u16 = 0x13ED;
    /// `0x13EE` redirect notice, C→H.
    pub const REDIRECT_NOTICE: u16 = 0x13EE;
    /// `0x238D` channel list request, S→P.
    pub const LIST_REQUEST: u16 = 0x238D;
    /// `0x238E` channel list entry, P→S.
    pub const LIST_ENTRY: u16 = 0x238E;
    /// `0xFDE8` keepalive, both directions.
    pub const KEEPALIVE: u16 = 0xFDE8;
    /// `0x3400` third-party extension (06-chat §12), ignored.
    pub const EXT_3400: u16 = 0x3400;
    /// `0x9900` third-party extension, ignored.
    pub const EXT_9900: u16 = 0x9900;
    /// `0x9904` third-party colour template, ignored.
    pub const EXT_9904: u16 = 0x9904;
    /// `0x9905` third-party software name and version, ignored.
    pub const EXT_9905: u16 = 0x9905;
}

fn frame_of<P: Payload>(id: u16, p: &P) -> Result<Frame> {
    Ok(Frame::new(id, p.to_bytes()?))
}

/// A message the host sends to a client (H→C), as the client decodes it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum HostMessage {
    /// `0x0066` login accepted (§4 step 1).
    LoginAccepted,
    /// `0x0068` second login marker (§4 step 2).
    LoginMarker,
    /// `0x012C` topic (§5.7).
    Topic(RawString),
    /// `0x012D` the new base name of the channel (§5.8).
    Renamed(RawString),
    /// `0x0071` user joined (§5.2).
    UserJoined(UserEntry),
    /// `0x0072` user already present (§5.3).
    UserListed(UserEntry),
    /// `0x0075` user joined, with real address (§5.4).
    UserJoinedReal(UserEntryReal),
    /// `0x0073` user left (§5.5).
    UserLeft(UserKey),
    /// `0x0074` user updated (§5.9).
    UserUpdated(UserUpdate),
    /// `0x006E` legacy user joined, no flag byte (§4.1).
    LegacyJoined(UserEntry),
    /// `0x006F` legacy user list entry, no flag byte (§4.1).
    LegacyListed(UserEntry),
    /// `0x0070` legacy user updated, no flag byte (§5.9).
    LegacyUpdated(UserUpdate),
    /// `0x00C9` chat line (§5.6).
    Chat(ChatLine),
    /// `0x00CB` action line (§5.10).
    Action(ActionLine),
    /// `0x00D2` system line (§5.11).
    System(RawString),
    /// `0x0078` MOTD line (§5.12).
    Motd(RawString),
    /// `0x0190` redirect to the named channel (§5.13).
    Redirect(RawString),
    /// `0x00D3` prompt line (§5.14): shown after a `> ` prompt.
    NameLine(RawString),
    /// `0xFDE8` keepalive (§2.2).
    Keepalive,
    /// Any other message, ignored by receivers (§2.1, §12).
    Unknown(Frame),
}

impl HostMessage {
    /// Decode a frame by ID. A known ID with a malformed payload is an error (the receiver drops
    /// that message only, §5).
    pub fn from_frame(f: &Frame) -> Result<Self> {
        let p = &f.payload;
        Ok(match f.id {
            id::LOGIN_ACCEPTED => Self::LoginAccepted,
            id::LOGIN_MARKER => Self::LoginMarker,
            id::TOPIC => Self::Topic(Text::decode_bytes(p)?.0),
            id::RENAMED => Self::Renamed(Text::decode_bytes(p)?.0),
            id::USER_JOINED => Self::UserJoined(UserEntry::decode_bytes(p)?),
            id::USER_LISTED => Self::UserListed(UserEntry::decode_bytes(p)?),
            id::USER_JOINED_REAL => Self::UserJoinedReal(UserEntryReal::decode_bytes(p)?),
            id::USER_LEFT => Self::UserLeft(UserKey::decode_bytes(p)?),
            id::USER_UPDATED => Self::UserUpdated(UserUpdate::decode_bytes(p)?),
            id::LEGACY_JOINED => Self::LegacyJoined(UserEntry::decode_legacy(p)?),
            id::LEGACY_LISTED => Self::LegacyListed(UserEntry::decode_legacy(p)?),
            id::LEGACY_UPDATED => Self::LegacyUpdated(UserUpdate::decode_with(p, false)?),
            id::CHAT_LINE => Self::Chat(ChatLine::decode_bytes(p)?),
            id::ACTION_LINE => Self::Action(ActionLine::decode_bytes(p)?),
            id::SYSTEM_LINE => Self::System(Text::decode_bytes(p)?.0),
            id::MOTD => Self::Motd(Text::decode_bytes(p)?.0),
            id::REDIRECT => Self::Redirect(Text::decode_bytes(p)?.0),
            id::NAME_LINE => Self::NameLine(Text::decode_bytes(p)?.0),
            id::KEEPALIVE => Self::Keepalive,
            _ => Self::Unknown(f.clone()),
        })
    }

    /// The message ID.
    #[must_use]
    pub fn id(&self) -> u16 {
        match self {
            Self::LoginAccepted => id::LOGIN_ACCEPTED,
            Self::LoginMarker => id::LOGIN_MARKER,
            Self::Topic(_) => id::TOPIC,
            Self::Renamed(_) => id::RENAMED,
            Self::UserJoined(_) => id::USER_JOINED,
            Self::UserListed(_) => id::USER_LISTED,
            Self::UserJoinedReal(_) => id::USER_JOINED_REAL,
            Self::UserLeft(_) => id::USER_LEFT,
            Self::UserUpdated(_) => id::USER_UPDATED,
            Self::LegacyJoined(_) => id::LEGACY_JOINED,
            Self::LegacyListed(_) => id::LEGACY_LISTED,
            Self::LegacyUpdated(_) => id::LEGACY_UPDATED,
            Self::Chat(_) => id::CHAT_LINE,
            Self::Action(_) => id::ACTION_LINE,
            Self::System(_) => id::SYSTEM_LINE,
            Self::Motd(_) => id::MOTD,
            Self::Redirect(_) => id::REDIRECT,
            Self::NameLine(_) => id::NAME_LINE,
            Self::Keepalive => id::KEEPALIVE,
            Self::Unknown(f) => f.id,
        }
    }

    /// Encode into a frame. Fails on sender-side limit violations.
    pub fn to_frame(&self) -> Result<Frame> {
        let text = |id, s: &RawString| frame_of(id, &Text(s.clone()));
        match self {
            Self::LoginAccepted => frame_of(id::LOGIN_ACCEPTED, &Marker),
            Self::LoginMarker => frame_of(id::LOGIN_MARKER, &Marker),
            Self::Topic(s) => {
                crate::wire::check_len("Topic", "text", s.len(), MAX_TOPIC)?;
                text(id::TOPIC, s)
            }
            Self::Renamed(s) => {
                crate::wire::check_len("Renamed", "base", s.len(), MAX_BASE_RENAME)?;
                text(id::RENAMED, s)
            }
            Self::UserJoined(e) => frame_of(id::USER_JOINED, e),
            Self::UserListed(e) => frame_of(id::USER_LISTED, e),
            Self::UserJoinedReal(e) => frame_of(id::USER_JOINED_REAL, e),
            Self::UserLeft(k) => frame_of(id::USER_LEFT, k),
            Self::UserUpdated(u) => frame_of(id::USER_UPDATED, u),
            Self::LegacyJoined(e) => legacy_entry(id::LEGACY_JOINED, e),
            Self::LegacyListed(e) => legacy_entry(id::LEGACY_LISTED, e),
            Self::LegacyUpdated(u) => {
                let mut b = BytesMut::new();
                u.encode_with(&mut b, false)?;
                Ok(Frame::new(id::LEGACY_UPDATED, b.freeze()))
            }
            Self::Chat(l) => frame_of(id::CHAT_LINE, l),
            Self::Action(l) => frame_of(id::ACTION_LINE, l),
            Self::System(s) => text(id::SYSTEM_LINE, s),
            Self::Motd(s) => text(id::MOTD, s),
            Self::Redirect(s) => text(id::REDIRECT, s),
            Self::NameLine(s) => text(id::NAME_LINE, s),
            Self::Keepalive => frame_of(id::KEEPALIVE, &Keepalive),
            Self::Unknown(f) => Ok(f.clone()),
        }
    }

    /// The frame a host sends to a client that did not send the `0x13ED` marker (06-chat §4.1):
    /// `0x71`/`0x75` → `0x6E`, `0x72` → `0x6F`, `0x74` → `0x70` (flag byte dropped), `0xD2` →
    /// `0xCB` `00` text `00` (empty name), `0xD3` → `0xCB` `'>'` `00` text `00` (name `>`). Everything else is
    /// unchanged.
    pub fn to_legacy_frame(&self) -> Result<Frame> {
        match self {
            Self::UserJoined(e) | Self::UserJoinedReal(UserEntryReal { entry: e, .. }) => {
                legacy_entry(id::LEGACY_JOINED, e)
            }
            Self::UserListed(e) => legacy_entry(id::LEGACY_LISTED, e),
            Self::UserUpdated(u) => Self::LegacyUpdated(u.clone()).to_frame(),
            Self::System(s) => Self::Action(ActionLine {
                name: RawString::EMPTY,
                text: s.clone(),
            })
            .to_frame(),
            Self::NameLine(s) => Self::Action(ActionLine {
                name: RawString::new(">")?,
                text: s.clone(),
            })
            .to_frame(),
            other => other.to_frame(),
        }
    }
}

fn legacy_entry(id: u16, e: &UserEntry) -> Result<Frame> {
    let mut b = BytesMut::new();
    e.write(&mut b, false)?;
    Ok(Frame::new(id, b.freeze()))
}

/// A message a client sends to the host (C→H), as the host decodes it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ClientMessage {
    /// `0x13ED` new-client marker (§3.1).
    NewClient,
    /// `0x13EE` redirect notice with the channel the client came from (§3.2).
    RedirectNotice(RawString),
    /// `0x0064` login (§3.3).
    Login(Login),
    /// `0x00C8` chat text (§6).
    Text(RawString),
    /// `0x1450` the line as typed, without a terminating NUL: plain text, `/me …` or any other
    /// `/command`. The host does the work (§6).
    Line(RawString),
    /// `0x00CA` action text (§6).
    Action(RawString),
    /// `0x0065` info update (§6).
    InfoUpdate(InfoUpdate),
    /// `0xFDE8` keepalive (§2.2).
    Keepalive,
    /// Any other message, ignored by the host (§2.1).
    Unknown(Frame),
}

impl ClientMessage {
    /// Decode a frame by ID. A malformed login or info update is an error: the host drops the
    /// connection (§3.3).
    pub fn from_frame(f: &Frame) -> Result<Self> {
        let p = &f.payload;
        Ok(match f.id {
            id::NEW_CLIENT => Self::NewClient,
            id::REDIRECT_NOTICE => Self::RedirectNotice(Text::decode_bytes(p)?.0),
            id::LOGIN => Self::Login(Login::decode_bytes(p)?),
            id::CHAT_TEXT => Self::Text(Text::decode_bytes(p)?.0),
            id::RAW_LINE => Self::Line(Text::decode_bytes(p)?.0),
            id::ACTION => Self::Action(Text::decode_bytes(p)?.0),
            id::INFO_UPDATE => Self::InfoUpdate(InfoUpdate::decode_bytes(p)?),
            id::KEEPALIVE => Self::Keepalive,
            _ => Self::Unknown(f.clone()),
        })
    }

    /// The message ID.
    #[must_use]
    pub fn id(&self) -> u16 {
        match self {
            Self::NewClient => id::NEW_CLIENT,
            Self::RedirectNotice(_) => id::REDIRECT_NOTICE,
            Self::Login(_) => id::LOGIN,
            Self::Text(_) => id::CHAT_TEXT,
            Self::Line(_) => id::RAW_LINE,
            Self::Action(_) => id::ACTION,
            Self::InfoUpdate(_) => id::INFO_UPDATE,
            Self::Keepalive => id::KEEPALIVE,
            Self::Unknown(f) => f.id,
        }
    }

    /// Encode into a frame. Chat and action text longer than 450 bytes are refused.
    pub fn to_frame(&self) -> Result<Frame> {
        match self {
            Self::NewClient => frame_of(id::NEW_CLIENT, &Marker),
            Self::RedirectNotice(s) => frame_of(id::REDIRECT_NOTICE, &Text(s.clone())),
            Self::Login(l) => frame_of(id::LOGIN, l),
            Self::Text(s) => {
                crate::wire::check_len("Text", "text", s.len(), MAX_SEND_TEXT)?;
                frame_of(id::CHAT_TEXT, &Text(s.clone()))
            }
            Self::Line(s) => {
                crate::wire::check_len("Line", "text", s.len(), MAX_SEND_TEXT)?;
                Ok(Frame::new(
                    id::RAW_LINE,
                    bytes::Bytes::copy_from_slice(s.as_bytes()),
                ))
            }
            Self::Action(s) => {
                crate::wire::check_len("Action", "text", s.len(), MAX_SEND_TEXT)?;
                frame_of(id::ACTION, &Text(s.clone()))
            }
            Self::InfoUpdate(u) => frame_of(id::INFO_UPDATE, u),
            Self::Keepalive => frame_of(id::KEEPALIVE, &Keepalive),
            Self::Unknown(f) => Ok(f.clone()),
        }
    }
}
