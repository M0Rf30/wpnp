//! Single-string and line messages (06-chat §5.6–§5.13, §6).

use bytes::{BufMut, BytesMut};

use super::cursor::Cur;
use crate::Payload;
use crate::error::Result;
use crate::types::RawString;
use crate::wire::{check_len, put_cstr};

/// Longest chat text a host broadcasts (06-chat §5.6: below 901 bytes).
pub const MAX_CHAT_TEXT: usize = 900;
/// Longest text the original client sends (06-chat §6).
pub const MAX_SEND_TEXT: usize = 450;
/// Longest display name in a chat line (06-chat §5.6).
pub const MAX_SENDER: usize = 60;
/// Longest topic (06-chat §5.7, primary side).
pub const MAX_TOPIC: usize = 400;

/// A message whose payload is one string. Which message it is depends on the frame ID, see the
/// aliases below. The string ends at the first NUL or at the end of the payload; an empty
/// payload is the empty string.
#[derive(Clone, PartialEq, Eq, Hash, Default, Debug)]
pub struct Text(pub RawString);

impl Payload for Text {
    fn decode(payload: &[u8]) -> Result<Self> {
        Ok(Self(Cur::new("Text", payload).cstr_or_empty()))
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        put_cstr(dst, &self.0);
        Ok(())
    }
}

/// `0x00C9` chat line, H→C (06-chat §5.6).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ChatLine {
    /// Display name of the sender (06-chat §3.4), at most 60 bytes.
    pub sender: RawString,
    /// The message, at most 900 bytes, possibly with colour codes (06-chat §7).
    pub text: RawString,
    /// Optional trailing flag byte: `Some(true)` is `01`, the sender's level is at least the
    /// host's flagged-message threshold (06-chat §5.6).
    pub flag: Option<bool>,
}

impl Payload for ChatLine {
    fn decode(payload: &[u8]) -> Result<Self> {
        let mut c = Cur::new("ChatLine", payload);
        let sender = c.cstr("sender")?;
        let text = c.cstr("text")?;
        let flag = if c.is_empty() {
            None
        } else {
            Some(c.u8("flag")? == 1)
        };
        Ok(Self { sender, text, flag })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_len("ChatLine", "sender", self.sender.len(), MAX_SENDER)?;
        check_len("ChatLine", "text", self.text.len(), MAX_CHAT_TEXT)?;
        put_cstr(dst, &self.sender);
        put_cstr(dst, &self.text);
        if let Some(flag) = self.flag {
            dst.put_u8(u8::from(flag));
        }
        Ok(())
    }
}

/// `0x00CB` action line, H→C (06-chat §5.10): `[name][text]`. An empty name is a plain line.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ActionLine {
    /// Display name of the actor (empty for a plain line).
    pub name: RawString,
    /// The action text.
    pub text: RawString,
}

impl Payload for ActionLine {
    fn decode(payload: &[u8]) -> Result<Self> {
        let mut c = Cur::new("ActionLine", payload);
        let name = c.cstr("name")?;
        let text = c.cstr_or_empty();
        Ok(Self { name, text })
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        check_len("ActionLine", "name", self.name.len(), MAX_SENDER)?;
        check_len("ActionLine", "text", self.text.len(), MAX_CHAT_TEXT)?;
        put_cstr(dst, &self.name);
        put_cstr(dst, &self.text);
        Ok(())
    }
}

/// A marker message of one byte (`0x0066`, `0x0068`, `0x13ED`): the value is ignored by
/// receivers and senders write `'1'`. Any payload, including an empty one, decodes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct Marker;

impl Payload for Marker {
    fn decode(_payload: &[u8]) -> Result<Self> {
        Ok(Self)
    }

    fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        dst.put_u8(b'1');
        Ok(())
    }
}

/// The empty keepalive `0xFDE8` (06-chat §2.2): the payload of received ones is ignored.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct Keepalive;

impl Payload for Keepalive {
    fn decode(_payload: &[u8]) -> Result<Self> {
        Ok(Self)
    }

    fn encode(&self, _dst: &mut BytesMut) -> Result<()> {
        Ok(())
    }
}

/// Client-side text clean-up before sending (06-chat §6): control bytes `01`–`1F` become
/// spaces, a leading `\` becomes `/`, and the text is cut to 450 bytes.
#[must_use]
pub fn sanitize_outgoing(text: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = text
        .iter()
        .take(MAX_SEND_TEXT)
        .map(|&b| if (1..=0x1F).contains(&b) { b' ' } else { b })
        .collect();
    if v.first() == Some(&b'\\') {
        v[0] = b'/';
    }
    v
}

/// Remove colour escapes (`03` plus one byte, 06-chat §7) and a trailing lone `03`.
#[must_use]
pub fn strip_colours(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut it = text.iter();
    while let Some(&b) = it.next() {
        if b == 3 {
            it.next();
        } else {
            out.push(b);
        }
    }
    out
}

/// The three kinds of text a client may send as a chat command line (06-chat §6).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Outgoing {
    /// Normal line (`0xC8`), including host commands that start with `/`.
    Chat(Vec<u8>),
    /// `/me`, `/action`, `/emote` (`0xCA`) with the prefix stripped.
    Action(Vec<u8>),
}

impl Outgoing {
    /// Classify typed text after [`sanitize_outgoing`]: `/me`, `/action` and `/emote` followed by a
    /// space or the end become an action, everything else is chat (host commands are parsed by
    /// the host).
    #[must_use]
    pub fn parse(text: &[u8]) -> Self {
        let t = sanitize_outgoing(text);
        for cmd in [&b"/me"[..], b"/action", b"/emote"] {
            if t.len() >= cmd.len()
                && t[..cmd.len()].eq_ignore_ascii_case(cmd)
                && (t.len() == cmd.len() || t[cmd.len()] == b' ')
            {
                let rest = t[cmd.len()..].strip_prefix(b" ").unwrap_or(&[]);
                return Self::Action(rest.to_vec());
            }
        }
        Self::Chat(t)
    }
}
