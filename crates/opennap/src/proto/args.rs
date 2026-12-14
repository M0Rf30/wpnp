//! The argument syntax of payloads (07 §1.1): space separated words, double-quoted fields without
//! escapes, and a free-text remainder.

use bytes::{BufMut, Bytes, BytesMut};

/// A cursor over a payload.
///
/// Rules (07 §1.1): fields are separated by one space and runs of spaces are tolerated; a quoted
/// field runs from its opening `"` to the next `"` that is followed by a space or the end of the
/// payload (no escapes, so inner quotes survive); a quoted field with no such closing quote takes
/// the rest of the payload.
#[derive(Clone, Copy, Debug)]
pub struct Args<'a> {
    buf: &'a [u8],
    total: usize,
}

impl<'a> Args<'a> {
    /// Start reading `buf`.
    #[must_use]
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            total: buf.len(),
        }
    }

    fn skip_spaces(&mut self) {
        while let [b' ', rest @ ..] = self.buf {
            self.buf = rest;
        }
    }

    /// `true` when nothing but spaces is left.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.iter().all(|&b| b == b' ')
    }

    /// The unread bytes, exactly as they are.
    #[must_use]
    pub fn remaining(&self) -> &'a [u8] {
        self.buf
    }

    /// The next space-delimited word; `None` at the end.
    pub fn word(&mut self) -> Option<&'a [u8]> {
        self.skip_spaces();
        if self.buf.is_empty() {
            return None;
        }
        let end = self
            .buf
            .iter()
            .position(|&b| b == b' ')
            .unwrap_or(self.buf.len());
        let (w, rest) = self.buf.split_at(end);
        self.buf = rest;
        Some(w)
    }

    /// Every remaining word.
    #[must_use]
    pub fn collect_words(mut self) -> Vec<&'a [u8]> {
        std::iter::from_fn(|| self.word()).collect()
    }

    /// The next field, quoted or bare. A quoted field returns its content without the quotes
    /// (possibly empty); a bare word is returned as is.
    pub fn field(&mut self) -> Option<&'a [u8]> {
        self.skip_spaces();
        if self.buf.first() != Some(&b'"') {
            return self.word();
        }
        let inner = &self.buf[1..];
        let end = (0..inner.len())
            .find(|&i| inner[i] == b'"' && inner.get(i + 1).is_none_or(|&c| c == b' '))
            .unwrap_or(inner.len());
        let (f, rest) = inner.split_at(end);
        self.buf = rest.strip_prefix(b"\"").unwrap_or(rest);
        Some(f)
    }

    /// The next field, only when the next non-space byte is an opening quote.
    pub fn quoted(&mut self) -> Option<&'a [u8]> {
        self.skip_spaces();
        if self.buf.first() == Some(&b'"') {
            self.field()
        } else {
            None
        }
    }

    /// Everything that is left, after the single separating space. Used for free text (private
    /// messages, topics) where inner spacing matters. When nothing was read before it, all the
    /// leading spaces are separators (a payload never starts with a space of its own).
    pub fn rest(&mut self) -> &'a [u8] {
        if self.buf.len() == self.total {
            self.skip_spaces();
        }
        let r = self.buf.strip_prefix(b" ").unwrap_or(self.buf);
        self.buf = &[];
        r
    }

    /// The last field: quoted (quotes removed) when it starts with `"`, the whole remainder
    /// otherwise (07 §3.1 `102`, §7 topics).
    pub fn field_or_rest(&mut self) -> &'a [u8] {
        self.skip_spaces();
        if self.buf.first() == Some(&b'"') {
            self.field().unwrap_or_default()
        } else {
            self.rest()
        }
    }

    /// The next word as an unsigned decimal number.
    pub fn number(&mut self) -> Option<u64> {
        parse_u64(self.field()?)
    }

    /// The next field as a number that must fit `u32`.
    pub fn number32(&mut self) -> Option<u32> {
        u32::try_from(self.number()?).ok()
    }
}

/// Parse an unsigned decimal; `None` for empty input, non-digits and overflow.
#[must_use]
pub fn parse_u64(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 20 {
        return None;
    }
    let mut v: u64 = 0;
    for &d in b {
        if !d.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(d - b'0'))?;
    }
    Some(v)
}

/// Builds a payload field by field, inserting the separating spaces.
#[derive(Default)]
pub struct Out(BytesMut);

/// Whether `b` may appear inside a bare word.
#[must_use]
pub fn is_word_byte(b: u8) -> bool {
    b > b' ' && b != b'"' && b != 0x7f
}

impl Out {
    /// An empty payload.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn sep(&mut self) {
        if !self.0.is_empty() {
            self.0.put_u8(b' ');
        }
    }

    /// A bare word: one token. Bytes that would end it or break the framing of the fields after
    /// it (space, `"`, control characters) are replaced by `_`, so no value can smuggle extra
    /// fields into a message. Use [`Out::raw`] for text that is meant to hold several tokens.
    #[must_use]
    pub fn word(mut self, w: &[u8]) -> Self {
        self.sep();
        self.0
            .extend(w.iter().map(|&b| if is_word_byte(b) { b } else { b'_' }));
        self
    }

    /// Pre-formatted text appended as it is (several tokens, or the free text that runs to the
    /// end of the payload).
    #[must_use]
    pub fn raw(mut self, w: &[u8]) -> Self {
        self.sep();
        self.0.put_slice(w);
        self
    }

    /// A quoted field (no escaping: 07 §1.1).
    #[must_use]
    pub fn quoted(mut self, w: &[u8]) -> Self {
        self.sep();
        self.0.put_u8(b'"');
        self.0.put_slice(w);
        self.0.put_u8(b'"');
        self
    }

    /// A decimal number.
    #[must_use]
    pub fn num(mut self, n: impl std::fmt::Display) -> Self {
        self.sep();
        self.0.put_slice(n.to_string().as_bytes());
        self
    }

    /// Free text that runs to the end of the payload. An empty remainder adds nothing.
    #[must_use]
    pub fn rest(self, t: &[u8]) -> Self {
        if t.is_empty() { self } else { self.raw(t) }
    }

    /// A field read back by [`Args::field`]: a bare word, quoted when it is empty or holds a
    /// space or a quote so that it keeps its value.
    #[must_use]
    pub fn field(self, t: &[u8]) -> Self {
        if !t.is_empty() && t.iter().copied().all(is_word_byte) {
            self.word(t)
        } else {
            self.quoted(t)
        }
    }

    /// The last field read back by [`Args::field_or_rest`]: quoted, as the protocol sends it,
    /// unless the text holds a quote followed by a space (which would close the field early); then
    /// it is appended as it is when the reader will take it whole (it does not start with a
    /// quote or a space).
    #[must_use]
    pub fn text(self, t: &[u8]) -> Self {
        let closes_early = t.windows(2).any(|w| w == b"\" ");
        match t.first() {
            Some(b'"' | b' ') | None => self.quoted(t),
            Some(_) if closes_early => self.raw(t),
            Some(_) => self.quoted(t),
        }
    }

    /// Like [`Out::quoted`] when `t` is present.
    #[must_use]
    pub fn opt_quoted(self, t: Option<&[u8]>) -> Self {
        match t {
            Some(t) => self.quoted(t),
            None => self,
        }
    }

    /// Like [`Out::word`] when `t` is present.
    #[must_use]
    pub fn opt_word(self, t: Option<&[u8]>) -> Self {
        match t {
            Some(t) => self.word(t),
            None => self,
        }
    }

    /// Like [`Out::num`] when `n` is present.
    #[must_use]
    pub fn opt_num(self, n: Option<impl std::fmt::Display>) -> Self {
        match n {
            Some(n) => self.num(n),
            None => self,
        }
    }

    /// The payload.
    #[must_use]
    pub fn finish(self) -> Bytes {
        self.0.freeze()
    }
}
