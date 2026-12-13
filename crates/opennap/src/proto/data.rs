//! The first bytes an uploader sends on a data connection (07 §5.1, §18 Q1).

/// Digits read when the size is not known in advance: as many as `u64::MAX` has.
pub const MAX_SIZE_DIGITS: usize = 20;

/// What the head of an uploader's reply is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizeReply {
    /// The decimal size (the TOTAL file size, also when resuming) occupying `digits` bytes; the
    /// data follows directly.
    Size {
        /// The announced size.
        total: u64,
        /// How many bytes of the head it used.
        digits: usize,
    },
    /// Only digits so far, and not enough of them to decide.
    NeedMore,
    /// The reply does not start with a digit: refusal text (`INVALID REQUEST`) or nothing.
    NotSize,
    /// The size is known from the search result and the digits differ from it.
    Mismatch,
}

fn decimal_len(mut n: u64) -> usize {
    let mut len = 1;
    while n >= 10 {
        n /= 10;
        len += 1;
    }
    len
}

/// Interpret the head of a reply.
///
/// With the total known (`expected`), exactly as many digits as the decimal total has are read
/// and they must equal it: the data can then start with a digit without confusing the parse.
/// Otherwise the digits are read greedily, up to [`MAX_SIZE_DIGITS`].
#[must_use]
pub fn parse_size_reply(head: &[u8], expected: Option<u64>) -> SizeReply {
    match head.first() {
        None => return SizeReply::NeedMore,
        Some(b) if !b.is_ascii_digit() => return SizeReply::NotSize,
        Some(_) => {}
    }
    if let Some(e) = expected {
        let n = decimal_len(e);
        if head.len() < n {
            return if head.iter().all(u8::is_ascii_digit) {
                SizeReply::NeedMore
            } else {
                SizeReply::Mismatch
            };
        }
        return if head[..n] == *e.to_string().as_bytes() {
            SizeReply::Size {
                total: e,
                digits: n,
            }
        } else {
            SizeReply::Mismatch
        };
    }
    let run = head
        .iter()
        .take(MAX_SIZE_DIGITS)
        .take_while(|b| b.is_ascii_digit())
        .count();
    if run == head.len() && run < MAX_SIZE_DIGITS {
        return SizeReply::NeedMore;
    }
    match super::parse_u64(&head[..run]) {
        Some(total) => SizeReply::Size { total, digits: run },
        None => SizeReply::Mismatch,
    }
}
