//! Crate error type.

/// Result alias using [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong while framing, decoding or encoding.
///
/// Decoding errors describe the first problem found; the receiver of a stream decides whether it
/// drops the message or the connection (the module of each message says which). Only
/// [`Error::Io`] has a [`source`](std::error::Error::source).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A frame header announced a payload above the protocol's receive limit (03-secondary §3:
    /// `len >= 4000`; 04-primary §3: above 4096 for a P-frame). The receiver drops the connection.
    #[error("frame payload length {len} exceeds the limit of {max}")]
    FrameTooLong {
        /// Announced payload length.
        len: usize,
        /// Largest payload this framing accepts.
        max: usize,
    },
    /// A payload to be sent is longer than the framing allows.
    #[error("payload of {len} bytes does not fit in a frame (max {max})")]
    PayloadTooLong {
        /// Payload length.
        len: usize,
        /// Largest payload this framing allows a sender.
        max: usize,
    },
    /// The payload ended before the field was complete (or a string had no NUL terminator).
    #[error("{msg}: payload truncated in `{field}`")]
    Truncated {
        /// Message or structure being decoded.
        msg: &'static str,
        /// Field being read.
        field: &'static str,
    },
    /// Bytes were left over after the last field of a message with a fixed end.
    #[error("{msg}: {extra} unexpected trailing byte(s)")]
    TrailingBytes {
        /// Message being decoded.
        msg: &'static str,
        /// Number of surplus bytes.
        extra: usize,
    },
    /// The payload length is not the one the spec requires.
    #[error("{msg}: payload length {got}, expected {expected}")]
    BadLength {
        /// Message being decoded.
        msg: &'static str,
        /// Required length.
        expected: usize,
        /// Actual length.
        got: usize,
    },
    /// A field exceeds the maximum length the spec allows a sender to use.
    #[error("{msg}: `{field}` is {len} bytes, limit {max}")]
    TooLong {
        /// Message.
        msg: &'static str,
        /// Field.
        field: &'static str,
        /// Actual length.
        len: usize,
        /// Maximum.
        max: usize,
    },
    /// A string value contains a NUL byte, which would end it early on the wire.
    #[error("string contains an interior NUL byte")]
    InteriorNul,
    /// A field holds a value that is not allowed.
    #[error("{msg}: invalid `{field}`: {reason}")]
    Invalid {
        /// Message or structure.
        msg: &'static str,
        /// Field.
        field: &'static str,
        /// Why the value is rejected.
        reason: &'static str,
    },
    /// I/O error surfaced through the `tokio-util` codec traits (always present, so the variant
    /// set does not depend on features).
    #[error("I/O error")]
    Io(#[from] std::io::Error),
}

impl Error {
    /// Whether decoding failed because a length rule of the spec was broken
    /// ([`FrameTooLong`](Self::FrameTooLong), [`TooLong`](Self::TooLong),
    /// [`BadLength`](Self::BadLength), [`TrailingBytes`](Self::TrailingBytes)), as opposed to a
    /// payload that is merely short or malformed.
    ///
    /// A primary closes the connection of a secondary for these violations in the S→P messages
    /// whose spec says so (login, whois, search strings, index paths; 03-secondary §7–§12) and
    /// only drops the message for the other decode errors.
    #[must_use]
    pub fn is_limit_violation(&self) -> bool {
        matches!(
            self,
            Self::FrameTooLong { .. }
                | Self::TooLong { .. }
                | Self::BadLength { .. }
                | Self::TrailingBytes { .. }
        )
    }
}
