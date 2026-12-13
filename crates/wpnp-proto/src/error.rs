//! Crate error type.

/// Result alias using [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong while framing, decoding or encoding.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A frame header announced `len >= 4000` (03-secondary §3). The receiver drops the connection.
    #[error("frame payload length {len} exceeds the limit of {max}", max = crate::frame::MAX_PAYLOAD)]
    FrameTooLong {
        /// Announced payload length.
        len: usize,
    },
    /// A payload to be sent is longer than 3999 bytes (03-secondary §3).
    #[error("payload of {len} bytes does not fit in a frame (max {max})", max = crate::frame::MAX_PAYLOAD)]
    PayloadTooLong {
        /// Payload length.
        len: usize,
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
    /// I/O error surfaced through the `tokio-util` codec traits.
    #[cfg(feature = "codec")]
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
