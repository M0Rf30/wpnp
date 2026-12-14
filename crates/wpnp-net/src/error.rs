//! Crate error type.

use std::time::Duration;

use wpnp_proto::cache::NodeRecord;
use wpnp_proto::types::RawString;

/// Result alias using [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong in the connection layer, the cache client/server and the
/// secondary client.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Socket error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Framing or message encode/decode error (`wpnp-proto`).
    #[error(transparent)]
    Proto(#[from] wpnp_proto::Error),
    /// A time limit of the spec expired; the text says which step.
    #[error("timed out: {0}")]
    Timeout(&'static str),
    /// The peer closed the connection while a complete message was still expected.
    #[error("connection closed by peer")]
    Closed,
    /// The greeting byte of the acceptor is not an ASCII digit (01-crypto §4.1 step 2).
    #[error("greeting byte {0:#04x} is not an ASCII digit")]
    BadGreeting(u8),
    /// A 16-byte key block is not well formed (01-crypto §3.3).
    #[error("peer sent a malformed key block")]
    MalformedBlock,
    /// A well-formed key block announces an ID this side does not serve or expect.
    #[error("peer sent key block with unexpected ID {0:#x}")]
    UnexpectedBlockId(u16),
    /// The handshake pair has no stream cipher (the cache pair), so no session can start on it.
    #[error("handshake pair {0:?} has no stream cipher")]
    NoStreamCipher(wpnp_cipher::HandshakePair),
    /// A peer cache answered with no usable node record.
    #[error("cache returned no usable nodes")]
    NoNodes,
    /// A length announced by the peer is beyond the sanity limit of this implementation.
    #[error("announced length {len} exceeds the limit of {max}")]
    TooLarge {
        /// Announced length.
        len: usize,
        /// Limit.
        max: usize,
    },
    /// The node has no free slot: it answered the handshake with a `0x54` block and a list of
    /// other nodes (02-peer-cache §3, §5).
    #[error("node has no free slot and sent {} other node(s)", .0.len())]
    CacheMode(Vec<NodeRecord>),
    /// The primary closed the connection or never sent a client ID during login.
    #[error("login failed: {0}")]
    LoginFailed(&'static str),
    /// No silent period of the primary was shorter than the idle limit (03-secondary §7.7).
    #[error("primary silent for {0:?}")]
    IdleTimeout(Duration),
    /// The session task has ended (connection dropped or shut down).
    #[error("session closed")]
    SessionClosed,
    /// A bounded queue of the session is full and the request was not queued. Retry later; the
    /// text names the queue.
    #[error("{0} queue full")]
    QueueFull(&'static str),
    /// A private message was acknowledged too late: the primary keeps the transaction only
    /// about 30 s, so [`Secondary::ack_pm`](crate::secondary::Secondary::ack_pm) refuses after 25 s.
    #[error("private message acknowledgement is too late")]
    AckExpired,
    /// The client-side search rate limit is used up.
    #[error("search rate limit reached, retry in {retry_in:?}")]
    RateLimited {
        /// Time until the oldest counted search leaves the window.
        retry_in: Duration,
    },
    /// The same query was already started too often within a minute; the primary would drop it.
    #[error("identical search repeated too often, retry in {retry_in:?}")]
    RepeatedSearch {
        /// Time until the oldest identical search leaves the window.
        retry_in: Duration,
    },
    /// Too many requests of one kind wait for an answer; the primary would ignore another.
    #[error("too many pending {0} requests")]
    TooManyPending(&'static str),
    /// A browse of the same user is already running.
    #[error("a browse of this user is already in progress")]
    AlreadyBrowsing,
    /// The primary answered a whois with `0x138B`.
    #[error("whois failed: {0}")]
    WhoisFailed(RawString),
    /// The delivery status of a PM is not `SENT`.
    #[error("private message not delivered: {0}")]
    PmRejected(RawString),
    /// No node of the candidate list accepted a login.
    #[error("no primary accepted the connection ({tried} tried)")]
    NoPrimary {
        /// Number of nodes attempted.
        tried: usize,
        /// The error of the last attempt, if any.
        #[source]
        last: Option<Box<Error>>,
    },
}

impl Error {
    pub(crate) fn from_read(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Self::Closed
        } else {
            Self::Io(e)
        }
    }
}
