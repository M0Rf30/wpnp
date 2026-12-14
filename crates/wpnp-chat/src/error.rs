//! Crate error type.

use std::time::Duration;

use wpnp_proto::chat::ChannelName;

/// Result alias using [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong in the chat client, the chat host and the channel list query.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Socket error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Connection layer error (handshake, framing, secondary session).
    #[error(transparent)]
    Net(#[from] wpnp_net::Error),
    /// Message encode/decode error or a malformed channel name.
    #[error(transparent)]
    Proto(#[from] wpnp_proto::Error),
    /// A time limit expired; the text says which step.
    #[error("timed out: {0}")]
    Timeout(&'static str),
    /// The host closed the connection before the join completed. The host never says why
    /// (06-chat §3.3): wrong channel, banned, name rejected or in use, redirect refused, full.
    #[error("the host closed the connection before the join completed")]
    LoginRejected,
    /// The host redirected the joining client to another channel (06-chat §8).
    #[error("redirected to {0}")]
    Redirected(ChannelName),
    /// More redirects than the configured limit.
    #[error("too many redirects ({0})")]
    TooManyRedirects(usize),
    /// The queue of frames waiting to be written is full: the host reads slower than the caller
    /// sends. Nothing was queued.
    #[error("send queue full")]
    QueueFull,
    /// The session task has ended.
    #[error("session closed")]
    SessionClosed,
    /// A configuration value is unusable.
    #[error("invalid configuration: {0}")]
    InvalidConfig(&'static str),
    /// A channel list was requested less than 300 s after the previous request (06-chat §10.1).
    #[error("channel list rate limit, retry in {retry_in:?}")]
    RateLimited {
        /// Time until the next request is allowed.
        retry_in: Duration,
    },
}
