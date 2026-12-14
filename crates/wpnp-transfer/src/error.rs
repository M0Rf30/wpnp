//! Error types.

use std::io;

use wpnp_proto::types::RawString;

/// Result alias using [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors of the share index, the upload server and the manager.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// File system or socket error.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// A message could not be encoded or decoded.
    #[error(transparent)]
    Proto(#[from] wpnp_proto::Error),
    /// The session with the primary is gone.
    #[error("session closed")]
    SessionClosed,
    /// The share configuration is not usable.
    #[error("invalid share configuration: {0}")]
    Config(String),
    /// A download of the same file from the same user is already running.
    #[error("a download of this file from this user is already in progress")]
    AlreadyDownloading,
    /// A download request cannot be served (empty file, size beyond the protocol's limit,
    /// destination without a file name).
    #[error("invalid download request: {0}")]
    InvalidRequest(&'static str),
    /// Another task panicked or was cancelled while holding the work.
    #[error("background task failed: {0}")]
    Task(String),
}

impl From<wpnp_net::Error> for Error {
    fn from(e: wpnp_net::Error) -> Self {
        match e {
            wpnp_net::Error::Io(e) => Self::Io(e),
            wpnp_net::Error::Proto(e) => Self::Proto(e),
            _ => Self::SessionClosed,
        }
    }
}

/// Why a download ended without a complete, verified file. Cloneable so it can travel in events.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DownloadError {
    /// The uploader is busy and (for a request without the queue option) did not queue us, or its
    /// queue is full. `queue` is the number the uploader reported.
    #[error("uploader busy ({} in queue)", .queue.map_or_else(|| "?".to_owned(), |n| n.to_string()))]
    Busy {
        /// Queue length reported by the uploader.
        queue: Option<u32>,
    },
    /// The primary or the uploader reported a failure text (`File not shared`,
    /// `Request timed out.`, …).
    #[error("refused: {0}")]
    Refused(RawString),
    /// Nothing answered the request in time.
    #[error("no answer to the request")]
    NoAnswer,
    /// Neither side can open a connection (05-transfer §4.4).
    #[error("cannot connect: both sides are firewalled")]
    BothFirewalled,
    /// The uploader did not connect to us after a push request.
    #[error("the uploader did not connect for the push")]
    PushTimeout,
    /// The TCP connection could not be opened or the greeting never came.
    #[error("connect failed: {0}")]
    Connect(String),
    /// The uploader answered `INVALID REQUEST`.
    #[error("uploader answered INVALID REQUEST")]
    InvalidRequest,
    /// The size announced by the uploader differs from the expected one.
    #[error("size announced by the uploader does not match the expected size")]
    SizeMismatch,
    /// The bytes already on disk do not match what the uploader sends for the same range.
    #[error("data on disk does not match the uploader's data; partial file discarded")]
    ResumeMismatch,
    /// The connection ended or stalled before the file was complete. The partial file is kept for
    /// a later resume.
    #[error("transfer interrupted after {received} of {total} bytes: {reason}")]
    Interrupted {
        /// Bytes on disk.
        received: u64,
        /// Expected size.
        total: u64,
        /// What happened.
        reason: String,
    },
    /// The finished file does not have the expected hash; it was deleted.
    #[error("file hash does not match; file deleted")]
    HashMismatch,
    /// The destination file exists and the policy is [`ExistsPolicy::Fail`](crate::download::ExistsPolicy::Fail),
    /// or no free alternative name was found. Nothing was overwritten.
    #[error("destination file already exists")]
    DestinationExists,
    /// Local file error.
    #[error("file error: {0}")]
    File(String),
    /// The session with the primary ended before the request was answered.
    #[error("session closed")]
    SessionClosed,
    /// Cancelled by the caller.
    #[error("cancelled")]
    Cancelled,
    /// Paused by the caller; the part file and the request are kept.
    #[error("paused")]
    Paused,
}
