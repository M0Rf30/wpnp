//! Error types.

use std::io;

use wpnp_proto::types::RawString;

/// Result alias using [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors of the upload server and the manager.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// File system or socket error.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// A message could not be encoded or decoded.
    #[error(transparent)]
    Proto(#[from] wpnp_proto::Error),
    /// The session with the primary failed (handshake, timeout, limit, ...); the cause is kept.
    #[error("session error")]
    Net(#[source] wpnp_net::Error),
    /// The session with the primary is gone.
    #[error("session closed")]
    SessionClosed,
    /// The share index could not be built or rescanned.
    #[error(transparent)]
    Share(#[from] wpnp_share::Error),
    /// A download of the same file from the same user is already running.
    #[error("a download of this file from this user is already in progress")]
    AlreadyDownloading,
    /// Another running or paused download already writes to the same destination (its part file
    /// would be shared).
    #[error("another download already uses this destination")]
    DestinationInUse,
    /// A download request cannot be served (empty file, size beyond the protocol's limit,
    /// destination without a file name), or a by-id call names a download that is in the wrong
    /// state.
    #[error("invalid download request: {0}")]
    InvalidRequest(&'static str),
}

impl From<wpnp_net::Error> for Error {
    fn from(e: wpnp_net::Error) -> Self {
        match e {
            wpnp_net::Error::Io(e) => Self::Io(e),
            wpnp_net::Error::Proto(e) => Self::Proto(e),
            e => Self::Net(e),
        }
    }
}

/// An I/O failure that can be cloned and compared: the [`io::ErrorKind`] (to tell "disk full"
/// from "permission denied" or "connection refused") and the text of the original error.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct IoFailure {
    /// The kind of the original error.
    pub kind: io::ErrorKind,
    /// Its message.
    pub message: String,
}

impl IoFailure {
    /// A failure of `kind` with `message`.
    #[must_use]
    pub fn new(kind: io::ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl From<&io::Error> for IoFailure {
    fn from(e: &io::Error) -> Self {
        Self {
            kind: e.kind(),
            message: e.to_string(),
        }
    }
}

impl std::fmt::Display for IoFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for IoFailure {}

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
    Connect(IoFailure),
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
        reason: IoFailure,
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
    File(IoFailure),
    /// The session with the primary ended before the request was answered.
    #[error("session closed")]
    SessionClosed,
    /// Cancelled by the caller.
    #[error("cancelled")]
    Cancelled,
    /// Paused by the caller; the part file and the request are kept.
    #[error("paused")]
    Paused,
    /// The download task panicked or was aborted by the runtime.
    #[error("the download task failed: {0}")]
    Task(String),
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn session_errors_keep_their_cause() {
        let e = Error::from(wpnp_net::Error::Timeout("handshake"));
        assert!(matches!(
            e,
            Error::Net(wpnp_net::Error::Timeout("handshake"))
        ));
        assert!(
            e.source()
                .is_some_and(|s| s.to_string().contains("handshake")),
            "{e:?}"
        );
        let io = Error::from(wpnp_net::Error::Io(io::Error::other("boom")));
        assert!(matches!(io, Error::Io(_)));
    }

    #[test]
    fn io_failures_keep_the_kind_for_the_caller() {
        let e = io::Error::new(io::ErrorKind::StorageFull, "no space left");
        let f = IoFailure::from(&e);
        assert_eq!(f.kind, io::ErrorKind::StorageFull);
        assert_eq!(f.to_string(), "no space left");
        let d = DownloadError::File(f.clone());
        assert_eq!(d.clone(), d);
    }
}
