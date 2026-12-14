//! The error type of the share index.

use std::io;
use std::path::PathBuf;

/// Result alias using [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors of the share index.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// File system error.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// A shared folder has no last path component to name it after
    /// ([`ShareRoot::from_dir`](crate::share::ShareRoot::from_dir)).
    #[error("{} has no usable folder name", .dir.display())]
    NoFolderName {
        /// The folder.
        dir: PathBuf,
    },
    /// A share name is empty or contains `\` or `"`, which the protocol uses as separators.
    #[error("bad share name {name:?}: it must not be empty or contain `\\` or `\"`")]
    BadShareName {
        /// The name.
        name: String,
    },
    /// Two shared folders have the same name.
    #[error("duplicate share name {name:?}")]
    DuplicateShareName {
        /// The name.
        name: String,
    },
    /// The background task of a scan panicked or was cancelled by the runtime.
    #[error("the scan task failed")]
    Task(#[from] tokio::task::JoinError),
    /// The scan was stopped by [`ShareIndex::cancel_scan`](crate::share::ShareIndex::cancel_scan);
    /// the snapshot and the hash cache are as they were.
    #[error("the scan was cancelled")]
    Cancelled,
}
